import { getSupabaseAdmin } from '../lib/supabaseAdmin.js';
import { analyzeRealIdsTelemetry, type RealIdsAnalysisSnapshot } from './idsService.js';
import { getTrafficSnapshot } from './trafficMonitor.js';
import { getRecentSystemErrors, getRecentErrorSummary } from './errorMonitor.js';
import { extractFirstUrl, analyzeUrlStaticSafety } from './urlAnalyzer.js';
import {
  generateAiResponse,
  getAiProviderStatuses,
  type AiProviderHealthStatus,
  type AiProviderName,
} from './aiProvider.js';
import { getSystemSecurityConfig, getSystemLockdownState } from '../middleware/firewall.js';
import { realtimeBus } from './realtimeBus.js';

export interface RiskFactor {
  code: string;
  label: string;
  points: number;
  detail: string;
}

export interface RiskAssessmentResult {
  riskScore: number;
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
  engineType: 'deterministic_rule_engine' | 'hybrid_llm_assisted';
  aiAvailable: boolean;
  provider: AiProviderName | 'none';
  modelUsed: string | null;
  aiError: string | null;
  factors: RiskFactor[];
  recommendations: string[];
  summary: string;
}

export interface AssistantMessage {
  role: 'user' | 'assistant';
  content: string;
}

export type AiActionType =
  | 'update_user_status'
  | 'update_user_role'
  | 'block_ip'
  | 'unblock_ip'
  | 'update_firewall_config'
  | 'toggle_lockdown'
  | 'resolve_ids_alert';

export interface AiActionProposalRecord {
  id: string;
  admin_id: string | null;
  action_type: AiActionType;
  target_id: string | null;
  target_label: string;
  proposed_payload: Record<string, unknown>;
  purpose: string;
  impact_summary: string;
  status: 'pending' | 'approved' | 'rejected' | 'executed' | 'failed' | 'expired';
  decision_by: string | null;
  decision_at: string | null;
  execution_result: string | null;
  expires_at: string;
  created_at: string;
}

export interface AssistantReplyResult {
  reply: string;
  aiAvailable: boolean;
  engineMode: AiProviderName | 'deterministic_baseline';
  modelUsed: string;
  fallbackUsed: boolean;
  aiError: string | null;
  proposedActions?: AiActionProposalRecord[];
}

const VALID_PROPOSAL_ACTIONS = new Set<AiActionType>([
  'update_user_status',
  'update_user_role',
  'block_ip',
  'unblock_ip',
  'update_firewall_config',
  'toggle_lockdown',
  'resolve_ids_alert',
]);

async function createAiProposalRecord(params: {
  adminId: string | null;
  action_type: AiActionType;
  target_id: string | null;
  target_label: string;
  proposed_payload: Record<string, unknown>;
  purpose: string;
  impact_summary: string;
}): Promise<AiActionProposalRecord | null> {
  if (!VALID_PROPOSAL_ACTIONS.has(params.action_type)) return null;
  const admin = getSupabaseAdmin();
  const fallbackRecord: AiActionProposalRecord = {
    id: `prop-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    admin_id: params.adminId,
    action_type: params.action_type,
    target_id: params.target_id,
    target_label: params.target_label.slice(0, 140),
    proposed_payload: params.proposed_payload || {},
    purpose: params.purpose.slice(0, 400),
    impact_summary: params.impact_summary.slice(0, 400),
    status: 'pending',
    decision_by: null,
    decision_at: null,
    execution_result: null,
    expires_at: new Date(Date.now() + 30 * 60_000).toISOString(),
    created_at: new Date().toISOString(),
  };

  if (!admin) return fallbackRecord;

  try {
    const { data, error } = await admin
      .from('ai_action_proposals')
      .insert({
        admin_id: params.adminId,
        action_type: params.action_type,
        target_id: params.target_id,
        target_label: fallbackRecord.target_label,
        proposed_payload: fallbackRecord.proposed_payload,
        purpose: fallbackRecord.purpose,
        impact_summary: fallbackRecord.impact_summary,
        status: 'pending',
      })
      .select('*')
      .single();

    if (!error && data) {
      const record = data as AiActionProposalRecord;
      realtimeBus.emitAdminEvent('ai_proposal_updated', { action: 'created', proposal: record });
      return record;
    }
  } catch {
    // Non-blocking fallback if migration 007 not yet executed
  }
  return fallbackRecord;
}

async function extractAndQueueProposals(
  rawText: string,
  adminId: string | null
): Promise<{ cleanedText: string; proposals: AiActionProposalRecord[] }> {
  const proposals: AiActionProposalRecord[] = [];
  const regex = /<PROPOSED_ACTION>\s*([\s\S]*?)\s*<\/PROPOSED_ACTION>/gi;
  let cleaned = rawText;

  const matches = [...rawText.matchAll(regex)];
  for (const match of matches) {
    cleaned = cleaned.replace(match[0], '').trim();
    try {
      const parsed = JSON.parse(match[1]) as {
        action_type?: string;
        target_id?: string | null;
        target_label?: string;
        proposed_payload?: Record<string, unknown>;
        purpose?: string;
        impact_summary?: string;
      };
      if (
        parsed.action_type &&
        VALID_PROPOSAL_ACTIONS.has(parsed.action_type as AiActionType) &&
        parsed.target_label &&
        parsed.purpose
      ) {
        const created = await createAiProposalRecord({
          adminId,
          action_type: parsed.action_type as AiActionType,
          target_id: parsed.target_id ?? null,
          target_label: String(parsed.target_label),
          proposed_payload:
            parsed.proposed_payload && typeof parsed.proposed_payload === 'object'
              ? parsed.proposed_payload
              : {},
          purpose: String(parsed.purpose),
          impact_summary: String(
            parsed.impact_summary || 'Requires explicit administrator approval before taking effect.'
          ),
        });
        if (created) proposals.push(created);
      }
    } catch {
      // Ignore malformed proposal JSON tags safely
    }
  }

  return { cleanedText: cleaned, proposals };
}

export async function computeUserRiskAssessment(userId: string): Promise<RiskAssessmentResult> {
  const admin = getSupabaseAdmin();
  if (!admin) {
    throw new Error('Supabase admin client unavailable.');
  }

  const twentyFourHoursAgo = new Date(Date.now() - 24 * 60 * 60_000).toISOString();

  const [
    { data: profile },
    { count: failedLogins24h },
    { data: unresolvedAlerts },
    { count: firewallBlocks24h },
    { count: activeSessions },
    { count: passkeyCount },
  ] = await Promise.all([
    admin
      .from('profiles')
      .select('username, webauthn_enabled, app_lock_enabled, vault_verifier_ciphertext')
      .eq('id', userId)
      .single(),
    admin
      .from('login_history')
      .select('*', { count: 'exact', head: true })
      .eq('user_id', userId)
      .eq('success', false)
      .gte('created_at', twentyFourHoursAgo),
    admin
      .from('ids_alerts')
      .select('id, alert_type, severity')
      .eq('user_id', userId)
      .eq('resolved', false),
    admin
      .from('firewall_events')
      .select('*', { count: 'exact', head: true })
      .eq('user_id', userId)
      .neq('action', 'allowed')
      .gte('created_at', twentyFourHoursAgo),
    admin
      .from('user_sessions')
      .select('*', { count: 'exact', head: true })
      .eq('user_id', userId)
      .eq('is_active', true),
    admin
      .from('webauthn_credentials')
      .select('*', { count: 'exact', head: true })
      .eq('user_id', userId),
  ]);

  let score = 0;
  const factors: RiskFactor[] = [];
  const recommendations: string[] = [];

  const failures = failedLogins24h || 0;
  if (failures > 0) {
    const pts = Math.min(30, failures * 8);
    score += pts;
    factors.push({
      code: 'RECENT_FAILED_LOGINS',
      label: `${failures} failed login attempt(s) in 24h`,
      points: pts,
      detail: 'Repeated authentication failures elevate credential-stuffing or brute-force exposure.',
    });
    recommendations.push(
      'Review your recent Login & Session History and verify all attempts originated from your own devices.'
    );
  }

  const alerts = unresolvedAlerts || [];
  if (alerts.length > 0) {
    const hasCritical = alerts.some((a) => a.severity === 'critical' || a.severity === 'high');
    const pts = Math.min(35, alerts.length * (hasCritical ? 15 : 8));
    score += pts;
    factors.push({
      code: 'UNRESOLVED_IDS_ALERTS',
      label: `${alerts.length} unresolved IDS alert(s)`,
      points: pts,
      detail: 'Intrusion Detection System flagged suspicious sign-in or access anomalies.',
    });
    recommendations.push('Inspect your open IDS alerts in Security / Notifications and revoke unrecognized sessions.');
  }

  const fwBlocks = firewallBlocks24h || 0;
  if (fwBlocks > 0) {
    const pts = Math.min(20, fwBlocks * 6);
    score += pts;
    factors.push({
      code: 'FIREWALL_INTERCEPTIONS',
      label: `${fwBlocks} blocked/throttled request(s) in 24h`,
      points: pts,
      detail: 'Firewall rules intercepted malformed or rate-limited traffic associated with your session.',
    });
  }

  if (!profile?.app_lock_enabled) {
    score += 10;
    factors.push({
      code: 'APP_LOCK_DISABLED',
      label: 'App Lock PIN is disabled',
      points: 10,
      detail: 'Without an App Lock PIN, an unlocked browser tab exposes dashboard views if left unattended.',
    });
    recommendations.push('Enable App Lock with a 4-8 digit PIN in Settings.');
  }

  if (!profile?.webauthn_enabled || (passkeyCount || 0) === 0) {
    score += 10;
    factors.push({
      code: 'PASSKEY_NOT_ENROLLED',
      label: 'WebAuthn / Passkey not enrolled',
      points: 10,
      detail: 'Enrolling a hardware-backed passkey provides phishing-resistant biometric verification.',
    });
    recommendations.push(
      'Enroll a WebAuthn Passkey (Touch ID / Face ID / Windows Hello) in Settings if supported by your device.'
    );
  }

  if ((activeSessions || 0) > 3) {
    score += 8;
    factors.push({
      code: 'MULTIPLE_ACTIVE_SESSIONS',
      label: `${activeSessions} concurrent active sessions`,
      points: 8,
      detail: 'Multiple concurrent sessions increase exposure on shared or older devices.',
    });
    recommendations.push('Revoke stale sessions from Settings -> Trusted Devices & Active Sessions.');
  }

  if (!profile?.vault_verifier_ciphertext) {
    recommendations.push(
      'Initialize your AES-256-GCM Zero-Knowledge Vault passphrase before storing sensitive documents.'
    );
  }

  if (recommendations.length === 0) {
    recommendations.push(
      'All primary security controls (App Lock, Passkey, clean IDS history) are active. Continue periodic session reviews.'
    );
  }

  score = Math.min(100, Math.max(0, score));
  const riskLevel: RiskAssessmentResult['riskLevel'] =
    score >= 70 ? 'critical' : score >= 45 ? 'high' : score >= 20 ? 'medium' : 'low';

  let engineType: RiskAssessmentResult['engineType'] = 'deterministic_rule_engine';
  let summary =
    factors.length === 0
      ? `Baseline Rule Telemetry: Account posture is healthy (Risk Score ${score}/100 - LOW). No unresolved IDS alerts or failed login spikes detected.`
      : `Baseline Rule Telemetry: Risk score ${score}/100 (${riskLevel.toUpperCase()}) computed from ${factors.length} telemetry factor(s).`;

  const llmSummary = await generateAiResponse({
    feature: 'user_risk_summary',
    systemPrompt:
      'You are Chakravyuh AI Security Analyst. Summarize the user security posture in 2 concise, factual sentences based strictly on the provided telemetry. State exact counts and never invent events.',
    messages: [{ role: 'user', content: JSON.stringify({ score, riskLevel, factors, recommendations }) }],
    maxTokens: 200,
    userId,
  });

  if (llmSummary.ok && llmSummary.text) {
    summary = llmSummary.text;
    engineType = 'hybrid_llm_assisted';
  }

  await admin.from('ai_risk_assessments').insert({
    user_id: userId,
    risk_score: score,
    risk_level: riskLevel,
    engine_type: engineType,
    factors,
    recommendations,
    summary,
  });

  return {
    riskScore: score,
    riskLevel,
    engineType,
    aiAvailable: llmSummary.ok,
    provider: llmSummary.provider,
    modelUsed: llmSummary.modelUsed,
    aiError: llmSummary.error,
    factors,
    recommendations,
    summary,
  };
}

function explainAlertPlainLanguage(alertType: string): string {
  switch (alertType) {
    case 'IDS_NEW_DEVICE_SIGNIN':
      return 'A sign-in occurred from a browser or device fingerprint not seen in your previous logins.';
    case 'IDS_NEW_IP_SIGNIN':
      return 'A sign-in came from an IP address not seen in earlier successful sessions.';
    case 'IDS_SUCCESS_AFTER_FAILURES':
      return 'A successful sign-in happened right after multiple failed password attempts.';
    case 'IDS_BRUTE_FORCE_ATTEMPT':
      return 'Multiple failed sign-in attempts targeted your account from one IP address in a short period.';
    case 'IDS_INJECTION_PROBE_DETECTED':
      return 'The Layer 1 Firewall blocked a request carrying suspicious script/SQL/command syntax.';
    default:
      return 'The security engine detected an unusual access or authentication pattern tied to your account.';
  }
}

export async function askPersonalSecurityAssistant(params: {
  userId: string;
  question: string;
  history?: AssistantMessage[];
  language?: string;
}): Promise<AssistantReplyResult> {
  const admin = getSupabaseAdmin();
  if (!admin) {
    throw new Error('Supabase admin client unavailable.');
  }

  const [
    { data: profile },
    { data: recentLogins },
    { data: openAlerts },
    { data: recentFw },
    { data: activeSessions },
    { count: vaultCount },
    { count: passkeyCount },
  ] = await Promise.all([
    admin
      .from('profiles')
      .select('username, status, app_lock_enabled, app_lock_timeout_sec, webauthn_enabled, vault_verifier_ciphertext')
      .eq('id', params.userId)
      .single(),
    admin
      .from('login_history')
      .select('success, auth_method, ip_address, user_agent, failure_reason, created_at')
      .eq('user_id', params.userId)
      .order('created_at', { ascending: false })
      .limit(10),
    admin
      .from('ids_alerts')
      .select('alert_type, severity, description, resolved, created_at')
      .eq('user_id', params.userId)
      .order('created_at', { ascending: false })
      .limit(10),
    admin
      .from('firewall_events')
      .select('rule_triggered, action, severity, endpoint, created_at')
      .eq('user_id', params.userId)
      .order('created_at', { ascending: false })
      .limit(10),
    admin
      .from('user_sessions')
      .select('id, device_info, ip_address, created_at, is_active')
      .eq('user_id', params.userId)
      .eq('is_active', true),
    admin.from('vault_items').select('*', { count: 'exact', head: true }).eq('user_id', params.userId),
    admin.from('webauthn_credentials').select('*', { count: 'exact', head: true }).eq('user_id', params.userId),
  ]);

  const risk = await computeUserRiskAssessment(params.userId);
  const extractedUrl = extractFirstUrl(params.question);
  const urlAnalysis = extractedUrl ? analyzeUrlStaticSafety(extractedUrl) : null;

  const telemetryContext = {
    username: profile?.username || 'user',
    riskScore: risk.riskScore,
    riskLevel: risk.riskLevel,
    factors: risk.factors,
    recommendations: risk.recommendations,
    appLockEnabled: Boolean(profile?.app_lock_enabled),
    appLockTimeoutSec: profile?.app_lock_timeout_sec || 30,
    passkeyCount: passkeyCount || 0,
    vaultInitialized: Boolean(profile?.vault_verifier_ciphertext),
    vaultItemCount: vaultCount || 0,
    activeSessions: activeSessions || [],
    recentLogins: recentLogins || [],
    idsAlerts: openAlerts || [],
    recentFirewallEvents: recentFw || [],
    staticUrlInspection: urlAnalysis,
  };

  const langNote =
    params.language && params.language !== 'en-US'
      ? `Respond in the language matching locale "${params.language}" where natural, keeping technical terms accurate.`
      : 'Respond in clear, concise, practical English.';

  const systemPrompt =
    `You are the Chakravyuh AI Personal Cybersecurity Assistant for @${telemetryContext.username}. ` +
    `You have full multi-turn reasoning capabilities: answer follow-up questions naturally using conversation context without repeating generic summaries unless asked.\n` +
    `Ground your personal account facts strictly in AUTHORIZED_USER_TELEMETRY below (you may also provide general cybersecurity education/best practices clearly separated from telemetry facts).\n` +
    `CRITICAL INTEGRITY RULES:\n` +
    `1. Distinguish Verified Facts (from telemetry), Assumptions/General Advice, and Uncertainty/Unavailable Data (e.g. browser cannot scan host OS processes, Wi-Fi, Bluetooth, or fetch arbitrary remote sites).\n` +
    `2. NEVER fabricate alerts, IP addresses, blocked attacks, or events not in telemetry.\n` +
    `3. NEVER claim access to plaintext Vault contents or private photo albums.\n` +
    `4. Explain alerts in plain, actionable language and state WHY you reached a conclusion.\n` +
    `${langNote}\n\nAUTHORIZED_USER_TELEMETRY:\n${JSON.stringify(telemetryContext)}`;

  const conversation: Array<{ role: 'user' | 'assistant'; content: string }> = [
    ...(params.history || []).slice(-10).map((m) => ({
      role: m.role,
      content: m.content.slice(0, 1500),
    })),
    { role: 'user', content: params.question },
  ];

  const llm = await generateAiResponse({
    feature: 'personal_assistant',
    systemPrompt,
    messages: conversation,
    maxTokens: 700,
    userId: params.userId,
  });

  if (llm.ok && llm.text) {
    return {
      reply: llm.text,
      aiAvailable: true,
      engineMode: llm.provider === 'none' ? 'deterministic_baseline' : llm.provider,
      modelUsed: llm.modelUsed || llm.provider,
      fallbackUsed: llm.fallbackUsed,
      aiError: null,
    };
  }

  // Honest baseline telemetry response (never disguised as LLM)
  const unresolved = telemetryContext.idsAlerts.filter((a) => !a.resolved);
  const blockedFw = telemetryContext.recentFirewallEvents.filter((f) => f.action !== 'allowed');
  const notice = `[AI Generative Engine Unavailable — Non-LLM Rule Telemetry Only]\nReason: ${llm.error || 'AI providers could not be reached.'}\n\n`;

  if (urlAnalysis) {
    return {
      reply:
        notice +
        `Static URL Risk Assessment (${urlAnalysis.hostname}): ${urlAnalysis.riskLevel.toUpperCase()}\n` +
        `Verified Facts: ${urlAnalysis.verifiedFacts.join('; ')}\n` +
        `Suspicious Indicators: ${urlAnalysis.suspiciousIndicators.join(' ') || 'None detected in URL string syntax.'}\n` +
        `Recommended Actions: ${urlAnalysis.recommendations.join(' ')}`,
      aiAvailable: false,
      engineMode: 'deterministic_baseline',
      modelUsed: 'non-llm-baseline-telemetry',
      fallbackUsed: llm.fallbackUsed,
      aiError: llm.error,
    };
  }

  return {
    reply:
      notice +
      `Verified Account Telemetry for @${telemetryContext.username}: Risk Score ${risk.riskScore}/100 (${risk.riskLevel.toUpperCase()}), ` +
      `${telemetryContext.activeSessions.length} active session(s), ${unresolved.length} unresolved IDS alert(s), ` +
      `${blockedFw.length} firewall interception(s), App Lock ${telemetryContext.appLockEnabled ? 'Enabled' : 'Disabled'}, Passkeys ${telemetryContext.passkeyCount}.\n` +
      (unresolved.length > 0
        ? `Open Alerts: ${unresolved
            .slice(0, 3)
            .map((a) => `[${a.severity.toUpperCase()}] ${a.alert_type} — ${explainAlertPlainLanguage(a.alert_type)}`)
            .join(' | ')}\n`
        : '') +
      `Recommended Actions: ${risk.recommendations.slice(0, 3).join(' ')}`,
    aiAvailable: false,
    engineMode: 'deterministic_baseline',
    modelUsed: 'non-llm-baseline-telemetry',
    fallbackUsed: llm.fallbackUsed,
    aiError: llm.error,
  };
}

export interface AdminIdsAnalysisResult {
  snapshot: RealIdsAnalysisSnapshot;
  summary: string;
  recommendations: string[];
  aiAvailable: boolean;
  engineMode: AiProviderName | 'deterministic_baseline';
  modelUsed: string;
  aiError: string | null;
}

export async function computeAdminIdsIntelligenceAnalysis(
  adminEmail: string,
  windowHours = 24
): Promise<AdminIdsAnalysisResult> {
  const snapshot = await analyzeRealIdsTelemetry(windowHours);

  const recommendations: string[] = [];
  if (snapshot.confirmedThreatsCount > 0) {
    recommendations.push(
      `Triage ${snapshot.confirmedThreatsCount} confirmed threat incident(s) in IDS Alerts and verify offending IPs.`
    );
  }
  const unblockedHighRiskIp = snapshot.topSuspiciousIps.find(
    (ip) => !ip.isCurrentlyBlocked && (ip.blockedFirewallCount >= 2 || ip.openIdsAlerts >= 2)
  );
  if (unblockedHighRiskIp) {
    recommendations.push(
      `Review source IP ${unblockedHighRiskIp.ipAddress} (${unblockedHighRiskIp.totalEvents} events) for manual firewall containment.`
    );
  }
  if (snapshot.potentialThreatsCount > 0) {
    recommendations.push(
      `Investigate ${snapshot.potentialThreatsCount} suspicious behavioral indicator(s) to confirm legitimate activity.`
    );
  }
  if (recommendations.length === 0) {
    recommendations.push(
      `No confirmed incidents or suspicious threats were recorded in the last ${snapshot.windowHours}h.`
    );
  }

  const baselineSummary =
    snapshot.openAlertsCount === 0 && snapshot.blockedRequestsCount === 0 && snapshot.failedLoginsCount === 0
      ? `Baseline Telemetry (${snapshot.windowHours}h): Threat level NOMINAL. 0 open IDS alerts, 0 blocked requests, 0 failed logins.`
      : `Baseline Telemetry (${snapshot.windowHours}h): Threat level ${snapshot.threatLevel.toUpperCase()} — ${snapshot.confirmedThreatsCount} confirmed incident(s), ${snapshot.potentialThreatsCount} suspicious indicator(s), ${snapshot.blockedRequestsCount} blocked firewall request(s), ${snapshot.failedLoginsCount} failed login(s).`;

  const llm = await generateAiResponse({
    feature: 'admin_ids_summary',
    systemPrompt:
      `You are Chakravyuh AI Intelligent IDS Analyst assisting administrator ${adminEmail}. ` +
      `Analyze strictly VERIFIED_IDS_TELEMETRY JSON. Distinguish Confirmed Incidents vs Suspicious Indicators, cite real IPs/counts/timestamps, and never fabricate events.\n\nVERIFIED_IDS_TELEMETRY:\n${JSON.stringify(
        {
          threatLevel: snapshot.threatLevel,
          windowHours: snapshot.windowHours,
          confirmedThreatsCount: snapshot.confirmedThreatsCount,
          potentialThreatsCount: snapshot.potentialThreatsCount,
          openAlertsCount: snapshot.openAlertsCount,
          blockedRequestsCount: snapshot.blockedRequestsCount,
          throttledRequestsCount: snapshot.throttledRequestsCount,
          failedLoginsCount: snapshot.failedLoginsCount,
          activeBlockedIpsCount: snapshot.activeBlockedIpsCount,
          classifiedIncidents: snapshot.classifiedIncidents.slice(0, 12),
          topSuspiciousIps: snapshot.topSuspiciousIps.slice(0, 6),
        }
      )}`,
    messages: [
      {
        role: 'user',
        content:
          'Provide a concise 3-sentence executive threat analysis distinguishing confirmed incidents from suspicious indicators and stating recommended containment steps.',
      },
    ],
    maxTokens: 320,
  });

  if (llm.ok && llm.text) {
    return {
      snapshot,
      summary: llm.text,
      recommendations,
      aiAvailable: true,
      engineMode: llm.provider === 'none' ? 'deterministic_baseline' : llm.provider,
      modelUsed: llm.modelUsed || llm.provider,
      aiError: null,
    };
  }

  return {
    snapshot,
    summary: `[AI Unavailable — Non-LLM Rule Telemetry] ${baselineSummary}`,
    recommendations,
    aiAvailable: false,
    engineMode: 'deterministic_baseline',
    modelUsed: 'non-llm-ids-correlator',
    aiError: llm.error,
  };
}

async function gatherAdminTelemetrySnapshot(windowHours = 24) {
  const admin = getSupabaseAdmin();
  if (!admin) {
    throw new Error('Supabase admin client unavailable.');
  }

  const nowMs = Date.now();
  const currentSinceIso = new Date(nowMs - windowHours * 60 * 60_000).toISOString();
  const prevSinceIso = new Date(nowMs - windowHours * 2 * 60 * 60_000).toISOString();

  const dbCheckStart = Date.now();
  const dbPing = await admin.from('system_security_state').select('id').eq('id', 1).maybeSingle();
  const dbLatencyMs = Date.now() - dbCheckStart;

  const [
    { data: profiles },
    { data: pendingRequests },
    { data: openAlerts },
    { data: recentFw },
    { data: blockedIps },
    { data: prevLogins },
    { data: curLogins },
    { data: recentAuditLogs },
    { data: aiUsageRows },
    { count: albumPhotoCount },
    idsSnapshot,
    trafficSnapshot,
    securityConfig,
    lockdown,
    recentErrors,
  ] = await Promise.all([
    admin
      .from('profiles')
      .select('id, username, email, role, status, app_lock_enabled, webauthn_enabled, vault_verifier_ciphertext, deleted_at, created_at'),
    admin.from('access_requests').select('id, username, email, status, created_at').eq('status', 'pending').limit(30),
    admin
      .from('ids_alerts')
      .select('id, alert_type, severity, source_ip, description, resolved, created_at')
      .eq('resolved', false)
      .order('created_at', { ascending: false })
      .limit(30),
    admin
      .from('firewall_events')
      .select('rule_triggered, action, severity, source_ip, endpoint, created_at')
      .neq('action', 'allowed')
      .order('created_at', { ascending: false })
      .limit(30),
    admin.from('blocked_ips').select('ip_address, reason, is_active, created_at').eq('is_active', true).limit(30),
    admin
      .from('login_history')
      .select('success, auth_method')
      .gte('created_at', prevSinceIso)
      .lt('created_at', currentSinceIso),
    admin
      .from('login_history')
      .select('success, auth_method, ip_address, created_at')
      .gte('created_at', currentSinceIso)
      .order('created_at', { ascending: false })
      .limit(100),
    admin
      .from('admin_audit_logs')
      .select('action, target_type, target_label, admin_email, created_at')
      .order('created_at', { ascending: false })
      .limit(20),
    admin
      .from('ai_usage_logs')
      .select('provider, status, latency_ms, fallback_used, created_at')
      .gte('created_at', currentSinceIso)
      .order('created_at', { ascending: false })
      .limit(40),
    admin.from('album_photos').select('*', { count: 'exact', head: true }).is('deleted_at', null),
    analyzeRealIdsTelemetry(windowHours),
    getTrafficSnapshot(80),
    getSystemSecurityConfig(),
    getSystemLockdownState(),
    getRecentSystemErrors(35),
  ]);

  const allProfiles = profiles || [];
  const activeProfiles = allProfiles.filter((p) => !p.deleted_at);
  const curLoginList = curLogins || [];
  const prevLoginList = prevLogins || [];
  const errorSummary = getRecentErrorSummary();
  const aiProviders = getAiProviderStatuses();

  const fwByRule: Record<string, number> = {};
  for (const fw of recentFw || []) {
    fwByRule[fw.rule_triggered] = (fwByRule[fw.rule_triggered] || 0) + 1;
  }

  return {
    collectedAt: new Date().toISOString(),
    windowHours,
    databaseHealth: {
      healthy: !dbPing.error,
      latencyMs: dbLatencyMs,
      error: dbPing.error ? dbPing.error.message : null,
    },
    usersAndAccess: {
      totalProfiles: allProfiles.length,
      activeProfiles: activeProfiles.length,
      softDeletedCount: allProfiles.filter((p) => Boolean(p.deleted_at)).length,
      approvedCount: activeProfiles.filter((p) => p.status === 'approved').length,
      pendingRequestsCount: (pendingRequests || []).length,
      suspendedOrRevokedCount: activeProfiles.filter(
        (p) => p.status === 'suspended' || p.status === 'revoked'
      ).length,
      adminCount: activeProfiles.filter((p) => p.role === 'admin').length,
      passkeyEnrolledCount: activeProfiles.filter((p) => p.webauthn_enabled).length,
      appLockEnabledCount: activeProfiles.filter((p) => p.app_lock_enabled).length,
      vaultInitializedCount: activeProfiles.filter((p) => Boolean(p.vault_verifier_ciphertext)).length,
      privateAlbumPhotoCountMetadataOnly: albumPhotoCount || 0,
      sampleUsersForReference: activeProfiles.slice(0, 20).map((u) => ({
        id: u.id,
        username: u.username,
        role: u.role,
        status: u.status,
        webauthn_enabled: u.webauthn_enabled,
      })),
    },
    authenticationTrend: {
      currentWindowTotalLogins: curLoginList.length,
      currentWindowFailedLogins: curLoginList.filter((l) => !l.success).length,
      previousWindowTotalLogins: prevLoginList.length,
      previousWindowFailedLogins: prevLoginList.filter((l) => !l.success).length,
    },
    idsAndThreats: {
      threatLevel: idsSnapshot.threatLevel,
      idsEnabled: idsSnapshot.idsEnabled,
      confirmedThreatsCount: idsSnapshot.confirmedThreatsCount,
      potentialThreatsCount: idsSnapshot.potentialThreatsCount,
      openAlertsCount: idsSnapshot.openAlertsCount,
      resolvedAlertsCount: idsSnapshot.resolvedAlertsCount,
      topSuspiciousIps: idsSnapshot.topSuspiciousIps.slice(0, 6),
      openAlertsSample: (openAlerts || []).slice(0, 12),
    },
    firewallAndLockdown: {
      firewallEnabled: securityConfig.firewall_enabled,
      activeRules: securityConfig.firewall_rules,
      rateLimitGeneral: securityConfig.rate_limit_general,
      rateLimitSensitive: securityConfig.rate_limit_sensitive,
      emergencyLockdownActive: lockdown.emergency_lockdown,
      lockdownReason: lockdown.lockdown_reason,
      blockedRequests24h: idsSnapshot.blockedRequestsCount,
      throttledRequests24h: idsSnapshot.throttledRequestsCount,
      rulesTriggeredCounts: fwByRule,
      activeBlockedIps: blockedIps || [],
    },
    trafficTelemetry: {
      totalIncoming: trafficSnapshot.totalIncoming,
      totalOutgoing: trafficSnapshot.totalOutgoing,
      failedRequests: trafficSnapshot.failedRequests,
      blockedOrThrottledRequests: trafficSnapshot.blockedOrThrottledRequests,
      avgLatencyMs: trafficSnapshot.avgLatencyMs,
      recentHttp5xx: trafficSnapshot.recentLogs.filter((l) => l.status_code >= 500).slice(0, 8),
    },
    applicationErrors: {
      lastHourCount: errorSummary.lastHourCount,
      criticalLastHour: errorSummary.criticalLastHour,
      bySourceLastHour: errorSummary.bySourceLastHour,
      recentErrorSample: recentErrors.slice(0, 10),
    },
    aiProvidersHealth: aiProviders,
    aiUsageWindowCount: (aiUsageRows || []).length,
    recentAdminAuditSample: (recentAuditLogs || []).slice(0, 10),
    unavailableSources: [
      'Zero-Knowledge Vault item ciphertexts and plaintext user secrets (strictly inaccessible by architecture)',
      'Personal Photo Album images and captions (strictly owner-only RLS)',
      'Raw L2-L4 network packet capture (PCAP), Wi-Fi/Bluetooth radios, and host OS kernel/process metrics',
      ...aiProviders
        .filter((p) => !p.configured)
        .map((p) => `${p.provider.toUpperCase()} AI provider (API key not configured)`),
    ],
  };
}

export async function askAdminSecurityAssistant(params: {
  adminId?: string | null;
  adminEmail: string;
  question: string;
  history?: AssistantMessage[];
}): Promise<AssistantReplyResult> {
  const telemetry = await gatherAdminTelemetrySnapshot(24);

  const systemPrompt =
    `You are the Chakravyuh AI Senior Cybersecurity & Governance Analyst assisting administrator ${params.adminEmail}.\n` +
    `You have multi-turn reasoning and live telemetry visibility via SYSTEM_TELEMETRY below. You have ZERO access to private user Vault secrets or Photo Album images.\n\n` +
    `MANDATORY REASONING & INTEGRITY RULES:\n` +
    `1. Distinguish strictly between VERIFIED TELEMETRY FACTS, ASSUMPTIONS, and UNCERTAINTY / UNAVAILABLE DATA.\n` +
    `2. Cite exact recorded metrics, IPs, error messages, and timestamps from SYSTEM_TELEMETRY.\n` +
    `3. NEVER invent threats, IPs, errors, or statistics.\n` +
    `4. ACTION PERMISSION GATE: You are strictly forbidden from claiming you executed any sensitive change (blocking an IP, changing user role/status, toggling lockdown, changing firewall rules, resolving IDS alerts). If an action is requested by the admin or strongly warranted by confirmed telemetry, propose it cleanly inside a single block:\n` +
    `<PROPOSED_ACTION>{"action_type":"block_ip|unblock_ip|update_user_status|update_user_role|update_firewall_config|toggle_lockdown|resolve_ids_alert","target_id":"optional uuid or null","target_label":"short target description","proposed_payload":{},"purpose":"why this helps","impact_summary":"what changes if admin approves"}</PROPOSED_ACTION>\n` +
    `Supported proposed_payload shapes:\n` +
    `- block_ip: {"ipAddress":"x.x.x.x","reason":"..."}\n` +
    `- unblock_ip: {"ipAddress":"x.x.x.x"}\n` +
    `- update_user_status: {"userId":"uuid","status":"approved|suspended|revoked"}\n` +
    `- update_user_role: {"userId":"uuid","role":"user|admin"}\n` +
    `- toggle_lockdown: {"enabled":true|false,"reason":"..."}\n` +
    `- update_firewall_config: {"firewall_enabled":true|false,"ids_enabled":true|false}\n` +
    `- resolve_ids_alert: {"alertId":"uuid"}\n\n` +
    `SYSTEM_TELEMETRY:\n${JSON.stringify(telemetry)}`;

  const conversation: Array<{ role: 'user' | 'assistant'; content: string }> = [
    ...(params.history || []).slice(-10).map((m) => ({
      role: m.role,
      content: m.content.slice(0, 1800),
    })),
    { role: 'user', content: params.question },
  ];

  const llm = await generateAiResponse({
    feature: 'admin_assistant',
    systemPrompt,
    messages: conversation,
    maxTokens: 950,
    userId: params.adminId || null,
  });

  if (llm.ok && llm.text) {
    const { cleanedText, proposals } = await extractAndQueueProposals(
      llm.text,
      params.adminId || null
    );
    return {
      reply: cleanedText,
      aiAvailable: true,
      engineMode: llm.provider === 'none' ? 'deterministic_baseline' : llm.provider,
      modelUsed: llm.modelUsed || llm.provider,
      fallbackUsed: llm.fallbackUsed,
      aiError: null,
      proposedActions: proposals,
    };
  }

  const baselineReply =
    `[AI Generative Engine Unavailable — Non-LLM Telemetry Summary]\n` +
    `Error: ${llm.error || 'AI provider failed.'}\n\n` +
    `Verified System Facts (24h): Users ${telemetry.usersAndAccess.activeProfiles} active (${telemetry.usersAndAccess.pendingRequestsCount} pending), ` +
    `IDS Threat Level ${telemetry.idsAndThreats.threatLevel.toUpperCase()} (${telemetry.idsAndThreats.confirmedThreatsCount} confirmed, ${telemetry.idsAndThreats.potentialThreatsCount} suspicious, ${telemetry.idsAndThreats.openAlertsCount} open alerts), ` +
    `Firewall blocked ${telemetry.firewallAndLockdown.blockedRequests24h} request(s), Emergency Lockdown ${telemetry.firewallAndLockdown.emergencyLockdownActive ? 'ACTIVE' : 'INACTIVE'}, ` +
    `Database healthy=${telemetry.databaseHealth.healthy} (${telemetry.databaseHealth.latencyMs}ms), Last-hour system errors=${telemetry.applicationErrors.lastHourCount}.`;

  return {
    reply: baselineReply,
    aiAvailable: false,
    engineMode: 'deterministic_baseline',
    modelUsed: 'non-llm-governance-telemetry',
    fallbackUsed: llm.fallbackUsed,
    aiError: llm.error,
    proposedActions: [],
  };
}

export interface IntelligentReportSection {
  id: number;
  key: string;
  title: string;
  status: 'healthy' | 'attention' | 'critical' | 'unavailable';
  summary: string;
  details: string[];
}

export interface IntelligentReportFinding {
  id: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'informational';
  title: string;
  affectedComponent: string;
  evidence: string;
  timestamp: string;
  confidence: 'high' | 'medium' | 'low';
  recommendation: string;
}

export interface IntelligentSystemReport {
  reportId: string;
  generatedAt: string;
  generatedBy: string;
  windowHours: number;
  aiAvailable: boolean;
  engineMode: AiProviderName | 'deterministic_baseline';
  modelUsed: string;
  aiError: string | null;
  overallStatus: 'healthy' | 'elevated' | 'high_risk' | 'critical';
  executiveSummary: string;
  spokenSummary: string;
  sections: IntelligentReportSection[];
  findings: IntelligentReportFinding[];
  proposedActions: AiActionProposalRecord[];
  unavailableSources: string[];
  providerHealthSnapshot: AiProviderHealthStatus[];
}

const SECTION_CATALOG: Array<{ id: number; key: string; title: string }> = [
  { id: 1, key: 'executive_summary', title: 'Executive Summary' },
  { id: 2, key: 'application_system_health', title: 'Application & System Health' },
  { id: 3, key: 'ai_provider_diagnostics', title: 'AI Provider & Intelligence Diagnostics' },
  { id: 4, key: 'authentication_session_security', title: 'Authentication & Session Security' },
  { id: 5, key: 'firewall_traffic_rate_limits', title: 'Firewall, Traffic & Rate Limits' },
  { id: 6, key: 'ids_threat_classification', title: 'IDS & Threat Classification' },
  { id: 7, key: 'database_storage_health', title: 'Database & Storage Health' },
  { id: 8, key: 'api_performance_errors', title: 'API Performance & Error Logs' },
  { id: 9, key: 'privacy_access_governance', title: 'Privacy & Access Governance' },
  { id: 10, key: 'vault_album_isolation', title: 'Vault & Album Isolation Posture' },
  { id: 11, key: 'historical_trend_comparison', title: 'Historical Trend Comparison' },
  { id: 12, key: 'risk_severity_breakdown', title: 'Risk & Severity Breakdown' },
  { id: 13, key: 'unavailable_data_boundaries', title: 'Unavailable Data & Monitoring Boundaries' },
  { id: 14, key: 'prioritized_remediation', title: 'Prioritized Remediation Roadmap' },
  { id: 15, key: 'pending_action_proposals', title: 'Pending Action Proposals (Admin Gate)' },
];

function buildDeterministicSections(
  telemetry: Awaited<ReturnType<typeof gatherAdminTelemetrySnapshot>>,
  proposals: AiActionProposalRecord[]
): IntelligentReportSection[] {
  const healthyAiCount = telemetry.aiProvidersHealth.filter((p) => p.configured && p.healthy).length;
  const configuredAiCount = telemetry.aiProvidersHealth.filter((p) => p.configured).length;
  const failedDelta =
    telemetry.authenticationTrend.currentWindowFailedLogins -
    telemetry.authenticationTrend.previousWindowFailedLogins;

  return [
    {
      id: 1,
      key: 'executive_summary',
      title: 'Executive Summary',
      status:
        telemetry.idsAndThreats.threatLevel === 'critical'
          ? 'critical'
          : telemetry.idsAndThreats.threatLevel === 'nominal' && telemetry.databaseHealth.healthy
            ? 'healthy'
            : 'attention',
      summary: `System operating with ${telemetry.usersAndAccess.activeProfiles} active users, IDS threat level ${telemetry.idsAndThreats.threatLevel.toUpperCase()}, and DB latency ${telemetry.databaseHealth.latencyMs}ms.`,
      details: [
        `Confirmed threats (${telemetry.windowHours}h): ${telemetry.idsAndThreats.confirmedThreatsCount}`,
        `Suspicious indicators (${telemetry.windowHours}h): ${telemetry.idsAndThreats.potentialThreatsCount}`,
        `Configured AI providers: ${configuredAiCount} (${healthyAiCount} healthy)`,
      ],
    },
    {
      id: 2,
      key: 'application_system_health',
      title: 'Application & System Health',
      status: telemetry.databaseHealth.healthy && telemetry.applicationErrors.criticalLastHour === 0 ? 'healthy' : 'attention',
      summary: `Express Security Gateway active; ${telemetry.applicationErrors.lastHourCount} system error(s) logged in the last hour.`,
      details: [
        `Incoming API requests tracked: ${telemetry.trafficTelemetry.totalIncoming}`,
        `Average API latency: ${telemetry.trafficTelemetry.avgLatencyMs}ms`,
        `Critical errors last hour: ${telemetry.applicationErrors.criticalLastHour}`,
      ],
    },
    {
      id: 3,
      key: 'ai_provider_diagnostics',
      title: 'AI Provider & Intelligence Diagnostics',
      status: healthyAiCount > 0 ? 'healthy' : configuredAiCount === 0 ? 'unavailable' : 'critical',
      summary:
        configuredAiCount === 0
          ? 'No LLM provider keys configured on server (Groq/Gemini/OpenAI).'
          : `${healthyAiCount}/${configuredAiCount} configured AI provider(s) healthy.`,
      details: telemetry.aiProvidersHealth.map(
        (p) =>
          `#${p.priorityOrder} ${p.provider.toUpperCase()} (${p.model}): configured=${p.configured}, healthy=${p.healthy}${p.lastErrorMessage ? `, lastError="${p.lastErrorMessage}"` : ''}`
      ),
    },
    {
      id: 4,
      key: 'authentication_session_security',
      title: 'Authentication & Session Security',
      status: telemetry.authenticationTrend.currentWindowFailedLogins >= 5 ? 'attention' : 'healthy',
      summary: `${telemetry.authenticationTrend.currentWindowTotalLogins} login(s) in window (${telemetry.authenticationTrend.currentWindowFailedLogins} failed). Passkey adoption: ${telemetry.usersAndAccess.passkeyEnrolledCount}/${telemetry.usersAndAccess.activeProfiles}.`,
      details: [
        `App Lock enabled users: ${telemetry.usersAndAccess.appLockEnabledCount}/${telemetry.usersAndAccess.activeProfiles}`,
        `Pending access approvals: ${telemetry.usersAndAccess.pendingRequestsCount}`,
      ],
    },
    {
      id: 5,
      key: 'firewall_traffic_rate_limits',
      title: 'Firewall, Traffic & Rate Limits',
      status: telemetry.firewallAndLockdown.emergencyLockdownActive ? 'critical' : 'healthy',
      summary: `Firewall ${telemetry.firewallAndLockdown.firewallEnabled ? 'ACTIVE' : 'DISABLED'}. ${telemetry.firewallAndLockdown.blockedRequests24h} blocked, ${telemetry.firewallAndLockdown.throttledRequests24h} throttled, ${telemetry.firewallAndLockdown.activeBlockedIps.length} blocked IP(s).`,
      details: [
        `General rate limit: ${telemetry.firewallAndLockdown.rateLimitGeneral}/min; Sensitive limit: ${telemetry.firewallAndLockdown.rateLimitSensitive}/min`,
        `Emergency Lockdown: ${telemetry.firewallAndLockdown.emergencyLockdownActive ? 'ACTIVE' : 'Inactive'}`,
      ],
    },
    {
      id: 6,
      key: 'ids_threat_classification',
      title: 'IDS & Threat Classification',
      status:
        telemetry.idsAndThreats.confirmedThreatsCount > 0
          ? 'critical'
          : telemetry.idsAndThreats.potentialThreatsCount > 0
            ? 'attention'
            : 'healthy',
      summary: `IDS monitoring ${telemetry.idsAndThreats.idsEnabled ? 'enabled' : 'disabled'}: ${telemetry.idsAndThreats.openAlertsCount} open alert(s), ${telemetry.idsAndThreats.resolvedAlertsCount} resolved.`,
      details: telemetry.idsAndThreats.topSuspiciousIps
        .slice(0, 4)
        .map(
          (ip) =>
            `IP ${ip.ipAddress}: ${ip.totalEvents} events (severity ${ip.highestSeverity}, blocked=${ip.isCurrentlyBlocked})`
        ),
    },
    {
      id: 7,
      key: 'database_storage_health',
      title: 'Database & Storage Health',
      status: telemetry.databaseHealth.healthy ? 'healthy' : 'critical',
      summary: telemetry.databaseHealth.healthy
        ? `Supabase PostgreSQL responded in ${telemetry.databaseHealth.latencyMs}ms.`
        : `Database connectivity error: ${telemetry.databaseHealth.error}`,
      details: [
        `Vault initialized accounts: ${telemetry.usersAndAccess.vaultInitializedCount}`,
        `Private user album items (count metadata only): ${telemetry.usersAndAccess.privateAlbumPhotoCountMetadataOnly}`,
      ],
    },
    {
      id: 8,
      key: 'api_performance_errors',
      title: 'API Performance & Error Logs',
      status: telemetry.trafficTelemetry.recentHttp5xx.length > 0 ? 'attention' : 'healthy',
      summary: `${telemetry.trafficTelemetry.failedRequests} HTTP 4xx/5xx responses total; ${telemetry.trafficTelemetry.recentHttp5xx.length} recent 5xx entry(s).`,
      details: telemetry.applicationErrors.recentErrorSample
        .slice(0, 4)
        .map((e) => `[${e.source}] ${e.severity}: ${e.message}`),
    },
    {
      id: 9,
      key: 'privacy_access_governance',
      title: 'Privacy & Access Governance',
      status: 'healthy',
      summary: `${telemetry.usersAndAccess.adminCount} administrator account(s), ${telemetry.usersAndAccess.suspendedOrRevokedCount} suspended/revoked, ${telemetry.usersAndAccess.softDeletedCount} soft-deleted.`,
      details: [
        `Recent audit trail events tracked: ${telemetry.recentAdminAuditSample.length}`,
      ],
    },
    {
      id: 10,
      key: 'vault_album_isolation',
      title: 'Vault & Album Isolation Posture',
      status: 'healthy',
      summary: 'Zero-Knowledge AES-256-GCM Vault and Private Album rows are excluded from all admin queries and LLM prompts.',
      details: [
        'Vault RLS enforces auth.uid() = user_id with client-side encryption.',
        'Private Photo Album storage bucket enforces owner folder prefix isolation.',
      ],
    },
    {
      id: 11,
      key: 'historical_trend_comparison',
      title: 'Historical Trend Comparison',
      status: failedDelta > 3 ? 'attention' : 'healthy',
      summary: `Failed logins changed by ${failedDelta >= 0 ? `+${failedDelta}` : failedDelta} compared to the previous ${telemetry.windowHours}h window.`,
      details: [
        `Current ${telemetry.windowHours}h logins: ${telemetry.authenticationTrend.currentWindowTotalLogins}`,
        `Previous ${telemetry.windowHours}h logins: ${telemetry.authenticationTrend.previousWindowTotalLogins}`,
      ],
    },
    {
      id: 12,
      key: 'risk_severity_breakdown',
      title: 'Risk & Severity Breakdown',
      status: telemetry.idsAndThreats.confirmedThreatsCount > 0 ? 'attention' : 'healthy',
      summary: `Threat classification: ${telemetry.idsAndThreats.confirmedThreatsCount} confirmed threat(s), ${telemetry.idsAndThreats.potentialThreatsCount} suspicious indicator(s).`,
      details: [],
    },
    {
      id: 13,
      key: 'unavailable_data_boundaries',
      title: 'Unavailable Data & Monitoring Boundaries',
      status: 'unavailable',
      summary: `${telemetry.unavailableSources.length} boundary constraint(s) intentionally or environmentally enforced.`,
      details: telemetry.unavailableSources,
    },
    {
      id: 14,
      key: 'prioritized_remediation',
      title: 'Prioritized Remediation Roadmap',
      status: 'healthy',
      summary: 'Prioritize passkey enrollment, unresolved IDS triage, and verifying AI provider credentials.',
      details: [
        'Confirm Groq/Gemini/OpenAI environment keys on Render if AI status shows unconfigured.',
        'Inspect top flagged source IPs before authorizing any blocklist mutations.',
      ],
    },
    {
      id: 15,
      key: 'pending_action_proposals',
      title: 'Pending Action Proposals (Admin Gate)',
      status: proposals.length > 0 ? 'attention' : 'healthy',
      summary: `${proposals.length} AI action proposal(s) awaiting explicit administrator confirmation.`,
      details: proposals.map((p) => `${p.action_type}: ${p.target_label} (${p.purpose})`),
    },
  ];
}

function buildBaselineFindings(
  telemetry: Awaited<ReturnType<typeof gatherAdminTelemetrySnapshot>>
): IntelligentReportFinding[] {
  const findings: IntelligentReportFinding[] = [];
  const now = telemetry.collectedAt;

  if (!telemetry.databaseHealth.healthy) {
    findings.push({
      id: 'find-db-health',
      severity: 'critical',
      title: 'Supabase Database Health Check Failed',
      affectedComponent: 'Database / Supabase',
      evidence: telemetry.databaseHealth.error || 'Query to system_security_state failed.',
      timestamp: now,
      confidence: 'high',
      recommendation: 'Verify SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, and database availability.',
    });
  }

  for (const incident of telemetry.idsAndThreats.openAlertsSample.slice(0, 5)) {
    findings.push({
      id: `find-ids-${incident.id}`,
      severity: incident.severity === 'critical' ? 'critical' : incident.severity === 'high' ? 'high' : 'medium',
      title: `Open IDS Alert: ${incident.alert_type}`,
      affectedComponent: 'IDS / Authentication',
      evidence: `${incident.description}${incident.source_ip ? ` (Source IP: ${incident.source_ip})` : ''}`,
      timestamp: incident.created_at,
      confidence: 'high',
      recommendation: 'Review alert details in IDS Alerts and approve containment if malicious.',
    });
  }

  if (telemetry.applicationErrors.lastHourCount > 0) {
    const latestErr = telemetry.applicationErrors.recentErrorSample[0];
    findings.push({
      id: 'find-app-errors',
      severity: telemetry.applicationErrors.criticalLastHour > 0 ? 'high' : 'medium',
      title: `${telemetry.applicationErrors.lastHourCount} Application Error(s) in Last Hour`,
      affectedComponent: latestErr?.source || 'Backend Gateway',
      evidence: latestErr ? latestErr.message : 'Application errors captured in monitor.',
      timestamp: latestErr?.created_at || now,
      confidence: 'high',
      recommendation: 'Inspect Error Logs in Overview & Health and verify provider/DB connectivity.',
    });
  }

  const configuredAi = telemetry.aiProvidersHealth.filter((p) => p.configured);
  if (configuredAi.length === 0) {
    findings.push({
      id: 'find-ai-unconfigured',
      severity: 'informational',
      title: 'No External LLM API Key Configured',
      affectedComponent: 'AI Intelligence Engine',
      evidence: 'GROQ_API_KEY, GEMINI_API_KEY, and OPENAI_API_KEY are unset.',
      timestamp: now,
      confidence: 'high',
      recommendation: 'Configure GROQ_API_KEY, GEMINI_API_KEY, or OPENAI_API_KEY to enable generative AI audits.',
    });
  }

  if (findings.length === 0) {
    findings.push({
      id: 'find-nominal',
      severity: 'informational',
      title: 'No Active Threats or Critical Failures Detected',
      affectedComponent: 'Platform Posture',
      evidence: '0 open IDS alerts, DB healthy, and zero recent critical application errors.',
      timestamp: now,
      confidence: 'high',
      recommendation: 'Maintain continuous real-time SSE monitoring and periodic passkey audits.',
    });
  }

  return findings;
}

export async function runCompleteIntelligentAnalysis(params: {
  adminId: string | null;
  adminEmail: string;
  windowHours?: number;
}): Promise<IntelligentSystemReport> {
  const windowHours = Math.min(168, Math.max(1, params.windowHours ?? 24));
  const telemetry = await gatherAdminTelemetrySnapshot(windowHours);
  const reportId = `intel-${Date.now()}`;

  const systemPrompt =
    `You are the Chakravyuh AI Chief Security Architect performing a complete "RUN AI INTELLIGENT" 15-section audit for administrator ${params.adminEmail}.\n` +
    `Analyze ONLY the real SYSTEM_TELEMETRY JSON below. Never fabricate threats, IPs, errors, or access to private Vault/Album data.\n\n` +
    `Return ONLY valid raw JSON (no markdown commentary outside JSON) with this exact structure:\n` +
    `{\n` +
    `  "overallStatus": "healthy" | "elevated" | "high_risk" | "critical",\n` +
    `  "executiveSummary": "3-5 factual sentences covering real posture, risks, and system health",\n` +
    `  "spokenSummary": "Clear natural spoken brief (60-90 words) ready for text-to-speech playback summarizing status, top findings, and next actions",\n` +
    `  "sections": [\n` +
    `    { "id": 1, "key": "executive_summary", "title": "Executive Summary", "status": "healthy|attention|critical|unavailable", "summary": "...", "details": ["..."] }\n` +
    `    ... ALL 15 sections matching IDs 1..15 ...\n` +
    `  ],\n` +
    `  "findings": [\n` +
    `    { "severity": "critical|high|medium|low|informational", "title": "...", "affectedComponent": "...", "evidence": "exact telemetry fact", "timestamp": "ISO string", "confidence": "high|medium|low", "recommendation": "..." }\n` +
    `  ],\n` +
    `  "proposedActions": [\n` +
    `    { "action_type": "block_ip|unblock_ip|update_user_status|update_user_role|update_firewall_config|toggle_lockdown|resolve_ids_alert", "target_id": null, "target_label": "...", "proposed_payload": {}, "purpose": "...", "impact_summary": "..." }\n` +
    `  ]\n` +
    `}\n` +
    `IMPORTANT: proposedActions must ONLY be emitted when telemetry justifies concrete action (otherwise []), and they will NEVER auto-execute without admin confirmation.\n\n` +
    `REQUIRED_SECTION_KEYS:\n${JSON.stringify(SECTION_CATALOG)}\n\n` +
    `SYSTEM_TELEMETRY:\n${JSON.stringify(telemetry)}`;

  const llm = await generateAiResponse({
    feature: 'run_ai_intelligent',
    systemPrompt,
    messages: [
      {
        role: 'user',
        content: `Execute complete 15-section intelligent cybersecurity, error, AI health, and governance audit for the last ${windowHours} hours.`,
      },
    ],
    maxTokens: 2800,
    userId: params.adminId,
  });

  const baselineSections = buildDeterministicSections(telemetry, []);
  const baselineFindings = buildBaselineFindings(telemetry);

  if (llm.ok && llm.text) {
    try {
      const cleanedJson = llm.text
        .replace(/^```json\s*/i, '')
        .replace(/^```\s*/i, '')
        .replace(/\s*```$/i, '')
        .trim();
      const parsed = JSON.parse(cleanedJson) as {
        overallStatus?: IntelligentSystemReport['overallStatus'];
        executiveSummary?: string;
        spokenSummary?: string;
        sections?: IntelligentReportSection[];
        findings?: Array<Partial<IntelligentReportFinding>>;
        proposedActions?: Array<{
          action_type?: string;
          target_id?: string | null;
          target_label?: string;
          proposed_payload?: Record<string, unknown>;
          purpose?: string;
          impact_summary?: string;
        }>;
      };

      const queuedProposals: AiActionProposalRecord[] = [];
      for (const p of (parsed.proposedActions || []).slice(0, 5)) {
        if (p.action_type && VALID_PROPOSAL_ACTIONS.has(p.action_type as AiActionType) && p.target_label && p.purpose) {
          const created = await createAiProposalRecord({
            adminId: params.adminId,
            action_type: p.action_type as AiActionType,
            target_id: p.target_id ?? null,
            target_label: String(p.target_label),
            proposed_payload: p.proposed_payload || {},
            purpose: String(p.purpose),
            impact_summary: String(p.impact_summary || 'Requires explicit administrator approval.'),
          });
          if (created) queuedProposals.push(created);
        }
      }

      const aiSectionMap = new Map<number, IntelligentReportSection>();
      for (const sec of parsed.sections || []) {
        if (typeof sec.id === 'number') aiSectionMap.set(sec.id, sec);
      }

      const mergedSections: IntelligentReportSection[] = SECTION_CATALOG.map((cat) => {
        const aiSec = aiSectionMap.get(cat.id);
        const baseSec = baselineSections.find((b) => b.id === cat.id)!;
        if (!aiSec || !aiSec.summary) return baseSec;
        return {
          id: cat.id,
          key: cat.key,
          title: cat.title,
          status: aiSec.status || baseSec.status,
          summary: String(aiSec.summary),
          details: Array.isArray(aiSec.details) ? aiSec.details.map(String) : baseSec.details,
        };
      });

      const mergedFindings: IntelligentReportFinding[] =
        Array.isArray(parsed.findings) && parsed.findings.length > 0
          ? parsed.findings.map((f, idx) => ({
              id: `ai-finding-${idx + 1}`,
              severity: (['critical', 'high', 'medium', 'low', 'informational'].includes(String(f.severity))
                ? f.severity
                : 'informational') as IntelligentReportFinding['severity'],
              title: String(f.title || 'Security Observation'),
              affectedComponent: String(f.affectedComponent || 'System'),
              evidence: String(f.evidence || 'Observed in telemetry snapshot.'),
              timestamp: String(f.timestamp || telemetry.collectedAt),
              confidence: (['high', 'medium', 'low'].includes(String(f.confidence))
                ? f.confidence
                : 'medium') as IntelligentReportFinding['confidence'],
              recommendation: String(f.recommendation || 'Monitor and review telemetry.'),
            }))
          : baselineFindings;

      const execSummary = String(
        parsed.executiveSummary || mergedSections[0]?.summary || 'Intelligent audit completed.'
      );
      const spoken = String(parsed.spokenSummary || execSummary);

      return {
        reportId,
        generatedAt: telemetry.collectedAt,
        generatedBy: params.adminEmail,
        windowHours,
        aiAvailable: true,
        engineMode: llm.provider === 'none' ? 'deterministic_baseline' : llm.provider,
        modelUsed: llm.modelUsed || llm.provider,
        aiError: null,
        overallStatus:
          parsed.overallStatus ||
          (telemetry.idsAndThreats.threatLevel === 'critical'
            ? 'critical'
            : telemetry.idsAndThreats.threatLevel === 'high'
              ? 'high_risk'
              : telemetry.idsAndThreats.threatLevel === 'elevated'
                ? 'elevated'
                : 'healthy'),
        executiveSummary: execSummary,
        spokenSummary: spoken,
        sections: mergedSections,
        findings: mergedFindings,
        proposedActions: queuedProposals,
        unavailableSources: telemetry.unavailableSources,
        providerHealthSnapshot: telemetry.aiProvidersHealth,
      };
    } catch {
      // Fall through cleanly with explicit note if JSON parsing failed
    }
  }

  const overallStatus: IntelligentSystemReport['overallStatus'] =
    !telemetry.databaseHealth.healthy || telemetry.idsAndThreats.threatLevel === 'critical'
      ? 'critical'
      : telemetry.idsAndThreats.threatLevel === 'high'
        ? 'high_risk'
        : telemetry.idsAndThreats.threatLevel === 'elevated' || telemetry.applicationErrors.lastHourCount > 0
          ? 'elevated'
          : 'healthy';

  const execSummary =
    `[Non-LLM Baseline Audit — AI Generative Providers Unavailable${llm.error ? `: ${llm.error}` : ''}] ` +
    `System threat level is ${telemetry.idsAndThreats.threatLevel.toUpperCase()} across ${telemetry.usersAndAccess.activeProfiles} active users, ` +
    `${telemetry.idsAndThreats.openAlertsCount} open IDS alert(s), ${telemetry.firewallAndLockdown.blockedRequests24h} firewall block(s), ` +
    `and ${telemetry.applicationErrors.lastHourCount} system error(s) in the last hour.`;

  return {
    reportId,
    generatedAt: telemetry.collectedAt,
    generatedBy: params.adminEmail,
    windowHours,
    aiAvailable: false,
    engineMode: 'deterministic_baseline',
    modelUsed: 'non-llm-baseline-audit',
    aiError: llm.error || 'AI response could not be parsed.',
    overallStatus,
    executiveSummary: execSummary,
    spokenSummary: `Chakravyuh baseline telemetry report. AI generative providers are currently unavailable. System threat level is ${telemetry.idsAndThreats.threatLevel}. There are ${telemetry.idsAndThreats.openAlertsCount} open IDS alerts and ${telemetry.applicationErrors.lastHourCount} recent errors.`,
    sections: baselineSections,
    findings: baselineFindings,
    proposedActions: [],
    unavailableSources: telemetry.unavailableSources,
    providerHealthSnapshot: telemetry.aiProvidersHealth,
  };
}
