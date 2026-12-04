import { getSupabaseAdmin } from '../lib/supabaseAdmin.js';
import { analyzeRealIdsTelemetry, type RealIdsAnalysisSnapshot } from './idsService.js';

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
  factors: RiskFactor[];
  recommendations: string[];
  summary: string;
}

export interface AssistantMessage {
  role: 'user' | 'assistant';
  content: string;
}

export interface AssistantReplyResult {
  reply: string;
  engineMode: 'groq_llm' | 'openai_llm' | 'deterministic_rule_engine';
  modelUsed: string;
}

async function callConfiguredLlm(params: {
  systemPrompt: string;
  userPrompt: string;
  history?: AssistantMessage[];
  maxTokens?: number;
}): Promise<{ text: string; engineMode: 'groq_llm' | 'openai_llm'; modelUsed: string } | null> {
  const groqKey = process.env.GROQ_API_KEY?.trim();
  const openAiKey = process.env.OPENAI_API_KEY?.trim();

  if (!groqKey && !openAiKey) return null;

  const useGroq = Boolean(groqKey);
  const apiUrl = useGroq
    ? 'https://api.groq.com/openai/v1/chat/completions'
    : 'https://api.openai.com/v1/chat/completions';
  const apiKey = (useGroq ? groqKey : openAiKey)!;
  const model = useGroq
    ? process.env.GROQ_MODEL?.trim() || 'llama-3.3-70b-versatile'
    : process.env.OPENAI_MODEL?.trim() || 'gpt-4o-mini';

  const historyMessages = (params.history || []).slice(-6).map((m) => ({
    role: m.role,
    content: m.content.slice(0, 800),
  }));

  try {
    const llmRes = await fetch(apiUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${apiKey}`,
      },
      signal: AbortSignal.timeout(15_000),
      body: JSON.stringify({
        model,
        temperature: 0.25,
        max_tokens: params.maxTokens || 320,
        messages: [
          { role: 'system', content: params.systemPrompt },
          ...historyMessages,
          { role: 'user', content: params.userPrompt },
        ],
      }),
    });

    if (!llmRes.ok) return null;
    const json = (await llmRes.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    const text = json.choices?.[0]?.message?.content?.trim();
    if (!text) return null;

    return {
      text,
      engineMode: useGroq ? 'groq_llm' : 'openai_llm',
      modelUsed: model,
    };
  } catch {
    return null;
  }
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
    recommendations.push('Inspect your open IDS alerts in Security Layers and revoke unrecognized sessions.');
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
    recommendations.push('Enable App Lock with a 4–8 digit PIN in Settings.');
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
      ? `Account posture is healthy (Risk Score ${score}/100 — LOW). No unresolved IDS alerts or failed login spikes detected.`
      : `Explainable Rule Engine calculated a ${riskLevel.toUpperCase()} risk score (${score}/100) based on ${factors.length} active telemetry factor(s).`;

  const llmSummary = await callConfiguredLlm({
    systemPrompt:
      'You are Chakravyuh AI Security Analyst. Summarize the user security posture in 2 concise, factual sentences based strictly on the provided telemetry. Do not invent events.',
    userPrompt: JSON.stringify({ score, riskLevel, factors, recommendations }),
    maxTokens: 180,
  });

  if (llmSummary) {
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
    factors,
    recommendations,
    summary,
  };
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
      .select('success, auth_method, ip_address, failure_reason, created_at')
      .eq('user_id', params.userId)
      .order('created_at', { ascending: false })
      .limit(8),
    admin
      .from('ids_alerts')
      .select('alert_type, severity, description, resolved, created_at')
      .eq('user_id', params.userId)
      .order('created_at', { ascending: false })
      .limit(8),
    admin
      .from('firewall_events')
      .select('rule_triggered, action, severity, endpoint, created_at')
      .eq('user_id', params.userId)
      .order('created_at', { ascending: false })
      .limit(8),
    admin
      .from('user_sessions')
      .select('*')
      .eq('user_id', params.userId)
      .eq('is_active', true),
    admin.from('vault_items').select('*', { count: 'exact', head: true }).eq('user_id', params.userId),
    admin.from('webauthn_credentials').select('*', { count: 'exact', head: true }).eq('user_id', params.userId),
  ]);

  const risk = await computeUserRiskAssessment(params.userId);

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
  };

  const langNote = params.language && params.language !== 'en-US'
    ? `Respond in the language matching locale "${params.language}" if appropriate, keeping technical security terms clear.`
    : 'Respond concisely in clear English.';

  const llm = await callConfiguredLlm({
    systemPrompt:
      `You are the Personal Chakravyuh AI Security Assistant for @${telemetryContext.username}. ` +
      `Answer strictly from the user's real telemetry JSON provided below. Never fabricate threats, logins, or IP addresses. ` +
      `If asked to scan Wi-Fi, Bluetooth, or host OS processes, explain honestly that browser sandboxing restricts OS/radio scanning and summarize the real Chakravyuh account telemetry instead. ` +
      `${langNote}\n\nUSER_TELEMETRY:\n${JSON.stringify(telemetryContext)}`,
    userPrompt: params.question,
    history: params.history,
    maxTokens: 350,
  });

  if (llm) {
    return {
      reply: llm.text,
      engineMode: llm.engineMode,
      modelUsed: llm.modelUsed,
    };
  }

  // Deterministic telemetry-grounded fallback
  const q = params.question.toLowerCase();
  let reply = '';

  if (/(wifi|wi-fi|bluetooth|nearby|router|scan my device|processes|antivirus|os scan)/.test(q)) {
    reply =
      `Browser Sandbox Notice: As a web app, Chakravyuh AI cannot scan Wi-Fi networks, Bluetooth radios, or host OS processes. ` +
      `Based on your live account telemetry, your Risk Score is ${risk.riskScore}/100 (${risk.riskLevel.toUpperCase()}) with ${telemetryContext.activeSessions.length} active session(s) and ${telemetryContext.idsAlerts.filter((a) => !a.resolved).length} open IDS alert(s).`;
  } else if (/(alert|ids|intrusion|threat|firewall|block)/.test(q)) {
    const unresolved = telemetryContext.idsAlerts.filter((a) => !a.resolved);
    const blockedFw = telemetryContext.recentFirewallEvents.filter((f) => f.action !== 'allowed');
    reply =
      unresolved.length === 0 && blockedFw.length === 0
        ? `No unresolved IDS alerts or blocked firewall requests were found in your recent telemetry.`
        : `You have ${unresolved.length} unresolved IDS alert(s) and ${blockedFw.length} blocked/throttled firewall event(s). ` +
          unresolved
            .slice(0, 3)
            .map((a) => `[${a.severity.toUpperCase()}] ${a.alert_type}: ${a.description}`)
            .join(' | ');
  } else if (/(login|session|device|history)/.test(q)) {
    const logins = telemetryContext.recentLogins;
    reply =
      logins.length === 0
        ? `You have ${telemetryContext.activeSessions.length} active session(s) and no recorded login entries yet.`
        : `Active sessions: ${telemetryContext.activeSessions.length}. Latest logins: ` +
          logins
            .slice(0, 3)
            .map(
              (l) =>
                `${new Date(l.created_at).toLocaleString()} (${l.success ? 'Success' : 'Failed'} via ${l.auth_method}, IP ${l.ip_address || 'unknown'})`
            )
            .join('; ');
  } else if (/(vault|encrypt|passkey|biometric|pin)/.test(q)) {
    reply =
      `Zero-Knowledge Vault: ${telemetryContext.vaultItemCount} AES-256-GCM encrypted item(s) (PBKDF2-SHA256 310k iterations). ` +
      `App Lock PIN is ${telemetryContext.appLockEnabled ? 'enabled' : 'disabled'} (auto-lock ${telemetryContext.appLockTimeoutSec}s); ` +
      `${telemetryContext.passkeyCount} WebAuthn passkey(s) enrolled.`;
  } else {
    reply =
      `Posture for @${telemetryContext.username}: Risk Score ${risk.riskScore}/100 (${risk.riskLevel.toUpperCase()}). ` +
      `${risk.summary} Top recommendations: ${risk.recommendations.slice(0, 2).join(' ')}`;
  }

  return {
    reply,
    engineMode: 'deterministic_rule_engine',
    modelUsed: 'deterministic-rules-v2',
  };
}

export interface AdminIdsAnalysisResult {
  snapshot: RealIdsAnalysisSnapshot;
  summary: string;
  recommendations: string[];
  engineMode: 'groq_llm' | 'openai_llm' | 'deterministic_rule_engine';
  modelUsed: string;
}

export async function computeAdminIdsIntelligenceAnalysis(
  adminEmail: string,
  windowHours = 24
): Promise<AdminIdsAnalysisResult> {
  const snapshot = await analyzeRealIdsTelemetry(windowHours);

  const recommendations: string[] = [];
  if (snapshot.confirmedThreatsCount > 0) {
    recommendations.push(
      `Triage ${snapshot.confirmedThreatsCount} confirmed threat incident(s) in IDS Alerts and verify whether offending IPs should remain blocked.`
    );
  }
  const unblockedHighRiskIp = snapshot.topSuspiciousIps.find(
    (ip) => !ip.isCurrentlyBlocked && (ip.blockedFirewallCount >= 2 || ip.openIdsAlerts >= 2)
  );
  if (unblockedHighRiskIp) {
    recommendations.push(
      `Review source IP ${unblockedHighRiskIp.ipAddress} (${unblockedHighRiskIp.totalEvents} recorded security events) for manual firewall blocklist containment.`
    );
  }
  if (snapshot.potentialThreatsCount > 0) {
    recommendations.push(
      `Investigate ${snapshot.potentialThreatsCount} potential behavioral anomaly/anomalies (such as new-device or new-IP sign-ins) to confirm legitimate user activity.`
    );
  }
  if (recommendations.length === 0) {
    recommendations.push(
      `No confirmed or potential intrusion threats were recorded in the last ${snapshot.windowHours}h. Continue real-time gateway monitoring.`
    );
  }

  let summary = '';
  if (snapshot.openAlertsCount === 0 && snapshot.blockedRequestsCount === 0 && snapshot.failedLoginsCount === 0) {
    summary =
      `Threat Level: NOMINAL (${snapshot.windowHours}h window). 0 open IDS alerts, 0 blocked firewall requests, and 0 failed authentication attempts were recorded in PostgreSQL telemetry.`;
  } else {
    summary =
      `Threat Level: ${snapshot.threatLevel.toUpperCase()} (${snapshot.windowHours}h window). ` +
      `Intelligent IDS classified ${snapshot.confirmedThreatsCount} confirmed threat(s) and ${snapshot.potentialThreatsCount} potential anomaly/anomalies across ` +
      `${snapshot.openAlertsCount} open IDS alert(s), ${snapshot.blockedRequestsCount} blocked firewall request(s), and ${snapshot.failedLoginsCount} failed login attempt(s).` +
      (snapshot.topSuspiciousIps.length > 0
        ? ` Top active source IP: ${snapshot.topSuspiciousIps[0].ipAddress} (${snapshot.topSuspiciousIps[0].totalEvents} event(s), highest severity ${snapshot.topSuspiciousIps[0].highestSeverity.toUpperCase()}).`
        : '');
  }

  const llm = await callConfiguredLlm({
    systemPrompt:
      `You are Chakravyuh AI Intelligent IDS Analyst assisting administrator ${adminEmail}. ` +
      `Analyze strictly the VERIFIED_IDS_TELEMETRY JSON below. Explicitly distinguish CONFIRMED threats from POTENTIAL anomalies, cite exact recorded IPs/counts/timestamps if present, and NEVER fabricate alerts or statistics.\n\nVERIFIED_IDS_TELEMETRY:\n${JSON.stringify(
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
          classifiedIncidents: snapshot.classifiedIncidents.slice(0, 10),
          topSuspiciousIps: snapshot.topSuspiciousIps.slice(0, 5),
        }
      )}`,
    userPrompt:
      'Provide a concise 3-sentence executive threat summary distinguishing confirmed threats from potential anomalies and recommending immediate containment actions based strictly on the real events.',
    maxTokens: 280,
  });

  if (llm) {
    return {
      snapshot,
      summary: llm.text,
      recommendations,
      engineMode: llm.engineMode,
      modelUsed: llm.modelUsed,
    };
  }

  return {
    snapshot,
    summary,
    recommendations,
    engineMode: 'deterministic_rule_engine',
    modelUsed: 'intelligent-ids-correlator-v2',
  };
}

export async function askAdminSecurityAssistant(params: {
  adminEmail: string;
  question: string;
  history?: AssistantMessage[];
}): Promise<AssistantReplyResult> {
  const admin = getSupabaseAdmin();
  if (!admin) {
    throw new Error('Supabase admin client unavailable.');
  }

  // Strictly metadata & security telemetry — NEVER query vault_items or webauthn_credentials
  const [
    { data: profiles },
    { data: pendingRequests },
    { data: openAlerts },
    { data: recentFw },
    { data: blockedIps },
    { data: lockdown },
    idsSnapshot,
  ] = await Promise.all([
    admin.from('profiles').select('status, role, app_lock_enabled, webauthn_enabled'),
    admin.from('access_requests').select('username, email, status, created_at').eq('status', 'pending').limit(20),
    admin
      .from('ids_alerts')
      .select('alert_type, severity, source_ip, description, created_at')
      .eq('resolved', false)
      .order('created_at', { ascending: false })
      .limit(20),
    admin
      .from('firewall_events')
      .select('rule_triggered, action, severity, source_ip, endpoint, created_at')
      .neq('action', 'allowed')
      .order('created_at', { ascending: false })
      .limit(20),
    admin.from('blocked_ips').select('ip_address, reason').eq('is_active', true).limit(20),
    admin.from('system_security_state').select('emergency_lockdown, lockdown_reason').eq('id', 1).maybeSingle(),
    analyzeRealIdsTelemetry(24),
  ]);

  const userList = profiles || [];
  const summaryContext = {
    totalAccounts: userList.length,
    approvedAccounts: userList.filter((u) => u.status === 'approved').length,
    pendingApprovals: (pendingRequests || []).length,
    suspendedOrRevoked: userList.filter((u) => u.status === 'revoked' || u.status === 'suspended').length,
    idsThreatLevel: idsSnapshot.threatLevel,
    confirmedThreatsCount: idsSnapshot.confirmedThreatsCount,
    potentialThreatsCount: idsSnapshot.potentialThreatsCount,
    openIdsAlertsCount: (openAlerts || []).length,
    failedLogins24h: idsSnapshot.failedLoginsCount,
    topSuspiciousIps: idsSnapshot.topSuspiciousIps.slice(0, 5),
    classifiedIncidents: idsSnapshot.classifiedIncidents.slice(0, 12),
    openIdsAlerts: openAlerts || [],
    recentBlockedFirewallEvents: recentFw || [],
    activeBlockedIps: blockedIps || [],
    emergencyLockdownActive: Boolean(lockdown?.emergency_lockdown),
    monitoringLimitations: idsSnapshot.monitoringCapabilities.environmentLimitations,
  };

  const llm = await callConfiguredLlm({
    systemPrompt:
      `You are the Chakravyuh AI Governance Security Analyst assisting administrator ${params.adminEmail}. ` +
      `Analyze strictly the real system-wide metadata and Intelligent IDS classifications provided below. You have zero access to user vault secrets. ` +
      `Always distinguish Confirmed Threats from Potential Threats, cite real timestamps/IPs when available, state honestly if zero threats exist, and never fabricate traffic or statistics.\n\nSYSTEM_TELEMETRY:\n${JSON.stringify(summaryContext)}`,
    userPrompt: params.question,
    history: params.history,
    maxTokens: 420,
  });

  if (llm) {
    return {
      reply: llm.text,
      engineMode: llm.engineMode,
      modelUsed: llm.modelUsed,
    };
  }

  const confirmedList = idsSnapshot.classifiedIncidents
    .filter((i) => i.classification === 'confirmed_threat')
    .slice(0, 3);
  const potentialList = idsSnapshot.classifiedIncidents
    .filter((i) => i.classification === 'potential_threat')
    .slice(0, 2);

  const reply =
    `Governance & Intelligent IDS Summary (${idsSnapshot.threatLevel.toUpperCase()}): ` +
    `${summaryContext.totalAccounts} account(s) (${summaryContext.approvedAccounts} approved, ${summaryContext.pendingApprovals} pending, ${summaryContext.suspendedOrRevoked} suspended/revoked). ` +
    `24h Real Telemetry: ${idsSnapshot.confirmedThreatsCount} confirmed threat(s), ${idsSnapshot.potentialThreatsCount} potential anomaly/anomalies, ` +
    `${summaryContext.recentBlockedFirewallEvents.length} recent firewall interception(s), ${idsSnapshot.failedLoginsCount} failed login(s), ` +
    `${summaryContext.activeBlockedIps.length} active blocked IP(s). Lockdown: ${summaryContext.emergencyLockdownActive ? 'ACTIVE' : 'INACTIVE'}.` +
    (confirmedList.length > 0
      ? `\nConfirmed Threats: ${confirmedList
          .map((c) => `[${c.severity.toUpperCase()}] ${c.alertType} (IP ${c.sourceIp || 'unknown'} at ${new Date(c.createdAt).toLocaleString()})`)
          .join(' | ')}`
      : '\nConfirmed Threats: None detected.') +
    (potentialList.length > 0
      ? `\nPotential Anomalies: ${potentialList
          .map((p) => `[${p.severity.toUpperCase()}] ${p.alertType}: ${p.description}`)
          .join(' | ')}`
      : '');

  return {
    reply,
    engineMode: 'deterministic_rule_engine',
    modelUsed: 'deterministic-governance-v3',
  };
}
