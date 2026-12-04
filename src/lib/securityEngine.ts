import { supabase, apiRequest } from './supabase';
import type {
  UserProfile,
  LoginHistoryRecord,
  IdsAlertRecord,
  FirewallEventRecord,
  UserSessionRecord,
  RiskAssessment,
  RiskFactor,
} from './types';

const CLIENT_FW_PATTERNS = [
  {
    rule: 'FW_SQL_INJECTION',
    severity: 'critical' as const,
    regex: /(\b(union\s+all\s+select|union\s+select|drop\s+table|insert\s+into|delete\s+from|information_schema)\b|'\s*(or|and)\s*'?\d+'?\s*=\s*'?\d+'?|\b(or|and)\s+\d+\s*=\s*\d+\b|--\s*$)/i,
  },
  {
    rule: 'FW_XSS_PAYLOAD',
    severity: 'high' as const,
    regex: /(<\s*script\b|javascript\s*:|on(error|load|mouseover|focus|click)\s*=|<\s*iframe\b|document\.cookie)/i,
  },
  {
    rule: 'FW_PATH_TRAVERSAL',
    severity: 'high' as const,
    regex: /(\.\.\/|\.\.\\|%2e%2e%2f|\/(etc\/passwd|etc\/shadow|windows\/win\.ini))/i,
  },
  {
    rule: 'FW_COMMAND_INJECTION',
    severity: 'critical' as const,
    regex: /(;\s*(rm\s+-rf|cat\s+\/|wget\s+|curl\s+|bash\s+|sh\s+)|\$\([^)]+\)|`[^`]+`)/i,
  },
];

export function inspectClientInput(input: string) {
  for (const p of CLIENT_FW_PATTERNS) {
    if (p.regex.test(input)) {
      return { blocked: true, rule: p.rule, severity: p.severity };
    }
  }
  return { blocked: false, rule: 'FW_CLEAN_TRAFFIC_VERIFIED', severity: 'low' as const };
}

export async function logSecurityEvent(params: {
  userId: string;
  layer: 'firewall' | 'ids' | 'encryption' | 'ai_intelligence' | 'auth' | 'vault';
  eventType: string;
  status: 'success' | 'warning' | 'error';
  severity: 'low' | 'medium' | 'high' | 'critical';
  actor: string;
  details: string;
}) {
  if (
    ![
      'VAULT_MASTER_KEY_INITIALIZED',
      'VAULT_ITEM_ENCRYPTED',
      'VAULT_ITEM_DELETED',
      'PASSWORD_CHANGED',
      'APP_LOCK_PIN_UPDATED',
      'RECOVERY_CODES_GENERATED',
      'VAULT_BACKUP_EXPORTED',
    ].includes(params.eventType)
  ) {
    return;
  }
  await apiRequest('/api/security/client-event', {
    method: 'POST',
    body: JSON.stringify({
      layer: params.layer,
      eventType: params.eventType,
      details: params.details,
    }),
  });
}

export function parseDeviceInfo(userAgent: string | null | undefined): {
  browser: string;
  os: string;
  summary: string;
} {
  const ua = userAgent || '';
  let os = 'Unknown OS';
  if (/Windows NT/.test(ua)) os = 'Windows';
  else if (/Mac OS X/.test(ua)) os = 'macOS';
  else if (/iPhone|iPad/.test(ua)) os = 'iOS';
  else if (/Android/.test(ua)) os = 'Android';
  else if (/Linux/.test(ua)) os = 'Linux';

  let browser = 'Browser';
  if (/Edg\//.test(ua)) browser = 'Microsoft Edge';
  else if (/Chrome\//.test(ua) && !/Edg\//.test(ua)) browser = 'Chrome';
  else if (/Firefox\//.test(ua)) browser = 'Firefox';
  else if (/Safari\//.test(ua) && !/Chrome\//.test(ua)) browser = 'Safari';

  return { browser, os, summary: `${browser} on ${os}` };
}

export function evaluateDeterministicRisk(params: {
  profile: UserProfile;
  loginHistory: LoginHistoryRecord[];
  idsAlerts: IdsAlertRecord[];
  firewallEvents: FirewallEventRecord[];
  sessions: UserSessionRecord[];
  passkeyCount: number;
}): RiskAssessment {
  const now = Date.now();
  const dayMs = 24 * 60 * 60 * 1000;

  const recentFailedLogins = params.loginHistory.filter(
    (l) => !l.success && now - new Date(l.created_at).getTime() <= dayMs
  ).length;

  const openAlerts = params.idsAlerts.filter((a) => !a.resolved);
  const blockedFw24h = params.firewallEvents.filter(
    (f) => f.action !== 'allowed' && now - new Date(f.created_at).getTime() <= dayMs
  ).length;
  const activeSessions = params.sessions.filter((s) => s.is_active).length;

  let score = 0;
  const factors: RiskFactor[] = [];
  const recommendations: string[] = [];

  if (recentFailedLogins > 0) {
    const pts = Math.min(30, recentFailedLogins * 8);
    score += pts;
    factors.push({
      code: 'RECENT_FAILED_LOGINS',
      label: `${recentFailedLogins} failed login attempt(s) in the last 24h`,
      points: pts,
      detail: 'Repeated failed logins indicate potential credential-guessing or brute-force attempts.',
    });
    recommendations.push('Review your Login & Session History and verify all recent login attempts.');
  }

  if (openAlerts.length > 0) {
    const hasHigh = openAlerts.some((a) => a.severity === 'high' || a.severity === 'critical');
    const pts = Math.min(35, openAlerts.length * (hasHigh ? 15 : 8));
    score += pts;
    factors.push({
      code: 'UNRESOLVED_IDS_ALERTS',
      label: `${openAlerts.length} open Intrusion Detection alert(s)`,
      points: pts,
      detail: 'Layer 2 IDS recorded anomalous sign-in or access activity requiring review.',
    });
    recommendations.push('Inspect open IDS alerts under Security Layers and sign out unfamiliar sessions.');
  }

  if (blockedFw24h > 0) {
    const pts = Math.min(20, blockedFw24h * 6);
    score += pts;
    factors.push({
      code: 'FIREWALL_BLOCKS_24H',
      label: `${blockedFw24h} blocked or throttled request(s) in 24h`,
      points: pts,
      detail: 'Layer 1 Firewall intercepted malicious or rate-limited requests on your account.',
    });
  }

  if (!params.profile.app_lock_enabled) {
    score += 10;
    factors.push({
      code: 'APP_LOCK_DISABLED',
      label: 'App Lock PIN is currently disabled',
      points: 10,
      detail: 'Enabling App Lock prevents unauthorized viewing if you step away from an open tab.',
    });
    recommendations.push('Enable App Lock with a 4–8 digit PIN in Account Settings.');
  }


  if (activeSessions > 3) {
    score += 8;
    factors.push({
      code: 'HIGH_SESSION_COUNT',
      label: `${activeSessions} active sessions across browsers/devices`,
      points: 8,
      detail: 'Keeping unused sessions open increases attack surface.',
    });
    recommendations.push('Revoke inactive sessions in Account Settings -> Active Sessions.');
  }

  if (!params.profile.vault_verifier_ciphertext) {
    recommendations.push('Set up your Zero-Knowledge AES-256-GCM Vault passphrase in the Data Vault.');
  }

  if (recommendations.length === 0) {
    recommendations.push('No open IDS alerts were recorded and your enabled account controls are active. Keep reviewing sessions periodically.');
  }

  score = Math.min(100, Math.max(0, score));
  const riskLevel =
    score >= 70 ? 'critical' : score >= 45 ? 'high' : score >= 20 ? 'medium' : 'low';

  const summary =
    factors.length === 0
      ? `Your security posture is healthy (Risk Score: ${score}/100 — LOW). No failed login spikes, open IDS alerts, or firewall blocks were recorded.`
      : `Explainable Rule Engine assessed a ${riskLevel.toUpperCase()} risk score (${score}/100) driven by ${factors.length} recorded factor(s).`;

  return {
    riskScore: score,
    riskLevel,
    engineType: 'deterministic_rule_engine',
    factors,
    recommendations,
    summary,
    assessedAt: new Date().toISOString(),
  };
}

export function generateAssistantReply(
  question: string,
  context: {
    profile: UserProfile;
    risk: RiskAssessment;
    loginHistory: LoginHistoryRecord[];
    idsAlerts: IdsAlertRecord[];
    firewallEvents: FirewallEventRecord[];
    sessions: UserSessionRecord[];
    vaultCount: number;
    passkeyCount: number;
  }
): string {
  const q = question.toLowerCase();

  if (/(wifi|wi-fi|bluetooth|nearby|router|scan my device|processes|antivirus|os scan)/.test(q)) {
    return (
      'Boundary Notice: As a web application running inside your browser sandbox, Chakravyuh AI cannot scan nearby Wi-Fi networks, monitor Bluetooth traffic, or inspect host operating system processes (those require a native desktop/mobile agent with OS-level permissions). ' +
      `However, I can audit your Chakravyuh account telemetry: your current account risk level is ${context.risk.riskLevel.toUpperCase()} (${context.risk.riskScore}/100) with ${context.sessions.filter((s) => s.is_active).length} active session(s).`
    );
  }

  if (/(status|posture|score|risk|health|overview|how am i)/.test(q)) {
    const topFactor = context.risk.factors[0]?.label || 'No active risk factors detected';
    return (
      `Security Status for @${context.profile.username}: Risk Level is ${context.risk.riskLevel.toUpperCase()} (${context.risk.riskScore}/100, computed by ${context.risk.engineType === 'hybrid_llm_assisted' ? 'Hybrid LLM + Rule Engine' : 'Explainable Rule Engine'}). ` +
      `Primary finding: ${topFactor}. ` +
      `Vault status: ${context.vaultCount} AES-256-GCM encrypted item(s); App Lock is ${context.profile.app_lock_enabled ? 'ENABLED' : 'DISABLED'}; Enrolled Passkeys: ${context.passkeyCount}.`
    );
  }

  if (/(login|sign in|signin|session|device|history)/.test(q)) {
    const recent = context.loginHistory.slice(0, 3);
    const activeCount = context.sessions.filter((s) => s.is_active).length;
    if (recent.length === 0) {
      return `You currently have ${activeCount} active session(s), and no prior login records are logged yet.`;
    }
    const lines = recent.map(
      (l) =>
        `• ${new Date(l.created_at).toLocaleString()} — ${l.success ? 'Success' : 'Failed'} (${l.auth_method}, IP: ${l.ip_address || 'unknown'})`
    );
    return `You have ${activeCount} active session(s). Most recent login events:\n${lines.join('\n')}`;
  }

  if (/(alert|ids|intrusion|threat|attack|firewall|block)/.test(q)) {
    const openAlerts = context.idsAlerts.filter((a) => !a.resolved);
    const blockedFw = context.firewallEvents.filter((f) => f.action !== 'allowed');
    if (openAlerts.length === 0 && blockedFw.length === 0) {
      return 'Good news: You have 0 unresolved IDS alerts and 0 blocked Firewall events on your account.';
    }
    const alertSummary = openAlerts
      .slice(0, 3)
      .map((a) => `• [${a.severity.toUpperCase()}] ${a.alert_type}: ${a.description}`)
      .join('\n');
    return (
      `You have ${openAlerts.length} open IDS alert(s) and ${blockedFw.length} Firewall interception(s).
` +
      (alertSummary || 'All IDS alerts are currently resolved.')
    );
  }

  if (/(recommend|improve|fix|harden|advice|tip|what should i do)/.test(q)) {
    return (
      `Top security recommendations for @${context.profile.username}:
` +
      context.risk.recommendations.map((r, i) => `${i + 1}. ${r}`).join('\n')
    );
  }

  if (/(vault|encrypt|aes|key|password|pin|passkey|biometric)/.test(q)) {
    return (
      `Your Data Vault stores ${context.vaultCount} item(s) encrypted client-side with AES-256-GCM using a key derived via PBKDF2-HMAC-SHA256 (310,000 iterations) from your Vault Passphrase. ` +
      `Administrators have zero access to your vault rows (enforced by PostgreSQL RLS) and never receive your passphrase or keys. ` +
      `App Lock PIN is ${context.profile.app_lock_enabled ? 'active' : 'off'}, and ${context.passkeyCount} server-verified WebAuthn passkey(s) are enrolled.`
    );
  }

  return (
    `Here is your live security summary for @${context.profile.username}: ` +
    `Risk Score ${context.risk.riskScore}/100 (${context.risk.riskLevel.toUpperCase()}), ` +
    `${context.idsAlerts.filter((a) => !a.resolved).length} open IDS alert(s), ` +
    `${context.loginHistory.length} recorded login event(s), and ${context.vaultCount} encrypted vault item(s). ` +
    `Ask me about your "security status", "recent logins", "IDS alerts", "vault encryption", or "recommendations".`
  );
}
