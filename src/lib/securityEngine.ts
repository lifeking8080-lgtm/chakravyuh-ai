import { apiRequest } from './supabase';
import type {
  UserProfile,
  LoginHistoryRecord,
  IdsAlertRecord,
  FirewallEventRecord,
  UserSessionRecord,
  RiskAssessment,
  RiskFactor,
  UrlSafetyAnalysis,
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

export function extractFirstUrlClient(text: string): string | null {
  const match = text.match(/https?:\/\/[^\s<>"')]+/i);
  if (match) return match[0];
  const bare = text.match(/\b([a-z0-9-]+\.)+[a-z]{2,12}(\/[^\s<>"')]*)?/i);
  if (bare && !bare[0].includes('@')) {
    return `https://${bare[0]}`;
  }
  return null;
}

const SUSPICIOUS_TLDS = new Set([
  'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'xyz', 'zip', 'mov', 'click', 'work', 'support', 'rest', 'country',
]);
const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'cutt.ly', 'rb.gy', 'shorturl.at',
]);

export function analyzeUrlSafetyClient(rawUrl: string): UrlSafetyAnalysis | null {
  let candidate = rawUrl.trim();
  if (!candidate) return null;
  if (!/^https?:\/\//i.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return null;
  }

  const verifiedFacts: string[] = [];
  const suspiciousIndicators: string[] = [];
  const recommendations: string[] = [];
  const hostname = parsed.hostname.toLowerCase();
  const protocol = parsed.protocol.toLowerCase();
  const tld = hostname.split('.').pop() || '';
  const dotCount = (hostname.match(/\./g) || []).length;

  verifiedFacts.push(`Protocol: ${protocol.replace(':', '').toUpperCase()}`);
  verifiedFacts.push(`Host: ${hostname}${parsed.port ? ` (port ${parsed.port})` : ''}`);
  if (parsed.pathname && parsed.pathname !== '/') {
    verifiedFacts.push(`Path: ${parsed.pathname.slice(0, 80)}`);
  }

  if (protocol === 'http:') {
    suspiciousIndicators.push('Unencrypted HTTP transport (credentials or downloads can be intercepted).');
  }
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(hostname) || hostname.startsWith('[')) {
    suspiciousIndicators.push('Uses a raw IP address instead of a verifiable domain name.');
  }
  if (hostname.includes('xn--')) {
    suspiciousIndicators.push('Contains Punycode (xn--) domain label that can disguise homograph lookalikes.');
  }
  if (parsed.username || parsed.password || candidate.includes('@')) {
    suspiciousIndicators.push('Contains "@" userinfo syntax designed to hide the real target domain.');
  }
  if (dotCount >= 4) {
    suspiciousIndicators.push(`Deeply nested subdomain (${dotCount} dots) mimicking another domain.`);
  }
  if (SUSPICIOUS_TLDS.has(tld)) {
    suspiciousIndicators.push(`Uses high-abuse TLD (.${tld}).`);
  }
  if (URL_SHORTENERS.has(hostname)) {
    suspiciousIndicators.push(`Uses URL shortener (${hostname}), obscuring final destination.`);
  }
  if (/\.(pdf|docx?|xlsx?|pptx?|png|jpg|jpeg)\.(exe|scr|bat|cmd|ps1|vbs|js|msi|lnk|apk)(\?|#|$)/i.test(parsed.pathname)) {
    suspiciousIndicators.push('Path uses a disguised double extension (e.g. .pdf.exe).');
  } else if (/\.(exe|scr|bat|cmd|ps1|vbs|js|msi|apk|iso|lnk|hta|dll|jar)(\?|#|$)/i.test(parsed.pathname)) {
    suspiciousIndicators.push('Path points directly to an executable, script, or installer.');
  }
  if (/(login|verify|secure-?update|account-?suspend|webscr|banking|kyc|confirm-?otp|wallet-?connect|reset-?password)/i.test(`${hostname}${parsed.pathname}${parsed.search}`)) {
    suspiciousIndicators.push('Contains urgent credential/verification lure keywords.');
  }

  const riskLevel: UrlSafetyAnalysis['riskLevel'] =
    suspiciousIndicators.length >= 3 || parsed.username !== '' || hostname.includes('xn--')
      ? 'high'
      : suspiciousIndicators.length >= 1
      ? 'medium'
      : 'low';

  if (riskLevel === 'high') {
    recommendations.push('Do not sign in, submit OTPs, or download files from this link.');
    recommendations.push('Visit the official organization site directly via a saved bookmark.');
  } else if (riskLevel === 'medium') {
    recommendations.push('Verify the root domain carefully before trusting the page.');
  } else {
    recommendations.push('Static syntax looks clean, though live page inspection is not performed.');
  }

  return {
    normalizedUrl: parsed.toString(),
    hostname,
    protocol,
    riskLevel,
    verifiedFacts,
    suspiciousIndicators,
    recommendations,
  };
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
      'VAULT_ITEM_UPDATED',
      'VAULT_ITEM_DELETED',
      'VAULT_FOLDER_CREATED',
      'VAULT_FOLDER_RENAMED',
      'VAULT_FOLDER_DELETED',
      'VAULT_SECRET_REVEALED',
      'VAULT_SECRET_COPIED',
      'VAULT_ENCRYPTED_FILE_DOWNLOADED',
      'VAULT_FILE_DECRYPTED',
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
    recommendations.push('Inspect open IDS alerts under Notifications / Security and sign out unfamiliar sessions.');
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
    recommendations.push('Enable App Lock with a 4–8 digit PIN in Settings.');
  }

  if (!params.profile.webauthn_enabled || params.passkeyCount === 0) {
    score += 10;
    factors.push({
      code: 'PASSKEY_NOT_ENROLLED',
      label: 'WebAuthn / Passkey not enrolled',
      points: 10,
      detail: 'Hardware-backed passkeys strengthen verification against credential phishing.',
    });
    recommendations.push('Enroll a WebAuthn Passkey in Settings if your device supports biometrics.');
  }

  if (activeSessions > 3) {
    score += 8;
    factors.push({
      code: 'HIGH_SESSION_COUNT',
      label: `${activeSessions} active sessions across browsers/devices`,
      points: 8,
      detail: 'Keeping unused sessions open increases attack surface.',
    });
    recommendations.push('Revoke inactive sessions in Settings -> Active Sessions.');
  }

  if (!params.profile.vault_verifier_ciphertext) {
    recommendations.push('Set up your Zero-Knowledge AES-256-GCM Vault passphrase in My Digital Vault.');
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
  const url = extractFirstUrlClient(question);
  if (url) {
    const analysis = analyzeUrlSafetyClient(url);
    if (analysis) {
      return (
        `Static URL Risk Assessment: ${analysis.riskLevel.toUpperCase()} (${analysis.hostname})\n` +
        `Verified Facts: ${analysis.verifiedFacts.join('; ')}. (Static URL syntax check only; remote page not fetched.)\n` +
        `Suspicious Indicators: ${analysis.suspiciousIndicators.length > 0 ? analysis.suspiciousIndicators.join(' ') : 'None found in URL syntax.'}\n` +
        `Recommended Actions: ${analysis.recommendations.join(' ')}`
      );
    }
  }

  if (/(wifi|wi-fi|bluetooth|nearby|router|scan my device|processes|antivirus|os scan)/.test(q)) {
    return (
      `Verified Facts: Browser sandboxing prevents Chakravyuh AI from scanning nearby Wi-Fi networks, Bluetooth radios, or host OS processes. Account Risk Score: ${context.risk.riskScore}/100 (${context.risk.riskLevel.toUpperCase()}) across ${context.sessions.filter((s) => s.is_active).length} active session(s).\n` +
      `Suspicious Indicators: ${context.risk.factors[0]?.label || 'None detected in monitored account telemetry.'}\n` +
      `Recommended Actions: ${context.risk.recommendations[0] || 'Continue periodic session reviews.'}`
    );
  }

  if (/(phishing|unsafe file|malware|attachment|\.exe|\.scr|macro)/.test(q)) {
    return (
      `Verified Facts: Chakravyuh Vault validates file MIME types and extensions before AES-256-GCM encryption, and does not run local OS antivirus scans.\n` +
      `Suspicious Indicators: Treat disguised double extensions (.pdf.exe), unexpected scripts (.exe/.bat/.ps1), macro attachments, and urgent OTP/reset links as high risk.\n` +
      `Recommended Actions: Paste any suspicious URL here for static inspection and keep WebAuthn Passkey + App Lock active.`
    );
  }

  if (/(status|posture|score|risk|health|overview|how am i)/.test(q)) {
    const topFactor = context.risk.factors[0]?.label || 'No active risk factors detected';
    return (
      `Verified Facts: @${context.profile.username} Risk Level is ${context.risk.riskLevel.toUpperCase()} (${context.risk.riskScore}/100). Vault: ${context.vaultCount} encrypted item(s); App Lock: ${context.profile.app_lock_enabled ? 'ENABLED' : 'DISABLED'}; Passkeys: ${context.passkeyCount}.\n` +
      `Suspicious Indicators: ${topFactor}.\n` +
      `Recommended Actions: ${context.risk.recommendations.slice(0, 2).join(' ')}`
    );
  }

  if (/(login|sign in|signin|session|device|history)/.test(q)) {
    const recent = context.loginHistory.slice(0, 3);
    const activeCount = context.sessions.filter((s) => s.is_active).length;
    const recentText =
      recent.length === 0
        ? 'No recorded login entries yet.'
        : recent
            .map((l) => `${new Date(l.created_at).toLocaleString()} (${l.success ? 'Success' : 'Failed'} via ${l.auth_method}, IP ${l.ip_address || 'unknown'})`)
            .join('; ');
    const failedCount = context.loginHistory.filter((l) => !l.success).length;
    return (
      `Verified Facts: ${activeCount} active session(s). Recent logins: ${recentText}\n` +
      `Suspicious Indicators: ${failedCount > 0 ? `${failedCount} failed login attempt(s) found in history.` : 'No failed login spikes detected.'}\n` +
      `Recommended Actions: Revoke unfamiliar sessions in Settings -> Trusted Devices.`
    );
  }

  if (/(alert|ids|intrusion|threat|attack|firewall|block)/.test(q)) {
    const openAlerts = context.idsAlerts.filter((a) => !a.resolved);
    const blockedFw = context.firewallEvents.filter((f) => f.action !== 'allowed');
    return (
      `Verified Facts: ${openAlerts.length} open IDS alert(s) and ${blockedFw.length} Firewall interception(s) recorded.\n` +
      `Suspicious Indicators: ${
        openAlerts.length > 0
          ? openAlerts.slice(0, 3).map((a) => `[${a.severity.toUpperCase()}] ${a.alert_type}: ${a.description}`).join(' | ')
          : 'No open IDS alerts.'
      }\n` +
      `Recommended Actions: Check Notifications & Security tabs to review details and revoke unrecognized sessions.`
    );
  }

  if (/(vault|encrypt|aes|key|password|pin|passkey|biometric)/.test(q)) {
    return (
      `Verified Facts: ${context.vaultCount} item(s) encrypted client-side with AES-256-GCM (PBKDF2-SHA256 310,000 iterations). App Lock: ${context.profile.app_lock_enabled ? 'active' : 'off'}. Passkeys: ${context.passkeyCount}.\n` +
      `Suspicious Indicators: ${!context.profile.app_lock_enabled ? 'App Lock PIN is currently disabled.' : 'None detected.'}\n` +
      `Recommended Actions: Keep sensitive values masked and authenticate before revealing or copying secrets.`
    );
  }

  return (
    `Verified Facts: Risk Score ${context.risk.riskScore}/100 (${context.risk.riskLevel.toUpperCase()}), ${context.idsAlerts.filter((a) => !a.resolved).length} open alert(s), ${context.loginHistory.length} login event(s), ${context.vaultCount} Vault item(s).\n` +
    `Suspicious Indicators: ${context.risk.factors.length > 0 ? context.risk.factors.map((f) => f.label).join('; ') : 'None currently active.'}\n` +
    `Recommended Actions: ${context.risk.recommendations[0] || 'Ask about suspicious URLs, alerts, logins, or vault encryption.'}`
  );
}
