import { getSupabaseAdmin } from '../lib/supabaseAdmin.js';
import { realtimeBus } from './realtimeBus.js';

export type ThreatClassification = 'confirmed_threat' | 'potential_threat';

export interface IdsAlertInput {
  userId?: string | null;
  alertType: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  sourceIp?: string | null;
  description: string;
  actionTaken: string;
  metadata?: Record<string, unknown>;
}

export interface IpThreatSummary {
  ipAddress: string;
  totalEvents: number;
  blockedFirewallCount: number;
  failedLoginCount: number;
  openIdsAlerts: number;
  highestSeverity: 'low' | 'medium' | 'high' | 'critical';
  lastSeen: string;
  isCurrentlyBlocked: boolean;
}

export interface RealIdsAnalysisSnapshot {
  analyzedAt: string;
  windowHours: number;
  threatLevel: 'nominal' | 'elevated' | 'high' | 'critical';
  confirmedThreatsCount: number;
  potentialThreatsCount: number;
  openAlertsCount: number;
  resolvedAlertsCount: number;
  blockedRequestsCount: number;
  throttledRequestsCount: number;
  failedLoginsCount: number;
  activeBlockedIpsCount: number;
  classifiedIncidents: Array<{
    id: string;
    alertType: string;
    classification: ThreatClassification;
    severity: 'low' | 'medium' | 'high' | 'critical';
    sourceIp: string | null;
    description: string;
    actionTaken: string;
    createdAt: string;
  }>;
  topSuspiciousIps: IpThreatSummary[];
  monitoringCapabilities: {
    monitoredLayers: string[];
    environmentLimitations: string[];
  };
}

// In-memory sliding windows for real-time API abuse & probing detection
const apiBurstWindow = new Map<string, number[]>();
const authErrorWindow = new Map<string, Array<{ ts: number; endpoint: string; status: number }>>();
const ipMultiAccountFailures = new Map<string, Map<string, number>>();
const alertCooldowns = new Map<string, number>();

const CONFIRMED_THREAT_TYPES = new Set([
  'IDS_BRUTE_FORCE_ATTEMPT',
  'IDS_REPEAT_FIREWALL_INTRUSION',
  'IDS_UNAUTHORIZED_ADMIN_ACCESS',
  'IDS_UNAUTHORIZED_ADMIN_PORTAL_ATTEMPT',
  'IDS_UNAUTHORIZED_ADMIN_WEBAUTHN',
  'IDS_INJECTION_PROBE_DETECTED',
  'IDS_MULTI_ACCOUNT_CREDENTIAL_STUFFING',
  'IDS_SCANNER_USER_AGENT',
  'IDS_ADMIN_AUTH_FAILURE',
  'IDS_UNRECOGNIZED_WEBAUTHN_CREDENTIAL',
  'IDS_WEBAUTHN_VERIFICATION_FAILED',
]);

const SCANNER_UA_REGEX =
  /(sqlmap|nikto|nmap|masscan|nuclei|gobuster|dirbuster|wpscan|hydra|medusa|acunetix|nessus|zgrab|ffuf)/i;

const SEVERITY_RANK: Record<'low' | 'medium' | 'high' | 'critical', number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function canEmitCooldownAlert(dedupKey: string, cooldownMs: number): boolean {
  const now = Date.now();
  const prev = alertCooldowns.get(dedupKey);
  if (prev && now - prev < cooldownMs) {
    return false;
  }
  alertCooldowns.set(dedupKey, now);
  if (alertCooldowns.size > 500) {
    for (const [k, ts] of alertCooldowns.entries()) {
      if (now - ts > 30 * 60_000) alertCooldowns.delete(k);
    }
  }
  return true;
}

export function classifyAlertType(alertType: string, severity: string): ThreatClassification {
  if (CONFIRMED_THREAT_TYPES.has(alertType) || severity === 'critical') {
    return 'confirmed_threat';
  }
  return 'potential_threat';
}

export async function recordAndBroadcastIdsAlert(input: IdsAlertInput) {
  const admin = getSupabaseAdmin();
  if (!admin) return null;

  const { data: insertedAlert, error } = await admin
    .from('ids_alerts')
    .insert({
      user_id: input.userId || null,
      alert_type: input.alertType,
      severity: input.severity,
      source_ip: input.sourceIp || null,
      description: input.description,
      action_taken: input.actionTaken,
      metadata: {
        ...(input.metadata || {}),
        classification: classifyAlertType(input.alertType, input.severity),
      },
    })
    .select('*')
    .single();

  if (error || !insertedAlert) {
    return null;
  }

  realtimeBus.emitAdminEvent('ids_alert', insertedAlert as Record<string, unknown>);

  try {
    const { data: secEvent } = await admin
      .from('security_events')
      .insert({
        user_id: input.userId || null,
        layer: 'ids',
        event_type: input.alertType,
        status: input.severity === 'critical' || input.severity === 'high' ? 'error' : 'warning',
        severity: input.severity,
        actor: input.sourceIp || 'ids-engine',
        details: input.description,
        ip_address: input.sourceIp || null,
      })
      .select('*')
      .single();

    if (secEvent) {
      realtimeBus.emitAdminEvent('security_event', secEvent as Record<string, unknown>);
    }
  } catch {
    // Non-blocking secondary telemetry
  }

  return insertedAlert;
}

export async function evaluateAuthenticationEvent(params: {
  userId: string;
  email: string;
  username: string;
  ipAddress: string;
  userAgent: string;
  authMethod: string;
}) {
  const admin = getSupabaseAdmin();
  if (!admin) return { anomalyDetected: false, alerts: [] as string[] };

  const alertsGenerated: string[] = [];

  const { data: priorLogins } = await admin
    .from('login_history')
    .select('ip_address, user_agent')
    .eq('user_id', params.userId)
    .eq('success', true)
    .order('created_at', { ascending: false })
    .limit(15);

  if (priorLogins && priorLogins.length > 0) {
    const knownAgents = new Set(priorLogins.map((l) => l.user_agent).filter(Boolean));
    if (params.userAgent && knownAgents.size > 0 && !knownAgents.has(params.userAgent)) {
      const dedup = `new-device:${params.userId}:${params.userAgent.slice(0, 60)}`;
      if (canEmitCooldownAlert(dedup, 10 * 60_000)) {
        await recordAndBroadcastIdsAlert({
          userId: params.userId,
          alertType: 'IDS_NEW_DEVICE_SIGNIN',
          severity: 'medium',
          sourceIp: params.ipAddress,
          description: `Sign-in for @${params.username} detected from a previously unseen browser/device fingerprint.`,
          actionTaken: 'Session logged and surfaced in user and admin security telemetry',
          metadata: { userAgent: params.userAgent.slice(0, 160), authMethod: params.authMethod },
        });
        alertsGenerated.push('IDS_NEW_DEVICE_SIGNIN');
      }
    }

    const knownIps = new Set(
      priorLogins
        .map((l) => l.ip_address)
        .filter((ip): ip is string => Boolean(ip && ip !== 'unknown'))
    );
    if (
      params.ipAddress &&
      params.ipAddress !== 'unknown' &&
      knownIps.size > 0 &&
      !knownIps.has(params.ipAddress)
    ) {
      const dedup = `new-ip:${params.userId}:${params.ipAddress}`;
      if (canEmitCooldownAlert(dedup, 15 * 60_000)) {
        await recordAndBroadcastIdsAlert({
          userId: params.userId,
          alertType: 'IDS_NEW_IP_SIGNIN',
          severity: 'medium',
          sourceIp: params.ipAddress,
          description: `Sign-in for @${params.username} originated from an unfamiliar IP address (${params.ipAddress}).`,
          actionTaken: 'Flagged as potential IP anomaly for session review',
          metadata: { ipAddress: params.ipAddress, knownIpCount: knownIps.size },
        });
        alertsGenerated.push('IDS_NEW_IP_SIGNIN');
      }
    }
  }

  const thirtyMinAgo = new Date(Date.now() - 30 * 60_000).toISOString();
  const { count: recentFailures } = await admin
    .from('login_history')
    .select('*', { count: 'exact', head: true })
    .eq('email', params.email.toLowerCase())
    .eq('success', false)
    .gte('created_at', thirtyMinAgo);

  if ((recentFailures || 0) >= 2) {
    const dedup = `success-after-fail:${params.userId}`;
    if (canEmitCooldownAlert(dedup, 10 * 60_000)) {
      await recordAndBroadcastIdsAlert({
        userId: params.userId,
        alertType: 'IDS_SUCCESS_AFTER_FAILURES',
        severity: 'high',
        sourceIp: params.ipAddress,
        description: `Successful authentication for @${params.username} occurred after ${recentFailures} failed attempts in the last 30 minutes.`,
        actionTaken: 'Flagged for review in user and administrator dashboards',
        metadata: { recentFailures },
      });
      alertsGenerated.push('IDS_SUCCESS_AFTER_FAILURES');
    }
  }

  return {
    anomalyDetected: alertsGenerated.length > 0,
    alerts: alertsGenerated,
  };
}

export async function recordFailedLoginForIds(params: {
  sourceIp: string;
  email: string;
}) {
  if (!params.sourceIp || params.sourceIp === 'unknown') return;
  const now = Date.now();
  let emailMap = ipMultiAccountFailures.get(params.sourceIp);
  if (!emailMap) {
    emailMap = new Map<string, number>();
    ipMultiAccountFailures.set(params.sourceIp, emailMap);
  }
  emailMap.set(params.email.toLowerCase(), now);

  // Prune entries older than 15 minutes
  for (const [k, ts] of emailMap.entries()) {
    if (now - ts > 15 * 60_000) emailMap.delete(k);
  }

  if (emailMap.size >= 3) {
    const dedup = `stuffing:${params.sourceIp}`;
    if (canEmitCooldownAlert(dedup, 10 * 60_000)) {
      await recordAndBroadcastIdsAlert({
        alertType: 'IDS_MULTI_ACCOUNT_CREDENTIAL_STUFFING',
        severity: 'critical',
        sourceIp: params.sourceIp,
        description: `IP ${params.sourceIp} failed authentication across ${emailMap.size} distinct accounts within 15 minutes.`,
        actionTaken: 'Escalated as confirmed credential-stuffing attempt in real-time IDS',
        metadata: { distinctAccounts: emailMap.size },
      });
    }
  }
}

export async function evaluateApiTrafficEvent(params: {
  sourceIp: string;
  method: string;
  endpoint: string;
  statusCode: number;
  userAgent: string;
  userId?: string | null;
}) {
  const ip = params.sourceIp || 'unknown';
  const now = Date.now();

  // 1. Automated security scanner User-Agent detection
  if (params.userAgent && SCANNER_UA_REGEX.test(params.userAgent)) {
    const match = params.userAgent.match(SCANNER_UA_REGEX)?.[0] || 'scanner';
    const dedup = `scanner-ua:${ip}:${match.toLowerCase()}`;
    if (canEmitCooldownAlert(dedup, 5 * 60_000)) {
      await recordAndBroadcastIdsAlert({
        userId: params.userId,
        alertType: 'IDS_SCANNER_USER_AGENT',
        severity: 'high',
        sourceIp: ip,
        description: `Detected automated vulnerability scanner signature (${match}) probing ${params.method} ${params.endpoint}.`,
        actionTaken: 'Logged automated reconnaissance signature to real-time IDS',
        metadata: { userAgent: params.userAgent.slice(0, 180), endpoint: params.endpoint },
      });
    }
  }

  // 2. High-velocity API burst detection (>60 requests in 15s from same non-loopback IP, excluding admin SSE/overview)
  const isAdminTelemetryPoll = params.endpoint.startsWith('/api/admin/') || params.endpoint === '/api/health';
  if (!isAdminTelemetryPoll) {
    const timestamps = apiBurstWindow.get(ip) || [];
    const recent = timestamps.filter((t) => now - t <= 15_000);
    recent.push(now);
    apiBurstWindow.set(ip, recent);

    if (recent.length >= 60) {
      const dedup = `burst:${ip}`;
      if (canEmitCooldownAlert(dedup, 2 * 60_000)) {
        await recordAndBroadcastIdsAlert({
          userId: params.userId,
          alertType: 'IDS_API_ABUSE_BURST',
          severity: 'high',
          sourceIp: ip,
          description: `High-velocity API traffic spike from ${ip}: ${recent.length} requests within 15 seconds.`,
          actionTaken: 'Detected anomalous request velocity and alerted Governance Console',
          metadata: { requestsIn15s: recent.length, latestEndpoint: params.endpoint },
        });
      }
    }
  }

  // 3. Repeated 401/403/404 endpoint probing detection
  if (params.statusCode === 401 || params.statusCode === 403 || params.statusCode === 404) {
    const errList = (authErrorWindow.get(ip) || []).filter((e) => now - e.ts <= 120_000);
    errList.push({ ts: now, endpoint: params.endpoint, status: params.statusCode });
    authErrorWindow.set(ip, errList);

    const distinctEndpoints = new Set(errList.map((e) => e.endpoint)).size;
    if (errList.length >= 8 || distinctEndpoints >= 5) {
      const hasAuthFail = errList.some((e) => e.status === 401 || e.status === 403);
      const alertType = hasAuthFail ? 'IDS_ENDPOINT_PROBING_SCAN' : 'IDS_PATH_ENUMERATION';
      const dedup = `${alertType}:${ip}`;
      if (canEmitCooldownAlert(dedup, 3 * 60_000)) {
        await recordAndBroadcastIdsAlert({
          userId: params.userId,
          alertType,
          severity: hasAuthFail ? 'high' : 'medium',
          sourceIp: ip,
          description: `IP ${ip} triggered ${errList.length} HTTP ${params.statusCode}/error responses across ${distinctEndpoints} endpoint(s) within 2 minutes.`,
          actionTaken: 'Correlated endpoint probing activity in Intelligent IDS',
          metadata: {
            errorCount: errList.length,
            distinctEndpoints,
            sampleEndpoints: Array.from(new Set(errList.map((e) => e.endpoint))).slice(0, 5),
          },
        });
      }
    }
  }
}

export async function analyzeRealIdsTelemetry(windowHours = 24): Promise<RealIdsAnalysisSnapshot> {
  const admin = getSupabaseAdmin();
  const safeHours = Math.min(Math.max(Number(windowHours) || 24, 1), 168);
  const sinceIso = new Date(Date.now() - safeHours * 60 * 60_000).toISOString();

  const monitoringCapabilities = {
    monitoredLayers: [
      'Express Security Gateway HTTP/API requests (method, path, status, latency, payload signatures)',
      'Authentication & session lifecycle (failed logins, lockouts, new devices, IP shifts, credential stuffing)',
      'Authorization enforcement (non-admin access attempts, WebAuthn verification failures)',
      'Firewall rule triggers, rate-limit throttling, and IP blocklist interceptions',
    ],
    environmentLimitations: [
      'Raw L2-L4 network packet capture (PCAP), Wi-Fi/Bluetooth radio scanning, and host OS kernel/process inspection are unavailable in browser and cloud PaaS Node containers.',
      'Source IPs rely on HTTP connection sockets and reverse-proxy X-Forwarded-For headers (which may reflect load-balancer or NAT exit IPs).',
    ],
  };

  if (!admin) {
    return {
      analyzedAt: new Date().toISOString(),
      windowHours: safeHours,
      threatLevel: 'nominal',
      confirmedThreatsCount: 0,
      potentialThreatsCount: 0,
      openAlertsCount: 0,
      resolvedAlertsCount: 0,
      blockedRequestsCount: 0,
      throttledRequestsCount: 0,
      failedLoginsCount: 0,
      activeBlockedIpsCount: 0,
      classifiedIncidents: [],
      topSuspiciousIps: [],
      monitoringCapabilities,
    };
  }

  const [{ data: alerts }, { data: fwEvents }, { data: failedLogins }, { data: blockedIps }] =
    await Promise.all([
      admin
        .from('ids_alerts')
        .select('*')
        .gte('created_at', sinceIso)
        .order('created_at', { ascending: false })
        .limit(200),
      admin
        .from('firewall_events')
        .select('*')
        .gte('created_at', sinceIso)
        .neq('action', 'allowed')
        .order('created_at', { ascending: false })
        .limit(200),
      admin
        .from('login_history')
        .select('*')
        .eq('success', false)
        .gte('created_at', sinceIso)
        .order('created_at', { ascending: false })
        .limit(200),
      admin.from('blocked_ips').select('ip_address, is_active').eq('is_active', true),
    ]);

  const alertRows = alerts || [];
  const fwRows = fwEvents || [];
  const failedRows = failedLogins || [];
  const activeBlockedSet = new Set((blockedIps || []).map((b) => b.ip_address));

  const openAlerts = alertRows.filter((a) => !a.resolved);
  const resolvedAlerts = alertRows.filter((a) => a.resolved);

  let confirmedThreatsCount = 0;
  let potentialThreatsCount = 0;

  const classifiedIncidents = openAlerts.slice(0, 25).map((a) => {
    const classification = classifyAlertType(a.alert_type, a.severity);
    if (classification === 'confirmed_threat') confirmedThreatsCount += 1;
    else potentialThreatsCount += 1;

    return {
      id: a.id as string,
      alertType: a.alert_type as string,
      classification,
      severity: a.severity as 'low' | 'medium' | 'high' | 'critical',
      sourceIp: (a.source_ip as string | null) ?? null,
      description: a.description as string,
      actionTaken: a.action_taken as string,
      createdAt: a.created_at as string,
    };
  });

  // Count remaining open alerts beyond top 25 slice
  for (const extra of openAlerts.slice(25)) {
    if (classifyAlertType(extra.alert_type, extra.severity) === 'confirmed_threat') {
      confirmedThreatsCount += 1;
    } else {
      potentialThreatsCount += 1;
    }
  }

  // Correlate real IP telemetry across alerts, firewall interceptions, and failed logins
  const ipMap = new Map<string, IpThreatSummary>();

  const touchIp = (
    rawIp: string | null | undefined,
    sev: 'low' | 'medium' | 'high' | 'critical',
    ts: string
  ) => {
    const ip = (rawIp || '').trim();
    if (!ip || ip === 'unknown') return null;
    let entry = ipMap.get(ip);
    if (!entry) {
      entry = {
        ipAddress: ip,
        totalEvents: 0,
        blockedFirewallCount: 0,
        failedLoginCount: 0,
        openIdsAlerts: 0,
        highestSeverity: sev,
        lastSeen: ts,
        isCurrentlyBlocked: activeBlockedSet.has(ip),
      };
      ipMap.set(ip, entry);
    }
    entry.totalEvents += 1;
    if (SEVERITY_RANK[sev] > SEVERITY_RANK[entry.highestSeverity]) {
      entry.highestSeverity = sev;
    }
    if (new Date(ts).getTime() > new Date(entry.lastSeen).getTime()) {
      entry.lastSeen = ts;
    }
    return entry;
  };

  for (const a of openAlerts) {
    const e = touchIp(a.source_ip, a.severity, a.created_at);
    if (e) e.openIdsAlerts += 1;
  }
  for (const fw of fwRows) {
    const e = touchIp(fw.source_ip, fw.severity, fw.created_at);
    if (e) e.blockedFirewallCount += 1;
  }
  for (const fl of failedRows) {
    const e = touchIp(fl.ip_address, 'medium', fl.created_at);
    if (e) e.failedLoginCount += 1;
  }

  const topSuspiciousIps = Array.from(ipMap.values())
    .sort((a, b) => {
      if (b.totalEvents !== a.totalEvents) return b.totalEvents - a.totalEvents;
      return SEVERITY_RANK[b.highestSeverity] - SEVERITY_RANK[a.highestSeverity];
    })
    .slice(0, 10);

  const blockedRequestsCount = fwRows.filter((f) => f.action === 'blocked').length;
  const throttledRequestsCount = fwRows.filter((f) => f.action === 'throttled').length;

  let threatLevel: RealIdsAnalysisSnapshot['threatLevel'] = 'nominal';
  if (
    openAlerts.some((a) => a.severity === 'critical') ||
    confirmedThreatsCount >= 5
  ) {
    threatLevel = 'critical';
  } else if (confirmedThreatsCount > 0 || openAlerts.some((a) => a.severity === 'high')) {
    threatLevel = 'high';
  } else if (potentialThreatsCount > 0 || blockedRequestsCount > 0 || failedRows.length >= 3) {
    threatLevel = 'elevated';
  }

  return {
    analyzedAt: new Date().toISOString(),
    windowHours: safeHours,
    threatLevel,
    confirmedThreatsCount,
    potentialThreatsCount,
    openAlertsCount: openAlerts.length,
    resolvedAlertsCount: resolvedAlerts.length,
    blockedRequestsCount,
    throttledRequestsCount,
    failedLoginsCount: failedRows.length,
    activeBlockedIpsCount: activeBlockedSet.size,
    classifiedIncidents,
    topSuspiciousIps,
    monitoringCapabilities,
  };
}
