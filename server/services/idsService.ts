import { getSupabaseAdmin } from '../lib/supabaseAdmin.js';
import { realtimeBus } from './realtimeBus.js';
import { touchLastEventCollectedAt } from './trafficMonitor.js';

export type ThreatClassification = 'confirmed_threat' | 'potential_threat';
export type ThreeTierThreatStatus =
  | 'normal_activity'
  | 'suspicious_activity'
  | 'confirmed_incident';

export interface IdsAlertInput {
  userId?: string | null;
  alertType: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  sourceIp?: string | null;
  description: string;
  actionTaken: string;
  category?: string;
  requestRef?: string;
  recommendedResponse?: string;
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
  idsEnabled: boolean;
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
    category: string;
    classification: ThreatClassification;
    threeTierStatus: ThreeTierThreatStatus;
    severity: 'low' | 'medium' | 'high' | 'critical';
    sourceIp: string | null;
    description: string;
    actionTaken: string;
    requestRef: string | null;
    recommendedResponse: string;
    isTestEvent: boolean;
    createdAt: string;
  }>;
  topSuspiciousIps: IpThreatSummary[];
  monitoringCapabilities: {
    monitoredLayers: string[];
    environmentLimitations: string[];
  };
}

let idsMonitoringEnabled = true;

export function isIdsMonitoringEnabled(): boolean {
  return idsMonitoringEnabled;
}

export function setIdsMonitoringEnabled(enabled: boolean) {
  idsMonitoringEnabled = Boolean(enabled);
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
  'IDS_SUSPENDED_ACCOUNT_ACCESS_ATTEMPT',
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
  if (alertType === 'IDS_CONTROLLED_SELF_TEST') {
    return 'potential_threat';
  }
  if (CONFIRMED_THREAT_TYPES.has(alertType) || severity === 'critical') {
    return 'confirmed_threat';
  }
  return 'potential_threat';
}

export function classifyThreeTier(
  alertType: string,
  severity: string,
  metadata?: Record<string, unknown>
): ThreeTierThreatStatus {
  if (metadata?.is_test_event === true || alertType === 'IDS_CONTROLLED_SELF_TEST') {
    return 'suspicious_activity';
  }
  return classifyAlertType(alertType, severity) === 'confirmed_threat'
    ? 'confirmed_incident'
    : 'suspicious_activity';
}

export function deriveAlertMetadataDefaults(
  alertType: string,
  metadata?: Record<string, unknown>
): { category: string; requestRef: string | null; recommendedResponse: string } {
  const existingCat = typeof metadata?.category === 'string' ? metadata.category : '';
  const existingRef =
    typeof metadata?.request_ref === 'string'
      ? metadata.request_ref
      : typeof metadata?.endpoint === 'string'
      ? metadata.endpoint
      : null;
  const existingRec =
    typeof metadata?.recommended_response === 'string' ? metadata.recommended_response : '';

  if (existingCat && existingRec) {
    return { category: existingCat, requestRef: existingRef, recommendedResponse: existingRec };
  }

  let category = existingCat || 'Behavioral Anomaly';
  let recommendedResponse =
    existingRec || 'Review source IP, user session history, and resolve alert once verified.';

  if (alertType === 'IDS_CONTROLLED_SELF_TEST' || metadata?.is_test_event === true) {
    category = 'Controlled Diagnostic Test';
    recommendedResponse =
      'No incident remediation required — confirm alert pipeline delivered cleanly and mark resolved.';
  } else if (/INJECTION|FIREWALL_INTRUSION/.test(alertType)) {
    category = 'Injection / Exploit Probe';
    recommendedResponse =
      'Keep firewall active; block repeat offending source IP if attempts continue across endpoints.';
  } else if (/BRUTE_FORCE|CREDENTIAL_STUFFING|ADMIN_AUTH_FAILURE|SUCCESS_AFTER_FAILURES/.test(alertType)) {
    category = 'Authentication Attack';
    recommendedResponse =
      'Verify account integrity, enforce passkey/2FA, and block offending IP if credential stuffing persists.';
  } else if (/UNAUTHORIZED_ADMIN|SUSPENDED_ACCOUNT|WEBAUTHN/.test(alertType)) {
    category = 'Authorization Violation';
    recommendedResponse =
      'Audit user role assignments, verify active sessions, and consider suspending the offending account.';
  } else if (/SCANNER|ENUMERATION|PROBING|ABUSE_BURST/.test(alertType)) {
    category = 'Reconnaissance & Rate Abuse';
    recommendedResponse =
      'Enable scanner blocking and tighten rate limits or quarantine the source IP.';
  } else if (/NEW_DEVICE|NEW_IP/.test(alertType)) {
    category = 'Session Context Anomaly';
    recommendedResponse =
      'Confirm whether the account owner recognizes the new device/IP; revoke session if unrecognized.';
  }

  return { category, requestRef: existingRef, recommendedResponse };
}

export async function recordAndBroadcastIdsAlert(input: IdsAlertInput) {
  touchLastEventCollectedAt();
  const admin = getSupabaseAdmin();
  if (!admin) return null;

  const derived = deriveAlertMetadataDefaults(input.alertType, input.metadata);
  const category = input.category || derived.category;
  const requestRef = input.requestRef || derived.requestRef;
  const recommendedResponse = input.recommendedResponse || derived.recommendedResponse;
  const threeTier = classifyThreeTier(input.alertType, input.severity, input.metadata);

  const enrichedMetadata = {
    ...(input.metadata || {}),
    classification: classifyAlertType(input.alertType, input.severity),
    three_tier_status: threeTier,
    category,
    request_ref: requestRef,
    recommended_response: recommendedResponse,
  };

  let insertedAlert: Record<string, unknown> | null = null;
  const primaryInsert = await admin
    .from('ids_alerts')
    .insert({
      user_id: input.userId || null,
      alert_type: input.alertType,
      severity: input.severity,
      source_ip: input.sourceIp || null,
      description: input.description,
      action_taken: input.actionTaken,
      category,
      request_ref: requestRef,
      recommended_response: recommendedResponse,
      metadata: enrichedMetadata,
    })
    .select('*')
    .single();

  if (primaryInsert.error) {
    // Graceful fallback if migration 006 columns (category/request_ref/recommended_response) are not yet applied
    const fallbackInsert = await admin
      .from('ids_alerts')
      .insert({
        user_id: input.userId || null,
        alert_type: input.alertType,
        severity: input.severity,
        source_ip: input.sourceIp || null,
        description: input.description,
        action_taken: input.actionTaken,
        metadata: enrichedMetadata,
      })
      .select('*')
      .single();
    if (fallbackInsert.error || !fallbackInsert.data) return null;
    insertedAlert = fallbackInsert.data as Record<string, unknown>;
  } else {
    insertedAlert = primaryInsert.data as Record<string, unknown>;
  }

  realtimeBus.emitAdminEvent('ids_alert', insertedAlert);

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
  if (!idsMonitoringEnabled) return { anomalyDetected: false, alerts: [] as string[] };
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
          requestRef: 'POST /api/auth/login',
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
          requestRef: 'POST /api/auth/login',
          description: `Sign-in for @${params.username} originated from an unfamiliar IP address (${params.ipAddress}).`,
          actionTaken: 'Flagged as suspicious IP anomaly for session review',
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
        requestRef: 'POST /api/auth/login',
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
  if (!idsMonitoringEnabled || !params.sourceIp || params.sourceIp === 'unknown') return;
  const now = Date.now();
  let emailMap = ipMultiAccountFailures.get(params.sourceIp);
  if (!emailMap) {
    emailMap = new Map<string, number>();
    ipMultiAccountFailures.set(params.sourceIp, emailMap);
  }
  emailMap.set(params.email.toLowerCase(), now);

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
        requestRef: 'POST /api/auth/login',
        description: `IP ${params.sourceIp} failed authentication across ${emailMap.size} distinct accounts within 15 minutes.`,
        actionTaken: 'Escalated as confirmed credential-stuffing incident in real-time IDS',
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
  if (!idsMonitoringEnabled) return;
  const ip = params.sourceIp || 'unknown';
  const now = Date.now();
  const reqRef = `${params.method} ${params.endpoint}`.slice(0, 140);

  if (params.userAgent && SCANNER_UA_REGEX.test(params.userAgent)) {
    const match = params.userAgent.match(SCANNER_UA_REGEX)?.[0] || 'scanner';
    const dedup = `scanner-ua:${ip}:${match.toLowerCase()}`;
    if (canEmitCooldownAlert(dedup, 5 * 60_000)) {
      await recordAndBroadcastIdsAlert({
        userId: params.userId,
        alertType: 'IDS_SCANNER_USER_AGENT',
        severity: 'high',
        sourceIp: ip,
        requestRef: reqRef,
        description: `Detected automated vulnerability scanner signature (${match}) probing ${params.method} ${params.endpoint}.`,
        actionTaken: 'Logged automated reconnaissance signature to real-time IDS',
        metadata: { userAgent: params.userAgent.slice(0, 180), endpoint: params.endpoint },
      });
    }
  }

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
          requestRef: reqRef,
          description: `High-velocity API traffic spike from ${ip}: ${recent.length} requests within 15 seconds.`,
          actionTaken: 'Detected anomalous request velocity and alerted Governance Console',
          metadata: { requestsIn15s: recent.length, latestEndpoint: params.endpoint },
        });
      }
    }
  }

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
          requestRef: reqRef,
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
      'Application-level monitoring: Auth lifecycle, account status checks, WebAuthn verification, and Vault audit events (ciphertext metadata only)',
      'Backend/API monitoring: Real incoming HTTP requests, status codes, processing latency, firewall rule blocks, rate-limiting, and measurable outbound backend API calls',
      'Device-level monitoring (Limited): Browser User-Agent, active session fingerprints, and WebAuthn device labels only (no OS kernel/process access)',
    ],
    environmentLimitations: [
      'Network-level monitoring (raw L2–L4 packet capture / PCAP), Wi-Fi/Bluetooth radio scanning, and host OS kernel/process inspection are NOT available in browser or cloud Node containers.',
      'Source IPs rely on HTTP connection sockets and reverse-proxy X-Forwarded-For headers.',
    ],
  };

  if (!admin) {
    return {
      analyzedAt: new Date().toISOString(),
      windowHours: safeHours,
      idsEnabled: idsMonitoringEnabled,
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

  const classifiedIncidents = openAlerts.slice(0, 30).map((a) => {
    const meta = (a.metadata || {}) as Record<string, unknown>;
    const isTestEvent = Boolean(meta.is_test_event === true || a.alert_type === 'IDS_CONTROLLED_SELF_TEST');
    const classification = classifyAlertType(a.alert_type, a.severity);
    const threeTierStatus = classifyThreeTier(a.alert_type, a.severity, meta);
    const derived = deriveAlertMetadataDefaults(a.alert_type, meta);

    if (!isTestEvent) {
      if (classification === 'confirmed_threat') confirmedThreatsCount += 1;
      else potentialThreatsCount += 1;
    }

    return {
      id: a.id as string,
      alertType: a.alert_type as string,
      category: (a.category as string | undefined) || derived.category,
      classification,
      threeTierStatus,
      severity: a.severity as 'low' | 'medium' | 'high' | 'critical',
      sourceIp: (a.source_ip as string | null) ?? null,
      description: a.description as string,
      actionTaken: a.action_taken as string,
      requestRef: (a.request_ref as string | undefined) || derived.requestRef,
      recommendedResponse: (a.recommended_response as string | undefined) || derived.recommendedResponse,
      isTestEvent,
      createdAt: a.created_at as string,
    };
  });

  for (const extra of openAlerts.slice(30)) {
    const meta = (extra.metadata || {}) as Record<string, unknown>;
    if (meta.is_test_event === true || extra.alert_type === 'IDS_CONTROLLED_SELF_TEST') continue;
    if (classifyAlertType(extra.alert_type, extra.severity) === 'confirmed_threat') {
      confirmedThreatsCount += 1;
    } else {
      potentialThreatsCount += 1;
    }
  }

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

  const realOpenNonTestAlerts = openAlerts.filter(
    (a) => !(a.metadata?.is_test_event === true || a.alert_type === 'IDS_CONTROLLED_SELF_TEST')
  );

  let threatLevel: RealIdsAnalysisSnapshot['threatLevel'] = 'nominal';
  if (
    realOpenNonTestAlerts.some((a) => a.severity === 'critical') ||
    confirmedThreatsCount >= 5
  ) {
    threatLevel = 'critical';
  } else if (confirmedThreatsCount > 0 || realOpenNonTestAlerts.some((a) => a.severity === 'high')) {
    threatLevel = 'high';
  } else if (potentialThreatsCount > 0 || blockedRequestsCount > 0 || failedRows.length >= 3) {
    threatLevel = 'elevated';
  }

  return {
    analyzedAt: new Date().toISOString(),
    windowHours: safeHours,
    idsEnabled: idsMonitoringEnabled,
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
