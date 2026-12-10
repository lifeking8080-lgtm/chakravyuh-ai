import { isIP } from 'node:net';
import type { Request, Response, NextFunction } from 'express';
import { getSupabaseAdmin } from '../lib/supabaseAdmin.js';
import { realtimeBus } from '../services/realtimeBus.js';
import {
  evaluateApiTrafficEvent,
  isIdsMonitoringEnabled,
  recordAndBroadcastIdsAlert,
  setIdsMonitoringEnabled,
} from '../services/idsService.js';
import { recordTrafficEvent, type TrafficAction } from '../services/trafficMonitor.js';

/* ------------------------------------------------------------------ */
/* Types                                                               */
/* ------------------------------------------------------------------ */

export interface FirewallRuleMatch {
  rule: string;
  ruleKey: keyof FirewallRulesConfig;
  severity: 'low' | 'medium' | 'high' | 'critical';
  matchedPattern: string;
}

export interface FirewallRulesConfig {
  sqli: boolean;
  xss: boolean;
  path_traversal: boolean;
  command_injection: boolean;
  null_byte: boolean;
  rate_limiting: boolean;
  scanner_block: boolean;
}

export interface SystemSecurityConfig {
  firewall_enabled: boolean;
  ids_enabled: boolean;
  firewall_rules: FirewallRulesConfig;
  rate_limit_general: number;
  rate_limit_sensitive: number;
}

export interface LockdownState {
  emergency_lockdown: boolean;
  lockdown_reason: string | null;
  activated_by_email: string | null;
  activated_at: string | null;
}

export const DEFAULT_FIREWALL_RULES: FirewallRulesConfig = {
  sqli: true,
  xss: true,
  path_traversal: true,
  command_injection: true,
  null_byte: true,
  rate_limiting: true,
  scanner_block: true,
};

interface RateBucket {
  count: number;
  windowStart: number;
}

/* ------------------------------------------------------------------ */
/* Constants & in-memory state                                         */
/* ------------------------------------------------------------------ */

const RATE_WINDOW_MS = 60_000;
const VIOLATION_WINDOW_MS = 15 * 60_000;
const AUTO_BLOCK_THRESHOLD = 3;
const SYNC_INTERVAL_MS = 5_000;
const IP_CLEAN_TTL_MS = 30_000;
const IP_CLEAN_CACHE_MAX = 5_000;

/**
 * How many reverse proxies sit in front of this server.
 * Render alone = 1 (default). Cloudflare + Render = 2. Direct = 0.
 */
const TRUSTED_PROXY_HOPS = (() => {
  const raw = process.env.TRUSTED_PROXY_HOPS;
  if (raw === undefined || raw.trim() === '') return 1;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n >= 0 ? n : 1;
})();

const rateBuckets = new Map<string, RateBucket>();
const memoryBlockedIps = new Set<string>();
const violationCounts = new Map<string, { count: number; firstSeen: number }>();
/** ip -> timestamp until which we trust "not in DB blocklist" (saves a DB query per request). */
const ipCleanUntil = new Map<string, number>();

let memoryLockdown: LockdownState = {
  emergency_lockdown: false,
  lockdown_reason: null,
  activated_by_email: null,
  activated_at: null,
};

let memorySecurityConfig: SystemSecurityConfig = {
  firewall_enabled: true,
  ids_enabled: true,
  firewall_rules: { ...DEFAULT_FIREWALL_RULES },
  rate_limit_general: 120,
  rate_limit_sensitive: 25,
};

let lastLockdownSync = 0;
let syncInFlight: Promise<void> | null = null;

// Periodic cleanup so these maps can't grow without bound.
const sweeper = setInterval(() => {
  const now = Date.now();
  for (const [k, b] of rateBuckets) {
    if (now - b.windowStart > RATE_WINDOW_MS) rateBuckets.delete(k);
  }
  for (const [k, v] of violationCounts) {
    if (now - v.firstSeen > VIOLATION_WINDOW_MS) violationCounts.delete(k);
  }
  for (const [k, until] of ipCleanUntil) {
    if (until <= now) ipCleanUntil.delete(k);
  }
}, 60_000);
sweeper.unref?.();

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

/** Runs a task in the background; never throws, never causes an unhandled rejection. */
function fireAndForget(task: () => unknown): void {
  try {
    Promise.resolve(task()).catch((err) => console.error('[firewall] background task failed:', err));
  } catch (err) {
    console.error('[firewall] background task failed:', err);
  }
}

function toBool(val: unknown, fallback: boolean): boolean {
  if (typeof val === 'boolean') return val;
  if (val === null || val === undefined) return fallback;
  if (typeof val === 'string') {
    const s = val.trim().toLowerCase();
    if (s === 'true' || s === '1') return true;
    if (s === 'false' || s === '0') return false;
    return fallback;
  }
  if (typeof val === 'number') return val !== 0;
  return fallback;
}

function clampRateLimit(val: unknown, fallback: number, min: number, max: number): number {
  // Number(null) and Number('') are 0, which would silently clamp to `min`.
  if (val === null || val === undefined || val === '') return fallback;
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.round(n)));
}

function normalizeRules(raw: unknown): FirewallRulesConfig {
  const obj = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  return {
    sqli: toBool(obj.sqli, DEFAULT_FIREWALL_RULES.sqli),
    xss: toBool(obj.xss, DEFAULT_FIREWALL_RULES.xss),
    path_traversal: toBool(obj.path_traversal, DEFAULT_FIREWALL_RULES.path_traversal),
    command_injection: toBool(obj.command_injection, DEFAULT_FIREWALL_RULES.command_injection),
    null_byte: toBool(obj.null_byte, DEFAULT_FIREWALL_RULES.null_byte),
    rate_limiting: toBool(obj.rate_limiting, DEFAULT_FIREWALL_RULES.rate_limiting),
    scanner_block: toBool(obj.scanner_block, DEFAULT_FIREWALL_RULES.scanner_block),
  };
}

function isLoopbackOrUnknown(ip: string): boolean {
  return ip === '127.0.0.1' || ip === '::1' || ip === 'unknown';
}

function normalizeIp(value: string | undefined | null): string {
  if (!value) return '';
  let ip = value.trim().replace(/^\[|\]$/g, '').replace(/^::ffff:/i, '');
  if (/^\d{1,3}(\.\d{1,3}){3}:\d+$/.test(ip)) ip = ip.split(':')[0];
  return isIP(ip) ? ip.slice(0, 64) : '';
}

/* ------------------------------------------------------------------ */
/* Security state sync (DB -> memory)                                  */
/* ------------------------------------------------------------------ */

async function loadSecurityStateFromDb(admin: NonNullable<ReturnType<typeof getSupabaseAdmin>>) {
  try {
    const full = await admin
      .from('system_security_state')
      .select(
        'emergency_lockdown, lockdown_reason, activated_by_email, activated_at, firewall_enabled, ids_enabled, firewall_rules, rate_limit_general, rate_limit_sensitive'
      )
      .eq('id', 1)
      .maybeSingle();

    if (!full.error && full.data) {
      const d = full.data as Record<string, unknown>;
      memoryLockdown = {
        emergency_lockdown: toBool(d.emergency_lockdown, false),
        lockdown_reason: (d.lockdown_reason as string | null) ?? null,
        activated_by_email: (d.activated_by_email as string | null) ?? null,
        activated_at: (d.activated_at as string | null) ?? null,
      };
      memorySecurityConfig = {
        firewall_enabled: toBool(d.firewall_enabled, true),
        ids_enabled: toBool(d.ids_enabled, true),
        firewall_rules: normalizeRules(d.firewall_rules),
        rate_limit_general: clampRateLimit(d.rate_limit_general, 120, 10, 2000),
        rate_limit_sensitive: clampRateLimit(d.rate_limit_sensitive, 25, 5, 500),
      };
      setIdsMonitoringEnabled(memorySecurityConfig.ids_enabled);
      return;
    }

    // Fallback query if migration 006 columns are not yet applied
    const base = await admin
      .from('system_security_state')
      .select('emergency_lockdown, lockdown_reason, activated_by_email, activated_at')
      .eq('id', 1)
      .maybeSingle();

    if (!base.error && base.data) {
      memoryLockdown = {
        emergency_lockdown: toBool(base.data.emergency_lockdown, false),
        lockdown_reason: base.data.lockdown_reason ?? null,
        activated_by_email: base.data.activated_by_email ?? null,
        activated_at: base.data.activated_at ?? null,
      };
    }
  } catch {
    // Migration 005/006 might not be applied yet; keep in-memory state
  }
}

async function syncSecurityStateFromDb(): Promise<void> {
  const admin = getSupabaseAdmin();
  if (!admin) return;
  if (Date.now() - lastLockdownSync <= SYNC_INTERVAL_MS) return;

  // Share one in-flight query between all concurrent requests (no stampede).
  if (!syncInFlight) {
    syncInFlight = loadSecurityStateFromDb(admin).finally(() => {
      lastLockdownSync = Date.now();
      syncInFlight = null;
    });
  }
  await syncInFlight;
}

export async function getSystemLockdownState(): Promise<LockdownState> {
  await syncSecurityStateFromDb();
  return { ...memoryLockdown };
}

export async function getSystemSecurityConfig(): Promise<SystemSecurityConfig> {
  await syncSecurityStateFromDb();
  return {
    firewall_enabled: memorySecurityConfig.firewall_enabled,
    ids_enabled: isIdsMonitoringEnabled(),
    firewall_rules: { ...memorySecurityConfig.firewall_rules },
    rate_limit_general: memorySecurityConfig.rate_limit_general,
    rate_limit_sensitive: memorySecurityConfig.rate_limit_sensitive,
  };
}

export function setMemoryLockdownState(state: LockdownState) {
  memoryLockdown = state;
  lastLockdownSync = Date.now();
}

export function setMemorySecurityConfig(next: Partial<SystemSecurityConfig>): SystemSecurityConfig {
  memorySecurityConfig = {
    firewall_enabled: toBool(next.firewall_enabled, memorySecurityConfig.firewall_enabled),
    ids_enabled: toBool(next.ids_enabled, memorySecurityConfig.ids_enabled),
    firewall_rules: next.firewall_rules
      ? normalizeRules({ ...memorySecurityConfig.firewall_rules, ...next.firewall_rules })
      : { ...memorySecurityConfig.firewall_rules },
    rate_limit_general: clampRateLimit(next.rate_limit_general, memorySecurityConfig.rate_limit_general, 10, 2000),
    rate_limit_sensitive: clampRateLimit(
      next.rate_limit_sensitive,
      memorySecurityConfig.rate_limit_sensitive,
      5,
      500
    ),
  };
  setIdsMonitoringEnabled(memorySecurityConfig.ids_enabled);
  lastLockdownSync = Date.now();
  return { ...memorySecurityConfig, firewall_rules: { ...memorySecurityConfig.firewall_rules } };
}

/* ------------------------------------------------------------------ */
/* Attack signatures                                                   */
/* ------------------------------------------------------------------ */

const ATTACK_SIGNATURES: Array<{
  rule: string;
  ruleKey: keyof FirewallRulesConfig;
  severity: 'medium' | 'high' | 'critical';
  regex: RegExp;
}> = [
  {
    rule: 'FW_SQL_INJECTION',
    ruleKey: 'sqli',
    severity: 'critical',
    // Statements need SQL-shaped continuations so ordinary sentences such as
    // "please delete from my list" or "insert into the document" don't trigger.
    regex:
      /(\bunion\s+(all\s+)?select\b|\bdrop\s+table\b|\binsert\s+into\s+\w+\s*(\(|values\b|select\b)|\bdelete\s+from\s+\w+\s*(where\b|;|--)|\bupdate\s+\w+\s+set\s+\w+\s*=|\bexec(\s|\+)+(s|x)p\w+|\binformation_schema\b|'\s*(or|and)\s*'?\d+'?\s*=\s*'?\d+'?|\b(or|and)\s+\d+\s*=\s*\d+\b|['"]\s*--)/i,
  },
  {
    rule: 'FW_XSS_PAYLOAD',
    ruleKey: 'xss',
    severity: 'high',
    regex: /(<\s*script\b|javascript\s*:|\bon(error|load|mouseover|focus|click)\s*=|<\s*iframe\b|document\.cookie)/i,
  },
  {
    rule: 'FW_PATH_TRAVERSAL',
    ruleKey: 'path_traversal',
    severity: 'high',
    regex: /(\.\.\/|\.\.\\|%2e%2e%2f|%2e%2e\\|\/(etc\/passwd|etc\/shadow|windows\/win\.ini))/i,
  },
  {
    rule: 'FW_COMMAND_INJECTION',
    ruleKey: 'command_injection',
    severity: 'critical',
    // Backticks and $( ) only count when they wrap a shell command, so Markdown
    // `inline code` in normal user text is not blocked.
    regex:
      /(;\s*(rm\s+-rf|cat\s+\/|wget\s+|curl\s+|nc\s+|bash\s+|sh\s+)|\$\(\s*(rm|cat|wget|curl|nc|bash|sh|id|whoami|ls|uname)\b[^)]*\)|`\s*(rm|cat|wget|curl|nc|bash|sh|id|whoami|ls|uname)\b[^`]*`|\|\|\s*(bash|sh|cat|id|whoami)\b)/i,
  },
  {
    rule: 'FW_NULL_BYTE_INJECTION',
    ruleKey: 'null_byte',
    severity: 'medium',
    regex: /(%00|\x00)/i,
  },
];

const SCANNER_UA_REGEX =
  /(sqlmap|nikto|nmap|masscan|nuclei|gobuster|dirbuster|wpscan|hydra|medusa|acunetix|nessus|zgrab|ffuf)/i;

/* ------------------------------------------------------------------ */
/* IP extraction                                                       */
/* ------------------------------------------------------------------ */

/**
 * X-Forwarded-For is client-controlled on its left side, so taking the FIRST
 * entry lets anyone fake their IP (bypassing rate limits and IP bans).
 * Only the entries appended by YOUR proxies (the right side) can be trusted.
 */
export function extractClientIp(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  const rawFwd = Array.isArray(fwd) ? fwd.join(',') : fwd;

  if (TRUSTED_PROXY_HOPS > 0 && typeof rawFwd === 'string' && rawFwd) {
    const parts = rawFwd
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const candidate = normalizeIp(parts[Math.max(0, parts.length - TRUSTED_PROXY_HOPS)]);
    if (candidate) return candidate;
  }

  return normalizeIp(req.ip) || normalizeIp(req.socket?.remoteAddress) || 'unknown';
}

/* ------------------------------------------------------------------ */
/* Payload inspection                                                  */
/* ------------------------------------------------------------------ */

function decodeURIComponentSafe(val: string): string {
  try {
    return decodeURIComponent(val);
  } catch {
    // One malformed % sequence must not disable decoding of the rest
    // (otherwise attackers append a stray "%" to dodge the signatures).
    return val.replace(/(?:%[0-9a-f]{2})+/gi, (m) => {
      try {
        return decodeURIComponent(m);
      } catch {
        return m;
      }
    });
  }
}

/** Decodes up to two layers (catches double-encoding like %2527) and "+" as space. */
function decodeForInspection(val: string): string {
  let current = val.replace(/\+/g, ' ');
  for (let i = 0; i < 2; i++) {
    const next = decodeURIComponentSafe(current);
    if (next === current) break;
    current = next;
  }
  return current;
}

export function inspectPayloadForAttacks(
  input: string,
  enabledRules?: Partial<FirewallRulesConfig>
): FirewallRuleMatch | null {
  if (!input || typeof input !== 'string') return null;
  for (const sig of ATTACK_SIGNATURES) {
    if (enabledRules && enabledRules[sig.ruleKey] === false) {
      continue;
    }
    const match = input.match(sig.regex);
    if (match) {
      return {
        rule: sig.rule,
        ruleKey: sig.ruleKey,
        severity: sig.severity,
        matchedPattern: match[0].slice(0, 80),
      };
    }
  }
  return null;
}

const BODY_FIELDS_TO_SKIP = [
  'ciphertext',
  'iv',
  'salt',
  'public_key_spki',
  'publicKeySpki',
  'clientDataJSON',
  'authenticatorData',
  'signature',
  'password',
  'dataBase64',
  'fileData',
];

function bodyForScan(body: unknown): string {
  if (!body) return '';
  if (typeof body === 'string') return body;
  if (typeof body !== 'object' || Buffer.isBuffer(body)) return '';
  const clone: Record<string, unknown> = { ...(body as Record<string, unknown>) };
  for (const field of BODY_FIELDS_TO_SKIP) delete clone[field];
  try {
    return JSON.stringify(clone);
  } catch {
    return '';
  }
}

/* ------------------------------------------------------------------ */
/* Log sanitising                                                      */
/* ------------------------------------------------------------------ */

function sanitizeForLog(raw: string): string {
  return raw
    .replace(/"(password|pin|passphrase|ciphertext|token|authorization)"\s*:\s*"[^"]*"/gi, '"$1":"[REDACTED]"')
    .replace(/Bearer\s+[A-Za-z0-9._~+\/=-]+/gi, 'Bearer [REDACTED]')
    .slice(0, 240);
}

function sanitizeEndpointForTrafficLog(endpoint: string): string {
  return endpoint
    .replace(
      /([?&](token|access_token|refresh_token|id_token|secret|key|api_key|apikey|password|code|jwt)=)[^&\s]*/gi,
      '$1[REDACTED]'
    )
    .slice(0, 240);
}

/* ------------------------------------------------------------------ */
/* Audit logging                                                       */
/* ------------------------------------------------------------------ */

export async function recordFirewallEvent(params: {
  userId?: string | null;
  sourceIp: string;
  method: string;
  endpoint: string;
  ruleTriggered: string;
  action: 'allowed' | 'throttled' | 'blocked';
  severity: 'low' | 'medium' | 'high' | 'critical';
  payloadExcerpt?: string;
  userAgent?: string;
}) {
  const admin = getSupabaseAdmin();
  if (!admin) return;

  try {
    const { data: fwRow } = await admin
      .from('firewall_events')
      .insert({
        user_id: params.userId || null,
        source_ip: params.sourceIp,
        method: params.method,
        endpoint: sanitizeEndpointForTrafficLog(params.endpoint),
        rule_triggered: params.ruleTriggered,
        action: params.action,
        severity: params.severity,
        payload_excerpt: params.payloadExcerpt ? sanitizeForLog(params.payloadExcerpt) : null,
        user_agent: params.userAgent ? params.userAgent.slice(0, 200) : null,
      })
      .select('*')
      .single();

    if (fwRow) {
      realtimeBus.emitAdminEvent('firewall_event', fwRow as Record<string, unknown>);
    }

    if (params.action !== 'allowed') {
      const { data: secRow } = await admin
        .from('security_events')
        .insert({
          user_id: params.userId || null,
          layer: 'firewall',
          event_type: params.ruleTriggered,
          status: params.action === 'blocked' ? 'error' : 'warning',
          severity: params.severity,
          actor: params.sourceIp,
          details: `Firewall ${params.action} ${params.method} ${sanitizeEndpointForTrafficLog(params.endpoint)} (rule: ${params.ruleTriggered})`,
          ip_address: params.sourceIp,
        })
        .select('*')
        .single();

      if (secRow) {
        realtimeBus.emitAdminEvent('security_event', secRow as Record<string, unknown>);
      }
    }
  } catch {
    // Non-blocking audit logging
  }
}

/* ------------------------------------------------------------------ */
/* Auto-block                                                          */
/* ------------------------------------------------------------------ */

async function persistAutoBlock(params: {
  sourceIp: string;
  requestRef: string;
  rule: string;
  count: number;
}) {
  const admin = getSupabaseAdmin();
  if (!admin) return;

  try {
    const { data: blockedRow } = await admin
      .from('blocked_ips')
      .upsert(
        {
          ip_address: params.sourceIp,
          reason: `Auto-blocked after ${params.count} malicious firewall rule violations (${params.rule})`,
          blocked_by: 'firewall_auto',
          is_active: true,
        },
        { onConflict: 'ip_address' }
      )
      .select('*')
      .single();

    if (blockedRow) {
      realtimeBus.emitAdminEvent('blocked_ip_updated', { action: 'blocked', record: blockedRow });
    }

    await recordAndBroadcastIdsAlert({
      alertType: 'IDS_REPEAT_FIREWALL_INTRUSION',
      severity: 'critical',
      sourceIp: params.sourceIp,
      requestRef: params.requestRef,
      description: `IP ${params.sourceIp} triggered ${params.count} blocked payload rules within 15 minutes and was automatically quarantined.`,
      actionTaken: 'IP added to active Firewall Blocklist',
      metadata: { rule: params.rule, violation_count: params.count },
    });
  } catch (err) {
    console.error('[firewall] Failed to persist auto-block:', err);
  }
}

/* ------------------------------------------------------------------ */
/* Middleware                                                          */
/* ------------------------------------------------------------------ */

async function runFirewall(req: Request, res: Response, next: NextFunction): Promise<void> {
  const startedAtNs = process.hrtime.bigint();
  const sourceIp = extractClientIp(req);
  const endpoint = req.originalUrl || req.url || '';
  const pathname = endpoint.split('?')[0];
  const safeEndpoint = sanitizeEndpointForTrafficLog(endpoint);
  const method = req.method;
  const userAgent = (req.headers['user-agent'] as string | undefined) || 'unknown';

  // 'close' fires for completed AND aborted responses (and long-lived streams),
  // whereas 'finish' is skipped when the client disconnects.
  res.once('close', () => {
    const latencyMs = Number(process.hrtime.bigint() - startedAtNs) / 1_000_000;
    const authUserId = (req as { authUser?: { id?: string } }).authUser?.id || null;
    const fwAction = (res.locals as { fwAction?: TrafficAction }).fwAction;

    fireAndForget(() =>
      recordTrafficEvent({
        direction: 'incoming',
        method,
        endpoint: safeEndpoint,
        statusCode: res.statusCode,
        latencyMs,
        sourceIp,
        userId: authUserId,
        action: fwAction,
        serviceTarget: 'gateway',
      })
    );

    fireAndForget(() =>
      evaluateApiTrafficEvent({
        sourceIp,
        method,
        endpoint: safeEndpoint,
        statusCode: res.statusCode,
        userAgent,
        userId: authUserId,
      })
    );
  });

  await syncSecurityStateFromDb();
  const lockdown = memoryLockdown;
  const secConfig = memorySecurityConfig;

  /* ---- Emergency lockdown ---- */
  if (lockdown.emergency_lockdown) {
    const isAdminBypassPath =
      /^\/api\/(health|auth\/admin-login|webauthn\/auth\/|admin\/)/.test(pathname) &&
      !/^\/api\/(health|auth\/admin-login)[^/]/.test(pathname); // exact segment, no "/api/healthXYZ"
    if (!isAdminBypassPath) {
      res.locals.fwAction = 'blocked';
      fireAndForget(() =>
        recordFirewallEvent({
          sourceIp,
          method,
          endpoint: safeEndpoint,
          ruleTriggered: 'FW_EMERGENCY_LOCKDOWN',
          action: 'blocked',
          severity: 'critical',
          payloadExcerpt: lockdown.lockdown_reason || 'Emergency Security Lockdown Active',
          userAgent,
        })
      );
      res.status(423).json({
        error: lockdown.lockdown_reason
          ? `Emergency Security Lockdown Active: ${lockdown.lockdown_reason}`
          : 'System is under Emergency Security Lockdown by administrator.',
        rule: 'FW_EMERGENCY_LOCKDOWN',
      });
      return;
    }
  }

  // If administrator explicitly disabled firewall enforcement (Emergency Lockdown above still applies), pass through
  if (!secConfig.firewall_enabled) {
    next();
    return;
  }

  /* ---- IP blocklist (memory) ---- */
  if (memoryBlockedIps.has(sourceIp)) {
    res.locals.fwAction = 'blocked';
    fireAndForget(() =>
      recordFirewallEvent({
        sourceIp,
        method,
        endpoint: safeEndpoint,
        ruleTriggered: 'FW_IP_BLOCKLIST',
        action: 'blocked',
        severity: 'high',
        userAgent,
      })
    );
    res.status(403).json({
      error: 'Request blocked by Chakravyuh AI Firewall (IP blocklisted).',
      rule: 'FW_IP_BLOCKLIST',
    });
    return;
  }

  /* ---- IP blocklist (DB), cached so we don't query on every request ---- */
  const admin = getSupabaseAdmin();
  const now = Date.now();
  if (admin && !isLoopbackOrUnknown(sourceIp) && (ipCleanUntil.get(sourceIp) ?? 0) <= now) {
    try {
      const { data: blocked } = await admin
        .from('blocked_ips')
        .select('id, reason')
        .eq('ip_address', sourceIp)
        .eq('is_active', true)
        .maybeSingle();

      if (blocked) {
        memoryBlockedIps.add(sourceIp);
        ipCleanUntil.delete(sourceIp);
        res.locals.fwAction = 'blocked';
        fireAndForget(() =>
          recordFirewallEvent({
            sourceIp,
            method,
            endpoint: safeEndpoint,
            ruleTriggered: 'FW_IP_BLOCKLIST',
            action: 'blocked',
            severity: 'high',
            payloadExcerpt: blocked.reason,
            userAgent,
          })
        );
        res.status(403).json({
          error: 'Request blocked by Chakravyuh AI Firewall (IP blocklisted).',
          rule: 'FW_IP_BLOCKLIST',
        });
        return;
      }

      if (ipCleanUntil.size >= IP_CLEAN_CACHE_MAX) {
        const oldest = ipCleanUntil.keys().next().value;
        if (oldest !== undefined) ipCleanUntil.delete(oldest);
      }
      ipCleanUntil.set(sourceIp, now + IP_CLEAN_TTL_MS);
    } catch {
      // Continue on transient DB error
    }
  }

  /* ---- Scanner user-agent ---- */
  if (secConfig.firewall_rules.scanner_block && userAgent) {
    const scannerMatch = userAgent.match(SCANNER_UA_REGEX)?.[0];
    if (scannerMatch) {
      res.locals.fwAction = 'blocked';
      fireAndForget(() =>
        recordFirewallEvent({
          sourceIp,
          method,
          endpoint: safeEndpoint,
          ruleTriggered: 'FW_SCANNER_USER_AGENT',
          action: 'blocked',
          severity: 'high',
          payloadExcerpt: `Scanner signature blocked: ${scannerMatch}`,
          userAgent,
        })
      );
      res.status(403).json({
        error: `Automated scanner signature blocked by Chakravyuh AI Firewall (${scannerMatch}).`,
        rule: 'FW_SCANNER_USER_AGENT',
      });
      return;
    }
  }

  /* ---- Rate limiting ---- */
  const isStreamOrHealth = /^\/api\/(admin\/events\/stream|health)(\/|\?|$)/i.test(endpoint);
  const isSensitiveEndpoint = /\/(auth|login|probe|webauthn)(\/|\?|$)/i.test(endpoint);

  if (secConfig.firewall_rules.rate_limiting && !isStreamOrHealth) {
    const maxRequests = isSensitiveEndpoint ? secConfig.rate_limit_sensitive : secConfig.rate_limit_general;
    const bucketKey = `${sourceIp}:${isSensitiveEndpoint ? 'sensitive' : 'general'}`;
    const bucket = rateBuckets.get(bucketKey);

    if (!bucket || now - bucket.windowStart > RATE_WINDOW_MS) {
      rateBuckets.set(bucketKey, { count: 1, windowStart: now });
    } else {
      bucket.count += 1;
      if (bucket.count > maxRequests) {
        const retryAfterSec = Math.max(1, Math.ceil((bucket.windowStart + RATE_WINDOW_MS - now) / 1000));
        res.locals.fwAction = 'throttled';

        // Log only the first rejection in each window so a flood can't also
        // flood the database with audit rows.
        if (bucket.count === maxRequests + 1) {
          const count = bucket.count;
          fireAndForget(() =>
            recordFirewallEvent({
              sourceIp,
              method,
              endpoint: safeEndpoint,
              ruleTriggered: 'FW_RATE_LIMIT_EXCEEDED',
              action: 'throttled',
              severity: 'medium',
              payloadExcerpt: `Rate limit exceeded (${count}/${maxRequests} per 60s)`,
              userAgent,
            })
          );
        }

        res.setHeader('Retry-After', String(retryAfterSec));
        res.status(429).json({
          error: 'Rate limit exceeded. Request throttled by Chakravyuh AI Firewall.',
          rule: 'FW_RATE_LIMIT_EXCEEDED',
          retryAfterSeconds: retryAfterSec,
        });
        return;
      }
    }
  }

  /* ---- Payload inspection ---- */
  const combinedInput = `${decodeForInspection(endpoint)} ${bodyForScan(req.body)}`;
  const attackMatch = inspectPayloadForAttacks(combinedInput, secConfig.firewall_rules);

  if (attackMatch) {
    res.locals.fwAction = 'blocked';
    const requestRef = `${method} ${safeEndpoint}`;

    fireAndForget(() =>
      recordFirewallEvent({
        sourceIp,
        method,
        endpoint: safeEndpoint,
        ruleTriggered: attackMatch.rule,
        action: 'blocked',
        severity: attackMatch.severity,
        payloadExcerpt: `Matched pattern: ${attackMatch.matchedPattern}`,
        userAgent,
      })
    );

    fireAndForget(() =>
      recordAndBroadcastIdsAlert({
        alertType: 'IDS_INJECTION_PROBE_DETECTED',
        severity: attackMatch.severity,
        sourceIp,
        requestRef,
        description: `Firewall blocked ${attackMatch.rule} attempt on ${method} ${safeEndpoint} from IP ${sourceIp}.`,
        actionTaken: `Blocked with HTTP 403 (${attackMatch.rule})`,
        metadata: {
          rule: attackMatch.rule,
          endpoint: safeEndpoint,
          matchedPattern: attackMatch.matchedPattern,
        },
      })
    );

    // Repeat-offender tracking
    if (!isLoopbackOrUnknown(sourceIp)) {
      const v = violationCounts.get(sourceIp);
      if (!v || now - v.firstSeen > VIOLATION_WINDOW_MS) {
        violationCounts.set(sourceIp, { count: 1, firstSeen: now });
      } else {
        v.count += 1;
        if (v.count >= AUTO_BLOCK_THRESHOLD) {
          memoryBlockedIps.add(sourceIp);
          ipCleanUntil.delete(sourceIp);
          violationCounts.delete(sourceIp);
          const count = v.count;
          fireAndForget(() => persistAutoBlock({ sourceIp, requestRef, rule: attackMatch.rule, count }));
        }
      }
    }

    res.status(403).json({
      error: `Malicious payload detected and blocked by Chakravyuh AI Firewall (${attackMatch.rule}).`,
      rule: attackMatch.rule,
      severity: attackMatch.severity,
    });
    return;
  }

  next();
}

export async function firewallMiddleware(req: Request, res: Response, next: NextFunction) {
  try {
    await runFirewall(req, res, next);
  } catch (err) {
    // Express 4 does not catch rejected promises: without this, a thrown error
    // would leave the request hanging and raise an unhandled rejection.
    console.error('[firewall] Unexpected middleware error:', err);
    if (!res.headersSent) next(err);
  }
}

export function clearMemoryBlockedIp(ip: string) {
  memoryBlockedIps.delete(ip);
  violationCounts.delete(ip);
  ipCleanUntil.delete(ip);
}
