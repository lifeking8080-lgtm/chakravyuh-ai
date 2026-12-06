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

export interface LockdownState {
  emergency_lockdown: boolean;
  lockdown_reason: string | null;
  activated_by_email: string | null;
  activated_at: string | null;
}

const rateBuckets = new Map<string, RateBucket>();
const memoryBlockedIps = new Set<string>();
const violationCounts = new Map<string, { count: number; firstSeen: number }>();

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

function normalizeRules(raw: unknown): FirewallRulesConfig {
  const obj = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  return {
    sqli: obj.sqli !== undefined ? Boolean(obj.sqli) : DEFAULT_FIREWALL_RULES.sqli,
    xss: obj.xss !== undefined ? Boolean(obj.xss) : DEFAULT_FIREWALL_RULES.xss,
    path_traversal:
      obj.path_traversal !== undefined ? Boolean(obj.path_traversal) : DEFAULT_FIREWALL_RULES.path_traversal,
    command_injection:
      obj.command_injection !== undefined ? Boolean(obj.command_injection) : DEFAULT_FIREWALL_RULES.command_injection,
    null_byte: obj.null_byte !== undefined ? Boolean(obj.null_byte) : DEFAULT_FIREWALL_RULES.null_byte,
    rate_limiting:
      obj.rate_limiting !== undefined ? Boolean(obj.rate_limiting) : DEFAULT_FIREWALL_RULES.rate_limiting,
    scanner_block:
      obj.scanner_block !== undefined ? Boolean(obj.scanner_block) : DEFAULT_FIREWALL_RULES.scanner_block,
  };
}

function clampRateLimit(val: unknown, fallback: number, min: number, max: number): number {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.round(n)));
}

async function syncSecurityStateFromDb() {
  const now = Date.now();
  const admin = getSupabaseAdmin();
  if (!admin || now - lastLockdownSync <= 5000) return;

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
        emergency_lockdown: Boolean(d.emergency_lockdown),
        lockdown_reason: (d.lockdown_reason as string | null) ?? null,
        activated_by_email: (d.activated_by_email as string | null) ?? null,
        activated_at: (d.activated_at as string | null) ?? null,
      };
      memorySecurityConfig = {
        firewall_enabled: d.firewall_enabled !== undefined ? Boolean(d.firewall_enabled) : true,
        ids_enabled: d.ids_enabled !== undefined ? Boolean(d.ids_enabled) : true,
        firewall_rules: normalizeRules(d.firewall_rules),
        rate_limit_general: clampRateLimit(d.rate_limit_general, 120, 10, 2000),
        rate_limit_sensitive: clampRateLimit(d.rate_limit_sensitive, 25, 5, 500),
      };
      setIdsMonitoringEnabled(memorySecurityConfig.ids_enabled);
      lastLockdownSync = now;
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
        emergency_lockdown: Boolean(base.data.emergency_lockdown),
        lockdown_reason: base.data.lockdown_reason ?? null,
        activated_by_email: base.data.activated_by_email ?? null,
        activated_at: base.data.activated_at ?? null,
      };
    }
    lastLockdownSync = now;
  } catch {
    // Migration 005/006 might not be applied yet; keep in-memory state
    lastLockdownSync = now;
  }
}

export async function getSystemLockdownState(): Promise<LockdownState> {
  await syncSecurityStateFromDb();
  return memoryLockdown;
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
    firewall_enabled:
      next.firewall_enabled !== undefined ? Boolean(next.firewall_enabled) : memorySecurityConfig.firewall_enabled,
    ids_enabled: next.ids_enabled !== undefined ? Boolean(next.ids_enabled) : memorySecurityConfig.ids_enabled,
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
    regex: /(\b(union\s+all\s+select|union\s+select|drop\s+table|insert\s+into|delete\s+from|update\s+\w+\s+set|exec(\s|\+)+(s|x)p\w+|information_schema)\b|'\s*(or|and)\s*'?\d+'?\s*=\s*'?\d+'?|\b(or|and)\s+\d+\s*=\s*\d+\b|--\s*$)/i,
  },
  {
    rule: 'FW_XSS_PAYLOAD',
    ruleKey: 'xss',
    severity: 'high',
    regex: /(<\s*script\b|javascript\s*:|on(error|load|mouseover|focus|click)\s*=|<\s*iframe\b|document\.cookie)/i,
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
    regex: /(;\s*(rm\s+-rf|cat\s+\/|wget\s+|curl\s+|nc\s+|bash\s+|sh\s+)|\$\([^)]+\)|`[^`]+`|\|\|\s*(bash|sh|cat|id|whoami))/i,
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

export function extractClientIp(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  const firstFwd = typeof fwd === 'string' ? fwd.split(',')[0].trim() : '';
  return (firstFwd || req.ip || req.socket?.remoteAddress || 'unknown')
    .replace(/^::ffff:/, '')
    .slice(0, 64);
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

function sanitizeForLog(raw: string): string {
  return raw
    .replace(/"(password|pin|passphrase|ciphertext|token|authorization)"\s*:\s*"[^"]*"/gi, '"$1":"[REDACTED]"')
    .slice(0, 240);
}

function sanitizeEndpointForTrafficLog(endpoint: string): string {
  return endpoint.replace(/([?&](token|access_token|secret|key)=)[^&\s]*/gi, '$1[REDACTED]').slice(0, 240);
}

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

export async function firewallMiddleware(req: Request, res: Response, next: NextFunction) {
  const startedAtNs = process.hrtime.bigint();
  const sourceIp = extractClientIp(req);
  const endpoint = req.originalUrl || req.url;
  const safeEndpoint = sanitizeEndpointForTrafficLog(endpoint);
  const method = req.method;
  const userAgent = req.headers['user-agent'] || 'unknown';
  const admin = getSupabaseAdmin();

  res.on('finish', () => {
    const latencyMs = Number(process.hrtime.bigint() - startedAtNs) / 1_000_000;
    const authUserId = (req as { authUser?: { id?: string } }).authUser?.id || null;
    const fwAction = (res.locals as { fwAction?: TrafficAction }).fwAction;

    void recordTrafficEvent({
      direction: 'incoming',
      method,
      endpoint: safeEndpoint,
      statusCode: res.statusCode,
      latencyMs,
      sourceIp,
      userId: authUserId,
      action: fwAction,
      serviceTarget: 'gateway',
    });

    void evaluateApiTrafficEvent({
      sourceIp,
      method,
      endpoint: safeEndpoint,
      statusCode: res.statusCode,
      userAgent,
      userId: authUserId,
    });
  });

  await syncSecurityStateFromDb();
  const lockdown = memoryLockdown;
  const secConfig = memorySecurityConfig;

  if (lockdown.emergency_lockdown) {
    const isAdminBypassPath =
      /^\/api\/(health|auth\/admin-login|webauthn\/auth\/|admin\/)/.test(endpoint);
    if (!isAdminBypassPath) {
      res.locals.fwAction = 'blocked';
      await recordFirewallEvent({
        sourceIp,
        method,
        endpoint: safeEndpoint,
        ruleTriggered: 'FW_EMERGENCY_LOCKDOWN',
        action: 'blocked',
        severity: 'critical',
        payloadExcerpt: lockdown.lockdown_reason || 'Emergency Security Lockdown Active',
        userAgent,
      });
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

  if (memoryBlockedIps.has(sourceIp)) {
    res.locals.fwAction = 'blocked';
    await recordFirewallEvent({
      sourceIp,
      method,
      endpoint: safeEndpoint,
      ruleTriggered: 'FW_IP_BLOCKLIST',
      action: 'blocked',
      severity: 'high',
      userAgent,
    });
    res.status(403).json({
      error: 'Request blocked by Chakravyuh AI Firewall (IP blocklisted).',
      rule: 'FW_IP_BLOCKLIST',
    });
    return;
  }

  if (admin && sourceIp !== '127.0.0.1' && sourceIp !== '::1' && sourceIp !== 'unknown') {
    try {
      const { data: blocked } = await admin
        .from('blocked_ips')
        .select('id, reason')
        .eq('ip_address', sourceIp)
        .eq('is_active', true)
        .maybeSingle();

      if (blocked) {
        memoryBlockedIps.add(sourceIp);
        res.locals.fwAction = 'blocked';
        await recordFirewallEvent({
          sourceIp,
          method,
          endpoint: safeEndpoint,
          ruleTriggered: 'FW_IP_BLOCKLIST',
          action: 'blocked',
          severity: 'high',
          payloadExcerpt: blocked.reason,
          userAgent,
        });
        res.status(403).json({
          error: 'Request blocked by Chakravyuh AI Firewall (IP blocklisted).',
          rule: 'FW_IP_BLOCKLIST',
        });
        return;
      }
    } catch {
      // Continue on transient DB error
    }
  }

  if (secConfig.firewall_rules.scanner_block && userAgent && SCANNER_UA_REGEX.test(userAgent)) {
    const scannerMatch = userAgent.match(SCANNER_UA_REGEX)?.[0] || 'scanner';
    res.locals.fwAction = 'blocked';
    await recordFirewallEvent({
      sourceIp,
      method,
      endpoint: safeEndpoint,
      ruleTriggered: 'FW_SCANNER_USER_AGENT',
      action: 'blocked',
      severity: 'high',
      payloadExcerpt: `Scanner signature blocked: ${scannerMatch}`,
      userAgent,
    });
    res.status(403).json({
      error: `Automated scanner signature blocked by Chakravyuh AI Firewall (${scannerMatch}).`,
      rule: 'FW_SCANNER_USER_AGENT',
    });
    return;
  }

  const now = Date.now();
  const isStreamOrHealth = /^\/api\/(admin\/events\/stream|health)(\/|\?|$)/i.test(endpoint);
  const isSensitiveEndpoint = /\/(auth|login|probe|webauthn)(\/|\?|$)/i.test(endpoint);
  const maxRequests = isSensitiveEndpoint
    ? secConfig.rate_limit_sensitive
    : secConfig.rate_limit_general;
  const windowMs = 60_000;
  const bucketKey = `${sourceIp}:${isSensitiveEndpoint ? 'sensitive' : 'general'}`;
  const bucket = rateBuckets.get(bucketKey);

  if (secConfig.firewall_rules.rate_limiting && !isStreamOrHealth) {
    if (!bucket || now - bucket.windowStart > windowMs) {
      rateBuckets.set(bucketKey, { count: 1, windowStart: now });
    } else {
      bucket.count += 1;
      if (bucket.count > maxRequests) {
        const retryAfterSec = Math.ceil((bucket.windowStart + windowMs - now) / 1000);
        res.locals.fwAction = 'throttled';
        await recordFirewallEvent({
          sourceIp,
          method,
          endpoint: safeEndpoint,
          ruleTriggered: 'FW_RATE_LIMIT_EXCEEDED',
          action: 'throttled',
          severity: 'medium',
          payloadExcerpt: `Rate limit ${bucket.count}/${maxRequests} per 60s exceeded`,
          userAgent,
        });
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

  const sanitizedBodyForScan = (() => {
    if (!req.body || typeof req.body !== 'object') return '';
    const clone: Record<string, unknown> = { ...(req.body as Record<string, unknown>) };
    delete clone.ciphertext;
    delete clone.iv;
    delete clone.salt;
    delete clone.public_key_spki;
    delete clone.publicKeySpki;
    delete clone.clientDataJSON;
    delete clone.authenticatorData;
    delete clone.signature;
    delete clone.password;
    delete clone.dataBase64;
    delete clone.fileData;
    return JSON.stringify(clone);
  })();

  const combinedInput = `${decodeURIComponentSafe(endpoint)} ${sanitizedBodyForScan}`;
  const attackMatch = inspectPayloadForAttacks(combinedInput, secConfig.firewall_rules);

  if (attackMatch) {
    res.locals.fwAction = 'blocked';
    await recordFirewallEvent({
      sourceIp,
      method,
      endpoint: safeEndpoint,
      ruleTriggered: attackMatch.rule,
      action: 'blocked',
      severity: attackMatch.severity,
      payloadExcerpt: `Matched pattern: ${attackMatch.matchedPattern}`,
      userAgent,
    });

    await recordAndBroadcastIdsAlert({
      alertType: 'IDS_INJECTION_PROBE_DETECTED',
      severity: attackMatch.severity,
      sourceIp,
      requestRef: `${method} ${safeEndpoint}`,
      description: `Firewall blocked ${attackMatch.rule} attempt on ${method} ${safeEndpoint} from IP ${sourceIp}.`,
      actionTaken: `Blocked with HTTP 403 (${attackMatch.rule})`,
      metadata: {
        rule: attackMatch.rule,
        endpoint: safeEndpoint,
        matchedPattern: attackMatch.matchedPattern,
      },
    });

    const v = violationCounts.get(sourceIp);
    if (!v || now - v.firstSeen > 15 * 60_000) {
      violationCounts.set(sourceIp, { count: 1, firstSeen: now });
    } else {
      v.count += 1;
      if (v.count >= 3 && sourceIp !== '127.0.0.1' && sourceIp !== '::1' && sourceIp !== 'unknown') {
        memoryBlockedIps.add(sourceIp);
        if (admin) {
          try {
            const { data: blockedRow } = await admin
              .from('blocked_ips')
              .upsert(
                {
                  ip_address: sourceIp,
                  reason: `Auto-blocked after ${v.count} malicious firewall rule violations (${attackMatch.rule})`,
                  blocked_by: 'firewall_auto',
                  is_active: true,
                },
                { onConflict: 'ip_address' }
              )
              .select('*')
              .single();

            if (blockedRow) {
              realtimeBus.emitAdminEvent('blocked_ip_updated', {
                action: 'blocked',
                record: blockedRow,
              });
            }

            await recordAndBroadcastIdsAlert({
              alertType: 'IDS_REPEAT_FIREWALL_INTRUSION',
              severity: 'critical',
              sourceIp,
              requestRef: `${method} ${safeEndpoint}`,
              description: `IP ${sourceIp} triggered ${v.count} blocked payload rules within 15 minutes and was automatically quarantined.`,
              actionTaken: 'IP added to active Firewall Blocklist',
              metadata: { rule: attackMatch.rule, violation_count: v.count },
            });
          } catch {
            // Non-blocking
          }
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

export function clearMemoryBlockedIp(ip: string) {
  memoryBlockedIps.delete(ip);
  violationCounts.delete(ip);
}

function decodeURIComponentSafe(val: string): string {
  try {
    return decodeURIComponent(val);
  } catch {
    return val;
  }
}
