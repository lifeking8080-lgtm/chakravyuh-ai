import type { Request, Response, NextFunction } from 'express';
import { getSupabaseAdmin } from '../lib/supabaseAdmin.js';

export interface FirewallRuleMatch {
  rule: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  matchedPattern: string;
}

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
let lastLockdownSync = 0;

export async function getSystemLockdownState(): Promise<LockdownState> {
  const now = Date.now();
  const admin = getSupabaseAdmin();
  if (admin && now - lastLockdownSync > 5000) {
    try {
      const { data } = await admin
        .from('system_security_state')
        .select('emergency_lockdown, lockdown_reason, activated_by_email, activated_at')
        .eq('id', 1)
        .maybeSingle();
      if (data) {
        memoryLockdown = {
          emergency_lockdown: Boolean(data.emergency_lockdown),
          lockdown_reason: data.lockdown_reason ?? null,
          activated_by_email: data.activated_by_email ?? null,
          activated_at: data.activated_at ?? null,
        };
      }
      lastLockdownSync = now;
    } catch {
      // Migration 005 might not be applied yet; keep in-memory state
    }
  }
  return memoryLockdown;
}

export function setMemoryLockdownState(state: LockdownState) {
  memoryLockdown = state;
  lastLockdownSync = Date.now();
}

const ATTACK_SIGNATURES: Array<{
  rule: string;
  severity: 'medium' | 'high' | 'critical';
  regex: RegExp;
}> = [
  {
    rule: 'FW_SQL_INJECTION',
    severity: 'critical',
    regex: /(\b(union\s+all\s+select|union\s+select|drop\s+table|insert\s+into|delete\s+from|update\s+\w+\s+set|exec(\s|\+)+(s|x)p\w+|information_schema)\b|'\s*(or|and)\s*'?\d+'?\s*=\s*'?\d+'?|\b(or|and)\s+\d+\s*=\s*\d+\b|--\s*$)/i,
  },
  {
    rule: 'FW_XSS_PAYLOAD',
    severity: 'high',
    regex: /(<\s*script\b|javascript\s*:|on(error|load|mouseover|focus|click)\s*=|<\s*iframe\b|document\.cookie)/i,
  },
  {
    rule: 'FW_PATH_TRAVERSAL',
    severity: 'high',
    regex: /(\.\.\/|\.\.\\|%2e%2e%2f|%2e%2e\\|\/(etc\/passwd|etc\/shadow|windows\/win\.ini))/i,
  },
  {
    rule: 'FW_COMMAND_INJECTION',
    severity: 'critical',
    regex: /(;\s*(rm\s+-rf|cat\s+\/|wget\s+|curl\s+|nc\s+|bash\s+|sh\s+)|\$\([^)]+\)|`[^`]+`|\|\|\s*(bash|sh|cat|id|whoami))/i,
  },
  {
    rule: 'FW_NULL_BYTE_INJECTION',
    severity: 'medium',
    regex: /(%00|\x00)/i,
  },
];

export function extractClientIp(req: Request): string {
  return (req.ip || req.socket?.remoteAddress || 'unknown')
    .replace(/^::ffff:/, '')
    .slice(0, 64);
}

export function inspectPayloadForAttacks(input: string): FirewallRuleMatch | null {
  if (!input || typeof input !== 'string') return null;
  for (const sig of ATTACK_SIGNATURES) {
    const match = input.match(sig.regex);
    if (match) {
      return {
        rule: sig.rule,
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
    await admin.from('firewall_events').insert({
      user_id: params.userId || null,
      source_ip: params.sourceIp,
      method: params.method,
      endpoint: params.endpoint,
      rule_triggered: params.ruleTriggered,
      action: params.action,
      severity: params.severity,
      payload_excerpt: params.payloadExcerpt ? sanitizeForLog(params.payloadExcerpt) : null,
      user_agent: params.userAgent ? params.userAgent.slice(0, 200) : null,
    });

    if (params.action !== 'allowed') {
      await admin.from('security_events').insert({
        user_id: params.userId || null,
        layer: 'firewall',
        event_type: params.ruleTriggered,
        status: params.action === 'blocked' ? 'error' : 'warning',
        severity: params.severity,
        actor: params.sourceIp,
        details: `Firewall ${params.action} ${params.method} ${params.endpoint} (rule: ${params.ruleTriggered})`,
        ip_address: params.sourceIp,
      });
    }
  } catch {
    // Non-blocking audit logging
  }
}

export async function firewallMiddleware(req: Request, res: Response, next: NextFunction) {
  const sourceIp = extractClientIp(req);
  const endpoint = req.originalUrl || req.url;
  const method = req.method;
  const userAgent = req.headers['user-agent'] || 'unknown';
  const admin = getSupabaseAdmin();

  const lockdown = await getSystemLockdownState();
  if (lockdown.emergency_lockdown) {
    const isAdminBypassPath =
      /^\/api\/(health|auth\/admin-login|webauthn\/auth\/|admin\/)/.test(endpoint);
    if (!isAdminBypassPath) {
      await recordFirewallEvent({
        sourceIp,
        method,
        endpoint,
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

  if (memoryBlockedIps.has(sourceIp)) {
    await recordFirewallEvent({
      sourceIp,
      method,
      endpoint,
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
        await recordFirewallEvent({
          sourceIp,
          method,
          endpoint,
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

  const now = Date.now();
  const isSensitiveEndpoint = /\/(auth|login|probe|webauthn)(\/|\?|$)/i.test(endpoint);
  const maxRequests = isSensitiveEndpoint ? 25 : 100;
  const windowMs = 60_000;
  const bucketKey = `${sourceIp}:${isSensitiveEndpoint ? 'sensitive' : 'general'}`;
  const bucket = rateBuckets.get(bucketKey);

  if (!bucket || now - bucket.windowStart > windowMs) {
    rateBuckets.set(bucketKey, { count: 1, windowStart: now });
  } else {
    bucket.count += 1;
    if (bucket.count > maxRequests) {
      const retryAfterSec = Math.ceil((bucket.windowStart + windowMs - now) / 1000);
      await recordFirewallEvent({
        sourceIp,
        method,
        endpoint,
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
    return JSON.stringify(clone);
  })();

  const combinedInput = `${decodeURIComponentSafe(endpoint)} ${sanitizedBodyForScan}`;
  const attackMatch = inspectPayloadForAttacks(combinedInput);

  if (attackMatch) {
    await recordFirewallEvent({
      sourceIp,
      method,
      endpoint,
      ruleTriggered: attackMatch.rule,
      action: 'blocked',
      severity: attackMatch.severity,
      payloadExcerpt: `Matched pattern: ${attackMatch.matchedPattern}`,
      userAgent,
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
            await admin.from('blocked_ips').upsert(
              {
                ip_address: sourceIp,
                reason: `Auto-blocked after ${v.count} malicious firewall rule violations (${attackMatch.rule})`,
                blocked_by: 'firewall_auto',
                is_active: true,
              },
              { onConflict: 'ip_address' }
            );

            await admin.from('ids_alerts').insert({
              alert_type: 'IDS_REPEAT_FIREWALL_INTRUSION',
              severity: 'critical',
              source_ip: sourceIp,
              description: `IP ${sourceIp} triggered ${v.count} blocked payload rules within 15 minutes and was automatically quarantined.`,
              action_taken: 'IP added to active Firewall Blocklist',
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
