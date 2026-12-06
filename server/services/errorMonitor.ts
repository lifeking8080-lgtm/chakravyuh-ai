import { getSupabaseAdmin } from '../lib/supabaseAdmin.js';
import { realtimeBus } from './realtimeBus.js';

export type ErrorSource =
  | 'backend'
  | 'database'
  | 'auth'
  | 'ai_provider'
  | 'storage'
  | 'frontend';

export type ErrorSeverity = 'warning' | 'error' | 'critical';

export interface SystemErrorRecord {
  id: string;
  source: ErrorSource;
  severity: ErrorSeverity;
  endpoint: string | null;
  error_code: string | null;
  message: string;
  context: Record<string, unknown>;
  created_at: string;
}

const MAX_BUFFER_SIZE = 200;
const recentErrorsBuffer: SystemErrorRecord[] = [];

function sanitizeContext(ctx?: Record<string, unknown>): Record<string, unknown> {
  if (!ctx || typeof ctx !== 'object') return {};
  const cleaned: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(ctx)) {
    if (/key|token|secret|password|pin|authorization|ciphertext/i.test(key)) {
      cleaned[key] = '[REDACTED]';
    } else if (typeof value === 'string') {
      cleaned[key] = value.slice(0, 300);
    } else if (typeof value === 'number' || typeof value === 'boolean' || value === null) {
      cleaned[key] = value;
    } else {
      try {
        cleaned[key] = JSON.parse(JSON.stringify(value));
      } catch {
        cleaned[key] = String(value).slice(0, 200);
      }
    }
  }
  return cleaned;
}

export async function recordSystemError(params: {
  source: ErrorSource;
  severity?: ErrorSeverity;
  endpoint?: string | null;
  errorCode?: string | null;
  message: string;
  context?: Record<string, unknown>;
}): Promise<SystemErrorRecord> {
  const safeMessage = String(params.message || 'Unknown system error')
    .replace(/(Bearer\s+|sk-[A-Za-z0-9_-]+|gsk_[A-Za-z0-9_-]+|AIza[A-Za-z0-9_-]+)/gi, '[REDACTED]')
    .slice(0, 500);

  const entry: SystemErrorRecord = {
    id: `err-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    source: params.source,
    severity: params.severity || 'error',
    endpoint: params.endpoint ? String(params.endpoint).slice(0, 240) : null,
    error_code: params.errorCode ? String(params.errorCode).slice(0, 80) : null,
    message: safeMessage,
    context: sanitizeContext(params.context),
    created_at: new Date().toISOString(),
  };

  recentErrorsBuffer.unshift(entry);
  if (recentErrorsBuffer.length > MAX_BUFFER_SIZE) {
    recentErrorsBuffer.length = MAX_BUFFER_SIZE;
  }

  realtimeBus.emitAdminEvent('system_error', entry as unknown as Record<string, unknown>);

  const admin = getSupabaseAdmin();
  if (admin) {
    try {
      const { data } = await admin
        .from('application_error_logs')
        .insert({
          source: entry.source,
          severity: entry.severity,
          endpoint: entry.endpoint,
          error_code: entry.error_code,
          message: entry.message,
          context: entry.context,
        })
        .select('*')
        .single();
      if (data) {
        return data as SystemErrorRecord;
      }
    } catch {
      // Migration 007 might not be applied yet; in-memory ring buffer preserves live error telemetry.
    }
  }

  return entry;
}

export async function getRecentSystemErrors(limit = 50): Promise<SystemErrorRecord[]> {
  const clamped = Math.min(200, Math.max(1, limit));
  const admin = getSupabaseAdmin();
  if (admin) {
    try {
      const { data, error } = await admin
        .from('application_error_logs')
        .select('*')
        .order('created_at', { ascending: false })
        .limit(clamped);
      if (!error && Array.isArray(data) && data.length > 0) {
        return data as SystemErrorRecord[];
      }
    } catch {
      // Fall back to in-memory ring buffer
    }
  }
  return recentErrorsBuffer.slice(0, clamped);
}

export function getRecentErrorSummary() {
  const now = Date.now();
  const lastHour = recentErrorsBuffer.filter((e) => now - Date.parse(e.created_at) <= 60 * 60_000);
  return {
    totalInMemory: recentErrorsBuffer.length,
    lastHourCount: lastHour.length,
    criticalLastHour: lastHour.filter((e) => e.severity === 'critical').length,
    bySourceLastHour: lastHour.reduce<Record<string, number>>((acc, cur) => {
      acc[cur.source] = (acc[cur.source] || 0) + 1;
      return acc;
    }, {}),
  };
}
