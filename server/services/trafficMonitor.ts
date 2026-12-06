import { getSupabaseAdmin } from '../lib/supabaseAdmin.js';
import { realtimeBus } from './realtimeBus.js';

export type TrafficDirection = 'incoming' | 'outgoing';
export type TrafficAction = 'allowed' | 'throttled' | 'blocked' | 'error';

export interface TrafficLogEntry {
  id: string;
  direction: TrafficDirection;
  method: string;
  endpoint: string;
  status_code: number;
  latency_ms: number;
  source_ip: string | null;
  user_id: string | null;
  action: TrafficAction;
  service_target: string;
  created_at: string;
}

export interface TrafficSummarySnapshot {
  collectedSince: string;
  lastEventCollectedAt: string | null;
  totalIncoming: number;
  totalOutgoing: number;
  failedRequests: number;
  blockedOrThrottledRequests: number;
  avgLatencyMs: number;
  recentLogs: TrafficLogEntry[];
}

const MAX_BUFFER = 250;
const recentBuffer: TrafficLogEntry[] = [];
const collectedSince = new Date().toISOString();

let seqCounter = 0;
let totalIncoming = 0;
let totalOutgoing = 0;
let failedRequests = 0;
let blockedOrThrottledRequests = 0;
let cumulativeLatencyMs = 0;
let latencySamples = 0;
let lastEventCollectedAt: string | null = null;

export function getLastEventCollectedAt(): string | null {
  return lastEventCollectedAt;
}

export function touchLastEventCollectedAt(iso?: string) {
  lastEventCollectedAt = iso || new Date().toISOString();
}

export async function recordTrafficEvent(params: {
  direction: TrafficDirection;
  method: string;
  endpoint: string;
  statusCode: number;
  latencyMs: number;
  sourceIp?: string | null;
  userId?: string | null;
  action?: TrafficAction;
  serviceTarget?: string;
  persistToDb?: boolean;
}): Promise<TrafficLogEntry> {
  const nowIso = new Date().toISOString();
  seqCounter += 1;

  const cleanLatency = Math.max(0, Math.round(params.latencyMs));
  const effectiveAction: TrafficAction =
    params.action ||
    (params.statusCode === 429
      ? 'throttled'
      : params.statusCode === 403 || params.statusCode === 423
      ? 'blocked'
      : params.statusCode >= 500
      ? 'error'
      : 'allowed');

  const entry: TrafficLogEntry = {
    id: `tr-${Date.now()}-${seqCounter}`,
    direction: params.direction,
    method: params.method.toUpperCase().slice(0, 12),
    endpoint: params.endpoint.slice(0, 240),
    status_code: params.statusCode,
    latency_ms: cleanLatency,
    source_ip: params.sourceIp ? params.sourceIp.slice(0, 64) : null,
    user_id: params.userId || null,
    action: effectiveAction,
    service_target: (params.serviceTarget || 'gateway').slice(0, 40),
    created_at: nowIso,
  };

  if (entry.direction === 'incoming') totalIncoming += 1;
  else totalOutgoing += 1;

  if (entry.status_code >= 400) failedRequests += 1;
  if (entry.action === 'blocked' || entry.action === 'throttled') {
    blockedOrThrottledRequests += 1;
  }

  cumulativeLatencyMs += cleanLatency;
  latencySamples += 1;
  lastEventCollectedAt = nowIso;

  recentBuffer.unshift(entry);
  if (recentBuffer.length > MAX_BUFFER) {
    recentBuffer.length = MAX_BUFFER;
  }

  // Avoid emitting SSE traffic frames for admin SSE stream / traffic polling self-calls
  const isTelemetrySelfEndpoint =
    entry.direction === 'incoming' &&
    /^\/api\/admin\/(events\/stream|traffic)(\/|\?|$)/i.test(entry.endpoint);

  if (!isTelemetrySelfEndpoint) {
    realtimeBus.emitAdminEvent('traffic_event', entry as unknown as Record<string, unknown>);
  }

  if (params.persistToDb !== false && !isTelemetrySelfEndpoint) {
    const admin = getSupabaseAdmin();
    if (admin) {
      void (async () => {
        try {
          await admin.from('api_traffic_logs').insert({
            direction: entry.direction,
            method: entry.method,
            endpoint: entry.endpoint,
            status_code: entry.status_code,
            latency_ms: entry.latency_ms,
            source_ip: entry.source_ip,
            user_id: entry.user_id,
            action: entry.action,
            service_target: entry.service_target,
          });
        } catch {
          // Migration 006 may not be applied yet; in-memory telemetry stays active
        }
      })();
    }
  }

  return entry;
}

export async function getTrafficSnapshot(limit = 100): Promise<TrafficSummarySnapshot> {
  const safeLimit = Math.min(Math.max(limit, 10), 250);
  let logs = recentBuffer.slice(0, safeLimit);

  const admin = getSupabaseAdmin();
  if (admin && logs.length < 25) {
    try {
      const { data } = await admin
        .from('api_traffic_logs')
        .select('*')
        .order('created_at', { ascending: false })
        .limit(safeLimit);

      if (data && data.length > logs.length) {
        const seen = new Set(logs.map((l) => `${l.created_at}:${l.method}:${l.endpoint}`));
        const dbEntries = (data as TrafficLogEntry[]).filter(
          (d) => !seen.has(`${d.created_at}:${d.method}:${d.endpoint}`)
        );
        logs = [...logs, ...dbEntries].slice(0, safeLimit);
      }
    } catch {
      // Migration 006 optional
    }
  }

  return {
    collectedSince,
    lastEventCollectedAt,
    totalIncoming,
    totalOutgoing,
    failedRequests,
    blockedOrThrottledRequests,
    avgLatencyMs: latencySamples > 0 ? Math.round(cumulativeLatencyMs / latencySamples) : 0,
    recentLogs: logs,
  };
}
