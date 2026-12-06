import { GoogleGenAI } from '@google/genai';
import { getSupabaseAdmin } from '../lib/supabaseAdmin.js';
import { recordTrafficEvent } from './trafficMonitor.js';
import { recordSystemError } from './errorMonitor.js';

export type AiProviderName = 'groq' | 'gemini' | 'openai';

export interface AiChatMessage {
  role: 'system' | 'user' | 'assistant';
  content: string;
}

export interface AiGenerationRequest {
  feature: string;
  systemPrompt: string;
  messages: Array<{ role: 'user' | 'assistant'; content: string }>;
  maxTokens?: number;
  userId?: string | null;
  temperature?: number;
}

export interface AiGenerationResult {
  ok: boolean;
  text: string | null;
  provider: AiProviderName | 'none';
  modelUsed: string | null;
  fallbackUsed: boolean;
  attemptedProviders: AiProviderName[];
  latencyMs: number;
  error: string | null;
  errorType:
    | 'none'
    | 'unconfigured'
    | 'auth'
    | 'rate_limit'
    | 'timeout'
    | 'upstream'
    | 'invalid_response';
}

export interface AiProviderHealthStatus {
  provider: AiProviderName;
  configured: boolean;
  model: string;
  priorityOrder: number;
  healthy: boolean;
  lastCheckedAt: string | null;
  lastSuccessAt: string | null;
  lastErrorAt: string | null;
  lastErrorMessage: string | null;
  lastLatencyMs: number | null;
  totalRequests: number;
  totalFailures: number;
}

interface ProviderRuntimeMetrics {
  healthy: boolean;
  lastCheckedAt: string | null;
  lastSuccessAt: string | null;
  lastErrorAt: string | null;
  lastErrorMessage: string | null;
  lastLatencyMs: number | null;
  totalRequests: number;
  totalFailures: number;
}

const DEFAULT_TIMEOUT_MS = 22_000;
const MAX_RETRY_ATTEMPTS = 2; // total 3 attempts on transient errors
const RETRY_DELAYS_MS = [400, 1000];

const providerMetrics: Record<AiProviderName, ProviderRuntimeMetrics> = {
  groq: {
    healthy: true,
    lastCheckedAt: null,
    lastSuccessAt: null,
    lastErrorAt: null,
    lastErrorMessage: null,
    lastLatencyMs: null,
    totalRequests: 0,
    totalFailures: 0,
  },
  gemini: {
    healthy: true,
    lastCheckedAt: null,
    lastSuccessAt: null,
    lastErrorAt: null,
    lastErrorMessage: null,
    lastLatencyMs: null,
    totalRequests: 0,
    totalFailures: 0,
  },
  openai: {
    healthy: true,
    lastCheckedAt: null,
    lastSuccessAt: null,
    lastErrorAt: null,
    lastErrorMessage: null,
    lastLatencyMs: null,
    totalRequests: 0,
    totalFailures: 0,
  },
};

function getProviderApiKey(provider: AiProviderName): string | null {
  if (provider === 'groq') return process.env.GROQ_API_KEY?.trim() || null;
  if (provider === 'gemini') return process.env.GEMINI_API_KEY?.trim() || null;
  return process.env.OPENAI_API_KEY?.trim() || null;
}

function getProviderModel(provider: AiProviderName): string {
  if (provider === 'groq') {
    return process.env.GROQ_MODEL?.trim() || 'llama-3.3-70b-versatile';
  }
  if (provider === 'gemini') {
    return process.env.GEMINI_MODEL?.trim() || 'gemini-4-hydrogen';
  }
  return process.env.OPENAI_MODEL?.trim() || 'gpt-4o-mini';
}

export function resolveProviderOrder(): AiProviderName[] {
  const valid: AiProviderName[] = ['groq', 'gemini', 'openai'];
  const primaryRaw = (process.env.AI_PRIMARY_PROVIDER || 'groq').trim().toLowerCase() as AiProviderName;
  const fallbackRaw = (process.env.AI_FALLBACK_PROVIDERS || 'gemini,openai')
    .split(',')
    .map((s) => s.trim().toLowerCase() as AiProviderName)
    .filter((p) => valid.includes(p));

  const order: AiProviderName[] = [];
  if (valid.includes(primaryRaw)) {
    order.push(primaryRaw);
  }
  for (const fb of fallbackRaw) {
    if (!order.includes(fb)) order.push(fb);
  }
  for (const rest of valid) {
    if (!order.includes(rest)) order.push(rest);
  }
  return order;
}

export function getAiProviderStatuses(): AiProviderHealthStatus[] {
  const order = resolveProviderOrder();
  return order.map((provider, index) => {
    const configured = Boolean(getProviderApiKey(provider));
    const metrics = providerMetrics[provider];
    return {
      provider,
      configured,
      model: getProviderModel(provider),
      priorityOrder: index + 1,
      healthy: configured ? metrics.healthy : false,
      lastCheckedAt: metrics.lastCheckedAt,
      lastSuccessAt: metrics.lastSuccessAt,
      lastErrorAt: metrics.lastErrorAt,
      lastErrorMessage: metrics.lastErrorMessage,
      lastLatencyMs: metrics.lastLatencyMs,
      totalRequests: metrics.totalRequests,
      totalFailures: metrics.totalFailures,
    };
  });
}

export function hasConfiguredAiProvider(): boolean {
  return resolveProviderOrder().some((p) => Boolean(getProviderApiKey(p)));
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

interface SingleCallOutcome {
  ok: boolean;
  text: string | null;
  statusCode: number;
  latencyMs: number;
  promptTokens: number | null;
  completionTokens: number | null;
  retryable: boolean;
  errorType: AiGenerationResult['errorType'];
  error: string | null;
}

function classifyHttpError(status: number): {
  retryable: boolean;
  errorType: AiGenerationResult['errorType'];
} {
  if (status === 401 || status === 403) {
    return { retryable: false, errorType: 'auth' };
  }
  if (status === 429) {
    return { retryable: true, errorType: 'rate_limit' };
  }
  if (status === 408 || status === 504) {
    return { retryable: true, errorType: 'timeout' };
  }
  if (status >= 500 && status <= 599) {
    return { retryable: true, errorType: 'upstream' };
  }
  return { retryable: false, errorType: 'upstream' };
}

function sanitizeErrorMessage(raw: string): string {
  return raw
    .replace(/(Bearer\s+|sk-[A-Za-z0-9_-]+|gsk_[A-Za-z0-9_-]+|AIza[A-Za-z0-9_-]+)/gi, '[REDACTED]')
    .slice(0, 320);
}

async function callOpenAiCompatibleProvider(params: {
  provider: 'groq' | 'openai';
  apiKey: string;
  model: string;
  systemPrompt: string;
  messages: Array<{ role: 'user' | 'assistant'; content: string }>;
  maxTokens: number;
  temperature: number;
}): Promise<SingleCallOutcome> {
  const startedAt = Date.now();
  const baseUrl =
    params.provider === 'groq'
      ? (process.env.GROQ_API_BASE_URL?.trim() || 'https://api.groq.com/openai/v1/chat/completions')
      : (process.env.OPENAI_API_BASE_URL?.trim() || 'https://api.openai.com/v1/chat/completions');

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), DEFAULT_TIMEOUT_MS);

  try {
    const response = await fetch(baseUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${params.apiKey}`,
      },
      body: JSON.stringify({
        model: params.model,
        temperature: params.temperature,
        max_tokens: params.maxTokens,
        messages: [
          { role: 'system', content: params.systemPrompt },
          ...params.messages.map((m) => ({ role: m.role, content: m.content })),
        ],
      }),
      signal: controller.signal,
    });

    const latencyMs = Date.now() - startedAt;

    void recordTrafficEvent({
      direction: 'outgoing',
      method: 'POST',
      endpoint: new URL(baseUrl).pathname,
      statusCode: response.status,
      latencyMs,
      action: response.ok ? 'allowed' : 'error',
      serviceTarget: params.provider,
    });

    if (!response.ok) {
      let detail = '';
      try {
        const errJson = (await response.json()) as { error?: { message?: string } };
        detail = errJson?.error?.message || '';
      } catch {
        detail = response.statusText || '';
      }
      const cls = classifyHttpError(response.status);
      return {
        ok: false,
        text: null,
        statusCode: response.status,
        latencyMs,
        promptTokens: null,
        completionTokens: null,
        retryable: cls.retryable,
        errorType: cls.errorType,
        error: sanitizeErrorMessage(
          `${params.provider.toUpperCase()} HTTP ${response.status}${detail ? `: ${detail}` : ''}`
        ),
      };
    }

    const data = (await response.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
      usage?: { prompt_tokens?: number; completion_tokens?: number };
    };
    const text = data.choices?.[0]?.message?.content?.trim() || '';
    if (!text) {
      return {
        ok: false,
        text: null,
        statusCode: 200,
        latencyMs,
        promptTokens: data.usage?.prompt_tokens ?? null,
        completionTokens: data.usage?.completion_tokens ?? null,
        retryable: false,
        errorType: 'invalid_response',
        error: `${params.provider.toUpperCase()} returned an empty response.`,
      };
    }

    return {
      ok: true,
      text,
      statusCode: 200,
      latencyMs,
      promptTokens: data.usage?.prompt_tokens ?? null,
      completionTokens: data.usage?.completion_tokens ?? null,
      retryable: false,
      errorType: 'none',
      error: null,
    };
  } catch (err) {
    const latencyMs = Date.now() - startedAt;
    const isAbort = err instanceof Error && err.name === 'AbortError';
    const message = isAbort
      ? `${params.provider.toUpperCase()} request timed out after ${DEFAULT_TIMEOUT_MS}ms.`
      : err instanceof Error
        ? err.message
        : 'Network error communicating with AI provider.';
    void recordTrafficEvent({
      direction: 'outgoing',
      method: 'POST',
      endpoint: '/v1/chat/completions',
      statusCode: isAbort ? 504 : 502,
      latencyMs,
      action: 'error',
      serviceTarget: params.provider,
    });
    return {
      ok: false,
      text: null,
      statusCode: isAbort ? 504 : 502,
      latencyMs,
      promptTokens: null,
      completionTokens: null,
      retryable: true,
      errorType: isAbort ? 'timeout' : 'upstream',
      error: sanitizeErrorMessage(message),
    };
  } finally {
    clearTimeout(timer);
  }
}

async function callGeminiProvider(params: {
  apiKey: string;
  model: string;
  systemPrompt: string;
  messages: Array<{ role: 'user' | 'assistant'; content: string }>;
  maxTokens: number;
}): Promise<SingleCallOutcome> {
  const startedAt = Date.now();
  const ai = new GoogleGenAI({
    apiKey: params.apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });

  const contents = params.messages.map((msg) => ({
    role: msg.role === 'assistant' ? 'model' : 'user',
    parts: [{ text: msg.content }],
  }));

  let timeoutHandle: ReturnType<typeof setTimeout> | undefined;
  try {
    const responsePromise = ai.models.generateContent({
      model: params.model,
      contents,
      config: {
        systemInstruction: params.systemPrompt,
        maxOutputTokens: params.maxTokens,
      },
    });

    const timeoutPromise = new Promise<never>((_resolve, reject) => {
      timeoutHandle = setTimeout(() => {
        reject(new Error(`GEMINI request timed out after ${DEFAULT_TIMEOUT_MS}ms.`));
      }, DEFAULT_TIMEOUT_MS);
    });

    const response = await Promise.race([responsePromise, timeoutPromise]);
    const latencyMs = Date.now() - startedAt;
    const text = (response.text || '').trim();

    void recordTrafficEvent({
      direction: 'outgoing',
      method: 'POST',
      endpoint: `/v1beta/models/${params.model}:generateContent`,
      statusCode: 200,
      latencyMs,
      action: text ? 'allowed' : 'error',
      serviceTarget: 'gemini',
    });

    if (!text) {
      return {
        ok: false,
        text: null,
        statusCode: 200,
        latencyMs,
        promptTokens: response.usageMetadata?.promptTokenCount ?? null,
        completionTokens: response.usageMetadata?.candidatesTokenCount ?? null,
        retryable: false,
        errorType: 'invalid_response',
        error: 'GEMINI returned an empty response.',
      };
    }

    return {
      ok: true,
      text,
      statusCode: 200,
      latencyMs,
      promptTokens: response.usageMetadata?.promptTokenCount ?? null,
      completionTokens: response.usageMetadata?.candidatesTokenCount ?? null,
      retryable: false,
      errorType: 'none',
      error: null,
    };
  } catch (err) {
    const latencyMs = Date.now() - startedAt;
    const rawMsg = err instanceof Error ? err.message : String(err);
    const statusMatch = rawMsg.match(/\b(400|401|403|404|408|429|500|502|503|504)\b/);
    const statusCode = statusMatch ? Number(statusMatch[1]) : rawMsg.includes('timed out') ? 504 : 502;
    const cls = classifyHttpError(statusCode);
    const isTimeout = rawMsg.toLowerCase().includes('timed out');

    void recordTrafficEvent({
      direction: 'outgoing',
      method: 'POST',
      endpoint: `/v1beta/models/${params.model}:generateContent`,
      statusCode,
      latencyMs,
      action: 'error',
      serviceTarget: 'gemini',
    });

    return {
      ok: false,
      text: null,
      statusCode,
      latencyMs,
      promptTokens: null,
      completionTokens: null,
      retryable: isTimeout || cls.retryable,
      errorType: isTimeout ? 'timeout' : cls.errorType,
      error: sanitizeErrorMessage(`GEMINI error (${statusCode}): ${rawMsg}`),
    };
  } finally {
    if (timeoutHandle) clearTimeout(timeoutHandle);
  }
}

async function logAiUsage(params: {
  provider: AiProviderName | 'none';
  model: string | null;
  feature: string;
  status: 'success' | 'error' | 'timeout' | 'rate_limited' | 'unconfigured';
  latencyMs: number;
  promptTokens?: number | null;
  completionTokens?: number | null;
  fallbackUsed: boolean;
  errorMessage?: string | null;
  userId?: string | null;
}) {
  const admin = getSupabaseAdmin();
  if (!admin) return;
  try {
    await admin.from('ai_usage_logs').insert({
      provider: params.provider,
      model: params.model,
      feature: params.feature.slice(0, 120),
      status: params.status,
      latency_ms: Math.max(0, Math.round(params.latencyMs)),
      prompt_tokens: params.promptTokens ?? null,
      completion_tokens: params.completionTokens ?? null,
      fallback_used: params.fallbackUsed,
      error_message: params.errorMessage ? params.errorMessage.slice(0, 320) : null,
      user_id: params.userId || null,
    });
  } catch {
    // Migration 007 may not yet be applied; telemetry remains non-blocking.
  }
}

export async function generateAiResponse(req: AiGenerationRequest): Promise<AiGenerationResult> {
  const order = resolveProviderOrder();
  const configuredProviders = order.filter((p) => Boolean(getProviderApiKey(p)));

  if (configuredProviders.length === 0) {
    const errMsg =
      'No AI provider API keys (GROQ_API_KEY, GEMINI_API_KEY, or OPENAI_API_KEY) are configured on the server.';
    void logAiUsage({
      provider: 'none',
      model: null,
      feature: req.feature,
      status: 'unconfigured',
      latencyMs: 0,
      fallbackUsed: false,
      errorMessage: errMsg,
      userId: req.userId,
    });
    return {
      ok: false,
      text: null,
      provider: 'none',
      modelUsed: null,
      fallbackUsed: false,
      attemptedProviders: [],
      latencyMs: 0,
      error: errMsg,
      errorType: 'unconfigured',
    };
  }

  const maxTokens = Math.min(4096, Math.max(128, req.maxTokens ?? 1400));
  const temperature = req.temperature ?? 0.2;
  const attemptedProviders: AiProviderName[] = [];
  const failureNotes: string[] = [];
  let lastErrorType: AiGenerationResult['errorType'] = 'upstream';
  const totalStart = Date.now();

  for (let providerIdx = 0; providerIdx < configuredProviders.length; providerIdx += 1) {
    const provider = configuredProviders[providerIdx];
    const apiKey = getProviderApiKey(provider)!;
    const model = getProviderModel(provider);
    const metrics = providerMetrics[provider];
    const fallbackUsed = providerIdx > 0;
    attemptedProviders.push(provider);

    let outcome: SingleCallOutcome | null = null;

    for (let attempt = 0; attempt <= MAX_RETRY_ATTEMPTS; attempt += 1) {
      metrics.totalRequests += 1;
      metrics.lastCheckedAt = new Date().toISOString();

      if (provider === 'gemini') {
        outcome = await callGeminiProvider({
          apiKey,
          model,
          systemPrompt: req.systemPrompt,
          messages: req.messages,
          maxTokens,
        });
      } else {
        outcome = await callOpenAiCompatibleProvider({
          provider,
          apiKey,
          model,
          systemPrompt: req.systemPrompt,
          messages: req.messages,
          maxTokens,
          temperature,
        });
      }

      if (outcome.ok) {
        break;
      }

      metrics.totalFailures += 1;
      if (!outcome.retryable || attempt >= MAX_RETRY_ATTEMPTS) {
        break;
      }

      await sleep(RETRY_DELAYS_MS[attempt] ?? 1000);
    }

    if (outcome && outcome.ok && outcome.text) {
      metrics.healthy = true;
      metrics.lastSuccessAt = new Date().toISOString();
      metrics.lastErrorMessage = null;
      metrics.lastLatencyMs = outcome.latencyMs;

      void logAiUsage({
        provider,
        model,
        feature: req.feature,
        status: 'success',
        latencyMs: outcome.latencyMs,
        promptTokens: outcome.promptTokens,
        completionTokens: outcome.completionTokens,
        fallbackUsed,
        userId: req.userId,
      });

      return {
        ok: true,
        text: outcome.text,
        provider,
        modelUsed: model,
        fallbackUsed,
        attemptedProviders,
        latencyMs: Date.now() - totalStart,
        error: null,
        errorType: 'none',
      };
    }

    const errMessage = outcome?.error || `${provider.toUpperCase()} provider failed.`;
    lastErrorType = outcome?.errorType || 'upstream';
    metrics.healthy = false;
    metrics.lastErrorAt = new Date().toISOString();
    metrics.lastErrorMessage = errMessage;
    metrics.lastLatencyMs = outcome?.latencyMs ?? null;
    failureNotes.push(errMessage);

    const logStatus =
      lastErrorType === 'timeout'
        ? 'timeout'
        : lastErrorType === 'rate_limit'
          ? 'rate_limited'
          : 'error';

    void logAiUsage({
      provider,
      model,
      feature: req.feature,
      status: logStatus,
      latencyMs: outcome?.latencyMs ?? 0,
      fallbackUsed,
      errorMessage: errMessage,
      userId: req.userId,
    });

    void recordSystemError({
      source: 'ai_provider',
      severity: providerIdx === configuredProviders.length - 1 ? 'error' : 'warning',
      endpoint: `/ai/${provider}`,
      errorCode: lastErrorType.toUpperCase(),
      message: errMessage,
      context: { feature: req.feature, model, fallbackUsed },
    });
  }

  return {
    ok: false,
    text: null,
    provider: 'none',
    modelUsed: null,
    fallbackUsed: configuredProviders.length > 1,
    attemptedProviders,
    latencyMs: Date.now() - totalStart,
    error: `All configured AI providers failed (${attemptedProviders.join(' -> ')}): ${failureNotes.join(' | ')}`,
    errorType: lastErrorType,
  };
}
