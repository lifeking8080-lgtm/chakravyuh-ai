import { createClient, SupabaseClient } from '@supabase/supabase-js';

function stripSurroundingQuotes(raw: string | undefined): string {
  if (!raw) return '';
  return raw.trim().replace(/^['"]+|['"]+$/g, '').trim();
}

export function sanitizeSupabaseOriginUrl(raw: string | undefined): {
  url: string;
  error?: string;
} {
  const cleaned = stripSurroundingQuotes(raw);
  if (!cleaned) return { url: '' };
  if (cleaned.includes('your-project-ref')) {
    return { url: '', error: 'VITE_SUPABASE_URL still contains a placeholder value.' };
  }

  const withScheme = /^https?:\/\//i.test(cleaned) ? cleaned : `https://${cleaned}`;
  try {
    const parsed = new URL(withScheme);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { url: '', error: 'VITE_SUPABASE_URL must use http:// or https://.' };
    }
    return { url: parsed.origin };
  } catch {
    return { url: '', error: 'VITE_SUPABASE_URL is not a valid URL.' };
  }
}

export function sanitizeApiBaseUrl(raw: string | undefined): {
  baseUrl: string;
  error?: string;
} {
  const cleaned = stripSurroundingQuotes(raw);
  if (!cleaned) return { baseUrl: '' };

  const withScheme = /^https?:\/\//i.test(cleaned) ? cleaned : `https://${cleaned}`;
  try {
    const parsed = new URL(withScheme);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { baseUrl: '', error: 'VITE_API_BASE_URL must use http:// or https://.' };
    }
    // Strip trailing slashes and an accidental trailing /api because callers pass /api/... paths
    const cleanPath = parsed.pathname.replace(/\/+$/, '').replace(/\/api$/i, '');
    return { baseUrl: `${parsed.origin}${cleanPath}` };
  } catch {
    return { baseUrl: '', error: 'VITE_API_BASE_URL is not a valid URL.' };
  }
}

export function buildApiUrl(baseUrl: string, path: string): {
  url: string;
  error?: string;
} {
  const normalizedPath = (path || '').trim();
  if (!normalizedPath.startsWith('/') || /[\r\n\0]/.test(normalizedPath)) {
    return { url: '', error: 'Invalid path specified in request URL.' };
  }
  const target = `${baseUrl}${normalizedPath}`;
  if (baseUrl) {
    try {
      const parsed = new URL(target);
      return { url: parsed.toString() };
    } catch {
      return { url: '', error: 'Invalid path specified in request URL.' };
    }
  }
  return { url: target };
}

const rawViteSupabaseUrl =
  typeof import.meta !== 'undefined' && import.meta.env
    ? (import.meta.env.VITE_SUPABASE_URL as string | undefined)
    : undefined;
const rawViteSupabaseAnonKey =
  typeof import.meta !== 'undefined' && import.meta.env
    ? (import.meta.env.VITE_SUPABASE_ANON_KEY as string | undefined)
    : undefined;
const rawViteApiBaseUrl =
  typeof import.meta !== 'undefined' && import.meta.env
    ? (import.meta.env.VITE_API_BASE_URL as string | undefined)
    : undefined;

const supabaseUrlResult = sanitizeSupabaseOriginUrl(rawViteSupabaseUrl);
const supabaseAnonKey = stripSurroundingQuotes(rawViteSupabaseAnonKey);
const apiBaseUrlResult = sanitizeApiBaseUrl(rawViteApiBaseUrl);

export const apiBaseUrl = apiBaseUrlResult.baseUrl;
export const supabaseConfigError =
  supabaseUrlResult.error ||
  apiBaseUrlResult.error ||
  (supabaseAnonKey.includes('your-supabase-anon')
    ? 'VITE_SUPABASE_ANON_KEY still contains a placeholder value.'
    : undefined);

export const isSupabaseConfigured = Boolean(
  supabaseUrlResult.url &&
    supabaseAnonKey &&
    !supabaseUrlResult.error &&
    !supabaseAnonKey.includes('your-supabase-anon')
);

export const supabase: SupabaseClient = createClient(
  isSupabaseConfigured ? supabaseUrlResult.url : 'https://placeholder.supabase.co',
  isSupabaseConfigured ? supabaseAnonKey : 'public-anon-placeholder-key',
  {
    auth: {
      persistSession: true,
      autoRefreshToken: true,
      detectSessionInUrl: true,
    },
  }
);

export async function apiRequest<T = unknown>(
  path: string,
  options: RequestInit = {}
): Promise<{ ok: boolean; status: number; data?: T; error?: string }> {
  if (apiBaseUrlResult.error) {
    return {
      ok: false,
      status: 0,
      error: apiBaseUrlResult.error,
    };
  }

  const built = buildApiUrl(apiBaseUrl, path);
  if (built.error || !built.url) {
    return {
      ok: false,
      status: 0,
      error: built.error || 'Invalid path specified in request URL.',
    };
  }

  const { data: sessionData } = await supabase.auth.getSession();
  const token = sessionData.session?.access_token;

  try {
    const headers = new Headers(options.headers || {});
    if (!headers.has('Content-Type') && options.body) {
      headers.set('Content-Type', 'application/json');
    }
    if (token) {
      headers.set('Authorization', `Bearer ${token}`);
    }

    const res = await fetch(built.url, {
      ...options,
      headers,
    });

    const contentType = res.headers.get('content-type') || '';
    let json: unknown = null;
    if (contentType.includes('application/json')) {
      json = await res.json().catch(() => null);
    } else {
      const text = await res.text().catch(() => '');
      try {
        json = text ? JSON.parse(text) : null;
      } catch {
        json = null;
      }
    }

    if (!res.ok) {
      const errObj = (json && typeof json === 'object' ? json : {}) as { error?: string };
      return {
        ok: false,
        status: res.status,
        data: (json ?? undefined) as T | undefined,
        error: errObj.error || `Request failed (${res.status})`,
      };
    }

    if (!json || typeof json !== 'object') {
      return {
        ok: false,
        status: 0,
        error: 'Backend API returned an unexpected non-JSON response.',
      };
    }

    return { ok: true, status: res.status, data: json as T };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      error: err instanceof Error ? err.message : 'Backend API unreachable',
    };
  }
}
