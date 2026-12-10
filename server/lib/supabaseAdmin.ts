import { createClient, SupabaseClient } from '@supabase/supabase-js';

type ConfigSnapshot = { url: string; key: string };

let cachedAdminClient: SupabaseClient | null = null;
let cachedConfig: ConfigSnapshot | null = null;
let warnedServiceRoleFallback = false;

const PLACEHOLDER_PATTERNS = [
  'your-project-ref',
  'your-supabase-',
  'your_supabase_',
  'your-service-role',
  'changeme',
  'xxxxx',
];

function cleanEnvValue(raw: string | undefined): string {
  if (!raw) return '';
  return raw.trim().replace(/^['"`]+|['"`]+$/g, '').trim();
}

function isPlaceholder(value: string): boolean {
  const lower = value.toLowerCase();
  return PLACEHOLDER_PATTERNS.some((p) => lower.includes(p));
}

function firstValid(...candidates: Array<string | undefined>): string {
  for (const candidate of candidates) {
    const cleaned = cleanEnvValue(candidate);
    if (cleaned && !isPlaceholder(cleaned)) return cleaned;
  }
  return '';
}

export function resolveBackendSupabaseUrl(): string {
  const raw = firstValid(process.env.SUPABASE_URL, process.env.VITE_SUPABASE_URL);
  if (!raw) return '';

  const withScheme = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
  try {
    const parsed = new URL(withScheme);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
    return parsed.origin; // strips trailing slashes, /rest/v1 paths, etc.
  } catch {
    return '';
  }
}

function resolveServiceRoleKey(): string {
  return firstValid(process.env.SUPABASE_SERVICE_ROLE_KEY);
}

const CLIENT_OPTIONS = {
  auth: {
    autoRefreshToken: false,
    persistSession: false,
    detectSessionInUrl: false,
  },
  global: {
    headers: { 'x-client-info': 'chakravyuh-ai-backend' },
  },
} as const;

export function getSupabaseAdmin(): SupabaseClient | null {
  const url = resolveBackendSupabaseUrl();
  const key = resolveServiceRoleKey();

  if (!url || !key) return null;

  // Compare the full values. (Supabase JWT keys all share the same first
  // characters, so comparing only a short prefix can return a stale client
  // after a key rotation.)
  if (
    cachedAdminClient &&
    cachedConfig &&
    cachedConfig.url === url &&
    cachedConfig.key === key
  ) {
    return cachedAdminClient;
  }

  cachedConfig = { url, key };
  cachedAdminClient = createClient(url, key, CLIENT_OPTIONS);
  return cachedAdminClient;
}

/**
 * Same as getSupabaseAdmin(), but throws a clear error instead of returning
 * null. Handy in route handlers: `const db = requireSupabaseAdmin();`
 */
export function requireSupabaseAdmin(): SupabaseClient {
  const client = getSupabaseAdmin();
  if (!client) {
    throw new Error(
      'Supabase is not configured. Set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY in your environment.'
    );
  }
  return client;
}

/**
 * Short-lived client for sign-in / sign-up / token verification flows.
 * Prefers the anon key. Falls back to the service role key only so existing
 * deployments don't break, and logs a one-time warning when that happens.
 */
export function createEphemeralAuthClient(): SupabaseClient | null {
  const url = resolveBackendSupabaseUrl();
  if (!url) return null;

  const anonKey = firstValid(
    process.env.SUPABASE_ANON_KEY,
    process.env.VITE_SUPABASE_ANON_KEY
  );

  let key = anonKey;
  if (!key) {
    key = resolveServiceRoleKey();
    if (key && !warnedServiceRoleFallback) {
      warnedServiceRoleFallback = true;
      console.warn(
        '[supabase] SUPABASE_ANON_KEY is not set; auth client is falling back to the service role key. Set SUPABASE_ANON_KEY on your host.'
      );
    }
  }

  if (!key) return null;

  // Fresh instance every call so one user's session never leaks into another's.
  return createClient(url, key, CLIENT_OPTIONS);
}

export function isBackendSupabaseConfigured(): boolean {
  return Boolean(resolveBackendSupabaseUrl() && resolveServiceRoleKey());
}
