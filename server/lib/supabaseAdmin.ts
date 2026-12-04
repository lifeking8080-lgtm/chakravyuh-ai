import { createClient, SupabaseClient } from '@supabase/supabase-js';

let cachedAdminClient: SupabaseClient | null = null;
let cachedConfigKey = '';

function cleanEnvValue(raw: string | undefined): string {
  if (!raw) return '';
  return raw.trim().replace(/^['"]+|['"]+$/g, '').trim();
}

export function resolveBackendSupabaseUrl(): string {
  const raw = cleanEnvValue(process.env.SUPABASE_URL) || cleanEnvValue(process.env.VITE_SUPABASE_URL);
  if (!raw || raw.includes('your-project-ref')) return '';
  const withScheme = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
  try {
    const parsed = new URL(withScheme);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
    return parsed.origin;
  } catch {
    return '';
  }
}

export function getSupabaseAdmin(): SupabaseClient | null {
  const url = resolveBackendSupabaseUrl();
  const serviceRoleKey = cleanEnvValue(process.env.SUPABASE_SERVICE_ROLE_KEY);

  if (!url || !serviceRoleKey || serviceRoleKey.includes('your-supabase-service-role')) {
    return null;
  }

  const nextKey = `${url}:${serviceRoleKey.slice(0, 12)}`;
  if (cachedAdminClient && cachedConfigKey === nextKey) {
    return cachedAdminClient;
  }

  cachedConfigKey = nextKey;
  cachedAdminClient = createClient(url, serviceRoleKey, {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
  });

  return cachedAdminClient;
}

export function createEphemeralAuthClient(): SupabaseClient | null {
  const url = resolveBackendSupabaseUrl();
  const key =
    cleanEnvValue(process.env.VITE_SUPABASE_ANON_KEY) ||
    cleanEnvValue(process.env.SUPABASE_ANON_KEY) ||
    cleanEnvValue(process.env.SUPABASE_SERVICE_ROLE_KEY);

  if (!url || !key || key.includes('your-supabase-')) {
    return null;
  }

  return createClient(url, key, {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
  });
}

export function isBackendSupabaseConfigured(): boolean {
  const url = resolveBackendSupabaseUrl();
  const serviceRoleKey = cleanEnvValue(process.env.SUPABASE_SERVICE_ROLE_KEY);
  return Boolean(url && serviceRoleKey && !serviceRoleKey.includes('your-supabase-service-role'));
}
