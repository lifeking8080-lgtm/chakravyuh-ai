import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.49.1';

const allowedOrigins = (Deno.env.get('ALLOWED_ORIGINS') ?? '')
  .split(',')
  .map((value) => value.trim())
  .filter(Boolean);

function corsHeaders(origin: string | null) {
  const allowed = origin && allowedOrigins.includes(origin) ? origin : '';
  return {
    ...(allowed ? { 'Access-Control-Allow-Origin': allowed, Vary: 'Origin' } : {}),
    'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
  };
}

const ATTACK_PATTERNS = [
  {
    rule: 'FW_SQL_INJECTION',
    severity: 'critical',
    regex: /(\b(union\s+all\s+select|union\s+select|drop\s+table|insert\s+into|delete\s+from|information_schema)\b|'\s*(or|and)\s*'?\d+'?\s*=\s*'?\d+'?|--\s*$)/i,
  },
  {
    rule: 'FW_XSS_PAYLOAD',
    severity: 'high',
    regex: /(<\s*script\b|javascript\s*:|on(error|load|mouseover|focus|click)\s*=|<\s*iframe\b|document\.cookie)/i,
  },
  {
    rule: 'FW_PATH_TRAVERSAL',
    severity: 'high',
    regex: /(\.\.\/|\.\.\\|%2e%2e%2f|\/(etc\/passwd|etc\/shadow|windows\/win\.ini))/i,
  },
  {
    rule: 'FW_COMMAND_INJECTION',
    severity: 'critical',
    regex: /(;\s*(rm\s+-rf|cat\s+\/|wget\s+|curl\s+|bash\s+|sh\s+)|\$\([^)]+\)|`[^`]+`)/i,
  },
];

Deno.serve(async (req: Request) => {
  const origin = req.headers.get('origin');
  const headers = corsHeaders(origin);
  if (req.method === 'OPTIONS') {
    if (origin && !allowedOrigins.includes(origin)) {
      return new Response('Origin not allowed', { status: 403, headers });
    }
    return new Response('ok', { headers });
  }
  if (req.method !== 'POST') {
    return new Response(JSON.stringify({ error: 'Method not allowed' }), {
      status: 405, headers: { ...headers, 'Content-Type': 'application/json' },
    });
  }
  if (origin && !allowedOrigins.includes(origin)) {
    return new Response(JSON.stringify({ error: 'Origin not allowed' }), {
      status: 403, headers: { ...headers, 'Content-Type': 'application/json' },
    });
  }

  const supabaseUrl = Deno.env.get('SUPABASE_URL') ?? '';
  const anonKey = Deno.env.get('SUPABASE_ANON_KEY') ?? '';
  const serviceRoleKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '';
  const authorization = req.headers.get('Authorization') ?? '';
  if (!supabaseUrl || !anonKey || !serviceRoleKey || !authorization.startsWith('Bearer ')) {
    return new Response(JSON.stringify({ error: 'Authentication required' }), {
      status: 401, headers: { ...headers, 'Content-Type': 'application/json' },
    });
  }
  const userClient = createClient(supabaseUrl, anonKey, {
    global: { headers: { Authorization: authorization } },
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const { data: authData, error: authError } = await userClient.auth.getUser();
  if (authError || !authData.user) {
    return new Response(JSON.stringify({ error: 'Invalid session' }), {
      status: 401, headers: { ...headers, 'Content-Type': 'application/json' },
    });
  }
  const admin = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  const sourceIp = 'edge-client'; // Edge request headers are not trusted as authoritative client IPs.
  const bodyText = await req.text();
  if (bodyText.length > 64_000) {
    return new Response(JSON.stringify({ error: 'Request body too large' }), {
      status: 413, headers: { ...headers, 'Content-Type': 'application/json' },
    });
  }
  const combined = `${req.url} ${bodyText}`;

  for (const sig of ATTACK_PATTERNS) {
    if (sig.regex.test(combined)) {
      await admin.from('firewall_events').insert({
        source_ip: sourceIp,
        method: req.method,
        endpoint: new URL(req.url).pathname,
        rule_triggered: sig.rule,
        action: 'blocked',
        severity: sig.severity,
        payload_excerpt: 'Blocked by Supabase Edge Security Gateway',
      });

      return new Response(
        JSON.stringify({
          allowed: false,
          error: `Blocked by Chakravyuh AI Edge Firewall (${sig.rule})`,
          rule: sig.rule,
        }),
        { status: 403, headers: { ...headers, 'Content-Type': 'application/json' } }
      );
    }
  }

  return new Response(
    JSON.stringify({
      allowed: true,
      rule: 'FW_CLEAN_TRAFFIC_VERIFIED',
      message: 'Edge firewall inspection passed.',
    }),
    { status: 200, headers: { ...headers, 'Content-Type': 'application/json' } }
  );
});
