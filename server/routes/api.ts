import { isIP } from 'node:net';
import { Router, type Request, type Response, type NextFunction } from 'express';
import {
  getSupabaseAdmin,
  createEphemeralAuthClient,
  isBackendSupabaseConfigured,
} from '../lib/supabaseAdmin.js';
import { requireAuth, requireAdmin, type AuthenticatedRequest } from '../middleware/auth.js';
import {
  extractClientIp,
  recordFirewallEvent,
  clearMemoryBlockedIp,
  getSystemLockdownState,
  setMemoryLockdownState,
  getSystemSecurityConfig,
  setMemorySecurityConfig,
  type FirewallRulesConfig,
} from '../middleware/firewall.js';
import {
  evaluateAuthenticationEvent,
  recordFailedLoginForIds,
  recordAndBroadcastIdsAlert,
  analyzeRealIdsTelemetry,
  isIdsMonitoringEnabled,
} from '../services/idsService.js';
import crypto from 'node:crypto';
import {
  computeUserRiskAssessment,
  askPersonalSecurityAssistant,
  askAdminSecurityAssistant,
  computeAdminIdsIntelligenceAnalysis,
  runCompleteIntelligentAnalysis,
  type AiActionType,
  type AssistantMessage,
} from '../services/aiIntelligence.js';
import { realtimeBus } from '../services/realtimeBus.js';
import {
  createWebAuthnChallenge,
  resolveRpId,
  verifyWebAuthnRegistration,
  verifyWebAuthnAssertion,
} from '../services/webauthnService.js';
import {
  getLastEventCollectedAt,
  getTrafficSnapshot,
  recordTrafficEvent,
} from '../services/trafficMonitor.js';
import { analyzeUrlStaticSafety } from '../services/urlAnalyzer.js';
import { getAiProviderStatuses, hasConfiguredAiProvider } from '../services/aiProvider.js';
import {
  getRecentSystemErrors,
  getRecentErrorSummary,
  recordSystemError,
} from '../services/errorMonitor.js';
import { validateAlbumUploadBase64 } from '../services/photoValidator.js';
import {
  pbkdf2HashSha256Base64,
  constantTimeEquals,
  verifyHashedRecoveryCode,
  issueStepUpGrant,
  verifyStepUpGrant,
  consumeStepUpGrant,
} from '../services/stepUpService.js';

export const apiRouter = Router();

// Express 4 ignores rejected promises from async handlers. Wrap every handler
// registered through get/post/put/patch/delete so errors reach the error handler
// at the bottom of this file instead of hanging the request.
type AnyHandler = (req: Request, res: Response, next: NextFunction) => unknown;
function wrapAsync(fn: AnyHandler): AnyHandler {
  return (req, res, next) => {
    try {
      Promise.resolve(fn(req, res, next)).catch(next);
    } catch (err) {
      next(err);
    }
  };
}
for (const verb of ['get', 'post', 'put', 'patch', 'delete'] as const) {
  const original = (apiRouter[verb] as (...args: unknown[]) => unknown).bind(apiRouter);
  (apiRouter as unknown as Record<string, unknown>)[verb] = (path: unknown, ...handlers: unknown[]) =>
    original(path, ...handlers.map((h) => (typeof h === 'function' ? wrapAsync(h as AnyHandler) : h)));
}

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function isValidUuid(value: unknown): value is string {
  return typeof value === 'string' && UUID_REGEX.test(value.trim());
}

function isValidIpAddress(value: unknown): value is string {
  return typeof value === 'string' && isIP(value.trim()) !== 0;
}

interface LockoutTracker {
  failures: number;
  firstFailureAt: number;
  lockedUntil: number;
}
const loginLockouts = new Map<string, LockoutTracker>();

function checkLoginLockout(key: string): { locked: boolean; retryAfterSeconds: number } {
  const entry = loginLockouts.get(key);
  if (!entry) return { locked: false, retryAfterSeconds: 0 };
  const now = Date.now();
  if (entry.lockedUntil > now) {
    return {
      locked: true,
      retryAfterSeconds: Math.ceil((entry.lockedUntil - now) / 1000),
    };
  }
  if (entry.lockedUntil > 0 || now - entry.firstFailureAt > 15 * 60_000) {
    loginLockouts.delete(key); // lock expired or window passed: start fresh
  }
  return { locked: false, retryAfterSeconds: 0 };
}

function recordLoginFailure(key: string, maxFailures: number, lockoutMs: number): {
  failures: number;
  lockedNow: boolean;
  retryAfterSeconds: number;
} {
  const now = Date.now();
  const prev = loginLockouts.get(key);
  if (!prev || now - prev.firstFailureAt > 15 * 60_000) {
    loginLockouts.set(key, { failures: 1, firstFailureAt: now, lockedUntil: 0 });
    return { failures: 1, lockedNow: false, retryAfterSeconds: 0 };
  }
  prev.failures += 1;
  if (prev.failures >= maxFailures) {
    prev.lockedUntil = now + lockoutMs;
    return {
      failures: prev.failures,
      lockedNow: true,
      retryAfterSeconds: Math.ceil(lockoutMs / 1000),
    };
  }
  return { failures: prev.failures, lockedNow: false, retryAfterSeconds: 0 };
}

function clearLoginLockout(key: string) {
  loginLockouts.delete(key);
}

const recoveryCooldowns = new Map<string, number>();

function checkRecoveryCooldown(key: string, cooldownSeconds = 60): {
  onCooldown: boolean;
  retryAfterSeconds: number;
} {
  const now = Date.now();
  const expiresAt = recoveryCooldowns.get(key);
  if (expiresAt && expiresAt > now) {
    return {
      onCooldown: true,
      retryAfterSeconds: Math.ceil((expiresAt - now) / 1000),
    };
  }
  if (recoveryCooldowns.size > 500) {
    for (const [k, ts] of recoveryCooldowns.entries()) {
      if (ts <= now) recoveryCooldowns.delete(k);
    }
  }
  return { onCooldown: false, retryAfterSeconds: 0 };
}

function setRecoveryCooldown(key: string, cooldownSeconds = 60) {
  recoveryCooldowns.set(key, Date.now() + cooldownSeconds * 1000);
}

// Periodic cleanup so the in-memory maps can't grow without bound.
setInterval(() => {
  const now = Date.now();
  for (const [k, e] of loginLockouts) {
    if (e.lockedUntil <= now && now - e.firstFailureAt > 15 * 60_000) loginLockouts.delete(k);
  }
  for (const [k, ts] of recoveryCooldowns) {
    if (ts <= now) recoveryCooldowns.delete(k);
  }
}, 60_000).unref?.();

function sanitizeProfileRecord<T extends Record<string, unknown>>(profile: T): Omit<
  T,
  | 'app_lock_pin_hash'
  | 'app_lock_salt'
  | 'vault_kdf_salt'
  | 'vault_verifier_ciphertext'
  | 'vault_verifier_iv'
  | 'recovery_code_hash'
  | 'recovery_code_salt'
> {
  const copy = { ...profile };
  delete copy.app_lock_pin_hash;
  delete copy.app_lock_salt;
  delete copy.vault_kdf_salt;
  delete copy.vault_verifier_ciphertext;
  delete copy.vault_verifier_iv;
  delete copy.recovery_code_hash;
  delete copy.recovery_code_salt;
  return copy;
}

async function resolveEmailForIdentifier(
  admin: NonNullable<ReturnType<typeof getSupabaseAdmin>>,
  rawIdentifier: string
): Promise<string | null> {
  const cleaned = rawIdentifier.trim().replace(/^@/, '').toLowerCase();
  if (!cleaned) return null;
  if (cleaned.includes('@')) {
    return cleaned;
  }
  const { data } = await admin
    .from('profiles')
    .select('email')
    .ilike('username', cleaned)
    .maybeSingle();
  return data?.email ? String(data.email).toLowerCase() : null;
}

async function ensureUserProfileAndRequest(params: {
  admin: NonNullable<ReturnType<typeof getSupabaseAdmin>>;
  userId: string;
  email: string;
  preferredUsername?: string;
  userAgent?: string;
  sourceIp?: string;
  initialStatus?: 'pending' | 'approved' | 'rejected' | 'revoked' | 'suspended';
}) {
  const { admin, userId, email } = params;
  const cleanEmail = email.trim().toLowerCase();
  const baseUsername = (params.preferredUsername || cleanEmail.split('@')[0] || 'user')
    .toLowerCase()
    .replace(/[^a-z0-9_]/g, '')
    .slice(0, 20);
  const candidateUsername =
    baseUsername.length >= 3 ? baseUsername : `user_${userId.replace(/-/g, '').slice(0, 8)}`;

  const { data: existingProfile } = await admin
    .from('profiles')
    .select('*')
    .eq('id', userId)
    .maybeSingle();

  let profileRow = existingProfile;

  if (!profileRow) {
    let finalUsername = candidateUsername;
    const { data: usernameTaken } = await admin
      .from('profiles')
      .select('id')
      .eq('username', finalUsername)
      .neq('id', userId)
      .maybeSingle();

    if (usernameTaken) {
      finalUsername = `${candidateUsername.slice(0, 18)}_${userId.replace(/-/g, '').slice(0, 4)}`;
    }

    const { data: insertedProfile, error: upsertErr } = await admin
      .from('profiles')
      .upsert(
        {
          id: userId,
          username: finalUsername,
          email: cleanEmail,
          role: 'user',
          status: params.initialStatus || 'pending',
        },
        { onConflict: 'id' }
      )
      .select('*')
      .single();

    if (upsertErr) {
      throw new Error(upsertErr.message);
    }
    profileRow = insertedProfile;
  }

  await admin
    .from('user_settings')
    .upsert({ user_id: userId, theme: 'system' }, { onConflict: 'user_id' });

  const { data: existingReq } = await admin
    .from('access_requests')
    .select('*')
    .eq('user_id', userId)
    .order('created_at', { ascending: false })
    .limit(1)
    .maybeSingle();

  let requestRow = existingReq;
  if (!requestRow) {
    const reqCode = `REQ-${userId.replace(/-/g, '').slice(0, 6).toUpperCase()}`;
    const { data: insertedReq } = await admin
      .from('access_requests')
      .insert({
        request_code: reqCode,
        user_id: userId,
        username: profileRow.username,
        email: cleanEmail,
        status: profileRow.status === 'approved' ? 'approved' : 'pending',
        user_agent: (params.userAgent || 'Web Browser').slice(0, 180),
        ip_address: params.sourceIp || null,
      })
      .select('*')
      .maybeSingle();
    requestRow = insertedReq;
  }

  return { profileRow, requestRow };
}

apiRouter.get('/health', async (_req, res) => {
  const [lockdown, secConfig, trafficSummary] = await Promise.all([
    getSystemLockdownState(),
    getSystemSecurityConfig(),
    getTrafficSnapshot(10),
  ]);
  const groqConfigured = Boolean(process.env.GROQ_API_KEY?.trim());
  const geminiConfigured = Boolean(process.env.GEMINI_API_KEY?.trim());
  const openAiConfigured = Boolean(process.env.OPENAI_API_KEY?.trim());
  const aiProviders = getAiProviderStatuses();
  const errorSummary = getRecentErrorSummary();
  const supabaseConfigured = isBackendSupabaseConfigured();

  let supabaseConnected = false;
  let supabaseDbLatencyMs: number | null = null;
  let authServiceStatus: 'healthy' | 'degraded' | 'unconfigured' = supabaseConfigured
    ? 'degraded'
    : 'unconfigured';

  const admin = getSupabaseAdmin();
  if (admin) {
    const dbStartNs = process.hrtime.bigint();
    try {
      const { error } = await admin.from('system_security_state').select('id').limit(1);
      supabaseDbLatencyMs = Math.max(
        1,
        Math.round(Number(process.hrtime.bigint() - dbStartNs) / 1_000_000)
      );
      supabaseConnected = !error;
      if (!error) {
        authServiceStatus = 'healthy';
      }
      void recordTrafficEvent({
        direction: 'outgoing',
        method: 'GET',
        endpoint: 'supabase://postgres/health_ping',
        statusCode: error ? 500 : 200,
        latencyMs: supabaseDbLatencyMs,
        action: error ? 'error' : 'allowed',
        serviceTarget: 'supabase_postgres',
        persistToDb: false,
      });
    } catch {
      supabaseDbLatencyMs = Math.max(
        1,
        Math.round(Number(process.hrtime.bigint() - dbStartNs) / 1_000_000)
      );
      supabaseConnected = false;
      authServiceStatus = 'degraded';
    }
  }

  res.json({
    ok: true,
    service: 'Chakravyuh AI Security Gateway',
    timestamp: new Date().toISOString(),
    supabaseConfigured,
    supabaseConnected,
    supabaseDbLatencyMs,
    authServiceStatus,
    aiEngineMode: hasConfiguredAiProvider() ? 'multi_provider_llm' : 'deterministic_rule_engine',
    groqConfigured,
    geminiConfigured,
    openAiConfigured,
    aiProviders,
    recentErrorCount: errorSummary.lastHourCount,
    storageBucket: 'user-albums',
    emergencyLockdown: lockdown.emergency_lockdown,
    firewallEnabled: secConfig.firewall_enabled,
    idsEnabled: isIdsMonitoringEnabled(),
    firewallRules: secConfig.firewall_rules,
    rateLimitGeneral: secConfig.rate_limit_general,
    rateLimitSensitive: secConfig.rate_limit_sensitive,
    monitoringPipelineStatus: supabaseConnected
      ? 'active_db_and_memory'
      : 'active_memory_only',
    lastEventCollectedAt: getLastEventCollectedAt(),
    trafficTotals: {
      totalIncoming: trafficSummary.totalIncoming,
      totalOutgoing: trafficSummary.totalOutgoing,
      failedRequests: trafficSummary.failedRequests,
      blockedOrThrottledRequests: trafficSummary.blockedOrThrottledRequests,
      avgLatencyMs: trafficSummary.avgLatencyMs,
    },
    uptimeSeconds: Math.floor(process.uptime()),
  });
});

// Server-side registration proxy: creates auth user in pending approval state without burning email quota
apiRouter.post('/auth/register', async (req, res) => {
  const admin = getSupabaseAdmin();
  if (!admin) {
    res.status(503).json({
      error: 'Backend Supabase configuration unavailable. Check SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY.',
    });
    return;
  }

  const rawUsername = typeof req.body?.username === 'string' ? req.body.username.trim().toLowerCase() : '';
  const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const sourceIp = extractClientIp(req);
  const userAgent = (req.headers['user-agent'] || 'Web Browser').slice(0, 180);

  if (!/^[a-z0-9_]{3,24}$/.test(rawUsername)) {
    res.status(400).json({
      error: 'Username must be 3–24 characters using lowercase letters, numbers, or underscores.',
    });
    return;
  }

  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    res.status(400).json({ error: 'Enter a valid email address.' });
    return;
  }

  if (password.length < 8 || password.length > 128) {
    res.status(400).json({ error: 'Password must be 8–128 characters long.' });
    return;
  }

  const { data: existingByEmail } = await admin
    .from('profiles')
    .select('id, status')
    .ilike('email', email)
    .maybeSingle();
  if (existingByEmail) {
    res.status(409).json({
      error: `An account with ${email} is already registered (status: ${existingByEmail.status}).`,
    });
    return;
  }

  const { data: existingByUsername } = await admin
    .from('profiles')
    .select('id')
    .ilike('username', rawUsername)
    .maybeSingle();
  if (existingByUsername) {
    res.status(409).json({ error: `Username @${rawUsername} is already taken.` });
    return;
  }

  const { data: created, error: createErr } = await admin.auth.admin.createUser({
    email,
    password,
    email_confirm: false,
    user_metadata: {
      username: rawUsername,
      user_agent: userAgent,
    },
  });

  if (createErr || !created?.user) {
    const msg = createErr?.message || 'Unable to register account.';
    const status = /already|exists|registered/i.test(msg) ? 409 : 400;
    res.status(status).json({ error: msg });
    return;
  }

  try {
    const { profileRow, requestRow } = await ensureUserProfileAndRequest({
      admin,
      userId: created.user.id,
      email,
      preferredUsername: rawUsername,
      userAgent,
      sourceIp,
      initialStatus: 'pending',
    });

    const safeProfile = sanitizeProfileRecord(profileRow);
    if (requestRow) {
      realtimeBus.emitAdminEvent('access_request', requestRow as Record<string, unknown>);
    }
    realtimeBus.emitAdminEvent('user_updated', {
      action: 'registered',
      profile: safeProfile,
    });

    res.status(201).json({
      ok: true,
      status: 'pending',
      username: profileRow.username,
      email: profileRow.email,
      requestCode: requestRow?.request_code || null,
    });
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Account created but profile initialization failed.',
    });
  }
});

// Server-side sign-in proxy with failed-login detection, temporary lockout, and IDS alerting
apiRouter.post('/auth/login', async (req, res) => {
  const admin = getSupabaseAdmin();
  const authClient = createEphemeralAuthClient();
  if (!admin || !authClient) {
    res.status(503).json({
      error: 'Backend Supabase configuration unavailable. Check SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY.',
    });
    return;
  }

  const rawIdentifier =
    typeof req.body?.identifier === 'string' && req.body.identifier.trim()
      ? req.body.identifier.trim()
      : typeof req.body?.email === 'string'
      ? req.body.email.trim()
      : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const sourceIp = extractClientIp(req);
  const userAgent = (req.headers['user-agent'] || 'unknown').slice(0, 180);

  if (!rawIdentifier || !password) {
    res.status(400).json({ error: 'Email/username and password are required.' });
    return;
  }

  const resolvedEmail = await resolveEmailForIdentifier(admin, rawIdentifier);
  const trackingIdentifier = resolvedEmail || rawIdentifier.toLowerCase();
  const lockoutKey = `user:${sourceIp}:${trackingIdentifier}`;
  const lockStatus = checkLoginLockout(lockoutKey);
  if (lockStatus.locked) {
    res.setHeader('Retry-After', String(lockStatus.retryAfterSeconds));
    res.status(429).json({
      error: `Account temporarily locked due to repeated failed attempts. Try again in ${lockStatus.retryAfterSeconds}s.`,
      retryAfterSeconds: lockStatus.retryAfterSeconds,
    });
    return;
  }

  if (!resolvedEmail) {
    const tracker = recordLoginFailure(lockoutKey, 5, 5 * 60_000);
    const { data: failedLog } = await admin
      .from('login_history')
      .insert({
        user_id: null,
        email: trackingIdentifier,
        username: rawIdentifier.replace(/^@/, '').toLowerCase(),
        success: false,
        auth_method: 'password',
        ip_address: sourceIp,
        user_agent: userAgent,
        failure_reason: 'Unknown username identifier',
      })
      .select('*')
      .single();

    if (failedLog) {
      realtimeBus.emitAdminEvent('login_event', failedLog as Record<string, unknown>);
    }
    await recordFailedLoginForIds({ sourceIp, email: trackingIdentifier });

    if (tracker.lockedNow) {
      res.setHeader('Retry-After', String(tracker.retryAfterSeconds));
      res.status(429).json({
        error: `Too many failed sign-in attempts. Locked for ${tracker.retryAfterSeconds}s.`,
        retryAfterSeconds: tracker.retryAfterSeconds,
      });
      return;
    }

    res.status(401).json({ error: 'Invalid email or password.' });
    return;
  }

  let { data: signInData, error: signInErr } = await authClient.auth.signInWithPassword({
    email: resolvedEmail,
    password,
  });

  // If Supabase rejects with "Email not confirmed", check PostgreSQL approval status:
  // admin-approved users must be able to log in seamlessly even if confirmation emails hit SMTP caps.
  if (signInErr && /email not confirmed/i.test(signInErr.message)) {
    const { data: matchedProfile } = await admin
      .from('profiles')
      .select('*')
      .ilike('email', resolvedEmail)
      .maybeSingle();

    if (matchedProfile && matchedProfile.status !== 'approved') {
      res.status(403).json({
        error: `Account status is '${matchedProfile.status}'.`,
        status: matchedProfile.status,
        profile: sanitizeProfileRecord(matchedProfile),
      });
      return;
    }

    if (matchedProfile && matchedProfile.status === 'approved') {
      await admin.auth.admin.updateUserById(matchedProfile.id, { email_confirm: true });
      const retry = await authClient.auth.signInWithPassword({
        email: resolvedEmail,
        password,
      });
      signInData = retry.data;
      signInErr = retry.error;
    }
  }

  if (signInErr || !signInData.user || !signInData.session) {
    const tracker = recordLoginFailure(lockoutKey, 5, 5 * 60_000);

    const { data: matchedProfile } = await admin
      .from('profiles')
      .select('id, username')
      .ilike('email', resolvedEmail)
      .maybeSingle();

    const { data: failedRow } = await admin
      .from('login_history')
      .insert({
        user_id: matchedProfile?.id || null,
        email: resolvedEmail,
        username: matchedProfile?.username || null,
        success: false,
        auth_method: 'password',
        ip_address: sourceIp,
        user_agent: userAgent,
        failure_reason: signInErr?.message || 'Invalid email or password',
      })
      .select('*')
      .single();

    if (failedRow) {
      realtimeBus.emitAdminEvent('login_event', failedRow as Record<string, unknown>);
    }

    await recordFailedLoginForIds({ sourceIp, email: resolvedEmail });

    if (tracker.failures >= 3) {
      await recordAndBroadcastIdsAlert({
        userId: matchedProfile?.id || null,
        alertType: 'IDS_BRUTE_FORCE_ATTEMPT',
        severity: tracker.failures >= 5 ? 'critical' : 'high',
        sourceIp,
        description: `Detected ${tracker.failures} failed login attempts for ${resolvedEmail} from IP ${sourceIp}.`,
        actionTaken: tracker.lockedNow
          ? 'Temporary authentication lockout enforced (5 minutes)'
          : 'Failed attempts logged and escalated to real-time IDS',
        metadata: { email: resolvedEmail, failures: tracker.failures },
      });
    }

    if (tracker.lockedNow) {
      res.setHeader('Retry-After', String(tracker.retryAfterSeconds));
      res.status(429).json({
        error: `Too many failed sign-in attempts. Locked for ${tracker.retryAfterSeconds}s.`,
        retryAfterSeconds: tracker.retryAfterSeconds,
      });
      return;
    }

    res.status(401).json({ error: 'Invalid email or password.' });
    return;
  }

  clearLoginLockout(lockoutKey);

  const { data: profile, error: profErr } = await admin
    .from('profiles')
    .select('*')
    .eq('id', signInData.user.id)
    .maybeSingle();

  if (profErr || !profile) {
    res.status(403).json({ error: 'Account profile record is missing. Contact an administrator.' });
    return;
  }

  if (profile.deleted_at) {
    res.status(403).json({
      error: 'This account has been deactivated by an administrator.',
      status: 'deleted',
    });
    return;
  }

  if (profile.status !== 'approved') {
    res.status(403).json({
      error: `Account status is '${profile.status}'.`,
      status: profile.status,
      profile: sanitizeProfileRecord(profile),
    });
    return;
  }

  await admin.from('user_sessions').insert({
    user_id: profile.id,
    session_fingerprint: userAgent,
    device_info: userAgent,
    ip_address: sourceIp,
    is_active: true,
  });

  const { data: loginRow } = await admin
    .from('login_history')
    .insert({
      user_id: profile.id,
      email: profile.email,
      username: profile.username,
      success: true,
      auth_method: 'password',
      ip_address: sourceIp,
      user_agent: userAgent,
    })
    .select('*')
    .single();

  if (loginRow) {
    realtimeBus.emitAdminEvent('login_event', loginRow as Record<string, unknown>);
  }

  await evaluateAuthenticationEvent({
    userId: profile.id,
    email: profile.email,
    username: profile.username,
    ipAddress: sourceIp,
    userAgent,
    authMethod: 'password',
  });

  res.json({
    ok: true,
    profile: sanitizeProfileRecord(profile),
    session: {
      access_token: signInData.session.access_token,
      refresh_token: signInData.session.refresh_token,
    },
  });
});

// Password recovery endpoint with per-email/IP cooldown, optional Resend delivery, and clear rate-limit guidance
apiRouter.post('/auth/password-recovery', async (req, res) => {
  const admin = getSupabaseAdmin();
  const authClient = createEphemeralAuthClient();
  if (!admin || !authClient) {
    res.status(503).json({
      error: 'Backend Supabase configuration unavailable.',
    });
    return;
  }

  const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const sourceIp = extractClientIp(req);
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    res.status(400).json({ error: 'Enter a valid registered email address.' });
    return;
  }

  const emailCooldown = checkRecoveryCooldown(`email:${email}`, 60);
  const ipCooldown = checkRecoveryCooldown(`ip:${sourceIp}`, 30);
  const activeRetry = Math.max(emailCooldown.retryAfterSeconds, ipCooldown.retryAfterSeconds);
  if (emailCooldown.onCooldown || ipCooldown.onCooldown) {
    res.setHeader('Retry-After', String(activeRetry));
    res.status(429).json({
      error: `Please wait ${activeRetry}s before requesting another password recovery email.`,
      retryAfterSeconds: activeRetry,
    });
    return;
  }

  const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
  const allowedOrigins = (process.env.CORS_ORIGIN || '')
    .split(',')
    .map((s) => s.trim().replace(/\/+$/, ''))
    .filter(Boolean);
  const requestedRedirect = typeof req.body?.redirectTo === 'string' ? req.body.redirectTo.trim() : '';
  let requestedOrigin = '';
  if (requestedRedirect) {
    try {
      const parsed = new URL(requestedRedirect);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') requestedOrigin = parsed.origin;
    } catch {
      // Ignore malformed redirect
    }
  }
  // With CORS_ORIGIN set, only those origins are accepted; without it, behaviour is as before.
  const pickOrigin = (o: string) =>
    o && (allowedOrigins.length === 0 || allowedOrigins.includes(o)) ? o : '';
  const safeRedirectTo: string | undefined =
    pickOrigin(requestedOrigin) || pickOrigin(originHeader) || allowedOrigins[0] || undefined;

  setRecoveryCooldown(`email:${email}`, 60);
  setRecoveryCooldown(`ip:${sourceIp}`, 20);

  const resendApiKey = process.env.RESEND_API_KEY?.trim();
  const fromEmail = process.env.RECOVERY_FROM_EMAIL?.trim();

  if (resendApiKey && fromEmail) {
    const { data: linkData, error: linkErr } = await admin.auth.admin.generateLink({
      type: 'recovery',
      email,
      options: safeRedirectTo ? { redirectTo: safeRedirectTo } : undefined,
    });

    if (!linkErr && linkData?.properties?.action_link) {
      try {
        const mailStartNs = process.hrtime.bigint();
        const mailRes = await fetch('https://api.resend.com/emails', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${resendApiKey}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            from: fromEmail,
            to: [email],
            subject: 'Chakravyuh AI — Password Recovery Request',
            html: `<p>A password recovery link was requested for your Chakravyuh AI account.</p><p><a href="${linkData.properties.action_link}">Reset Your Password</a></p><p>If you did not request this, ignore this email.</p>`,
          }),
        });
        const mailLatencyMs = Number(process.hrtime.bigint() - mailStartNs) / 1_000_000;
        void recordTrafficEvent({
          direction: 'outgoing',
          method: 'POST',
          endpoint: 'https://api.resend.com/emails',
          statusCode: mailRes.status,
          latencyMs: mailLatencyMs,
          sourceIp,
          action: mailRes.ok ? 'allowed' : 'error',
          serviceTarget: 'resend_email',
        });
        if (mailRes.ok) {
          const { data: secRow } = await admin
            .from('security_events')
            .insert({
              layer: 'auth',
              event_type: 'PASSWORD_RECOVERY_DISPATCHED',
              status: 'success',
              severity: 'low',
              actor: email,
              details: 'Password recovery email dispatched via custom transactional provider.',
              ip_address: sourceIp,
            })
            .select('*')
            .single();
          if (secRow) realtimeBus.emitAdminEvent('security_event', secRow as Record<string, unknown>);

          res.json({
            ok: true,
            provider: 'custom_transactional',
            cooldownSeconds: 60,
            message: `If an account exists for ${email}, a recovery link has been sent.`,
          });
          return;
        }
      } catch {
        // Fall through to standard Supabase recovery call
      }
    }
  }

  // Standard Supabase Auth recovery dispatch with 1 transient retry (never retrying on 429 rate limits)
  let resetErr: { message: string; status?: number } | null = null;
  for (let attempt = 0; attempt < 2; attempt++) {
    const result = await authClient.auth.resetPasswordForEmail(
      email,
      safeRedirectTo ? { redirectTo: safeRedirectTo } : undefined
    );
    resetErr = result.error;
    if (!resetErr) break;
    const isRateLimit =
      resetErr.status === 429 ||
      /rate limit|too many requests|over_email_send_rate_limit/i.test(resetErr.message);
    if (isRateLimit || attempt === 1) break;
    await new Promise((r) => setTimeout(r, 400));
  }

  if (resetErr) {
    const isRateLimit =
      resetErr.status === 429 ||
      /rate limit|too many requests|over_email_send_rate_limit/i.test(resetErr.message);
    if (isRateLimit) {
      setRecoveryCooldown(`email:${email}`, 120);
      res.setHeader('Retry-After', '120');
      res.status(429).json({
        error:
          'Email rate limit exceeded on Supabase’s built-in email service (default limit: 2 emails/hour). Wait before retrying, or configure Custom SMTP in Supabase Authentication → SMTP Settings (or set RESEND_API_KEY + RECOVERY_FROM_EMAIL on the backend).',
        retryAfterSeconds: 120,
        rateLimitedByProvider: true,
      });
      return;
    }
    res.status(400).json({ error: resetErr.message });
    return;
  }

  const { data: secRow } = await admin
    .from('security_events')
    .insert({
      layer: 'auth',
      event_type: 'PASSWORD_RECOVERY_REQUESTED',
      status: 'success',
      severity: 'low',
      actor: email,
      details: 'Password recovery email requested via Supabase Auth.',
      ip_address: sourceIp,
    })
    .select('*')
    .single();
  if (secRow) realtimeBus.emitAdminEvent('security_event', secRow as Record<string, unknown>);

  res.json({
    ok: true,
    provider: 'supabase_auth',
    cooldownSeconds: 60,
    message: `If an account exists for ${email}, a password recovery link has been sent.`,
  });
});

// Admin-only sign-in proxy with stricter lockout and unauthorized attempt alerting
apiRouter.post('/auth/admin-login', async (req, res) => {
  const admin = getSupabaseAdmin();
  const authClient = createEphemeralAuthClient();
  if (!admin || !authClient) {
    res.status(503).json({
      error: 'Backend Supabase configuration unavailable.',
    });
    return;
  }

  const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const sourceIp = extractClientIp(req);
  const userAgent = (req.headers['user-agent'] || 'unknown').slice(0, 180);

  if (!email || !password) {
    res.status(400).json({ error: 'Administrator email and password are required.' });
    return;
  }

  const lockoutKey = `admin:${sourceIp}:${email}`;
  const lockStatus = checkLoginLockout(lockoutKey);
  if (lockStatus.locked) {
    res.setHeader('Retry-After', String(lockStatus.retryAfterSeconds));
    res.status(429).json({
      error: `Administrator login temporarily locked after repeated failures. Retry in ${lockStatus.retryAfterSeconds}s.`,
      retryAfterSeconds: lockStatus.retryAfterSeconds,
    });
    return;
  }

  const { data: signInData, error: signInErr } = await authClient.auth.signInWithPassword({
    email,
    password,
  });

  if (signInErr || !signInData.user || !signInData.session) {
    const tracker = recordLoginFailure(lockoutKey, 3, 10 * 60_000);
    const { data: matchedProfile } = await admin
      .from('profiles')
      .select('id, username')
      .ilike('email', email)
      .maybeSingle();

    const { data: failedAdminLogin } = await admin
      .from('login_history')
      .insert({
        user_id: matchedProfile?.id || null,
        email,
        username: matchedProfile?.username || null,
        success: false,
        auth_method: 'admin_password',
        ip_address: sourceIp,
        user_agent: userAgent,
        failure_reason: 'Invalid administrator credentials',
      })
      .select('*')
      .single();

    if (failedAdminLogin) {
      realtimeBus.emitAdminEvent('login_event', failedAdminLogin as Record<string, unknown>);
    }

    await recordAndBroadcastIdsAlert({
      userId: matchedProfile?.id || null,
      alertType: 'IDS_ADMIN_AUTH_FAILURE',
      severity: tracker.lockedNow ? 'critical' : 'high',
      sourceIp,
      description: `Failed administrator portal login attempt #${tracker.failures} for ${email} from IP ${sourceIp}.`,
      actionTaken: tracker.lockedNow
        ? 'Temporary 10-minute admin portal lockout enforced'
        : 'Logged to real-time IDS telemetry',
      metadata: { email, failures: tracker.failures },
    });

    if (tracker.lockedNow) {
      res.setHeader('Retry-After', String(tracker.retryAfterSeconds));
      res.status(429).json({
        error: `Administrator portal locked for ${tracker.retryAfterSeconds}s after repeated failed attempts.`,
        retryAfterSeconds: tracker.retryAfterSeconds,
      });
      return;
    }

    res.status(401).json({ error: 'Invalid administrator credentials.' });
    return;
  }

  const { data: profile, error: profErr } = await admin
    .from('profiles')
    .select('*')
    .eq('id', signInData.user.id)
    .single();

  if (profErr || !profile || profile.deleted_at || profile.role !== 'admin' || profile.status !== 'approved') {
    await recordAndBroadcastIdsAlert({
      userId: signInData.user.id,
      alertType: 'IDS_UNAUTHORIZED_ADMIN_PORTAL_ATTEMPT',
      severity: 'critical',
      sourceIp,
      description: `Non-admin account ${email} attempted to authenticate into the Administrator Governance Portal.`,
      actionTaken: 'Blocked with HTTP 403 and logged to real-time IDS',
      metadata: { email, role: profile?.role || 'unknown', status: profile?.status || 'unknown' },
    });

    res.status(403).json({
      error:
        'Access Denied: This account does not have approved administrator privileges in PostgreSQL (`role = admin`).',
    });
    return;
  }

  clearLoginLockout(lockoutKey);

  // Check if owner has enrolled WebAuthn biometric passkeys
  const { data: passkeys } = await admin
    .from('webauthn_credentials')
    .select('id, credential_id, device_label')
    .eq('user_id', profile.id);

  const { data: adminLoginRow } = await admin
    .from('login_history')
    .insert({
      user_id: profile.id,
      email: profile.email,
      username: profile.username,
      success: true,
      auth_method: 'admin_password',
      ip_address: sourceIp,
      user_agent: userAgent,
    })
    .select('*')
    .single();

  if (adminLoginRow) {
    realtimeBus.emitAdminEvent('login_event', adminLoginRow as Record<string, unknown>);
  }

  await admin.from('admin_audit_logs').insert({
    admin_id: profile.id,
    admin_email: profile.email,
    action: 'ADMIN_PASSWORD_VERIFIED',
    details: `Administrator ${profile.email} verified password from IP ${sourceIp}.`,
  });

  res.json({
    ok: true,
    profile: sanitizeProfileRecord(profile),
    requiresBiometric: Boolean(profile.webauthn_enabled && passkeys && passkeys.length > 0),
    passkeyCount: passkeys?.length || 0,
    hasAdminPin: Boolean(profile.app_lock_enabled && profile.app_lock_pin_hash && profile.app_lock_salt),
    hasRecoveryCodes: Boolean(profile.recovery_code_hash && profile.recovery_code_salt),
    session: {
      access_token: signInData.session.access_token,
      refresh_token: signInData.session.refresh_token,
    },
  });
});

// Server-side step-up verification via App-Lock PIN or Emergency Recovery Code (for Admin login / new device passkey enrollment)
apiRouter.post('/auth/verify-recovery-code', requireAuth, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const sourceIp = extractClientIp(req);
  const userId = req.authUser!.id;
  const lockoutKey = `stepup:${sourceIp}:${userId}`;
  const lockStatus = checkLoginLockout(lockoutKey);
  if (lockStatus.locked) {
    res.setHeader('Retry-After', String(lockStatus.retryAfterSeconds));
    res.status(429).json({
      error: `Too many failed step-up verification attempts. Retry in ${lockStatus.retryAfterSeconds}s.`,
      retryAfterSeconds: lockStatus.retryAfterSeconds,
    });
    return;
  }

  const method = req.body?.method === 'pin' ? 'pin' : 'recovery_code';
  const code = typeof req.body?.code === 'string' ? req.body.code.trim() : '';
  const pin = typeof req.body?.pin === 'string' ? req.body.pin.trim() : '';

  const { data: profile, error } = await admin
    .from('profiles')
    .select('id, email, username, role, app_lock_enabled, app_lock_pin_hash, app_lock_salt, recovery_code_hash, recovery_code_salt')
    .eq('id', userId)
    .single();

  if (error || !profile) {
    res.status(404).json({ error: 'Account profile not found.' });
    return;
  }

  if (method === 'pin') {
    if (!profile.app_lock_enabled || !profile.app_lock_pin_hash || !profile.app_lock_salt) {
      res.status(400).json({ error: 'No App-Lock PIN is configured for this account.' });
      return;
    }
    if (!/^\d{4,8}$/.test(pin)) {
      res.status(400).json({ error: 'Enter a valid 4-8 digit PIN.' });
      return;
    }
    const candidateHash = pbkdf2HashSha256Base64(pin, profile.app_lock_salt, 200_000);
    if (!constantTimeEquals(candidateHash, profile.app_lock_pin_hash)) {
      recordLoginFailure(lockoutKey, 5, 5 * 60_000);
      res.status(401).json({ error: 'Incorrect App-Lock PIN.' });
      return;
    }
    clearLoginLockout(lockoutKey);
    const stepUpToken = issueStepUpGrant(userId, 'pin');
    if (profile.role === 'admin') {
      await admin.from('admin_audit_logs').insert({
        admin_id: userId,
        admin_email: profile.email,
        action: 'ADMIN_PIN_STEPUP_VERIFIED',
        details: `Administrator verified App-Lock PIN step-up from IP ${sourceIp}.`,
      });
    }
    res.json({ ok: true, verified: true, method: 'pin', stepUpToken });
    return;
  }

  if (!profile.recovery_code_hash || !profile.recovery_code_salt) {
    res.status(400).json({ error: 'No Emergency Recovery Codes have been generated for this account.' });
    return;
  }
  if (!code) {
    res.status(400).json({ error: 'Enter an emergency recovery code.' });
    return;
  }

  const check = verifyHashedRecoveryCode(code, profile.recovery_code_hash, profile.recovery_code_salt);
  if (!check.valid || !check.updatedHashJoined) {
    const tracker = recordLoginFailure(lockoutKey, 5, 5 * 60_000);
    if (tracker.failures >= 3) {
      await recordAndBroadcastIdsAlert({
        userId,
        alertType: 'IDS_ADMIN_AUTH_FAILURE',
        severity: 'high',
        sourceIp,
        description: `Repeated invalid emergency recovery code attempts for @${profile.username}.`,
        actionTaken: 'Step-up verification denied',
      });
    }
    res.status(401).json({ error: 'Invalid or already used emergency recovery code.' });
    return;
  }

  clearLoginLockout(lockoutKey);

  // Conditional update: if two requests present the same one-time code at once,
  // only the first one finds the old hash still in place and succeeds.
  const { data: consumed } = await admin
    .from('profiles')
    .update({ recovery_code_hash: check.updatedHashJoined })
    .eq('id', userId)
    .eq('recovery_code_hash', profile.recovery_code_hash)
    .select('id');
  if (!consumed || consumed.length === 0) {
    res.status(409).json({ error: 'This recovery code was just used. Try another one.' });
    return;
  }

  const remainingCodes = check.updatedHashJoined.split(':').filter((p) => p && p !== 'USED').length;
  const stepUpToken = issueStepUpGrant(userId, 'recovery_code');

  await admin.from('security_events').insert({
    user_id: userId,
    layer: 'auth',
    event_type: 'EMERGENCY_RECOVERY_CODE_USED',
    status: 'warning',
    severity: 'medium',
    actor: profile.username,
    details: `One-time emergency recovery code redeemed (${remainingCodes} remaining).`,
    ip_address: sourceIp,
  });

  if (profile.role === 'admin') {
    await admin.from('admin_audit_logs').insert({
      admin_id: userId,
      admin_email: profile.email,
      action: 'ADMIN_RECOVERY_CODE_VERIFIED',
      details: `Administrator verified emergency recovery code from IP ${sourceIp} (${remainingCodes} remaining).`,
    });
  }

  res.json({ ok: true, verified: true, method: 'recovery_code', stepUpToken, remainingCodes });
});

apiRouter.post('/auth/logout-all', requireAuth, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const nowIso = new Date().toISOString();

  await admin
    .from('user_sessions')
    .update({ is_active: false, revoked_at: nowIso })
    .eq('user_id', req.authUser!.id)
    .eq('is_active', true);

  await admin.from('security_events').insert({
    user_id: req.authUser!.id,
    layer: 'auth',
    event_type: 'ALL_SESSIONS_REVOKED',
    status: 'warning',
    severity: 'medium',
    actor: req.authUser!.username,
    details: 'User initiated Sign Out From All Devices across active session records.',
    ip_address: extractClientIp(req),
  });

  res.json({ ok: true });
});

// =============================================================================
// REAL SERVER-VERIFIED WEBAUTHN / BIOMETRIC PASSKEY ENDPOINTS
// =============================================================================
apiRouter.post('/webauthn/register/options', requireAuth, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  if (req.authUser!.role === 'admin') {
    const { count } = await admin
      .from('webauthn_credentials')
      .select('*', { count: 'exact', head: true })
      .eq('user_id', req.authUser!.id);
    if ((count || 0) > 0) {
      const stepUpToken = typeof req.body?.stepUpToken === 'string' ? req.body.stepUpToken : undefined;
      if (!verifyStepUpGrant(stepUpToken, req.authUser!.id)) {
        res.status(403).json({
          error:
            'Additional step-up authorization (Admin PIN, Recovery Code, or existing Passkey) is required before enrolling another device passkey on an administrator account.',
          requiresStepUp: true,
        });
        return;
      }
    }
  }

  const rpId = resolveRpId(
    req.headers.host,
    typeof req.headers.origin === 'string' ? req.headers.origin : undefined,
    typeof req.headers['x-forwarded-host'] === 'string' ? req.headers['x-forwarded-host'] : undefined
  );
  const { challengeId, challenge } = await createWebAuthnChallenge({
    userId: req.authUser!.id,
    flowType: 'registration',
    rpId,
  });

  res.json({
    challengeId,
    challenge,
    rp: {
      name: 'Chakravyuh AI Cyber Defense',
      id: rpId,
    },
    user: {
      id: req.authUser!.id,
      name: req.authUser!.email,
      displayName: req.authUser!.username,
    },
  });
});

apiRouter.post('/webauthn/register/verify', requireAuth, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const {
    challengeId,
    credentialId,
    clientDataJSON,
    authenticatorData,
    publicKeySpki,
    deviceLabel,
    transports,
    stepUpToken,
  } = req.body as {
    challengeId?: string;
    credentialId?: string;
    clientDataJSON?: string;
    authenticatorData?: string;
    publicKeySpki?: string;
    deviceLabel?: string;
    transports?: string[];
    stepUpToken?: string;
  };

  // Validate fields first so a malformed request doesn't burn the one-time step-up token.
  if (!challengeId || !credentialId || !clientDataJSON || !authenticatorData || !publicKeySpki) {
    res.status(400).json({ error: 'Missing required WebAuthn registration attestation fields.' });
    return;
  }

  if (req.authUser!.role === 'admin') {
    const { count } = await admin
      .from('webauthn_credentials')
      .select('*', { count: 'exact', head: true })
      .eq('user_id', req.authUser!.id);
    if ((count || 0) > 0 && !consumeStepUpGrant(stepUpToken, req.authUser!.id)) {
      res.status(403).json({
        error: 'Missing or expired step-up verification token for administrator multi-device passkey enrollment.',
        requiresStepUp: true,
      });
      return;
    }
  }

  try {
    const verified = await verifyWebAuthnRegistration({
      userId: req.authUser!.id,
      challengeId,
      credentialId,
      clientDataJSON,
      authenticatorData,
      publicKeySpki,
    });

    const cleanLabel = (deviceLabel || 'Platform Biometric Passkey').slice(0, 80);
    const { error: insertErr } = await admin.from('webauthn_credentials').insert({
      user_id: req.authUser!.id,
      credential_id: credentialId,
      public_key_spki: publicKeySpki,
      device_label: cleanLabel,
      transports: Array.isArray(transports) ? transports.slice(0, 6) : ['internal'],
      sign_count: verified.signCount,
    });

    if (insertErr) {
      res.status(500).json({ error: insertErr.message });
      return;
    }

    await admin
      .from('profiles')
      .update({ webauthn_enabled: true })
      .eq('id', req.authUser!.id);

    await admin.from('security_events').insert({
      user_id: req.authUser!.id,
      layer: 'auth',
      event_type: 'WEBAUTHN_PASSKEY_ENROLLED',
      status: 'success',
      severity: 'low',
      actor: req.authUser!.username,
      details: `Server-verified biometric passkey enrolled (${cleanLabel}).`,
      ip_address: extractClientIp(req),
    });

    if (req.authUser!.role === 'admin') {
      await admin.from('admin_audit_logs').insert({
        admin_id: req.authUser!.id,
        admin_email: req.authUser!.email,
        action: 'OWNER_BIOMETRIC_PASSKEY_ENROLLED',
        details: `Administrator enrolled owner-only WebAuthn credential (${cleanLabel}).`,
      });
    }

    res.status(201).json({ ok: true, credentialId, deviceLabel: cleanLabel });
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'WebAuthn registration verification failed.',
    });
  }
});

apiRouter.post('/webauthn/auth/options', requireAuth, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const adminOnly = Boolean(req.body?.adminOnly);

  if (adminOnly && req.authUser!.role !== 'admin') {
    await admin.from('ids_alerts').insert({
      user_id: req.authUser!.id,
      alert_type: 'IDS_UNAUTHORIZED_ADMIN_WEBAUTHN',
      severity: 'critical',
      source_ip: extractClientIp(req),
      description: `Non-admin user @${req.authUser!.username} requested owner-only admin biometric challenge.`,
      action_taken: 'Blocked with HTTP 403 and logged to IDS',
      metadata: { role: req.authUser!.role },
    });
    res.status(403).json({ error: 'Forbidden: Owner administrator privileges required.' });
    return;
  }

  const { data: creds } = await admin
    .from('webauthn_credentials')
    .select('credential_id, transports')
    .eq('user_id', req.authUser!.id);

  if (!creds || creds.length === 0) {
    res.status(404).json({ error: 'No enrolled WebAuthn biometric credentials found for this account.' });
    return;
  }

  const rpId = resolveRpId(
    req.headers.host,
    typeof req.headers.origin === 'string' ? req.headers.origin : undefined,
    typeof req.headers['x-forwarded-host'] === 'string' ? req.headers['x-forwarded-host'] : undefined
  );
  const { challengeId, challenge } = await createWebAuthnChallenge({
    userId: req.authUser!.id,
    flowType: 'authentication',
    rpId,
  });

  res.json({
    challengeId,
    challenge,
    rpId,
    allowCredentials: creds.map((c) => ({
      id: c.credential_id,
      transports: c.transports || ['internal'],
    })),
  });
});

apiRouter.post('/webauthn/auth/verify', requireAuth, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const {
    challengeId,
    credentialId,
    clientDataJSON,
    authenticatorData,
    signature,
    adminOnly,
  } = req.body as {
    challengeId?: string;
    credentialId?: string;
    clientDataJSON?: string;
    authenticatorData?: string;
    signature?: string;
    adminOnly?: boolean;
  };

  if (adminOnly && req.authUser!.role !== 'admin') {
    res.status(403).json({ error: 'Forbidden: Only the verified owner administrator can authorize admin access.' });
    return;
  }

  if (!challengeId || !credentialId || !clientDataJSON || !authenticatorData || !signature) {
    res.status(400).json({ error: 'Missing required WebAuthn assertion fields.' });
    return;
  }

  const { data: storedCred } = await admin
    .from('webauthn_credentials')
    .select('*')
    .eq('user_id', req.authUser!.id)
    .eq('credential_id', credentialId)
    .single();

  if (!storedCred) {
    await admin.from('ids_alerts').insert({
      user_id: req.authUser!.id,
      alert_type: 'IDS_UNRECOGNIZED_WEBAUTHN_CREDENTIAL',
      severity: 'high',
      source_ip: extractClientIp(req),
      description: `Unrecognized biometric credential presented for @${req.authUser!.username}.`,
      action_taken: 'Biometric verification denied and logged to IDS',
      metadata: { adminOnly: Boolean(adminOnly) },
    });
    res.status(403).json({ error: 'Biometric credential does not belong to this owner account.' });
    return;
  }

  try {
    const result = await verifyWebAuthnAssertion({
      userId: req.authUser!.id,
      challengeId,
      credentialId,
      clientDataJSON,
      authenticatorData,
      signature,
      storedPublicKeySpki: storedCred.public_key_spki,
      storedSignCount: Number(storedCred.sign_count || 0),
    });

    await admin
      .from('webauthn_credentials')
      .update({
        sign_count: result.newSignCount,
        last_used_at: new Date().toISOString(),
      })
      .eq('id', storedCred.id);

    await admin.from('security_events').insert({
      user_id: req.authUser!.id,
      layer: 'auth',
      event_type: adminOnly ? 'OWNER_BIOMETRIC_ADMIN_VERIFIED' : 'WEBAUTHN_PASSKEY_VERIFIED',
      status: 'success',
      severity: 'low',
      actor: req.authUser!.username,
      details: `Cryptographic WebAuthn assertion verified (${storedCred.device_label}).`,
      ip_address: extractClientIp(req),
    });

    if (adminOnly) {
      await admin.from('admin_audit_logs').insert({
        admin_id: req.authUser!.id,
        admin_email: req.authUser!.email,
        action: 'OWNER_BIOMETRIC_UNLOCK',
        details: `Administrator verified owner-only WebAuthn biometric passkey (${storedCred.device_label}).`,
      });
    }

    const stepUpToken = issueStepUpGrant(req.authUser!.id, 'passkey');
    res.json({ ok: true, verified: true, deviceLabel: storedCred.device_label, stepUpToken });
  } catch (err) {
    await admin.from('ids_alerts').insert({
      user_id: req.authUser!.id,
      alert_type: 'IDS_WEBAUTHN_VERIFICATION_FAILED',
      severity: 'high',
      source_ip: extractClientIp(req),
      description: `WebAuthn assertion failed for @${req.authUser!.username}: ${err instanceof Error ? err.message : 'Unknown error'}`,
      action_taken: 'Access denied',
      metadata: { adminOnly: Boolean(adminOnly) },
    });
    res.status(401).json({
      error: err instanceof Error ? err.message : 'WebAuthn signature verification failed.',
    });
  }
});

apiRouter.delete('/webauthn/credentials/:credentialRecordId', requireAuth, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const rawId = req.params.credentialRecordId;
  const credentialRecordId = (Array.isArray(rawId) ? rawId[0] : rawId || '').trim();

  if (!isValidUuid(credentialRecordId)) {
    res.status(400).json({ error: 'Invalid passkey credential identifier format.' });
    return;
  }

  const { error: deleteErr } = await admin
    .from('webauthn_credentials')
    .delete()
    .eq('id', credentialRecordId)
    .eq('user_id', req.authUser!.id);

  if (deleteErr) {
    res.status(500).json({ error: deleteErr.message });
    return;
  }

  const { count } = await admin
    .from('webauthn_credentials')
    .select('*', { count: 'exact', head: true })
    .eq('user_id', req.authUser!.id);

  if ((count || 0) === 0) {
    await admin
      .from('profiles')
      .update({ webauthn_enabled: false })
      .eq('id', req.authUser!.id);
  }

  res.json({ ok: true, remaining: count || 0 });
});

// =============================================================================
// SECURITY TELEMETRY & GROQ AI ASSISTANT ENDPOINTS
// =============================================================================
apiRouter.post('/security/client-event', requireAuth, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const allowed = new Set([
    'VAULT_MASTER_KEY_INITIALIZED',
    'VAULT_ITEM_ENCRYPTED',
    'VAULT_ITEM_UPDATED',
    'VAULT_ITEM_DELETED',
    'VAULT_FOLDER_CREATED',
    'VAULT_FOLDER_RENAMED',
    'VAULT_FOLDER_DELETED',
    'VAULT_SECRET_REVEALED',
    'VAULT_SECRET_COPIED',
    'VAULT_ENCRYPTED_FILE_DOWNLOADED',
    'VAULT_FILE_DECRYPTED',
    'PASSWORD_CHANGED',
    'APP_LOCK_PIN_UPDATED',
    'RECOVERY_CODES_GENERATED',
    'VAULT_BACKUP_EXPORTED',
  ]);
  const eventType = typeof req.body?.eventType === 'string' ? req.body.eventType : '';
  const layer = typeof req.body?.layer === 'string' ? req.body.layer : '';
  const details = typeof req.body?.details === 'string' ? req.body.details.slice(0, 300) : '';
  if (!allowed.has(eventType) || !['vault', 'encryption', 'auth'].includes(layer) || !details) {
    res.status(400).json({ error: 'Unsupported client security event.' });
    return;
  }
  const { error } = await admin.from('security_events').insert({
    user_id: req.authUser!.id,
    layer,
    event_type: `CLIENT_REPORTED_${eventType}`,
    status: 'success',
    severity: 'low',
    actor: `client:${req.authUser!.username}`,
    details: `Client-reported event: ${details}`,
    ip_address: extractClientIp(req),
  });
  if (error) {
    res.status(500).json({ error: 'Unable to record security event.' });
    return;
  }
  res.status(201).json({ ok: true });
});

apiRouter.post('/security/url-check', requireAuth, (req: AuthenticatedRequest, res) => {
  const rawUrl = typeof req.body?.url === 'string' ? req.body.url.trim() : '';
  if (!rawUrl || rawUrl.length > 1000) {
    res.status(400).json({ error: 'Provide a URL up to 1000 characters to inspect.' });
    return;
  }
  const result = analyzeUrlStaticSafety(rawUrl);
  if (!result) {
    res.status(400).json({ error: 'Unable to parse URL syntax. Include a valid domain or https:// URL.' });
    return;
  }
  res.json(result);
});

apiRouter.post('/admin/login-event', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  await admin.from('login_history').insert({
    user_id: req.authUser!.id,
    email: req.authUser!.email,
    username: req.authUser!.username,
    success: true,
    auth_method: 'admin_portal_session',
    ip_address: extractClientIp(req),
    user_agent: (req.headers['user-agent'] || 'unknown').slice(0, 180),
  });
  await admin.from('admin_audit_logs').insert({
    admin_id: req.authUser!.id,
    admin_email: req.authUser!.email,
    action: 'ADMIN_PORTAL_SIGNIN',
    details: `Administrator ${req.authUser!.email} entered Governance Portal.`,
  });
  res.json({ ok: true });
});

apiRouter.post('/security/firewall-probe', requireAuth, async (req: AuthenticatedRequest, res) => {
  const sourceIp = extractClientIp(req);
  const userAgent = req.headers['user-agent'] || 'unknown';
  const probePayload = typeof req.body?.probeInput === 'string' ? req.body.probeInput : '';

  await recordFirewallEvent({
    userId: req.authUser!.id,
    sourceIp,
    method: 'POST',
    endpoint: '/api/security/firewall-probe',
    ruleTriggered: 'FW_CLEAN_TRAFFIC_VERIFIED',
    action: 'allowed',
    severity: 'low',
    payloadExcerpt: `Clean probe verified (${probePayload.length} chars)`,
    userAgent,
  });

  res.json({
    allowed: true,
    rule: 'FW_CLEAN_TRAFFIC_VERIFIED',
    message: 'Payload passed Layer 1 Firewall signature inspection and rate-limit checks.',
  });
});

apiRouter.post('/security/evaluate-login', requireAuth, async (req: AuthenticatedRequest, res) => {
  const sourceIp = extractClientIp(req);
  const userAgent = req.headers['user-agent'] || 'unknown';
  const authMethod = typeof req.body?.authMethod === 'string' ? req.body.authMethod : 'password';

  await getSupabaseAdmin()!.from('user_sessions').insert({
    user_id: req.authUser!.id,
    session_fingerprint: `${req.headers['user-agent'] || 'Browser'}`.slice(0, 180),
    device_info: (req.headers['user-agent'] || 'unknown').slice(0, 180),
    ip_address: sourceIp,
    is_active: true,
  });

  await getSupabaseAdmin()!.from('login_history').insert({
    user_id: req.authUser!.id,
    email: req.authUser!.email,
    username: req.authUser!.username,
    success: true,
    auth_method: authMethod.slice(0, 40),
    ip_address: sourceIp,
    user_agent: userAgent.slice(0, 180),
  });

  const idsResult = await evaluateAuthenticationEvent({
    userId: req.authUser!.id,
    email: req.authUser!.email,
    username: req.authUser!.username,
    ipAddress: sourceIp,
    userAgent,
    authMethod,
  });

  const risk = await computeUserRiskAssessment(req.authUser!.id);
  res.json({ ids: idsResult, risk });
});

apiRouter.post('/security/analyze-risk', requireAuth, async (req: AuthenticatedRequest, res) => {
  try {
    const assessment = await computeUserRiskAssessment(req.authUser!.id);
    res.json(assessment);
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Risk analysis failed.' });
  }
});

apiRouter.post('/ai/assistant', requireAuth, async (req: AuthenticatedRequest, res) => {
  const question = typeof req.body?.question === 'string' ? req.body.question.trim() : '';
  const history = Array.isArray(req.body?.history) ? (req.body.history as AssistantMessage[]).slice(-12) : [];
  const language = typeof req.body?.language === 'string' ? req.body.language : 'en-US';

  if (!question) {
    res.status(400).json({ error: 'Question is required.' });
    return;
  }

  try {
    const result = await askPersonalSecurityAssistant({
      userId: req.authUser!.id,
      question: question.slice(0, 1000),
      history,
      language,
    });
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'AI assistant error.' });
  }
});

// =============================================================================
// ADMIN-ONLY ENDPOINTS (NEVER query vault_items or webauthn_credentials contents)
// =============================================================================
apiRouter.post('/admin/ai-assistant', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const question = typeof req.body?.question === 'string' ? req.body.question.trim() : '';
  const history = Array.isArray(req.body?.history) ? (req.body.history as AssistantMessage[]).slice(-12) : [];

  if (!question) {
    res.status(400).json({ error: 'Question is required.' });
    return;
  }

  try {
    const result = await askAdminSecurityAssistant({
      adminId: req.authUser!.id,
      adminEmail: req.authUser!.email,
      question: question.slice(0, 1500),
      history,
    });
    res.json(result);
  } catch (err) {
    void recordSystemError({
      source: 'ai_provider',
      severity: 'error',
      endpoint: '/api/admin/ai-assistant',
      message: err instanceof Error ? err.message : 'Admin AI assistant error.',
    });
    res.status(500).json({ error: err instanceof Error ? err.message : 'Admin AI assistant error.' });
  }
});

apiRouter.get('/admin/ai/health', requireAdmin, async (_req: AuthenticatedRequest, res) => {
  res.json({
    providers: getAiProviderStatuses(),
    hasConfiguredProvider: hasConfiguredAiProvider(),
    errorSummary: getRecentErrorSummary(),
  });
});

apiRouter.get('/admin/ai/usage', requireAdmin, async (_req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  try {
    const { data, error } = await admin
      .from('ai_usage_logs')
      .select('*')
      .order('created_at', { ascending: false })
      .limit(80);
    if (error) {
      res.json({ logs: [], warning: error.message });
      return;
    }
    res.json({ logs: data || [] });
  } catch (err) {
    res.json({ logs: [], warning: err instanceof Error ? err.message : 'Unable to query ai_usage_logs.' });
  }
});

apiRouter.get('/admin/errors', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const limit = Math.min(200, Math.max(10, Number(req.query.limit) || 60));
  const errors = await getRecentSystemErrors(limit);
  res.json({
    errors,
    summary: getRecentErrorSummary(),
  });
});

apiRouter.post('/admin/ai/intelligent-report', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const windowHours = Math.min(168, Math.max(1, Number(req.body?.windowHours) || 24));
  try {
    const report = await runCompleteIntelligentAnalysis({
      adminId: req.authUser!.id,
      adminEmail: req.authUser!.email,
      windowHours,
    });

    await admin.from('admin_audit_logs').insert({
      admin_id: req.authUser!.id,
      admin_email: req.authUser!.email,
      action: 'RUN_AI_INTELLIGENT_AUDIT',
      details: `Executed 15-section AI Intelligent system audit (${report.engineMode}, status=${report.overallStatus}, proposals=${report.proposedActions.length}).`,
    });

    res.json(report);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Failed to generate AI Intelligent report.';
    void recordSystemError({
      source: 'ai_provider',
      severity: 'error',
      endpoint: '/api/admin/ai/intelligent-report',
      message: msg,
    });
    res.status(500).json({ error: msg });
  }
});

apiRouter.get('/admin/ai/proposals', requireAdmin, async (_req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  try {
    const { data, error } = await admin
      .from('ai_action_proposals')
      .select('*')
      .order('created_at', { ascending: false })
      .limit(50);
    if (error) {
      res.json({ proposals: [], warning: error.message });
      return;
    }
    res.json({ proposals: data || [] });
  } catch {
    res.json({ proposals: [] });
  }
});

apiRouter.post('/admin/ai/proposals/:proposalId/approve', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const rawId = req.params.proposalId;
  const proposalId = (Array.isArray(rawId) ? rawId[0] : rawId || '').trim();
  const confirmed = Boolean(req.body?.confirmed);

  if (!isValidUuid(proposalId)) {
    res.status(400).json({ error: 'Invalid AI proposal identifier format.' });
    return;
  }
  if (!confirmed) {
    res.status(400).json({ error: 'Explicit administrator confirmation (`confirmed: true`) is required.' });
    return;
  }

  const { data: proposal, error: fetchErr } = await admin
    .from('ai_action_proposals')
    .select('*')
    .eq('id', proposalId)
    .single();

  if (fetchErr || !proposal) {
    res.status(404).json({ error: 'AI action proposal not found.' });
    return;
  }

  if (proposal.status !== 'pending') {
    res.status(409).json({ error: `Proposal is already in '${proposal.status}' state.` });
    return;
  }

  if (proposal.expires_at && new Date(proposal.expires_at).getTime() < Date.now()) {
    await admin.from('ai_action_proposals').update({ status: 'expired' }).eq('id', proposalId);
    res.status(410).json({ error: 'This AI proposal has expired. Run AI analysis again to generate a fresh proposal.' });
    return;
  }

  const nowIso = new Date().toISOString();
  const payload = (proposal.proposed_payload || {}) as Record<string, unknown>;
  const actionType = proposal.action_type as AiActionType;
  let execResult = '';

  try {
    if (actionType === 'block_ip') {
      const ip = String(payload.ipAddress || proposal.target_id || '').trim();
      const reason = String(payload.reason || proposal.purpose || 'Approved AI containment proposal').slice(0, 240);
      if (!isValidIpAddress(ip)) throw new Error('Invalid target IP address in proposal.');
      const { data: blockedRow, error: bErr } = await admin
        .from('blocked_ips')
        .upsert({ ip_address: ip, reason, blocked_by: req.authUser!.email, is_active: true }, { onConflict: 'ip_address' })
        .select('*')
        .single();
      if (bErr) throw new Error(bErr.message);
      if (blockedRow) realtimeBus.emitAdminEvent('blocked_ip_updated', { action: 'blocked', record: blockedRow });
      execResult = `Blocked IP ${ip}`;
    } else if (actionType === 'unblock_ip') {
      const ip = String(payload.ipAddress || proposal.target_id || '').trim();
      if (!isValidIpAddress(ip)) throw new Error('Invalid target IP address in proposal.');
      await admin.from('blocked_ips').update({ is_active: false }).eq('ip_address', ip);
      clearMemoryBlockedIp(ip);
      realtimeBus.emitAdminEvent('blocked_ip_updated', { action: 'unblocked', ipAddress: ip });
      execResult = `Unblocked IP ${ip}`;
    } else if (actionType === 'update_user_status') {
      const targetUserId = String(payload.userId || proposal.target_id || '').trim();
      const status = String(payload.status || '').trim();
      if (!isValidUuid(targetUserId) || !['approved', 'suspended', 'revoked', 'rejected'].includes(status)) {
        throw new Error('Invalid target userId or status in proposal.');
      }
      if (targetUserId === req.authUser!.id && status !== 'approved') {
        throw new Error('Administrators cannot suspend or revoke their own account.');
      }
      const { data: updatedProf, error: uErr } = await admin
        .from('profiles')
        .update({
          status,
          approved_at: status === 'approved' ? nowIso : undefined,
          revoked_at: status === 'suspended' || status === 'revoked' ? nowIso : null,
        })
        .eq('id', targetUserId)
        .select('*')
        .single();
      if (uErr) throw new Error(uErr.message);
      if (status === 'suspended' || status === 'revoked') {
        await admin.from('user_sessions').update({ is_active: false, revoked_at: nowIso }).eq('user_id', targetUserId).eq('is_active', true);
      }
      if (updatedProf) realtimeBus.emitAdminEvent('user_updated', { action: 'status_changed', profile: sanitizeProfileRecord(updatedProf) });
      execResult = `Updated user ${targetUserId} status to ${status}`;
    } else if (actionType === 'update_user_role') {
      const targetUserId = String(payload.userId || proposal.target_id || '').trim();
      const role = String(payload.role || '').trim();
      if (!isValidUuid(targetUserId) || !['user', 'admin'].includes(role)) {
        throw new Error('Invalid target userId or role in proposal.');
      }
      if (targetUserId === req.authUser!.id && role !== 'admin') {
        throw new Error('Administrators cannot demote their own account.');
      }
      const { data: updatedProf, error: rErr } = await admin
        .from('profiles')
        .update({ role, role_granted_by: req.authUser!.id, role_granted_at: nowIso })
        .eq('id', targetUserId)
        .select('*')
        .single();
      if (rErr) throw new Error(rErr.message);
      if (updatedProf) realtimeBus.emitAdminEvent('user_updated', { action: 'role_changed', profile: sanitizeProfileRecord(updatedProf) });
      execResult = `Updated user ${targetUserId} role to ${role}`;
    } else if (actionType === 'toggle_lockdown') {
      const enabled = Boolean(payload.enabled);
      const reason = String(payload.reason || proposal.purpose || 'Approved AI lockdown proposal').slice(0, 240);
      const nextState = {
        emergency_lockdown: enabled,
        lockdown_reason: enabled ? reason : null,
        activated_by_email: enabled ? req.authUser!.email : null,
        activated_at: enabled ? nowIso : null,
      };
      setMemoryLockdownState(nextState);
      realtimeBus.emitAdminEvent('lockdown_updated', nextState);
      await admin.from('system_security_state').upsert({ id: 1, ...nextState, activated_by: enabled ? req.authUser!.id : null, updated_at: nowIso });
      execResult = `Emergency lockdown ${enabled ? 'ACTIVATED' : 'LIFTED'}`;
    } else if (actionType === 'update_firewall_config') {
      const updated = setMemorySecurityConfig({
        firewall_enabled: payload.firewall_enabled !== undefined ? Boolean(payload.firewall_enabled) : undefined,
        ids_enabled: payload.ids_enabled !== undefined ? Boolean(payload.ids_enabled) : undefined,
      });
      await admin.from('system_security_state').upsert({
        id: 1,
        firewall_enabled: updated.firewall_enabled,
        ids_enabled: updated.ids_enabled,
        firewall_rules: updated.firewall_rules,
        updated_at: nowIso,
      });
      realtimeBus.emitAdminEvent('security_config_updated', updated as unknown as Record<string, unknown>);
      execResult = `Updated gateway config (Firewall=${updated.firewall_enabled}, IDS=${updated.ids_enabled})`;
    } else if (actionType === 'resolve_ids_alert') {
      const alertId = String(payload.alertId || proposal.target_id || '').trim();
      if (!isValidUuid(alertId)) throw new Error('Invalid alertId in proposal.');
      const { data: resolvedRow, error: aErr } = await admin
        .from('ids_alerts')
        .update({ resolved: true, resolved_by: req.authUser!.id, resolved_at: nowIso })
        .eq('id', alertId)
        .select('*')
        .single();
      if (aErr) throw new Error(aErr.message);
      if (resolvedRow) realtimeBus.emitAdminEvent('ids_alert_resolved', resolvedRow as Record<string, unknown>);
      execResult = `Resolved IDS alert ${alertId}`;
    } else {
      throw new Error(`Unsupported AI action type: ${actionType}`);
    }

    const { data: updatedProposal } = await admin
      .from('ai_action_proposals')
      .update({
        status: 'executed',
        decision_by: req.authUser!.id,
        decision_at: nowIso,
        execution_result: execResult,
      })
      .eq('id', proposalId)
      .select('*')
      .single();

    await admin.from('admin_audit_logs').insert({
      admin_id: req.authUser!.id,
      admin_email: req.authUser!.email,
      action: 'AI_PROPOSAL_APPROVED_EXECUTED',
      details: `Approved & executed AI proposal (${actionType}): ${execResult}.`,
    });

    if (updatedProposal) {
      realtimeBus.emitAdminEvent('ai_proposal_updated', { action: 'executed', proposal: updatedProposal });
    }

    res.json({ ok: true, executionResult: execResult, proposal: updatedProposal });
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : 'Proposal execution failed.';
    await admin
      .from('ai_action_proposals')
      .update({
        status: 'failed',
        decision_by: req.authUser!.id,
        decision_at: nowIso,
        execution_result: errMsg,
      })
      .eq('id', proposalId);
    res.status(400).json({ error: errMsg });
  }
});

apiRouter.post('/admin/ai/proposals/:proposalId/reject', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const rawId = req.params.proposalId;
  const proposalId = (Array.isArray(rawId) ? rawId[0] : rawId || '').trim();
  if (!isValidUuid(proposalId)) {
    res.status(400).json({ error: 'Invalid AI proposal identifier format.' });
    return;
  }

  const nowIso = new Date().toISOString();
  const { data: updated, error } = await admin
    .from('ai_action_proposals')
    .update({
      status: 'rejected',
      decision_by: req.authUser!.id,
      decision_at: nowIso,
      execution_result: 'Rejected by administrator.',
    })
    .eq('id', proposalId)
    .eq('status', 'pending')
    .select('*')
    .single();

  if (error || !updated) {
    res.status(404).json({ error: 'Pending AI proposal not found.' });
    return;
  }

  await admin.from('admin_audit_logs').insert({
    admin_id: req.authUser!.id,
    admin_email: req.authUser!.email,
    action: 'AI_PROPOSAL_REJECTED',
    details: `Rejected AI proposal ${proposalId} (${updated.action_type}: ${updated.target_label}).`,
  });

  realtimeBus.emitAdminEvent('ai_proposal_updated', { action: 'rejected', proposal: updated });
  res.json({ ok: true, proposal: updated });
});

// Real-time Server-Sent Events (SSE) stream for Admin Portal live telemetry
apiRouter.get('/admin/events/stream', requireAdmin, async (req: AuthenticatedRequest, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  if (typeof res.flushHeaders === 'function') {
    res.flushHeaders();
  }

  const lockdown = await getSystemLockdownState();
  const initialPayload = JSON.stringify({
    kind: 'connected',
    timestamp: new Date().toISOString(),
    payload: { lockdown, adminEmail: req.authUser!.email },
  });
  res.write(`event: connected\ndata: ${initialPayload}\n\n`);

  const unsubscribe = realtimeBus.subscribeAdmin((evt) => {
    try {
      res.write(`id: ${evt.id}\nevent: ${evt.kind}\ndata: ${JSON.stringify(evt)}\n\n`);
    } catch {
      // Stream closed
    }
  });

  const keepaliveTimer = setInterval(() => {
    try {
      res.write(`: keepalive ${Date.now()}\n\n`);
    } catch {
      // Ignore closed stream
    }
  }, 25_000);

  req.on('close', () => {
    clearInterval(keepaliveTimer);
    unsubscribe();
  });
});

apiRouter.get('/admin/ids/analysis', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const windowHours = Math.min(168, Math.max(1, Number(req.query.windowHours) || 24));
  try {
    const snapshot = await analyzeRealIdsTelemetry(windowHours);
    res.json(snapshot);
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to analyze IDS telemetry.' });
  }
});

apiRouter.post('/admin/ids/analyze', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const windowHours = Math.min(168, Math.max(1, Number(req.body?.windowHours) || 24));
  try {
    const analysis = await computeAdminIdsIntelligenceAnalysis(req.authUser!.email, windowHours);
    res.json(analysis);
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Intelligent IDS analysis failed.' });
  }
});

apiRouter.get('/admin/traffic', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const limit = Math.min(500, Math.max(10, Number(req.query.limit) || 120));
  try {
    const snapshot = await getTrafficSnapshot(limit);
    res.json(snapshot);
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to read API traffic telemetry.' });
  }
});

apiRouter.get('/admin/firewall/config', requireAdmin, async (_req: AuthenticatedRequest, res) => {
  const config = await getSystemSecurityConfig();
  res.json(config);
});

apiRouter.post('/admin/firewall/config', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const body = (req.body || {}) as {
    firewall_enabled?: boolean;
    ids_enabled?: boolean;
    firewall_rules?: Partial<FirewallRulesConfig>;
    rate_limit_general?: number;
    rate_limit_sensitive?: number;
  };

  const updated = setMemorySecurityConfig({
    firewall_enabled: body.firewall_enabled,
    ids_enabled: body.ids_enabled,
    firewall_rules: body.firewall_rules as FirewallRulesConfig | undefined,
    rate_limit_general: body.rate_limit_general,
    rate_limit_sensitive: body.rate_limit_sensitive,
  });

  const nowIso = new Date().toISOString();
  let persistedToDb = false;
  let dbWarning: string | null = null;

  try {
    const { error } = await admin.from('system_security_state').upsert({
      id: 1,
      firewall_enabled: updated.firewall_enabled,
      ids_enabled: updated.ids_enabled,
      firewall_rules: updated.firewall_rules,
      rate_limit_general: updated.rate_limit_general,
      rate_limit_sensitive: updated.rate_limit_sensitive,
      updated_at: nowIso,
    });
    if (error) {
      dbWarning = `Applied to active gateway memory; DB persistence skipped (${error.message}). Apply migration 006 for persistent storage across restarts.`;
    } else {
      persistedToDb = true;
    }
  } catch (err) {
    dbWarning = `Applied to active gateway memory; DB persistence skipped (${err instanceof Error ? err.message : 'unknown'}).`;
  }

  await admin.from('admin_audit_logs').insert({
    admin_id: req.authUser!.id,
    admin_email: req.authUser!.email,
    action: 'FIREWALL_CONFIG_UPDATED',
    details: `Firewall=${updated.firewall_enabled ? 'ON' : 'OFF'}, IDS=${updated.ids_enabled ? 'ON' : 'OFF'}, RateLimit=${updated.rate_limit_general}/${updated.rate_limit_sensitive} req/min.`,
  });

  const { data: secRow } = await admin
    .from('security_events')
    .insert({
      user_id: req.authUser!.id,
      layer: 'firewall',
      event_type: 'FIREWALL_RULES_UPDATED',
      status: updated.firewall_enabled ? 'success' : 'warning',
      severity: updated.firewall_enabled ? 'low' : 'high',
      actor: req.authUser!.email,
      details: `Updated gateway configuration: Firewall ${updated.firewall_enabled ? 'enabled' : 'disabled'}, IDS ${updated.ids_enabled ? 'enabled' : 'disabled'}.`,
      ip_address: extractClientIp(req),
    })
    .select('*')
    .single();

  if (secRow) {
    realtimeBus.emitAdminEvent('security_event', secRow as Record<string, unknown>);
  }
  realtimeBus.emitAdminEvent('security_config_updated', updated as unknown as Record<string, unknown>);

  res.json({ ok: true, config: updated, persistedToDb, dbWarning });
});

apiRouter.post('/admin/ids/controlled-test', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const sourceIp = extractClientIp(req);
  const alert = await recordAndBroadcastIdsAlert({
    userId: req.authUser!.id,
    alertType: 'IDS_CONTROLLED_SELF_TEST',
    severity: 'low',
    sourceIp,
    category: 'Controlled Diagnostic Test',
    requestRef: 'POST /api/admin/ids/controlled-test',
    description: `Administrator ${req.authUser!.email} ran a controlled diagnostic test of the Intelligent IDS telemetry & SSE pipeline. This is NOT an intrusion.`,
    actionTaken: 'Diagnostic event emitted & recorded with is_test_event=true',
    recommendedResponse: 'Confirm receipt in IDS Alerts and mark resolved.',
    metadata: {
      is_test_event: true,
      triggered_by: req.authUser!.email,
    },
  });

  if (!alert) {
    res.status(500).json({ error: 'Unable to persist controlled IDS diagnostic event to database.' });
    return;
  }

  await admin.from('admin_audit_logs').insert({
    admin_id: req.authUser!.id,
    admin_email: req.authUser!.email,
    action: 'IDS_CONTROLLED_DIAGNOSTIC_TEST',
    details: `Triggered tagged controlled IDS diagnostic self-test (${String(alert.id || '')}).`,
  });

  res.status(201).json({ ok: true, alert });
});

apiRouter.get('/admin/overview', requireAdmin, async (_req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;

  const [
    profilesRes,
    requestsRes,
    idsAlertsRes,
    firewallEventsRes,
    blockedIpsRes,
    loginHistoryRes,
    auditLogsRes,
    securityEventsRes,
    proposalsRes,
    lockdown,
    secConfig,
    idsAnalysis,
    trafficSummary,
    recentErrors,
  ] = await Promise.all([
    admin.from('profiles').select('*').order('created_at', { ascending: false }),
    admin.from('access_requests').select('*').order('created_at', { ascending: false }).limit(150),
    admin.from('ids_alerts').select('*').order('created_at', { ascending: false }).limit(150),
    admin.from('firewall_events').select('*').order('created_at', { ascending: false }).limit(150),
    admin.from('blocked_ips').select('*').order('created_at', { ascending: false }).limit(100),
    admin.from('login_history').select('*').order('created_at', { ascending: false }).limit(120),
    admin.from('admin_audit_logs').select('*').order('created_at', { ascending: false }).limit(100),
    admin.from('security_events').select('*').order('created_at', { ascending: false }).limit(120),
    admin.from('ai_action_proposals').select('*').order('created_at', { ascending: false }).limit(40),
    getSystemLockdownState(),
    getSystemSecurityConfig(),
    analyzeRealIdsTelemetry(24),
    getTrafficSnapshot(120),
    getRecentSystemErrors(40),
  ]);

  if (profilesRes.error) {
    res.status(500).json({ error: `Failed to query registered users: ${profilesRes.error.message}` });
    return;
  }

  const dedupedUsersMap = new Map<string, ReturnType<typeof sanitizeProfileRecord>>();
  for (const row of profilesRes.data || []) {
    if (row && typeof row.id === 'string' && !dedupedUsersMap.has(row.id)) {
      dedupedUsersMap.set(row.id, sanitizeProfileRecord(row as Record<string, unknown>));
    }
  }

  res.json({
    users: Array.from(dedupedUsersMap.values()),
    requests: requestsRes.data || [],
    idsAlerts: idsAlertsRes.data || [],
    firewallEvents: firewallEventsRes.data || [],
    blockedIps: blockedIpsRes.data || [],
    loginHistory: loginHistoryRes.data || [],
    auditLogs: auditLogsRes.data || [],
    securityEvents: securityEventsRes.data || [],
    aiProposals: proposalsRes.error ? [] : proposalsRes.data || [],
    systemLockdown: lockdown,
    systemSecurityConfig: secConfig,
    idsAnalysis,
    trafficSummary,
    aiProviders: getAiProviderStatuses(),
    errorSummary: getRecentErrorSummary(),
    recentErrors,
  });
});

apiRouter.post('/admin/lockdown', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const enabled = Boolean(req.body?.enabled);
  const confirmed = Boolean(req.body?.confirmed);
  const reason =
    typeof req.body?.reason === 'string' && req.body.reason.trim()
      ? req.body.reason.trim().slice(0, 240)
      : enabled
      ? 'Emergency lockdown activated by administrator'
      : 'Emergency lockdown lifted by administrator';

  if (!confirmed) {
    res.status(400).json({ error: 'Administrator confirmation is required to toggle Emergency Security Lockdown.' });
    return;
  }

  const nowIso = new Date().toISOString();
  const nextState = {
    emergency_lockdown: enabled,
    lockdown_reason: enabled ? reason : null,
    activated_by_email: enabled ? req.authUser!.email : null,
    activated_at: enabled ? nowIso : null,
  };

  setMemoryLockdownState(nextState);
  realtimeBus.emitAdminEvent('lockdown_updated', nextState);

  let persistedToDb = true;
  try {
    const { error: persistErr } = await admin.from('system_security_state').upsert({
      id: 1,
      emergency_lockdown: enabled,
      lockdown_reason: nextState.lockdown_reason,
      activated_by: enabled ? req.authUser!.id : null,
      activated_by_email: nextState.activated_by_email,
      activated_at: nextState.activated_at,
      updated_at: nowIso,
    });
    if (persistErr) persistedToDb = false;
  } catch {
    persistedToDb = false;
  }

  if (enabled) {
    // Revoke all non-admin active sessions during emergency lockdown
    const { data: nonAdminUsers } = await admin
      .from('profiles')
      .select('id')
      .neq('role', 'admin');
    const nonAdminIds = (nonAdminUsers || []).map((u) => u.id);
    if (nonAdminIds.length > 0) {
      await admin
        .from('user_sessions')
        .update({ is_active: false, revoked_at: nowIso })
        .in('user_id', nonAdminIds)
        .eq('is_active', true);
    }
  }

  await admin.from('admin_audit_logs').insert({
    admin_id: req.authUser!.id,
    admin_email: req.authUser!.email,
    action: enabled ? 'EMERGENCY_LOCKDOWN_ACTIVATED' : 'EMERGENCY_LOCKDOWN_LIFTED',
    details: `${req.authUser!.email} ${enabled ? 'activated' : 'lifted'} Emergency Security Lockdown: ${reason}`,
  });

  const { data: secRow } = await admin
    .from('security_events')
    .insert({
      user_id: req.authUser!.id,
      layer: 'firewall',
      event_type: enabled ? 'EMERGENCY_LOCKDOWN_ON' : 'EMERGENCY_LOCKDOWN_OFF',
      status: enabled ? 'error' : 'success',
      severity: enabled ? 'critical' : 'low',
      actor: req.authUser!.email,
      details: reason,
      ip_address: extractClientIp(req),
    })
    .select('*')
    .single();
  if (secRow) realtimeBus.emitAdminEvent('security_event', secRow as Record<string, unknown>);

  res.json({ ok: true, systemLockdown: nextState, persistedToDb });
});

apiRouter.post('/admin/users/:userId/status', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const rawUserId = req.params.userId;
  const userId = (Array.isArray(rawUserId) ? rawUserId[0] : rawUserId || '').trim();
  const { status, requestId } = req.body as {
    status?: 'approved' | 'rejected' | 'revoked' | 'suspended';
    requestId?: string;
  };

  if (!isValidUuid(userId)) {
    res.status(400).json({ error: 'Invalid target user identifier format.' });
    return;
  }

  if (requestId !== undefined && !isValidUuid(requestId)) {
    res.status(400).json({ error: 'Invalid access request identifier format.' });
    return;
  }

  if (!status || !['approved', 'rejected', 'revoked', 'suspended'].includes(status)) {
    res.status(400).json({ error: 'Invalid target account status.' });
    return;
  }

  if (userId === req.authUser!.id && status !== 'approved') {
    res.status(400).json({ error: 'Administrators cannot revoke or suspend their own active account.' });
    return;
  }

  let { data: targetProfile } = await admin
    .from('profiles')
    .select('*')
    .eq('id', userId)
    .maybeSingle();

  // Self-heal missing profile rows if trigger handle_new_user did not fire during registration
  if (!targetProfile) {
    const [{ data: authLookup }, { data: reqLookup }] = await Promise.all([
      admin.auth.admin.getUserById(userId),
      admin
        .from('access_requests')
        .select('username, email')
        .eq('user_id', userId)
        .order('created_at', { ascending: false })
        .limit(1)
        .maybeSingle(),
    ]);

    const resolvedEmail = authLookup?.user?.email || reqLookup?.email;
    if (!resolvedEmail) {
      res.status(404).json({ error: 'Target user account does not exist in authentication records.' });
      return;
    }

    const ensured = await ensureUserProfileAndRequest({
      admin,
      userId,
      email: resolvedEmail,
      preferredUsername:
        reqLookup?.username ||
        (authLookup?.user?.user_metadata?.username as string | undefined) ||
        undefined,
      initialStatus: 'pending',
    });
    targetProfile = ensured.profileRow;
  }

  const nowIso = new Date().toISOString();
  const updatePayload: Record<string, unknown> = { status };
  if (status === 'approved') {
    updatePayload.approved_at = nowIso;
    updatePayload.revoked_at = null;
  } else if (status === 'revoked' || status === 'suspended') {
    updatePayload.revoked_at = nowIso;
    await admin
      .from('user_sessions')
      .update({ is_active: false, revoked_at: nowIso })
      .eq('user_id', userId)
      .eq('is_active', true);
  }

  const { data: updatedProfile, error: updateErr } = await admin
    .from('profiles')
    .update(updatePayload)
    .eq('id', userId)
    .select('*')
    .single();

  if (updateErr || !updatedProfile) {
    res.status(500).json({ error: updateErr?.message || 'Failed to update profile status.' });
    return;
  }

  // Confirm user email automatically upon explicit administrator approval so approved users can log in reliably
  if (status === 'approved') {
    await admin.auth.admin.updateUserById(userId, { email_confirm: true }).catch(() => null);
  }

  let updatedRequest: Record<string, unknown> | null = null;
  if (requestId && (status === 'approved' || status === 'rejected')) {
    const { data: reqRow } = await admin
      .from('access_requests')
      .update({
        status,
        reviewed_by: req.authUser!.id,
        reviewed_at: nowIso,
      })
      .eq('id', requestId)
      .select('*')
      .maybeSingle();
    updatedRequest = reqRow;
  } else if (status === 'approved' || status === 'rejected') {
    const { data: reqRows } = await admin
      .from('access_requests')
      .update({
        status,
        reviewed_by: req.authUser!.id,
        reviewed_at: nowIso,
      })
      .eq('user_id', userId)
      .eq('status', 'pending')
      .select('*');
    updatedRequest = reqRows?.[0] || null;
  }

  await admin.from('admin_audit_logs').insert({
    admin_id: req.authUser!.id,
    admin_email: req.authUser!.email,
    action: `USER_STATUS_${status.toUpperCase()}`,
    target_user_id: targetProfile.id,
    target_username: targetProfile.username,
    details: `Administrator ${req.authUser!.email} changed @${targetProfile.username} status to ${status}.`,
  });

  const { data: secRow } = await admin
    .from('security_events')
    .insert({
      user_id: targetProfile.id,
      layer: 'auth',
      event_type: `ACCOUNT_${status.toUpperCase()}`,
      status: status === 'approved' ? 'success' : 'warning',
      severity: status === 'revoked' || status === 'suspended' ? 'high' : 'low',
      actor: req.authUser!.email,
      details: `Account status updated to ${status} by administrator.`,
    })
    .select('*')
    .single();

  const safeProfile = sanitizeProfileRecord(updatedProfile as Record<string, unknown>);
  realtimeBus.emitAdminEvent('user_updated', {
    action: 'status_changed',
    profile: safeProfile,
  });
  if (updatedRequest) {
    realtimeBus.emitAdminEvent('access_request', updatedRequest);
  }
  if (secRow) {
    realtimeBus.emitAdminEvent('security_event', secRow as Record<string, unknown>);
  }

  res.json({ ok: true, userId, status, profile: safeProfile, request: updatedRequest });
});

apiRouter.post('/admin/ids-alerts/:alertId/resolve', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const rawAlertId = req.params.alertId;
  const alertId = (Array.isArray(rawAlertId) ? rawAlertId[0] : rawAlertId || '').trim();

  if (!isValidUuid(alertId)) {
    res.status(400).json({ error: 'Invalid IDS alert identifier format.' });
    return;
  }

  const resolvedAt = new Date().toISOString();
  const { data: resolvedRow, error } = await admin
    .from('ids_alerts')
    .update({
      resolved: true,
      resolved_by: req.authUser!.id,
      resolved_at: resolvedAt,
    })
    .eq('id', alertId)
    .select('*')
    .single();

  if (error) {
    res.status(500).json({ error: error.message });
    return;
  }

  await admin.from('admin_audit_logs').insert({
    admin_id: req.authUser!.id,
    admin_email: req.authUser!.email,
    action: 'IDS_ALERT_RESOLVED',
    details: `Resolved IDS alert ${alertId}.`,
  });

  if (resolvedRow) {
    realtimeBus.emitAdminEvent('ids_alert_resolved', resolvedRow as Record<string, unknown>);
  }

  res.json({ ok: true, alert: resolvedRow });
});

apiRouter.post('/admin/blocked-ips', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const ipAddress = typeof req.body?.ipAddress === 'string' ? req.body.ipAddress.trim() : '';
  const reason =
    typeof req.body?.reason === 'string' && req.body.reason.trim()
      ? req.body.reason.trim().slice(0, 240)
      : 'Manually blocked by administrator';

  if (!isValidIpAddress(ipAddress)) {
    res.status(400).json({ error: 'Provide a valid IPv4 or IPv6 address.' });
    return;
  }

  const { data: blockedRow, error } = await admin
    .from('blocked_ips')
    .upsert(
      {
        ip_address: ipAddress,
        reason,
        blocked_by: req.authUser!.email,
        is_active: true,
      },
      { onConflict: 'ip_address' }
    )
    .select('*')
    .single();

  if (error) {
    res.status(500).json({ error: error.message });
    return;
  }

  await admin.from('admin_audit_logs').insert({
    admin_id: req.authUser!.id,
    admin_email: req.authUser!.email,
    action: 'FIREWALL_IP_BLOCKED',
    details: `Blocked IP ${ipAddress}: ${reason}`,
  });

  if (blockedRow) {
    realtimeBus.emitAdminEvent('blocked_ip_updated', {
      action: 'blocked',
      record: blockedRow,
    });
  }

  res.json({ ok: true, record: blockedRow });
});

apiRouter.post('/admin/blocked-ips/unblock', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const ipAddress = typeof req.body?.ipAddress === 'string' ? req.body.ipAddress.trim() : '';

  if (!isValidIpAddress(ipAddress)) {
    res.status(400).json({ error: 'Provide a valid IPv4 or IPv6 address to unblock.' });
    return;
  }

  const { data: unblockedRow, error } = await admin
    .from('blocked_ips')
    .update({ is_active: false })
    .eq('ip_address', ipAddress)
    .select('*')
    .maybeSingle();
  if (error) {
    res.status(500).json({ error: error.message });
    return;
  }
  clearMemoryBlockedIp(ipAddress);

  await admin.from('admin_audit_logs').insert({
    admin_id: req.authUser!.id,
    admin_email: req.authUser!.email,
    action: 'FIREWALL_IP_UNBLOCKED',
    details: `Unblocked IP ${ipAddress}`,
  });

  realtimeBus.emitAdminEvent('blocked_ip_updated', {
    action: 'unblocked',
    ipAddress,
    record: unblockedRow,
  });

  res.json({ ok: true, ipAddress });
});

apiRouter.delete('/admin/blocked-ips/:ipAddress', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const rawIpParam = req.params.ipAddress;
  let ipAddress = '';
  try {
    ipAddress = decodeURIComponent(Array.isArray(rawIpParam) ? rawIpParam[0] || '' : rawIpParam || '').trim();
  } catch {
    res.status(400).json({ error: 'Invalid IP address encoding.' });
    return;
  }

  if (!isValidIpAddress(ipAddress)) {
    res.status(400).json({ error: 'Provide a valid IPv4 or IPv6 address to unblock.' });
    return;
  }

  const { data: unblockedRow, error } = await admin
    .from('blocked_ips')
    .update({ is_active: false })
    .eq('ip_address', ipAddress)
    .select('*')
    .maybeSingle();
  if (error) {
    res.status(500).json({ error: error.message });
    return;
  }
  clearMemoryBlockedIp(ipAddress);

  await admin.from('admin_audit_logs').insert({
    admin_id: req.authUser!.id,
    admin_email: req.authUser!.email,
    action: 'FIREWALL_IP_UNBLOCKED',
    details: `Unblocked IP ${ipAddress}`,
  });

  realtimeBus.emitAdminEvent('blocked_ip_updated', {
    action: 'unblocked',
    ipAddress,
    record: unblockedRow,
  });

  res.json({ ok: true, ipAddress });
});

// =============================================================================
// ADMIN USER LIFECYCLE, ROLE GOVERNANCE & ADMIN THEME PERSISTENCE
// =============================================================================
apiRouter.post('/admin/preferences/theme', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const adminTheme = req.body?.adminTheme;
  if (!['light', 'dark', 'system'].includes(adminTheme)) {
    res.status(400).json({ error: 'Invalid admin theme preference.' });
    return;
  }
  const { error } = await admin
    .from('user_settings')
    .upsert({ user_id: req.authUser!.id, admin_theme: adminTheme }, { onConflict: 'user_id' });
  if (error) {
    res.json({ ok: true, adminTheme, persistedToDb: false, warning: error.message });
    return;
  }
  res.json({ ok: true, adminTheme, persistedToDb: true });
});

apiRouter.post('/admin/users/create', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const username = typeof req.body?.username === 'string' ? req.body.username.trim().toLowerCase() : '';
  const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const role = req.body?.role === 'admin' ? 'admin' : 'user';
  const status = req.body?.status === 'pending' ? 'pending' : 'approved';

  if (!/^[a-z0-9_]{3,24}$/.test(username)) {
    res.status(400).json({ error: 'Username must be 3-24 lowercase letters, numbers, or underscores.' });
    return;
  }
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    res.status(400).json({ error: 'Provide a valid email address.' });
    return;
  }
  if (password.length < 8) {
    res.status(400).json({ error: 'Temporary password must be at least 8 characters.' });
    return;
  }

  const { data: existingEmail } = await admin.from('profiles').select('id').ilike('email', email).maybeSingle();
  if (existingEmail) {
    res.status(409).json({ error: `Email ${email} is already registered.` });
    return;
  }
  const { data: existingUsername } = await admin.from('profiles').select('id').ilike('username', username).maybeSingle();
  if (existingUsername) {
    res.status(409).json({ error: `Username @${username} is already taken.` });
    return;
  }

  const { data: created, error: createErr } = await admin.auth.admin.createUser({
    email,
    password,
    email_confirm: status === 'approved',
    user_metadata: { username, added_by_admin: req.authUser!.email },
  });

  if (createErr || !created?.user) {
    res.status(400).json({ error: createErr?.message || 'Unable to create auth user.' });
    return;
  }

  const nowIso = new Date().toISOString();
  const baseProfile = {
    id: created.user.id,
    username,
    email,
    role,
    status,
    approved_at: status === 'approved' ? nowIso : null,
    added_by_admin_id: req.authUser!.id,
    role_granted_by: req.authUser!.id,
    role_granted_at: nowIso,
  };

  let profileRes = await admin.from('profiles').upsert(baseProfile, { onConflict: 'id' }).select('*').single();
  if (profileRes.error && /column|added_by_admin_id|role_granted/i.test(profileRes.error.message)) {
    profileRes = await admin
      .from('profiles')
      .upsert(
        { id: created.user.id, username, email, role, status, approved_at: status === 'approved' ? nowIso : null },
        { onConflict: 'id' }
      )
      .select('*')
      .single();
  }

  if (profileRes.error || !profileRes.data) {
    res.status(500).json({ error: profileRes.error?.message || 'Failed to save user profile.' });
    return;
  }

  await admin.from('user_settings').upsert({ user_id: created.user.id, theme: 'system' }, { onConflict: 'user_id' });

  await admin.from('admin_audit_logs').insert({
    admin_id: req.authUser!.id,
    admin_email: req.authUser!.email,
    action: 'ADMIN_USER_CREATED',
    target_user_id: created.user.id,
    target_username: username,
    details: `Administrator ${req.authUser!.email} provisioned @${username} (${email}) as ${role} (${status}).`,
  });

  const safeProfile = sanitizeProfileRecord(profileRes.data as Record<string, unknown>);
  realtimeBus.emitAdminEvent('user_updated', { action: 'created', profile: safeProfile });
  res.status(201).json({ ok: true, profile: safeProfile });
});

apiRouter.post('/admin/users/:userId/role', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const rawUserId = req.params.userId;
  const userId = (Array.isArray(rawUserId) ? rawUserId[0] : rawUserId || '').trim();
  const role = req.body?.role;

  if (!isValidUuid(userId) || !['user', 'admin'].includes(role)) {
    res.status(400).json({ error: 'Invalid user ID or target role.' });
    return;
  }
  if (userId === req.authUser!.id && role !== 'admin') {
    res.status(400).json({ error: 'Administrators cannot demote their own active administrator role.' });
    return;
  }

  if (role === 'user') {
    const { count: adminCount } = await admin
      .from('profiles')
      .select('*', { count: 'exact', head: true })
      .eq('role', 'admin')
      .eq('status', 'approved')
      .is('deleted_at', null);
    if ((adminCount || 0) <= 1) {
      res.status(400).json({ error: 'Cannot demote the last remaining approved administrator.' });
      return;
    }
  }

  const nowIso = new Date().toISOString();
  let updateRes = await admin
    .from('profiles')
    .update({ role, role_granted_by: req.authUser!.id, role_granted_at: nowIso })
    .eq('id', userId)
    .select('*')
    .single();
  if (updateRes.error && /column|role_granted/i.test(updateRes.error.message)) {
    updateRes = await admin.from('profiles').update({ role }).eq('id', userId).select('*').single();
  }

  if (updateRes.error || !updateRes.data) {
    res.status(404).json({ error: updateRes.error?.message || 'Target user not found.' });
    return;
  }

  await admin.from('admin_audit_logs').insert({
    admin_id: req.authUser!.id,
    admin_email: req.authUser!.email,
    action: `USER_ROLE_${String(role).toUpperCase()}`,
    target_user_id: userId,
    target_username: updateRes.data.username,
    details: `Administrator ${req.authUser!.email} changed @${updateRes.data.username} role to ${role}.`,
  });

  const safeProfile = sanitizeProfileRecord(updateRes.data as Record<string, unknown>);
  realtimeBus.emitAdminEvent('user_updated', { action: 'role_changed', profile: safeProfile });
  res.json({ ok: true, profile: safeProfile });
});

apiRouter.post('/admin/users/:userId/soft-delete', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const rawUserId = req.params.userId;
  const userId = (Array.isArray(rawUserId) ? rawUserId[0] : rawUserId || '').trim();

  if (!isValidUuid(userId)) {
    res.status(400).json({ error: 'Invalid user ID format.' });
    return;
  }
  if (userId === req.authUser!.id) {
    res.status(400).json({ error: 'Administrators cannot deactivate their own active account.' });
    return;
  }

  const nowIso = new Date().toISOString();
  await admin.from('user_sessions').update({ is_active: false, revoked_at: nowIso }).eq('user_id', userId).eq('is_active', true);

  let updateRes = await admin
    .from('profiles')
    .update({ deleted_at: nowIso, deleted_by: req.authUser!.id, status: 'revoked', revoked_at: nowIso })
    .eq('id', userId)
    .select('*')
    .single();
  if (updateRes.error && /column|deleted_at|deleted_by/i.test(updateRes.error.message)) {
    updateRes = await admin
      .from('profiles')
      .update({ status: 'revoked', revoked_at: nowIso })
      .eq('id', userId)
      .select('*')
      .single();
  }

  if (updateRes.error || !updateRes.data) {
    res.status(404).json({ error: updateRes.error?.message || 'User not found.' });
    return;
  }

  await admin.from('admin_audit_logs').insert({
    admin_id: req.authUser!.id,
    admin_email: req.authUser!.email,
    action: 'USER_SOFT_DELETED',
    target_user_id: userId,
    target_username: updateRes.data.username,
    details: `Administrator ${req.authUser!.email} soft-deleted/deactivated @${updateRes.data.username}.`,
  });

  const safeProfile = sanitizeProfileRecord(updateRes.data as Record<string, unknown>);
  realtimeBus.emitAdminEvent('user_updated', { action: 'soft_deleted', profile: safeProfile });
  res.json({ ok: true, profile: safeProfile });
});

apiRouter.post('/admin/users/:userId/restore', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const rawUserId = req.params.userId;
  const userId = (Array.isArray(rawUserId) ? rawUserId[0] : rawUserId || '').trim();
  if (!isValidUuid(userId)) {
    res.status(400).json({ error: 'Invalid user ID format.' });
    return;
  }

  const nowIso = new Date().toISOString();
  let updateRes = await admin
    .from('profiles')
    .update({ deleted_at: null, deleted_by: null, status: 'approved', approved_at: nowIso, revoked_at: null })
    .eq('id', userId)
    .select('*')
    .single();
  if (updateRes.error && /column|deleted_at|deleted_by/i.test(updateRes.error.message)) {
    updateRes = await admin
      .from('profiles')
      .update({ status: 'approved', approved_at: nowIso, revoked_at: null })
      .eq('id', userId)
      .select('*')
      .single();
  }

  if (updateRes.error || !updateRes.data) {
    res.status(404).json({ error: updateRes.error?.message || 'User not found.' });
    return;
  }

  await admin.from('admin_audit_logs').insert({
    admin_id: req.authUser!.id,
    admin_email: req.authUser!.email,
    action: 'USER_RESTORED',
    target_user_id: userId,
    target_username: updateRes.data.username,
    details: `Administrator ${req.authUser!.email} restored @${updateRes.data.username} to approved status.`,
  });

  const safeProfile = sanitizeProfileRecord(updateRes.data as Record<string, unknown>);
  realtimeBus.emitAdminEvent('user_updated', { action: 'restored', profile: safeProfile });
  res.json({ ok: true, profile: safeProfile });
});

apiRouter.delete('/admin/users/:userId', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const rawUserId = req.params.userId;
  const userId = (Array.isArray(rawUserId) ? rawUserId[0] : rawUserId || '').trim();
  const confirmed = Boolean(req.body?.confirmed || req.query.confirmed === 'true');

  if (!isValidUuid(userId)) {
    res.status(400).json({ error: 'Invalid user ID format.' });
    return;
  }
  if (!confirmed) {
    res.status(400).json({ error: 'Explicit confirmation is required before permanently deleting a user account.' });
    return;
  }
  if (userId === req.authUser!.id) {
    res.status(400).json({ error: 'Administrators cannot permanently delete their own active account.' });
    return;
  }

  const { data: targetProfile } = await admin.from('profiles').select('id, username, email').eq('id', userId).maybeSingle();

  // Remove any owner album objects in Storage (metadata/paths only, never inspected)
  try {
    const { data: storedFiles } = await admin.storage.from('user-albums').list(userId, { limit: 1000 });
    if (storedFiles && storedFiles.length > 0) {
      await admin.storage
        .from('user-albums')
        .remove(storedFiles.map((f) => `${userId}/${f.name}`));
    }
  } catch {
    // Non-blocking storage cleanup
  }

  const { error: authDelErr } = await admin.auth.admin.deleteUser(userId);
  if (authDelErr && !/not found/i.test(authDelErr.message)) {
    res.status(500).json({ error: authDelErr.message });
    return;
  }
  await admin.from('profiles').delete().eq('id', userId);

  await admin.from('admin_audit_logs').insert({
    admin_id: req.authUser!.id,
    admin_email: req.authUser!.email,
    action: 'USER_PERMANENTLY_DELETED',
    target_user_id: userId,
    target_username: targetProfile?.username || null,
    details: `Administrator ${req.authUser!.email} permanently deleted account ${targetProfile?.email || userId}.`,
  });

  realtimeBus.emitAdminEvent('user_updated', { action: 'deleted', userId });
  res.json({ ok: true, userId });
});

// =============================================================================
// STRICT OWNER-ONLY PRIVATE PHOTO ALBUM ENDPOINTS (ZERO ADMIN VISIBILITY)
// =============================================================================
apiRouter.get('/album', requireAuth, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const ownerId = req.authUser!.id;

  const { data: photos, error } = await admin
    .from('album_photos')
    .select('id, user_id, storage_path, file_name, caption, mime_type, size_bytes, width, height, created_at, updated_at')
    .eq('user_id', ownerId)
    .is('deleted_at', null)
    .order('created_at', { ascending: false })
    .limit(200);

  if (error) {
    res.status(500).json({
      error: /relation|album_photos/i.test(error.message)
        ? 'Run migration 007_full_production_upgrade.sql in Supabase to enable your private Photo Album.'
        : error.message,
    });
    return;
  }

  const enriched = await Promise.all(
    (photos || []).map(async (photo) => {
      const { data: signed } = await admin.storage
        .from('user-albums')
        .createSignedUrl(photo.storage_path, 300);
      return {
        ...photo,
        signed_url: signed?.signedUrl || null,
      };
    })
  );

  res.json({ photos: enriched });
});

apiRouter.post('/album/upload', requireAuth, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const ownerId = req.authUser!.id;

  const rawFileName = typeof req.body?.fileName === 'string' ? req.body.fileName.trim() : 'photo';
  const safeFileName = rawFileName.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 120) || 'photo';
  const caption = typeof req.body?.caption === 'string' ? req.body.caption.trim().slice(0, 240) : null;
  const declaredMime = typeof req.body?.mimeType === 'string' ? req.body.mimeType : undefined;
  const dataBase64 = typeof req.body?.dataBase64 === 'string' ? req.body.dataBase64 : '';
  const width = Number.isFinite(Number(req.body?.width)) ? Math.max(1, Math.min(20000, Math.round(Number(req.body.width)))) : null;
  const height = Number.isFinite(Number(req.body?.height)) ? Math.max(1, Math.min(20000, Math.round(Number(req.body.height)))) : null;

  let verified;
  try {
    verified = validateAlbumUploadBase64({ dataBase64, declaredMime });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid photo upload.' });
    return;
  }

  const storagePath = `${ownerId}/${crypto.randomUUID()}.${verified.extension}`;

  // Ensure private bucket exists on first upload if storage admin permits
  const { error: uploadErr } = await admin.storage
    .from('user-albums')
    .upload(storagePath, verified.buffer, {
      contentType: verified.detectedMime,
      upsert: false,
    });

  if (uploadErr) {
    void recordSystemError({
      source: 'storage',
      severity: 'error',
      endpoint: '/api/album/upload',
      message: uploadErr.message,
    });
    res.status(500).json({
      error: /not found|bucket/i.test(uploadErr.message)
        ? 'Private storage bucket "user-albums" is not provisioned yet. Run migration 007_full_production_upgrade.sql in Supabase.'
        : uploadErr.message,
    });
    return;
  }

  const { data: inserted, error: insertErr } = await admin
    .from('album_photos')
    .insert({
      user_id: ownerId,
      storage_path: storagePath,
      file_name: safeFileName,
      caption: caption || null,
      mime_type: verified.detectedMime,
      size_bytes: verified.sizeBytes,
      width,
      height,
    })
    .select('id, user_id, storage_path, file_name, caption, mime_type, size_bytes, width, height, created_at, updated_at')
    .single();

  if (insertErr || !inserted) {
    await admin.storage.from('user-albums').remove([storagePath]).catch(() => null);
    res.status(500).json({ error: insertErr?.message || 'Failed to save photo metadata.' });
    return;
  }

  const { data: signed } = await admin.storage.from('user-albums').createSignedUrl(storagePath, 300);

  res.status(201).json({
    ok: true,
    photo: {
      ...inserted,
      signed_url: signed?.signedUrl || null,
    },
  });
});

apiRouter.get('/album/:photoId/download', requireAuth, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const rawPhotoId = req.params.photoId;
  const photoId = (Array.isArray(rawPhotoId) ? rawPhotoId[0] : rawPhotoId || '').trim();
  if (!isValidUuid(photoId)) {
    res.status(400).json({ error: 'Invalid photo identifier format.' });
    return;
  }

  const { data: photo, error } = await admin
    .from('album_photos')
    .select('id, user_id, storage_path, file_name')
    .eq('id', photoId)
    .eq('user_id', req.authUser!.id)
    .is('deleted_at', null)
    .maybeSingle();

  if (error || !photo) {
    res.status(404).json({ error: 'Photo not found or access denied.' });
    return;
  }

  const { data: signed, error: signErr } = await admin.storage
    .from('user-albums')
    .createSignedUrl(photo.storage_path, 120, { download: photo.file_name });

  if (signErr || !signed?.signedUrl) {
    res.status(500).json({ error: signErr?.message || 'Unable to generate owner download link.' });
    return;
  }

  res.json({ ok: true, downloadUrl: signed.signedUrl, fileName: photo.file_name });
});

apiRouter.delete('/album/:photoId', requireAuth, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const rawPhotoId = req.params.photoId;
  const photoId = (Array.isArray(rawPhotoId) ? rawPhotoId[0] : rawPhotoId || '').trim();
  if (!isValidUuid(photoId)) {
    res.status(400).json({ error: 'Invalid photo identifier format.' });
    return;
  }

  const { data: photo, error: fetchErr } = await admin
    .from('album_photos')
    .select('id, storage_path')
    .eq('id', photoId)
    .eq('user_id', req.authUser!.id)
    .maybeSingle();

  if (fetchErr || !photo) {
    res.status(404).json({ error: 'Photo not found or access denied.' });
    return;
  }

  await admin.storage.from('user-albums').remove([photo.storage_path]).catch(() => null);
  const { error: delErr } = await admin
    .from('album_photos')
    .delete()
    .eq('id', photoId)
    .eq('user_id', req.authUser!.id);

  if (delErr) {
    res.status(500).json({ error: delErr.message });
    return;
  }

  res.json({ ok: true, deletedId: photoId });
});

apiRouter.use((_req, res) => {
  res.status(404).json({ error: 'API endpoint not found.' });
});

// Central error handler: log the real error, send the client a generic one.
apiRouter.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
  console.error(`[api] Unhandled error on ${req.method} ${req.originalUrl}:`, err);
  if (!res.headersSent) {
    res.status(500).json({ error: 'Internal server error.' });
  }
});
