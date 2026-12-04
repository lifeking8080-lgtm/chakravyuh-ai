import { Router } from 'express';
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
} from '../middleware/firewall.js';
import { evaluateAuthenticationEvent } from '../services/idsService.js';
import {
  computeUserRiskAssessment,
  askPersonalSecurityAssistant,
  askAdminSecurityAssistant,
  type AssistantMessage,
} from '../services/aiIntelligence.js';
import {
  createWebAuthnChallenge,
  resolveRpId,
  verifyWebAuthnRegistration,
  verifyWebAuthnAssertion,
} from '../services/webauthnService.js';

export const apiRouter = Router();

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function isValidUuid(value: unknown): value is string {
  return typeof value === 'string' && UUID_REGEX.test(value.trim());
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
  if (now - entry.firstFailureAt > 15 * 60_000) {
    loginLockouts.delete(key);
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

apiRouter.get('/health', async (_req, res) => {
  const lockdown = await getSystemLockdownState();
  const groqConfigured = Boolean(process.env.GROQ_API_KEY?.trim());
  const openAiConfigured = Boolean(process.env.OPENAI_API_KEY?.trim());

  res.json({
    ok: true,
    service: 'Chakravyuh AI Security Gateway',
    timestamp: new Date().toISOString(),
    supabaseConfigured: isBackendSupabaseConfigured(),
    aiEngineMode: groqConfigured || openAiConfigured ? 'hybrid_llm_assisted' : 'deterministic_rule_engine',
    groqConfigured,
    emergencyLockdown: lockdown.emergency_lockdown,
    uptimeSeconds: Math.floor(process.uptime()),
  });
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

  const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const sourceIp = extractClientIp(req);
  const userAgent = (req.headers['user-agent'] || 'unknown').slice(0, 180);

  if (!email || !password) {
    res.status(400).json({ error: 'Email and password are required.' });
    return;
  }

  const lockoutKey = `user:${sourceIp}:${email}`;
  const lockStatus = checkLoginLockout(lockoutKey);
  if (lockStatus.locked) {
    res.setHeader('Retry-After', String(lockStatus.retryAfterSeconds));
    res.status(429).json({
      error: `Account temporarily locked due to repeated failed attempts. Try again in ${lockStatus.retryAfterSeconds}s.`,
      retryAfterSeconds: lockStatus.retryAfterSeconds,
    });
    return;
  }

  const { data: signInData, error: signInErr } = await authClient.auth.signInWithPassword({
    email,
    password,
  });

  if (signInErr || !signInData.user || !signInData.session) {
    const tracker = recordLoginFailure(lockoutKey, 5, 5 * 60_000);

    const { data: matchedProfile } = await admin
      .from('profiles')
      .select('id, username')
      .ilike('email', email)
      .maybeSingle();

    await admin.from('login_history').insert({
      user_id: matchedProfile?.id || null,
      email,
      username: matchedProfile?.username || null,
      success: false,
      auth_method: 'password',
      ip_address: sourceIp,
      user_agent: userAgent,
      failure_reason: signInErr?.message || 'Invalid email or password',
    });

    if (tracker.failures >= 3) {
      await admin.from('ids_alerts').insert({
        user_id: matchedProfile?.id || null,
        alert_type: 'IDS_BRUTE_FORCE_ATTEMPT',
        severity: tracker.failures >= 5 ? 'critical' : 'high',
        source_ip: sourceIp,
        description: `Detected ${tracker.failures} failed login attempts for ${email} from IP ${sourceIp}.`,
        action_taken: tracker.lockedNow
          ? 'Temporary authentication lockout enforced (5 minutes)'
          : 'Failed attempts logged and escalated to IDS',
        metadata: { email, failures: tracker.failures },
      });

      await admin.from('security_events').insert({
        user_id: matchedProfile?.id || null,
        layer: 'ids',
        event_type: 'IDS_BRUTE_FORCE_DETECTED',
        status: 'error',
        severity: tracker.failures >= 5 ? 'critical' : 'high',
        actor: matchedProfile?.username || email,
        details: `IDS recorded ${tracker.failures} failed authentication attempts from ${sourceIp}.`,
        ip_address: sourceIp,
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
    .single();

  if (profErr || !profile) {
    res.status(403).json({ error: 'Account profile record is missing. Contact an administrator.' });
    return;
  }

  if (profile.status !== 'approved') {
    res.status(403).json({
      error: `Account status is '${profile.status}'.`,
      status: profile.status,
      profile,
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

  await admin.from('login_history').insert({
    user_id: profile.id,
    email: profile.email,
    username: profile.username,
    success: true,
    auth_method: 'password',
    ip_address: sourceIp,
    user_agent: userAgent,
  });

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
    profile,
    session: {
      access_token: signInData.session.access_token,
      refresh_token: signInData.session.refresh_token,
    },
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

    await admin.from('login_history').insert({
      user_id: matchedProfile?.id || null,
      email,
      username: matchedProfile?.username || null,
      success: false,
      auth_method: 'admin_password',
      ip_address: sourceIp,
      user_agent: userAgent,
      failure_reason: 'Invalid administrator credentials',
    });

    await admin.from('ids_alerts').insert({
      user_id: matchedProfile?.id || null,
      alert_type: 'IDS_ADMIN_AUTH_FAILURE',
      severity: tracker.lockedNow ? 'critical' : 'high',
      source_ip: sourceIp,
      description: `Failed administrator portal login attempt #${tracker.failures} for ${email} from IP ${sourceIp}.`,
      action_taken: tracker.lockedNow
        ? 'Temporary 10-minute admin portal lockout enforced'
        : 'Logged to IDS telemetry',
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

  if (profErr || !profile || profile.role !== 'admin' || profile.status !== 'approved') {
    await admin.from('ids_alerts').insert({
      user_id: signInData.user.id,
      alert_type: 'IDS_UNAUTHORIZED_ADMIN_PORTAL_ATTEMPT',
      severity: 'critical',
      source_ip: sourceIp,
      description: `Non-admin account ${email} attempted to authenticate into the Administrator Governance Portal.`,
      action_taken: 'Blocked with HTTP 403 and logged to IDS',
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

  await admin.from('login_history').insert({
    user_id: profile.id,
    email: profile.email,
    username: profile.username,
    success: true,
    auth_method: 'admin_password',
    ip_address: sourceIp,
    user_agent: userAgent,
  });

  await admin.from('admin_audit_logs').insert({
    admin_id: profile.id,
    admin_email: profile.email,
    action: 'ADMIN_PASSWORD_VERIFIED',
    details: `Administrator ${profile.email} verified password from IP ${sourceIp}.`,
  });

  res.json({
    ok: true,
    profile,
    requiresBiometric: Boolean(profile.webauthn_enabled && passkeys && passkeys.length > 0),
    passkeyCount: passkeys?.length || 0,
    session: {
      access_token: signInData.session.access_token,
      refresh_token: signInData.session.refresh_token,
    },
  });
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
  } = req.body as {
    challengeId?: string;
    credentialId?: string;
    clientDataJSON?: string;
    authenticatorData?: string;
    publicKeySpki?: string;
    deviceLabel?: string;
    transports?: string[];
  };

  if (!challengeId || !credentialId || !clientDataJSON || !authenticatorData || !publicKeySpki) {
    res.status(400).json({ error: 'Missing required WebAuthn registration attestation fields.' });
    return;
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

    res.json({ ok: true, verified: true, deviceLabel: storedCred.device_label });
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
    'VAULT_ITEM_DELETED',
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
  const history = Array.isArray(req.body?.history) ? (req.body.history as AssistantMessage[]) : [];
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
  const history = Array.isArray(req.body?.history) ? (req.body.history as AssistantMessage[]) : [];

  if (!question) {
    res.status(400).json({ error: 'Question is required.' });
    return;
  }

  try {
    const result = await askAdminSecurityAssistant({
      adminEmail: req.authUser!.email,
      question: question.slice(0, 1000),
      history,
    });
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Admin AI assistant error.' });
  }
});

apiRouter.get('/admin/overview', requireAdmin, async (_req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;

  const [
    { data: users },
    { data: requests },
    { data: idsAlerts },
    { data: firewallEvents },
    { data: blockedIps },
    { data: loginHistory },
    { data: auditLogs },
    { data: securityEvents },
    lockdown,
  ] = await Promise.all([
    admin
      .from('profiles')
      .select('id, username, email, display_name, role, status, webauthn_enabled, app_lock_enabled, created_at, approved_at, revoked_at')
      .order('created_at', { ascending: false }),
    admin.from('access_requests').select('*').order('created_at', { ascending: false }).limit(100),
    admin.from('ids_alerts').select('*').order('created_at', { ascending: false }).limit(100),
    admin.from('firewall_events').select('*').order('created_at', { ascending: false }).limit(120),
    admin.from('blocked_ips').select('*').order('created_at', { ascending: false }).limit(100),
    admin.from('login_history').select('*').order('created_at', { ascending: false }).limit(100),
    admin.from('admin_audit_logs').select('*').order('created_at', { ascending: false }).limit(100),
    admin.from('security_events').select('*').order('created_at', { ascending: false }).limit(100),
    getSystemLockdownState(),
  ]);

  res.json({
    users: users || [],
    requests: requests || [],
    idsAlerts: idsAlerts || [],
    firewallEvents: firewallEvents || [],
    blockedIps: blockedIps || [],
    loginHistory: loginHistory || [],
    auditLogs: auditLogs || [],
    securityEvents: securityEvents || [],
    systemLockdown: lockdown,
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

  try {
    await admin.from('system_security_state').upsert({
      id: 1,
      emergency_lockdown: enabled,
      lockdown_reason: nextState.lockdown_reason,
      activated_by: enabled ? req.authUser!.id : null,
      activated_by_email: nextState.activated_by_email,
      activated_at: nextState.activated_at,
      updated_at: nowIso,
    });
  } catch {
    // Non-blocking if migration 005 has not been applied yet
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

  await admin.from('security_events').insert({
    user_id: req.authUser!.id,
    layer: 'firewall',
    event_type: enabled ? 'EMERGENCY_LOCKDOWN_ON' : 'EMERGENCY_LOCKDOWN_OFF',
    status: enabled ? 'error' : 'success',
    severity: enabled ? 'critical' : 'low',
    actor: req.authUser!.email,
    details: reason,
    ip_address: extractClientIp(req),
  });

  res.json({ ok: true, systemLockdown: nextState });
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

  const { data: targetProfile } = await admin
    .from('profiles')
    .select('id, username, email, role')
    .eq('id', userId)
    .single();

  if (!targetProfile) {
    res.status(404).json({ error: 'Target user profile not found.' });
    return;
  }

  const updatePayload: Record<string, unknown> = { status };
  if (status === 'approved') {
    updatePayload.approved_at = new Date().toISOString();
    updatePayload.revoked_at = null;
  } else if (status === 'revoked' || status === 'suspended') {
    updatePayload.revoked_at = new Date().toISOString();
    await admin
      .from('user_sessions')
      .update({ is_active: false, revoked_at: new Date().toISOString() })
      .eq('user_id', userId)
      .eq('is_active', true);
  }

  const { error: updateErr } = await admin.from('profiles').update(updatePayload).eq('id', userId);
  if (updateErr) {
    res.status(500).json({ error: updateErr.message });
    return;
  }

  if (requestId && (status === 'approved' || status === 'rejected')) {
    await admin
      .from('access_requests')
      .update({
        status,
        reviewed_by: req.authUser!.id,
        reviewed_at: new Date().toISOString(),
      })
      .eq('id', requestId);
  } else if (status === 'approved' || status === 'rejected') {
    await admin
      .from('access_requests')
      .update({
        status,
        reviewed_by: req.authUser!.id,
        reviewed_at: new Date().toISOString(),
      })
      .eq('user_id', userId)
      .eq('status', 'pending');
  }

  await admin.from('admin_audit_logs').insert({
    admin_id: req.authUser!.id,
    admin_email: req.authUser!.email,
    action: `USER_STATUS_${status.toUpperCase()}`,
    target_user_id: targetProfile.id,
    target_username: targetProfile.username,
    details: `Administrator ${req.authUser!.email} changed @${targetProfile.username} status to ${status}.`,
  });

  await admin.from('security_events').insert({
    user_id: targetProfile.id,
    layer: 'auth',
    event_type: `ACCOUNT_${status.toUpperCase()}`,
    status: status === 'approved' ? 'success' : 'warning',
    severity: status === 'revoked' || status === 'suspended' ? 'high' : 'low',
    actor: req.authUser!.email,
    details: `Account status updated to ${status} by administrator.`,
  });

  res.json({ ok: true, userId, status });
});

apiRouter.post('/admin/ids-alerts/:alertId/resolve', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const rawAlertId = req.params.alertId;
  const alertId = (Array.isArray(rawAlertId) ? rawAlertId[0] : rawAlertId || '').trim();

  if (!isValidUuid(alertId)) {
    res.status(400).json({ error: 'Invalid IDS alert identifier format.' });
    return;
  }

  const { error } = await admin
    .from('ids_alerts')
    .update({
      resolved: true,
      resolved_by: req.authUser!.id,
      resolved_at: new Date().toISOString(),
    })
    .eq('id', alertId);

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

  res.json({ ok: true });
});

apiRouter.post('/admin/blocked-ips', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const ipAddress = typeof req.body?.ipAddress === 'string' ? req.body.ipAddress.trim() : '';
  const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim() : 'Manually blocked by administrator';

  if (!ipAddress || !/^[a-fA-F0-9.:]{3,45}$/.test(ipAddress)) {
    res.status(400).json({ error: 'Provide a valid IPv4 or IPv6 address.' });
    return;
  }

  const { error } = await admin.from('blocked_ips').upsert(
    {
      ip_address: ipAddress,
      reason,
      blocked_by: req.authUser!.email,
      is_active: true,
    },
    { onConflict: 'ip_address' }
  );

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

  res.json({ ok: true });
});

apiRouter.post('/admin/blocked-ips/unblock', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const ipAddress = typeof req.body?.ipAddress === 'string' ? req.body.ipAddress.trim() : '';

  if (!ipAddress || !/^[a-fA-F0-9.:]{3,45}$/.test(ipAddress)) {
    res.status(400).json({ error: 'Provide a valid IPv4 or IPv6 address to unblock.' });
    return;
  }

  const { error } = await admin.from('blocked_ips').update({ is_active: false }).eq('ip_address', ipAddress);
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

  res.json({ ok: true });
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

  if (!ipAddress || !/^[a-fA-F0-9.:]{3,45}$/.test(ipAddress)) {
    res.status(400).json({ error: 'Provide a valid IPv4 or IPv6 address to unblock.' });
    return;
  }

  const { error } = await admin.from('blocked_ips').update({ is_active: false }).eq('ip_address', ipAddress);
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

  res.json({ ok: true });
});

apiRouter.use((_req, res) => {
  res.status(404).json({ error: 'API endpoint not found.' });
});
