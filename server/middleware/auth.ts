import type { Request, Response, NextFunction } from 'express';
import { getSupabaseAdmin } from '../lib/supabaseAdmin.js';
import { extractClientIp } from './firewall.js';
import { recordAndBroadcastIdsAlert } from '../services/idsService.js';

export interface AuthenticatedProfile {
  id: string;
  username: string;
  email: string;
  role: 'user' | 'admin';
  status: string;
}

export interface AuthenticatedRequest extends Request {
  authUser?: AuthenticatedProfile;
}

type IdsAlertPayload = Parameters<typeof recordAndBroadcastIdsAlert>[0];

/** Bearer scheme is case-insensitive per RFC 7235. Returns '' if missing. */
function extractBearerToken(header: string | undefined): string {
  const match = /^Bearer\s+(.+)$/i.exec(header ?? '');
  return match ? match[1].trim() : '';
}

/** Keep user-controlled URLs from bloating or polluting alert text. */
function safeUrl(url: string): string {
  return url.replace(/[\r\n\t]/g, ' ').slice(0, 200);
}

/**
 * Fire-and-forget IDS alert. Never blocks the response and never causes an
 * unhandled promise rejection if the alert service fails.
 */
function raiseAlert(payload: IdsAlertPayload): void {
  Promise.resolve()
    .then(() => recordAndBroadcastIdsAlert(payload))
    .catch((err) => console.error('[auth] Failed to record IDS alert:', err));
}

/**
 * Validates the Bearer token and loads the profile.
 * Sends the error response itself and returns null on any failure.
 */
async function authenticate(
  req: AuthenticatedRequest,
  res: Response
): Promise<AuthenticatedProfile | null> {
  const token = extractBearerToken(req.headers.authorization);
  if (!token) {
    res.status(401).json({ error: 'Missing or invalid Authorization Bearer token.' });
    return null;
  }

  const admin = getSupabaseAdmin();
  if (!admin) {
    // Details go to the server log, not to the client.
    console.error('[auth] Supabase admin client is not configured (SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY).');
    res.status(503).json({ error: 'Authentication service is temporarily unavailable.' });
    return null;
  }

  const { data: userData, error: authErr } = await admin.auth.getUser(token);

  if (authErr || !userData?.user) {
    // A Supabase outage is not the user's fault: don't tell them to re-login.
    if (authErr?.status && authErr.status >= 500) {
      console.error('[auth] Supabase auth upstream error:', authErr.message);
      res.status(503).json({ error: 'Authentication service is temporarily unavailable.' });
      return null;
    }
    res.status(401).json({ error: 'Invalid or expired authentication session.' });
    return null;
  }

  const { data: profile, error: profErr } = await admin
    .from('profiles')
    .select('id, username, email, role, status')
    .eq('id', userData.user.id)
    .maybeSingle();

  if (profErr) {
    console.error('[auth] Profile lookup failed:', profErr.message);
    res.status(503).json({ error: 'Authentication service is temporarily unavailable.' });
    return null;
  }

  if (!profile) {
    res.status(403).json({ error: 'User profile record not found.' });
    return null;
  }

  if (profile.status !== 'approved') {
    if (profile.status === 'suspended' || profile.status === 'revoked') {
      raiseAlert({
        userId: profile.id,
        alertType: 'IDS_SUSPENDED_ACCOUNT_ACCESS_ATTEMPT',
        severity: 'high',
        sourceIp: extractClientIp(req),
        description: `${String(profile.status).toUpperCase()} account @${profile.username} attempted authenticated API access to ${safeUrl(req.originalUrl)}.`,
        actionTaken: 'Blocked with HTTP 403 and logged to real-time IDS',
        metadata: { endpoint: req.originalUrl, status: profile.status },
      });
    }
    res.status(403).json({
      error: `Account status is '${profile.status}'. Administrator approval is required.`,
      status: profile.status,
    });
    return null;
  }

  return profile as AuthenticatedProfile;
}

function sendServerError(res: Response, err: unknown): void {
  console.error('[auth] Unexpected middleware error:', err);
  if (!res.headersSent) {
    res.status(500).json({ error: 'Internal authentication error.' });
  }
}

export async function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  let profile: AuthenticatedProfile | null;
  try {
    profile = await authenticate(req, res);
  } catch (err) {
    sendServerError(res, err);
    return;
  }

  if (!profile) return; // response already sent

  req.authUser = profile;
  next();
}

export async function requireAdmin(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  let profile: AuthenticatedProfile | null;
  try {
    profile = await authenticate(req, res);
  } catch (err) {
    sendServerError(res, err);
    return;
  }

  if (!profile) return; // response already sent

  if (profile.role !== 'admin') {
    raiseAlert({
      userId: profile.id,
      alertType: 'IDS_UNAUTHORIZED_ADMIN_ACCESS',
      severity: 'high',
      sourceIp: extractClientIp(req),
      description: `Non-admin user @${profile.username} attempted to invoke privileged admin endpoint ${safeUrl(req.originalUrl)}.`,
      actionTaken: 'Blocked with HTTP 403 and logged to real-time IDS',
      metadata: { endpoint: req.originalUrl, role: profile.role },
    });
    res.status(403).json({ error: 'Forbidden: Approved administrator privileges required.' });
    return;
  }

  req.authUser = profile;
  next();
}
