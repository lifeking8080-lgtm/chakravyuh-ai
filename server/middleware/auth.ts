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

export async function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  const admin = getSupabaseAdmin();
  if (!admin) {
    res.status(503).json({
      error: 'Backend Supabase service role is not configured. Set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY.',
    });
    return;
  }

  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Missing or invalid Authorization Bearer token.' });
    return;
  }

  const token = authHeader.slice(7).trim();
  const { data: userData, error: authErr } = await admin.auth.getUser(token);

  if (authErr || !userData?.user) {
    res.status(401).json({ error: 'Invalid or expired authentication session.' });
    return;
  }

  const { data: profile, error: profErr } = await admin
    .from('profiles')
    .select('id, username, email, role, status')
    .eq('id', userData.user.id)
    .single();

  if (profErr || !profile) {
    res.status(403).json({ error: 'User profile record not found.' });
    return;
  }

  if (profile.status !== 'approved') {
    if (profile.status === 'suspended' || profile.status === 'revoked') {
      void recordAndBroadcastIdsAlert({
        userId: profile.id,
        alertType: 'IDS_SUSPENDED_ACCOUNT_ACCESS_ATTEMPT',
        severity: 'high',
        sourceIp: extractClientIp(req),
        description: `${profile.status.toUpperCase()} account @${profile.username} attempted authenticated API access to ${req.originalUrl}.`,
        actionTaken: 'Blocked with HTTP 403 and logged to real-time IDS',
        metadata: { endpoint: req.originalUrl, status: profile.status },
      });
    }
    res.status(403).json({
      error: `Account status is '${profile.status}'. Administrator approval is required.`,
      status: profile.status,
    });
    return;
  }

  req.authUser = profile as AuthenticatedProfile;
  next();
}

export async function requireAdmin(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  await requireAuth(req, res, async () => {
    if (!req.authUser || req.authUser.role !== 'admin') {
      const sourceIp = extractClientIp(req);
      if (req.authUser) {
        try {
          await recordAndBroadcastIdsAlert({
            userId: req.authUser.id,
            alertType: 'IDS_UNAUTHORIZED_ADMIN_ACCESS',
            severity: 'high',
            sourceIp,
            description: `Non-admin user @${req.authUser.username} attempted to invoke privileged admin endpoint ${req.originalUrl}.`,
            actionTaken: 'Blocked with HTTP 403 and logged to real-time IDS',
            metadata: { endpoint: req.originalUrl, role: req.authUser.role },
          });
        } catch {
          // Non-blocking
        }
      }
      res.status(403).json({ error: 'Forbidden: Approved administrator privileges required.' });
      return;
    }
    next();
  });
}
