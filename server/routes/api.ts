import { Router } from 'express';
import { getSupabaseAdmin, isBackendSupabaseConfigured } from '../lib/supabaseAdmin.js';
import { requireAuth, requireAdmin, type AuthenticatedRequest } from '../middleware/auth.js';
import { extractClientIp, recordFirewallEvent, clearMemoryBlockedIp } from '../middleware/firewall.js';
import { evaluateAuthenticationEvent } from '../services/idsService.js';
import { computeUserRiskAssessment } from '../services/aiIntelligence.js';

export const apiRouter = Router();

apiRouter.get('/health', (_req, res) => {
  res.json({
    ok: true,
    service: 'Chakravyuh AI Security Gateway',
    timestamp: new Date().toISOString(),
    supabaseConfigured: isBackendSupabaseConfigured(),
    aiEngineMode:
      process.env.OPENAI_API_KEY || process.env.GROQ_API_KEY
        ? 'hybrid_llm_assisted'
        : 'deterministic_rule_engine',
  });
});


apiRouter.post('/security/client-event', requireAuth, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const allowed = new Set([
    'VAULT_MASTER_KEY_INITIALIZED',
    'VAULT_ITEM_ENCRYPTED',
    'VAULT_ITEM_DELETED',
  ]);
  const eventType = typeof req.body?.eventType === 'string' ? req.body.eventType : '';
  const layer = typeof req.body?.layer === 'string' ? req.body.layer : '';
  const details = typeof req.body?.details === 'string' ? req.body.details.slice(0, 300) : '';
  if (!allowed.has(eventType) || !['vault', 'encryption'].includes(layer) || !details) {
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
    details: `Client-reported event (not independently verified): ${details}`,
  });
  if (error) {
    res.status(500).json({ error: 'Unable to record security event.' });
    return;
  }
  res.status(201).json({ ok: true, verified: false });
});

apiRouter.post('/admin/login-event', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  await admin.from('login_history').insert({
    user_id: req.authUser!.id,
    email: req.authUser!.email,
    username: req.authUser!.username,
    success: true,
    auth_method: 'admin_password',
    ip_address: extractClientIp(req),
    user_agent: (req.headers['user-agent'] || 'unknown').slice(0, 180),
  });
  await admin.from('admin_audit_logs').insert({
    admin_id: req.authUser!.id,
    admin_email: req.authUser!.email,
    action: 'ADMIN_PORTAL_SIGNIN',
    details: `Administrator ${req.authUser!.email} signed into Governance Portal.`,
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

// ADMIN-ONLY ENDPOINTS (NOTE: Administrators NEVER query or access `vault_items` or `webauthn_credentials`.)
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
  ] = await Promise.all([
    admin
      .from('profiles')
      .select('id, username, email, role, status, webauthn_enabled, app_lock_enabled, created_at, approved_at, revoked_at')
      .order('created_at', { ascending: false }),
    admin.from('access_requests').select('*').order('created_at', { ascending: false }).limit(100),
    admin.from('ids_alerts').select('*').order('created_at', { ascending: false }).limit(100),
    admin.from('firewall_events').select('*').order('created_at', { ascending: false }).limit(100),
    admin.from('blocked_ips').select('*').order('created_at', { ascending: false }).limit(100),
    admin.from('login_history').select('*').order('created_at', { ascending: false }).limit(100),
    admin.from('admin_audit_logs').select('*').order('created_at', { ascending: false }).limit(100),
  ]);

  res.json({
    users: users || [],
    requests: requests || [],
    idsAlerts: idsAlerts || [],
    firewallEvents: firewallEvents || [],
    blockedIps: blockedIps || [],
    loginHistory: loginHistory || [],
    auditLogs: auditLogs || [],
  });
});

apiRouter.post('/admin/users/:userId/status', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const { userId } = req.params;
  const { status, requestId } = req.body as {
    status?: 'approved' | 'rejected' | 'revoked' | 'suspended';
    requestId?: string;
  };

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
  const { alertId } = req.params;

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

apiRouter.delete('/admin/blocked-ips/:ipAddress', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const admin = getSupabaseAdmin()!;
  const ipAddress = decodeURIComponent(req.params.ipAddress);

  await admin.from('blocked_ips').update({ is_active: false }).eq('ip_address', ipAddress);
  clearMemoryBlockedIp(ipAddress);

  await admin.from('admin_audit_logs').insert({
    admin_id: req.authUser!.id,
    admin_email: req.authUser!.email,
    action: 'FIREWALL_IP_UNBLOCKED',
    details: `Unblocked IP ${ipAddress}`,
  });

  res.json({ ok: true });
});
