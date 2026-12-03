import { getSupabaseAdmin } from '../lib/supabaseAdmin.js';

export async function evaluateAuthenticationEvent(params: {
  userId: string;
  email: string;
  username: string;
  ipAddress: string;
  userAgent: string;
  authMethod: string;
}) {
  const admin = getSupabaseAdmin();
  if (!admin) return { anomalyDetected: false };

  const alertsGenerated: string[] = [];

  const { data: priorLogins } = await admin
    .from('login_history')
    .select('ip_address, user_agent')
    .eq('user_id', params.userId)
    .eq('success', true)
    .order('created_at', { ascending: false })
    .limit(15);

  if (priorLogins && priorLogins.length > 0) {
    const knownAgents = new Set(priorLogins.map((l) => l.user_agent).filter(Boolean));
    if (params.userAgent && !knownAgents.has(params.userAgent)) {
      await admin.from('ids_alerts').insert({
        user_id: params.userId,
        alert_type: 'IDS_NEW_DEVICE_SIGNIN',
        severity: 'medium',
        source_ip: params.ipAddress,
        description: `Sign-in for @${params.username} detected from a previously unseen browser/device fingerprint.`,
        action_taken: 'Session logged and surfaced in user security telemetry',
        metadata: { userAgent: params.userAgent.slice(0, 160), authMethod: params.authMethod },
      });
      alertsGenerated.push('IDS_NEW_DEVICE_SIGNIN');
    }
  }

  const thirtyMinAgo = new Date(Date.now() - 30 * 60_000).toISOString();
  const { count: recentFailures } = await admin
    .from('login_history')
    .select('*', { count: 'exact', head: true })
    .eq('email', params.email.toLowerCase())
    .eq('success', false)
    .gte('created_at', thirtyMinAgo);

  if ((recentFailures || 0) >= 2) {
    await admin.from('ids_alerts').insert({
      user_id: params.userId,
      alert_type: 'IDS_SUCCESS_AFTER_FAILURES',
      severity: 'high',
      source_ip: params.ipAddress,
      description: `Successful authentication for @${params.username} occurred after ${recentFailures} failed attempts in the last 30 minutes.`,
      action_taken: 'Flagged for review in user and administrator dashboards',
      metadata: { recentFailures },
    });
    alertsGenerated.push('IDS_SUCCESS_AFTER_FAILURES');
  }

  return {
    anomalyDetected: alertsGenerated.length > 0,
    alerts: alertsGenerated,
  };
}
