-- =============================================================================
-- Chakravyuh AI — Multi-Layer Cyber Defense System
-- Migration 002: Row Level Security (RLS) Policies & Privacy Enforcement
-- =============================================================================

ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.access_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.vault_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.webauthn_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.login_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.firewall_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.blocked_ips ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ids_alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_risk_assessments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.admin_audit_logs ENABLE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION public.is_admin()
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.profiles
    WHERE id = auth.uid()
      AND role = 'admin'
      AND status = 'approved'
  );
$$;

DROP POLICY IF EXISTS "Users can view own profile" ON public.profiles;
CREATE POLICY "Users can view own profile"
  ON public.profiles FOR SELECT USING (auth.uid() = id);

DROP POLICY IF EXISTS "Admins can view all profiles" ON public.profiles;
CREATE POLICY "Admins can view all profiles"
  ON public.profiles FOR SELECT USING (public.is_admin());

DROP POLICY IF EXISTS "Users can update own security preferences" ON public.profiles;
CREATE POLICY "Users can update own security preferences"
  ON public.profiles FOR UPDATE USING (auth.uid() = id) WITH CHECK (auth.uid() = id);

DROP POLICY IF EXISTS "Admins can update user account status" ON public.profiles;
CREATE POLICY "Admins can update user account status"
  ON public.profiles FOR UPDATE USING (public.is_admin()) WITH CHECK (public.is_admin());

DROP POLICY IF EXISTS "Users manage own settings" ON public.user_settings;
CREATE POLICY "Users manage own settings"
  ON public.user_settings FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "Users view own access requests" ON public.access_requests;
CREATE POLICY "Users view own access requests"
  ON public.access_requests FOR SELECT USING (auth.uid() = user_id);

DROP POLICY IF EXISTS "Users insert own access requests" ON public.access_requests;
CREATE POLICY "Users insert own access requests"
  ON public.access_requests FOR INSERT WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "Admins view all access requests" ON public.access_requests;
CREATE POLICY "Admins view all access requests"
  ON public.access_requests FOR SELECT USING (public.is_admin());

DROP POLICY IF EXISTS "Admins update access requests" ON public.access_requests;
CREATE POLICY "Admins update access requests"
  ON public.access_requests FOR UPDATE USING (public.is_admin()) WITH CHECK (public.is_admin());

-- VAULT ITEMS (STRICT ZERO-ADMIN PRIVACY POLICY)
DROP POLICY IF EXISTS "Users manage only own vault items" ON public.vault_items;
CREATE POLICY "Users manage only own vault items"
  ON public.vault_items FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);

-- WEBAUTHN CREDENTIALS (STRICT USER-ONLY)
DROP POLICY IF EXISTS "Users manage own passkeys" ON public.webauthn_credentials;
CREATE POLICY "Users manage own passkeys"
  ON public.webauthn_credentials FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "Users view own login history" ON public.login_history;
CREATE POLICY "Users view own login history"
  ON public.login_history FOR SELECT USING (auth.uid() = user_id);

DROP POLICY IF EXISTS "Admins view all login history" ON public.login_history;
CREATE POLICY "Admins view all login history"
  ON public.login_history FOR SELECT USING (public.is_admin());

DROP POLICY IF EXISTS "Authenticated users insert own login record" ON public.login_history;
CREATE POLICY "Authenticated users insert own login record"
  ON public.login_history FOR INSERT WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "Users manage own sessions" ON public.user_sessions;
CREATE POLICY "Users manage own sessions"
  ON public.user_sessions FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "Admins view active session metadata" ON public.user_sessions;
CREATE POLICY "Admins view active session metadata"
  ON public.user_sessions FOR SELECT USING (public.is_admin());

DROP POLICY IF EXISTS "Users view own firewall events" ON public.firewall_events;
CREATE POLICY "Users view own firewall events"
  ON public.firewall_events FOR SELECT USING (auth.uid() = user_id);

DROP POLICY IF EXISTS "Admins view all firewall events" ON public.firewall_events;
CREATE POLICY "Admins view all firewall events"
  ON public.firewall_events FOR SELECT USING (public.is_admin());

DROP POLICY IF EXISTS "Authenticated users insert own firewall events" ON public.firewall_events;
CREATE POLICY "Authenticated users insert own firewall events"
  ON public.firewall_events FOR INSERT WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "Authenticated users read blocked IPs" ON public.blocked_ips;
CREATE POLICY "Authenticated users read blocked IPs"
  ON public.blocked_ips FOR SELECT USING (auth.role() = 'authenticated');

DROP POLICY IF EXISTS "Admins manage blocked IPs" ON public.blocked_ips;
CREATE POLICY "Admins manage blocked IPs"
  ON public.blocked_ips FOR ALL USING (public.is_admin()) WITH CHECK (public.is_admin());

DROP POLICY IF EXISTS "Users view own IDS alerts" ON public.ids_alerts;
CREATE POLICY "Users view own IDS alerts"
  ON public.ids_alerts FOR SELECT USING (auth.uid() = user_id);

DROP POLICY IF EXISTS "Admins view and resolve all IDS alerts" ON public.ids_alerts;
CREATE POLICY "Admins view and resolve all IDS alerts"
  ON public.ids_alerts FOR ALL USING (public.is_admin()) WITH CHECK (public.is_admin());

DROP POLICY IF EXISTS "Authenticated users insert own IDS alerts" ON public.ids_alerts;
CREATE POLICY "Authenticated users insert own IDS alerts"
  ON public.ids_alerts FOR INSERT WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "Users view own security events" ON public.security_events;
CREATE POLICY "Users view own security events"
  ON public.security_events FOR SELECT USING (auth.uid() = user_id);

DROP POLICY IF EXISTS "Admins view all security events" ON public.security_events;
CREATE POLICY "Admins view all security events"
  ON public.security_events FOR SELECT USING (public.is_admin());

DROP POLICY IF EXISTS "Authenticated users insert own security events" ON public.security_events;
CREATE POLICY "Authenticated users insert own security events"
  ON public.security_events FOR INSERT WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "Users manage own risk assessments" ON public.ai_risk_assessments;
CREATE POLICY "Users manage own risk assessments"
  ON public.ai_risk_assessments FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "Admins view risk assessments" ON public.ai_risk_assessments;
CREATE POLICY "Admins view risk assessments"
  ON public.ai_risk_assessments FOR SELECT USING (public.is_admin());

DROP POLICY IF EXISTS "Admins manage audit logs" ON public.admin_audit_logs;
CREATE POLICY "Admins manage audit logs"
  ON public.admin_audit_logs FOR ALL USING (public.is_admin()) WITH CHECK (public.is_admin());
