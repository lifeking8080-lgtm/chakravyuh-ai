-- Chakravyuh AI security hardening migration 004
-- Apply after migrations 001-003. This migration intentionally disables the
-- incomplete client-only WebAuthn flow until server-side verification is implemented.

CREATE OR REPLACE FUNCTION public.guard_profile_privilege_escalation()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  -- SECURITY DEFINER changes current_user to the function owner. Never use
  -- current_user to identify the caller. Trust only the verified JWT role claim.
  IF session_user IN ('postgres', 'supabase_admin') OR COALESCE(auth.role(), '') = 'service_role' THEN
    NEW.updated_at := NOW();
    RETURN NEW;
  END IF;

  IF auth.uid() IS NULL OR NOT public.is_admin() THEN
    NEW.role := OLD.role;
    NEW.status := OLD.status;
    NEW.approved_at := OLD.approved_at;
    NEW.revoked_at := OLD.revoked_at;
    NEW.webauthn_enabled := OLD.webauthn_enabled;
    NEW.email := OLD.email;
    NEW.username := OLD.username;
  END IF;

  NEW.updated_at := NOW();
  RETURN NEW;
END;
$$;

DROP POLICY IF EXISTS "Authenticated users read blocked IPs" ON public.blocked_ips;
DROP POLICY IF EXISTS "Admins manage blocked IPs" ON public.blocked_ips;
CREATE POLICY "Only approved admins manage blocked IPs"
  ON public.blocked_ips
  FOR ALL
  USING (public.is_admin())
  WITH CHECK (public.is_admin());

-- These SECURITY DEFINER RPCs accepted caller-controlled identifiers and
-- metadata. Do not expose them to browser roles.
REVOKE ALL ON FUNCTION public.record_failed_login(TEXT, TEXT, TEXT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.record_failed_login(TEXT, TEXT, TEXT, TEXT) FROM anon, authenticated;
REVOKE ALL ON FUNCTION public.resolve_login_email(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.resolve_login_email(TEXT) FROM anon, authenticated;

-- Existing browser-generated credentials were not backed by a server-side
-- challenge/signature verifier and must not be treated as MFA.
UPDATE public.profiles SET webauthn_enabled = FALSE WHERE webauthn_enabled = TRUE;
DELETE FROM public.webauthn_credentials;

-- Do not permit browser users to create or resolve administrative audit entries.
DROP POLICY IF EXISTS "Admins manage audit logs" ON public.admin_audit_logs;
CREATE POLICY "Admins read audit logs"
  ON public.admin_audit_logs FOR SELECT
  USING (public.is_admin());
-- Audit rows are inserted only by trusted backend service-role code.


-- Trusted telemetry is written by the backend service role, not directly by browsers.
DROP POLICY IF EXISTS "Authenticated users insert own login record" ON public.login_history;
DROP POLICY IF EXISTS "Authenticated users insert own firewall events" ON public.firewall_events;
DROP POLICY IF EXISTS "Authenticated users insert own IDS alerts" ON public.ids_alerts;
DROP POLICY IF EXISTS "Authenticated users insert own security events" ON public.security_events;

-- Session rows are created by backend telemetry. Users may read and revoke only their own rows.
DROP POLICY IF EXISTS "Users manage own sessions" ON public.user_sessions;
CREATE POLICY "Users view own sessions"
  ON public.user_sessions FOR SELECT
  USING (auth.uid() = user_id);
CREATE POLICY "Users revoke own sessions"
  ON public.user_sessions FOR UPDATE
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);

-- Passkeys are disabled until a server-side verifier is shipped; prevent browser credential injection.
DROP POLICY IF EXISTS "Users manage own passkeys" ON public.webauthn_credentials;
CREATE POLICY "Users view own passkeys"
  ON public.webauthn_credentials FOR SELECT
  USING (auth.uid() = user_id);
CREATE POLICY "Users delete own passkeys"
  ON public.webauthn_credentials FOR DELETE
  USING (auth.uid() = user_id);
