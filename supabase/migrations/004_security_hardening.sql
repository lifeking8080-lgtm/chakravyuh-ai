-- Chakravyuh AI security hardening migration 004
-- Apply after migrations 001-003. This migration intentionally disables the
-- incomplete client-only WebAuthn flow until server-side verification is implemented.

CREATE OR REPLACE FUNCTION public.guard_profile_privilege_escalation()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  -- SECURITY DEFINER changes current_user to the function owner.
  -- Use the verified JWT role claim for the service-role check.
  IF session_user IN ('postgres', 'supabase_admin')
     OR COALESCE(auth.role(), '') = 'service_role' THEN
    NEW.updated_at := pg_catalog.now();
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

  NEW.updated_at := pg_catalog.now();
  RETURN NEW;
END;
$$;

-- Ensure the function is attached without adding a duplicate trigger.
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_trigger
    WHERE tgrelid = 'public.profiles'::regclass
      AND tgfoid = 'public.guard_profile_privilege_escalation()'::regprocedure
      AND NOT tgisinternal
  ) THEN
    CREATE TRIGGER guard_profile_privilege_escalation_trg
      BEFORE UPDATE ON public.profiles
      FOR EACH ROW
      EXECUTE FUNCTION public.guard_profile_privilege_escalation();
  END IF;
END;
$$;

DROP POLICY IF EXISTS "Authenticated users read blocked IPs"
  ON public.blocked_ips;
DROP POLICY IF EXISTS "Admins manage blocked IPs"
  ON public.blocked_ips;
DROP POLICY IF EXISTS "Only approved admins manage blocked IPs"
  ON public.blocked_ips;

CREATE POLICY "Only approved admins manage blocked IPs"
  ON public.blocked_ips
  FOR ALL
  TO authenticated
  USING (public.is_admin())
  WITH CHECK (public.is_admin());

-- Revoke browser access from all matching overloads, if present.
DO $$
DECLARE
  fn record;
BEGIN
  FOR fn IN
    SELECT p.oid::regprocedure AS signature
    FROM pg_catalog.pg_proc AS p
    JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
    WHERE n.nspname = 'public'
      AND p.proname IN ('record_failed_login', 'resolve_login_email')
      AND p.prokind = 'f'
  LOOP
    EXECUTE pg_catalog.format(
      'REVOKE ALL ON FUNCTION %s FROM PUBLIC, anon, authenticated',
      fn.signature
    );
  END LOOP;
END;
$$;

-- Disables existing WebAuthn enrollment state.
UPDATE public.profiles
SET webauthn_enabled = FALSE
WHERE webauthn_enabled IS TRUE;

-- Destructive: permanently deletes stored passkey credentials.
DELETE FROM public.webauthn_credentials;

DROP POLICY IF EXISTS "Admins manage audit logs"
  ON public.admin_audit_logs;
DROP POLICY IF EXISTS "Admins read audit logs"
  ON public.admin_audit_logs;

CREATE POLICY "Admins read audit logs"
  ON public.admin_audit_logs
  FOR SELECT
  TO authenticated
  USING (public.is_admin());

-- Trusted telemetry is written by backend service-role code.
DROP POLICY IF EXISTS "Authenticated users insert own login record"
  ON public.login_history;
DROP POLICY IF EXISTS "Authenticated users insert own firewall events"
  ON public.firewall_events;
DROP POLICY IF EXISTS "Authenticated users insert own IDS alerts"
  ON public.ids_alerts;
DROP POLICY IF EXISTS "Authenticated users insert own security events"
  ON public.security_events;

-- Users may read and revoke only their own sessions.
DROP POLICY IF EXISTS "Users manage own sessions"
  ON public.user_sessions;
DROP POLICY IF EXISTS "Users view own sessions"
  ON public.user_sessions;
DROP POLICY IF EXISTS "Users revoke own sessions"
  ON public.user_sessions;

CREATE POLICY "Users view own sessions"
  ON public.user_sessions
  FOR SELECT
  TO authenticated
  USING (auth.uid() = user_id);

CREATE POLICY "Users revoke own sessions"
  ON public.user_sessions
  FOR UPDATE
  TO authenticated
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);

-- Passkey access is limited to reading or deleting the user's own rows.
DROP POLICY IF EXISTS "Users manage own passkeys"
  ON public.webauthn_credentials;
DROP POLICY IF EXISTS "Users view own passkeys"
  ON public.webauthn_credentials;
DROP POLICY IF EXISTS "Users delete own passkeys"
  ON public.webauthn_credentials;

CREATE POLICY "Users view own passkeys"
  ON public.webauthn_credentials
  FOR SELECT
  TO authenticated
  USING (auth.uid() = user_id);

CREATE POLICY "Users delete own passkeys"
  ON public.webauthn_credentials
  FOR DELETE
  TO authenticated
  USING (auth.uid() = user_id);
