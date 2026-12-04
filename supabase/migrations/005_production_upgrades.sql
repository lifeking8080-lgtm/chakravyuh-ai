-- =============================================================================
-- Chakravyuh AI — Multi-Layer Cyber Defense System
-- Migration 005: Production Upgrades (WebAuthn Server Verifier, Trusted Devices,
-- Emergency Lockdown, Expanded User Preferences, 30s Default Inactivity Lock)
-- =============================================================================

ALTER TABLE public.profiles
  ADD COLUMN IF NOT EXISTS display_name TEXT,
  ADD COLUMN IF NOT EXISTS recovery_code_hash TEXT,
  ADD COLUMN IF NOT EXISTS recovery_code_salt TEXT;

ALTER TABLE public.profiles
  ALTER COLUMN app_lock_timeout_sec SET DEFAULT 30;

ALTER TABLE public.user_settings
  ADD COLUMN IF NOT EXISTS assistant_language TEXT NOT NULL DEFAULT 'en-US',
  ADD COLUMN IF NOT EXISTS auto_speak_replies BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS alert_on_new_device BOOLEAN NOT NULL DEFAULT TRUE,
  ADD COLUMN IF NOT EXISTS alert_on_failed_login BOOLEAN NOT NULL DEFAULT TRUE,
  ADD COLUMN IF NOT EXISTS emergency_recovery_email TEXT;

ALTER TABLE public.user_sessions
  ADD COLUMN IF NOT EXISTS is_trusted BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS device_name TEXT;

CREATE TABLE IF NOT EXISTS public.system_security_state (
  id INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  emergency_lockdown BOOLEAN NOT NULL DEFAULT FALSE,
  lockdown_reason TEXT,
  activated_by UUID REFERENCES auth.users(id) ON DELETE SET NULL,
  activated_by_email TEXT,
  activated_at TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO public.system_security_state (id, emergency_lockdown)
VALUES (1, FALSE)
ON CONFLICT (id) DO NOTHING;

ALTER TABLE public.system_security_state ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Authenticated users read system security state" ON public.system_security_state;
CREATE POLICY "Authenticated users read system security state"
  ON public.system_security_state FOR SELECT
  USING (auth.role() = 'authenticated');

DROP POLICY IF EXISTS "Only approved admins update system security state" ON public.system_security_state;
CREATE POLICY "Only approved admins update system security state"
  ON public.system_security_state FOR ALL
  USING (public.is_admin())
  WITH CHECK (public.is_admin());

-- Server-only WebAuthn single-use challenge store (no browser access; service_role only)
CREATE TABLE IF NOT EXISTS public.webauthn_challenges (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  challenge TEXT NOT NULL,
  flow_type TEXT NOT NULL CHECK (flow_type IN ('registration', 'authentication')),
  rp_id TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  used BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE public.webauthn_challenges ENABLE ROW LEVEL SECURITY;
-- Intentionally NO RLS policies on webauthn_challenges: only backend service_role may read/write.

-- Update privilege escalation guard so users cannot self-approve, change role,
-- or spoof webauthn_enabled directly from the browser.
CREATE OR REPLACE FUNCTION public.guard_profile_privilege_escalation()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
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
