-- =============================================================================
-- Chakravyuh AI — Multi-Layer Cyber Defense System
-- Migration 003: Triggers, Privilege Escalation Guard & Security RPCs
-- =============================================================================

CREATE OR REPLACE FUNCTION public.guard_profile_privilege_escalation()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  IF current_user IN ('postgres', 'service_role', 'supabase_admin') THEN
    NEW.updated_at := NOW();
    RETURN NEW;
  END IF;

  IF NOT public.is_admin() THEN
    NEW.role := OLD.role;
    NEW.status := OLD.status;
    NEW.approved_at := OLD.approved_at;
    NEW.revoked_at := OLD.revoked_at;
  END IF;

  NEW.updated_at := NOW();
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_guard_profile_escalation ON public.profiles;
CREATE TRIGGER trg_guard_profile_escalation
  BEFORE UPDATE ON public.profiles
  FOR EACH ROW
  EXECUTE FUNCTION public.guard_profile_privilege_escalation();

CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_username TEXT;
  v_req_code TEXT;
BEGIN
  v_username := LOWER(REGEXP_REPLACE(
    COALESCE(NEW.raw_user_meta_data->>'username', SPLIT_PART(NEW.email, '@', 1)),
    '[^a-z0-9_]', '', 'g'
  ));

  IF LENGTH(v_username) < 3 THEN
    v_username := 'user_' || SUBSTRING(REPLACE(NEW.id::text, '-', ''), 1, 8);
  END IF;

  IF EXISTS (SELECT 1 FROM public.profiles WHERE username = v_username) THEN
    v_username := v_username || '_' || SUBSTRING(REPLACE(NEW.id::text, '-', ''), 1, 4);
  END IF;

  INSERT INTO public.profiles (id, username, email, role, status)
  VALUES (NEW.id, v_username, NEW.email, 'user', 'pending')
  ON CONFLICT (id) DO NOTHING;

  INSERT INTO public.user_settings (user_id, theme)
  VALUES (NEW.id, 'system')
  ON CONFLICT (user_id) DO NOTHING;

  v_req_code := 'REQ-' || UPPER(SUBSTRING(REPLACE(gen_random_uuid()::text, '-', ''), 1, 6));

  INSERT INTO public.access_requests (request_code, user_id, username, email, status, user_agent)
  VALUES (
    v_req_code,
    NEW.id,
    v_username,
    NEW.email,
    'pending',
    COALESCE(NEW.raw_user_meta_data->>'user_agent', 'Web Browser')
  )
  ON CONFLICT DO NOTHING;

  INSERT INTO public.security_events (user_id, layer, event_type, status, severity, actor, details)
  VALUES (
    NEW.id,
    'auth',
    'USER_REGISTERED',
    'success',
    'low',
    v_username,
    'New account registered and queued for administrator approval (' || v_req_code || ')'
  );

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW
  EXECUTE FUNCTION public.handle_new_user();

CREATE OR REPLACE FUNCTION public.record_failed_login(
  p_email TEXT,
  p_reason TEXT DEFAULT 'Invalid credentials',
  p_user_agent TEXT DEFAULT NULL,
  p_ip_address TEXT DEFAULT 'client-browser'
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_user_id UUID;
  v_username TEXT;
  v_recent_failures INTEGER;
  v_alert_created BOOLEAN := FALSE;
BEGIN
  SELECT id, username INTO v_user_id, v_username
  FROM public.profiles
  WHERE LOWER(email) = LOWER(TRIM(p_email))
  LIMIT 1;

  INSERT INTO public.login_history (user_id, email, username, success, auth_method, ip_address, user_agent, failure_reason)
  VALUES (v_user_id, LOWER(TRIM(p_email)), v_username, FALSE, 'password', p_ip_address, p_user_agent, p_reason);

  SELECT COUNT(*) INTO v_recent_failures
  FROM public.login_history
  WHERE LOWER(email) = LOWER(TRIM(p_email))
    AND success = FALSE
    AND created_at >= NOW() - INTERVAL '10 minutes';

  IF v_recent_failures >= 3 THEN
    INSERT INTO public.ids_alerts (user_id, alert_type, severity, source_ip, description, action_taken, metadata)
    VALUES (
      v_user_id,
      'IDS_BRUTE_FORCE_ATTEMPT',
      CASE WHEN v_recent_failures >= 5 THEN 'critical' ELSE 'high' END,
      p_ip_address,
      'Detected ' || v_recent_failures || ' consecutive failed login attempts for ' || LOWER(TRIM(p_email)) || ' within 10 minutes.',
      'Intrusion alert logged and rate-limit monitoring escalated',
      jsonb_build_object('failed_count', v_recent_failures, 'window_minutes', 10)
    );

    INSERT INTO public.security_events (user_id, layer, event_type, status, severity, actor, details, ip_address)
    VALUES (
      v_user_id,
      'ids',
      'IDS_BRUTE_FORCE_DETECTED',
      'error',
      CASE WHEN v_recent_failures >= 5 THEN 'critical' ELSE 'high' END,
      COALESCE(v_username, LOWER(TRIM(p_email))),
      'IDS raised alert after ' || v_recent_failures || ' failed authentication attempts.',
      p_ip_address
    );

    v_alert_created := TRUE;
  END IF;

  RETURN jsonb_build_object(
    'recorded', TRUE,
    'recent_failures', v_recent_failures,
    'ids_alert_triggered', v_alert_created
  );
END;
$$;

GRANT EXECUTE ON FUNCTION public.record_failed_login(TEXT, TEXT, TEXT, TEXT) TO anon, authenticated;

CREATE OR REPLACE FUNCTION public.resolve_login_email(p_identifier TEXT)
RETURNS TEXT
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT email
  FROM public.profiles
  WHERE LOWER(email) = LOWER(TRIM(p_identifier))
     OR LOWER(username) = LOWER(TRIM(p_identifier))
  LIMIT 1;
$$;

GRANT EXECUTE ON FUNCTION public.resolve_login_email(TEXT) TO anon, authenticated;
