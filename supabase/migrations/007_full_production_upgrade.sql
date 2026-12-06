-- =============================================================================
-- Chakravyuh AI — Multi-Layer Cyber Defense System
-- Migration 007: Production Upgrade (Admin User Lifecycle, Soft Delete,
-- Admin Theme Persistence, Error & AI Usage Telemetry, AI Action Proposals,
-- and Strict Owner-Only Private Photo Album Storage)
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 1. Profile Access Lifecycle, Role Governance & Soft Delete Columns
-- -----------------------------------------------------------------------------
ALTER TABLE public.profiles
  ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS deleted_by UUID REFERENCES auth.users(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS added_by_admin_id UUID REFERENCES auth.users(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS role_granted_by UUID REFERENCES auth.users(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS role_granted_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS permissions JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS idx_profiles_deleted_at ON public.profiles(deleted_at);

-- Extend privilege escalation guard to protect all admin/lifecycle fields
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
    NEW.deleted_at := OLD.deleted_at;
    NEW.deleted_by := OLD.deleted_by;
    NEW.added_by_admin_id := OLD.added_by_admin_id;
    NEW.role_granted_by := OLD.role_granted_by;
    NEW.role_granted_at := OLD.role_granted_at;
    NEW.permissions := OLD.permissions;
  END IF;

  NEW.updated_at := NOW();
  RETURN NEW;
END;
$$;

-- -----------------------------------------------------------------------------
-- 2. Independent Admin Theme Preference
-- -----------------------------------------------------------------------------
ALTER TABLE public.user_settings
  ADD COLUMN IF NOT EXISTS admin_theme TEXT NOT NULL DEFAULT 'dark';

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'user_settings_admin_theme_check'
  ) THEN
    ALTER TABLE public.user_settings
      ADD CONSTRAINT user_settings_admin_theme_check
      CHECK (admin_theme IN ('light', 'dark', 'system'));
  END IF;
END;
$$;

-- -----------------------------------------------------------------------------
-- 3. Real Application Error Capture Table (Admin-Only Read, Backend Insert)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.application_error_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  source TEXT NOT NULL DEFAULT 'backend' CHECK (source IN ('backend', 'database', 'auth', 'ai_provider', 'storage', 'frontend')),
  severity TEXT NOT NULL DEFAULT 'error' CHECK (severity IN ('warning', 'error', 'critical')),
  endpoint TEXT,
  error_code TEXT,
  message TEXT NOT NULL,
  context JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_app_error_logs_created ON public.application_error_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_app_error_logs_source ON public.application_error_logs(source, created_at DESC);

ALTER TABLE public.application_error_logs ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Admins read application error logs" ON public.application_error_logs;
CREATE POLICY "Admins read application error logs"
  ON public.application_error_logs
  FOR SELECT
  USING (public.is_admin());

-- -----------------------------------------------------------------------------
-- 4. Multi-Provider AI Usage & Health Telemetry (No Secret Content Stored)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.ai_usage_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  provider TEXT NOT NULL CHECK (provider IN ('groq', 'gemini', 'openai', 'none')),
  model TEXT,
  feature TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('success', 'error', 'timeout', 'rate_limited', 'unconfigured')),
  latency_ms INTEGER NOT NULL DEFAULT 0,
  prompt_tokens INTEGER,
  completion_tokens INTEGER,
  fallback_used BOOLEAN NOT NULL DEFAULT FALSE,
  error_message TEXT,
  user_id UUID REFERENCES auth.users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ai_usage_logs_created ON public.ai_usage_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ai_usage_logs_provider ON public.ai_usage_logs(provider, created_at DESC);

ALTER TABLE public.ai_usage_logs ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Admins read AI usage logs" ON public.ai_usage_logs;
CREATE POLICY "Admins read AI usage logs"
  ON public.ai_usage_logs
  FOR SELECT
  USING (public.is_admin());

-- -----------------------------------------------------------------------------
-- 5. AI Action Proposals (Explicit Admin Confirmation Gate — Zero Auto-Exec)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.ai_action_proposals (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  admin_id UUID REFERENCES auth.users(id) ON DELETE SET NULL,
  action_type TEXT NOT NULL CHECK (
    action_type IN (
      'update_user_status',
      'update_user_role',
      'block_ip',
      'unblock_ip',
      'update_firewall_config',
      'toggle_lockdown',
      'resolve_ids_alert'
    )
  ),
  target_id TEXT,
  target_label TEXT NOT NULL,
  proposed_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  purpose TEXT NOT NULL,
  impact_summary TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'executed', 'failed', 'expired')),
  decision_by UUID REFERENCES auth.users(id) ON DELETE SET NULL,
  decision_at TIMESTAMPTZ,
  execution_result TEXT,
  expires_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '30 minutes'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ai_proposals_status_created ON public.ai_action_proposals(status, created_at DESC);

ALTER TABLE public.ai_action_proposals ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Admins manage AI action proposals" ON public.ai_action_proposals;
CREATE POLICY "Admins manage AI action proposals"
  ON public.ai_action_proposals
  FOR ALL
  USING (public.is_admin())
  WITH CHECK (public.is_admin());

-- -----------------------------------------------------------------------------
-- 6. Strict Owner-Only Private Photo Album (Zero Admin Access)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.album_photos (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  storage_path TEXT NOT NULL UNIQUE,
  file_name TEXT NOT NULL,
  caption TEXT,
  mime_type TEXT NOT NULL CHECK (mime_type IN ('image/jpeg', 'image/png', 'image/webp')),
  size_bytes BIGINT NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 10485760),
  width INTEGER,
  height INTEGER,
  deleted_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_album_photos_owner ON public.album_photos(user_id, created_at DESC);

ALTER TABLE public.album_photos ENABLE ROW LEVEL SECURITY;

-- Strict owner-only RLS: Admins CANNOT read, insert, update, or delete other users' photos.
DROP POLICY IF EXISTS "Users manage only own album photos" ON public.album_photos;
CREATE POLICY "Users manage only own album photos"
  ON public.album_photos
  FOR ALL
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);

DROP TRIGGER IF EXISTS trg_album_photos_updated_at ON public.album_photos;
CREATE TRIGGER trg_album_photos_updated_at
  BEFORE UPDATE ON public.album_photos
  FOR EACH ROW
  EXECUTE FUNCTION public.set_updated_at();

-- Private Supabase Storage bucket for personal user photo albums
INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (
  'user-albums',
  'user-albums',
  FALSE,
  10485760,
  ARRAY['image/jpeg', 'image/png', 'image/webp']
)
ON CONFLICT (id) DO UPDATE SET
  public = FALSE,
  file_size_limit = 10485760,
  allowed_mime_types = ARRAY['image/jpeg', 'image/png', 'image/webp'];

DROP POLICY IF EXISTS "Owner read own album storage objects" ON storage.objects;
CREATE POLICY "Owner read own album storage objects"
  ON storage.objects
  FOR SELECT
  USING (
    bucket_id = 'user-albums'
    AND (storage.foldername(name))[1] = auth.uid()::text
  );

DROP POLICY IF EXISTS "Owner upload own album storage objects" ON storage.objects;
CREATE POLICY "Owner upload own album storage objects"
  ON storage.objects
  FOR INSERT
  WITH CHECK (
    bucket_id = 'user-albums'
    AND (storage.foldername(name))[1] = auth.uid()::text
  );

DROP POLICY IF EXISTS "Owner update own album storage objects" ON storage.objects;
CREATE POLICY "Owner update own album storage objects"
  ON storage.objects
  FOR UPDATE
  USING (
    bucket_id = 'user-albums'
    AND (storage.foldername(name))[1] = auth.uid()::text
  )
  WITH CHECK (
    bucket_id = 'user-albums'
    AND (storage.foldername(name))[1] = auth.uid()::text
  );

DROP POLICY IF EXISTS "Owner delete own album storage objects" ON storage.objects;
CREATE POLICY "Owner delete own album storage objects"
  ON storage.objects
  FOR DELETE
  USING (
    bucket_id = 'user-albums'
    AND (storage.foldername(name))[1] = auth.uid()::text
  );
