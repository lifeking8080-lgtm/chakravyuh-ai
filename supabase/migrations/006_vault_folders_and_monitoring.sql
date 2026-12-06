-- =============================================================================
-- Chakravyuh AI — Multi-Layer Cyber Defense System
-- Migration 006: Digital Vault Folders & Categories, Real API Traffic Logs,
-- Configurable Firewall Rules, and Structured IDS Classification Fields
-- =============================================================================

-- Generic updated_at trigger helper
CREATE OR REPLACE FUNCTION public.set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  NEW.updated_at := NOW();
  RETURN NEW;
END;
$$;

-- -----------------------------------------------------------------------------
-- 1. Zero-Knowledge Vault Folders (Strict Owner-Only RLS, Zero Admin Access)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.vault_folders (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT,
  color TEXT NOT NULL DEFAULT 'purple',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT vault_folders_user_name_unique UNIQUE (user_id, name)
);

CREATE INDEX IF NOT EXISTS idx_vault_folders_user ON public.vault_folders(user_id, name);

ALTER TABLE public.vault_folders ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Users manage only own vault folders" ON public.vault_folders;
CREATE POLICY "Users manage only own vault folders"
  ON public.vault_folders
  FOR ALL
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);

DROP TRIGGER IF EXISTS trg_vault_folders_updated_at ON public.vault_folders;
CREATE TRIGGER trg_vault_folders_updated_at
  BEFORE UPDATE ON public.vault_folders
  FOR EACH ROW
  EXECUTE FUNCTION public.set_updated_at();

-- Enhance vault_items with folder organization, structured category, and AAD versioning
ALTER TABLE public.vault_items
  ADD COLUMN IF NOT EXISTS folder_id UUID REFERENCES public.vault_folders(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT 'confidential_note',
  ADD COLUMN IF NOT EXISTS aad_version INTEGER NOT NULL DEFAULT 1;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conname = 'vault_items_category_check'
  ) THEN
    ALTER TABLE public.vault_items
      ADD CONSTRAINT vault_items_category_check
      CHECK (
        category IN (
          'bank_account',
          'digital_id',
          'secret_credential',
          'confidential_note',
          'uploaded_file',
          'text',
          'image',
          'document'
        )
      );
  END IF;
END;
$$;

CREATE INDEX IF NOT EXISTS idx_vault_items_folder ON public.vault_items(user_id, folder_id, created_at DESC);

DROP TRIGGER IF EXISTS trg_vault_items_updated_at ON public.vault_items;
CREATE TRIGGER trg_vault_items_updated_at
  BEFORE UPDATE ON public.vault_items
  FOR EACH ROW
  EXECUTE FUNCTION public.set_updated_at();

-- -----------------------------------------------------------------------------
-- 2. Real-Time API Traffic Logs (Backend Security Gateway Telemetry)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.api_traffic_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  direction TEXT NOT NULL DEFAULT 'incoming' CHECK (direction IN ('incoming', 'outgoing')),
  method TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  status_code INTEGER NOT NULL,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  source_ip TEXT,
  user_id UUID REFERENCES auth.users(id) ON DELETE SET NULL,
  action TEXT NOT NULL DEFAULT 'allowed' CHECK (action IN ('allowed', 'throttled', 'blocked', 'error')),
  service_target TEXT NOT NULL DEFAULT 'gateway',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_api_traffic_created ON public.api_traffic_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_api_traffic_direction ON public.api_traffic_logs(direction, created_at DESC);

ALTER TABLE public.api_traffic_logs ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Admins view all api traffic logs" ON public.api_traffic_logs;
CREATE POLICY "Admins view all api traffic logs"
  ON public.api_traffic_logs
  FOR SELECT
  USING (public.is_admin());
-- Only backend service_role inserts traffic telemetry rows.

-- -----------------------------------------------------------------------------
-- 3. Configurable Firewall & IDS State in system_security_state
-- -----------------------------------------------------------------------------
ALTER TABLE public.system_security_state
  ADD COLUMN IF NOT EXISTS firewall_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  ADD COLUMN IF NOT EXISTS ids_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  ADD COLUMN IF NOT EXISTS firewall_rules JSONB NOT NULL DEFAULT '{"sqli":true,"xss":true,"path_traversal":true,"command_injection":true,"null_byte":true,"rate_limiting":true,"scanner_block":false}'::jsonb,
  ADD COLUMN IF NOT EXISTS rate_limit_general INTEGER NOT NULL DEFAULT 120,
  ADD COLUMN IF NOT EXISTS rate_limit_sensitive INTEGER NOT NULL DEFAULT 25,
  ADD COLUMN IF NOT EXISTS last_event_collected_at TIMESTAMPTZ;

-- -----------------------------------------------------------------------------
-- 4. Structured IDS Alert Fields (Category, Request Reference, Recommended Action)
-- -----------------------------------------------------------------------------
ALTER TABLE public.ids_alerts
  ADD COLUMN IF NOT EXISTS category TEXT,
  ADD COLUMN IF NOT EXISTS request_ref TEXT,
  ADD COLUMN IF NOT EXISTS recommended_response TEXT;
