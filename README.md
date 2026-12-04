# Chakravyuh AI v2.2.1 — Multi-Layer Cyber Defense System (v2.2)

Chakravyuh AI is a React + TypeScript + Vite frontend with a Node.js + Express security API and Supabase Auth/PostgreSQL. The Data Vault encrypts content in the browser using PBKDF2-HMAC-SHA256 and AES-256-GCM. The risk engine is deterministic and explainable unless an optional backend AI provider is configured.

For a step-by-step hosting checklist, see [`DEPLOYMENT_GUIDE.md`](./DEPLOYMENT_GUIDE.md).\n\n## 1. Requirements

- Node.js 20 or newer
- npm
- A Supabase project with email/password authentication enabled
- A deployment target for the frontend and Express API (Render is described below)

## 2. Local setup

1. Clone or extract this repository.
2. Install dependencies: `npm install`
3. Copy `.env.example` to `.env` and fill in the required values.
4. Apply all SQL migrations in the order shown below.
5. Start the unified Express Security Gateway + Vite app: `npm run dev`

Application & API server: `http://localhost:3000` (API routes mounted under `/api/*`)

## 3. Supabase database setup

Run these files in Supabase Dashboard → SQL Editor, in this exact order:

1. `supabase/migrations/001_initial_schema.sql`
2. `supabase/migrations/002_rls_policies.sql`
3. `supabase/migrations/003_functions_and_triggers.sql`
4. `supabase/migrations/004_security_hardening.sql`
5. `supabase/migrations/005_production_upgrades.sql`

Migrations 004 and 005 harden profile privilege escalation checks, restrict blocked IP visibility to admins, enforce backend-owned security telemetry, enable server-verified single-use WebAuthn challenges, and add persistent emergency lockdown state.

## 4. First administrator setup

1. Register your own account through the User Portal and verify the email.
2. In Supabase Dashboard → Authentication → Users, copy the UUID of your account.
3. In Supabase Dashboard → SQL Editor, run the following after migration 004 has completed. Replace the UUID with your own verified account UUID:

```sql
UPDATE public.profiles
SET role = 'admin', status = 'approved', approved_at = NOW(), revoked_at = NULL
WHERE id = 'REPLACE-WITH-YOUR-VERIFIED-AUTH-USER-UUID';
```

Run this only for an account you control. Never expose an admin bootstrap route or service-role key in frontend code.

## 5. Environment variables

### Frontend (public values)

- `VITE_SUPABASE_URL`: Supabase project URL
- `VITE_SUPABASE_ANON_KEY`: Supabase anon/public key
- `VITE_API_BASE_URL`: backend base URL, without a trailing slash

### Backend (private values)

- `SUPABASE_URL`: Supabase project URL
- `SUPABASE_SERVICE_ROLE_KEY`: Supabase service-role secret; backend only
- `PORT`: server port (hosting platforms may inject this)
- `CORS_ORIGIN`: exact frontend origin(s), comma-separated
- `OPENAI_API_KEY` / `GROQ_API_KEY`: optional backend AI provider keys

Never prefix the service-role key with `VITE_`. Never commit `.env`.

### Supabase Edge Function (if deployed)

Configure these function secrets:
- `SUPABASE_URL`
- `SUPABASE_ANON_KEY`
- `SUPABASE_SERVICE_ROLE_KEY`
- `ALLOWED_ORIGINS` (comma-separated exact frontend origins)

## 6. Render deployment

The repository includes `render.yaml` with separate API and static frontend services.

- API service: set `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, and `CORS_ORIGIN` to your exact frontend domain. Set optional AI provider keys only if needed.
- Frontend service: set `VITE_SUPABASE_URL`, `VITE_SUPABASE_ANON_KEY`, and `VITE_API_BASE_URL` to the deployed API URL.
- Confirm the API health endpoint responds at `/api/health`.
- Re-deploy the frontend after changing Vite environment variables because they are embedded at build time.

## 7. Vercel deployment

The supplied `vercel.json` configures the Vite frontend and an Express API rewrite. Configure the frontend variables and backend secrets in the Vercel project settings. Verify the API route works in the deployed environment before relying on the admin dashboard. The Express app expects the same `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, and exact `CORS_ORIGIN` configuration.

## 8. Account settings and session lock

- Supabase Auth session persistence remains enabled. If App Lock is enabled, a full browser reload shows the App Lock PIN screen before the user dashboard is usable.
- The App Lock PIN is stored as a PBKDF2-SHA256 hash and salt. If the lock is enabled but the hash/salt is missing, the lock screen fails closed and requires sign-out rather than silently unlocking.
- Auto-lock inactivity options are available in Account Settings.
- Change Password requires the current account password to be re-entered successfully before Supabase Auth updates the password. New passwords must be at least 12 characters.
- Session list revocation updates the app's session metadata. It does not guarantee immediate revocation of every Supabase refresh token/device session; use Supabase Auth session controls for authoritative global revocation.

## 9. Security behaviour and limitations

- Profile role/status changes are guarded using the verified Supabase JWT role and `auth.uid()`; the SECURITY DEFINER function does not use `current_user` as caller identity.
- Username-to-email lookup and browser-callable failed-login RPCs are revoked. Sign-in uses the registered email address.
- The blocked IP list is accessible only to approved administrators.
- Login/firewall/IDS/security telemetry writes are backend-owned. A small set of vault UI events are labelled client-reported and are not independently verified.
- Server-verified WebAuthn / Passkey authentication uses single-use challenges (`webauthn_challenges`) and Node.js `crypto.verify` ECDSA/RSA signature verification (`server/services/webauthnService.ts`). Admin biometric passkeys are strictly restricted to approved `role = 'admin'` accounts.
- Vault content is encrypted in the browser with PBKDF2-HMAC-SHA256 (310,000 iterations) and AES-256-GCM. The vault passphrase is not sent to the backend. Losing it means the encrypted data cannot be recovered.
- Firewall rate limiting and temporary lockout counters are in-memory. They reset on restart and are not shared across multiple instances. Use a single instance or a shared Redis store before horizontally scaling.
- Failed login detection and IDS escalation are handled server-side through `/api/auth/login` and `/api/auth/admin-login`.
- The AI risk engine uses Groq/OpenAI when configured (`GROQ_API_KEY` or `OPENAI_API_KEY`), with a deterministic explainable rule engine fallback. Browser sandboxing prevents scanning OS processes, Wi-Fi radios, or Bluetooth.
- Live Supabase/RLS and multi-account isolation checks require credentials for your own Supabase project.

## 9. Verification before production

1. Run `npm install`.
2. Run `npm run typecheck`.
3. Run `npm run build`.
4. Start the API and verify `/api/health`.
5. Test two separate user accounts: each must be unable to read the other's vault, sessions, login history, and security events.
6. Verify a normal user cannot change their role/status or read `blocked_ips`.
7. Verify the admin can approve/reject/suspend users and that audit events are created.
8. Confirm the admin API never queries `vault_items` or passkey credential contents.

Do not deploy to production until these checks pass.

## Security patch report

See `SECURITY_PATCH_REPORT.md` for the changes made in v2.1 and the checks that could not be completed in this environment.
