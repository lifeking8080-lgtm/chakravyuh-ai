# Chakravyuh AI — Deployment Guide

This guide covers a safe first deployment. Do not deploy to production until the local build and Supabase checks below pass.

## A. Prepare Supabase

1. Create a Supabase project and enable Email/Password authentication.
2. Open **SQL Editor**.
3. Run, in order:
   - `supabase/migrations/001_initial_schema.sql`
   - `supabase/migrations/002_rls_policies.sql`
   - `supabase/migrations/003_functions_and_triggers.sql`
   - `supabase/migrations/004_security_hardening.sql`
   - `supabase/migrations/005_production_upgrades.sql`
   - `supabase/migrations/006_vault_folders_and_monitoring.sql`
4. Register your own user from the app and verify the email.
5. In **Authentication → Users**, copy that user's UUID.
6. Use the first-admin SQL from `README.md` to grant admin to that exact account only.

Migrations 005 and 006 enable server-verified single-use WebAuthn challenges, emergency lockdown state, owner-only Vault folders/categories/AAD binding, real-time API traffic logging, configurable firewall rule/rate-limit persistence, and enriched 3-tier IDS incident metadata.

## B. Configure environment variables

Copy `.env.example` to `.env` for local development. Set:
- `VITE_SUPABASE_URL`
- `VITE_SUPABASE_ANON_KEY`
- `VITE_API_BASE_URL` (leave empty for unified Express + Vite on the same origin; set to backend `https://...onrender.com` URL for split Render frontend)
- `SUPABASE_URL`
- `SUPABASE_SERVICE_ROLE_KEY`
- `CORS_ORIGIN`

Keep `SUPABASE_SERVICE_ROLE_KEY` only in the backend's private environment settings. Never add it to a `VITE_` variable or commit `.env` to GitHub.

Optional AI enrichment:
- `GROQ_API_KEY` and optionally `GROQ_MODEL` (defaults to `llama-3.3-70b-versatile`)
- `OPENAI_API_KEY` and optionally `OPENAI_MODEL` (defaults to `gpt-4o-mini`)

Without an AI key, the deterministic rule engine and built-in telemetry-grounded assistant guidance remain available.

Optional reliable Password Recovery email delivery (recommended for production):
- Supabase's built-in email service caps emails at ~2 per hour. To avoid `"Email rate limit exceeded"`, either configure **Custom SMTP** in **Supabase Dashboard → Authentication → SMTP Settings**, OR set `RESEND_API_KEY` and `RECOVERY_FROM_EMAIL` (e.g. `security@yourdomain.com`) in the backend's private environment variables.

## C. Local validation

Run:
```bash
npm install
npm run typecheck
npm run build
npm run dev
```
This starts the unified Express Security Gateway + Vite app on `http://localhost:3000`.
Check sign-up, email verification, admin approval, normal-user access, password change, App Lock, 30-second auto-lock, vault encryption/decryption, WebAuthn passkeys, security dashboard, and `/api/health`.

## D. Render

The repository contains `render.yaml` with two services (`chakravyuh-ai-api` Node backend + `chakravyuh-ai-frontend` static site):
- Backend service (`npm install --include=dev` / `npm start`): private variables `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `CORS_ORIGIN`; optional `GROQ_API_KEY` / `OPENAI_API_KEY`. Let Render inject `PORT`.
- Frontend static service (`npm install --include=dev && npm run build`, publish `./dist`): `VITE_SUPABASE_URL`, `VITE_SUPABASE_ANON_KEY`, `VITE_API_BASE_URL` (the deployed backend URL).

Configure the URL variables in this order:
1. Deploy the backend and frontend services.
2. Copy the backend service's `https://...onrender.com` URL.
3. Set the frontend's `VITE_API_BASE_URL` to that backend URL (no trailing slash), then trigger a new frontend deploy so Vite embeds the updated env var.
4. Copy the frontend service's `https://...onrender.com` URL.
5. Set the backend's `CORS_ORIGIN` to that exact frontend origin (no trailing slash), then trigger a new backend deploy.

After deploy:
1. Open `https://YOUR-BACKEND/api/health`.
2. Confirm `ok` and `supabaseConfigured` are `true`.
3. Confirm `CORS_ORIGIN` matches the exact frontend origin.
4. Test with two separate user accounts. Verify each user can only read their own vault and account data.
5. Confirm a normal user receives `403` from admin endpoints.

## E. Vercel

Set frontend variables in the Vercel project and private backend variables in the server/runtime environment. The supplied `vercel.json` routes `/api/*` requests to `api/index.ts`; verify `/api/health` and authenticated API requests after deployment.

## Operational notes

- The in-memory firewall rate limiter and lockout counters reset on server restart and are not shared across multiple horizontal backend instances; configure a single backend instance or add Redis before horizontally scaling.
- The AI assistant answers strictly from live Chakravyuh account/system telemetry and respects browser sandbox boundaries (cannot scan OS processes, Wi-Fi radios, or Bluetooth).
- Client-side vault passphrases are never transmitted to the backend; losing your passphrase means encrypted vault items cannot be recovered.
