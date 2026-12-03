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
4. Register your own user from the app and verify the email.
5. In **Authentication → Users**, copy that user's UUID.
6. Use the first-admin SQL from `README.md` to grant admin to that exact account only.

Migration 004 disables the unfinished browser-only passkey implementation. Do not turn it back on manually.

## B. Configure environment variables

Copy `.env.example` to `.env` for local development. Set:
- `VITE_SUPABASE_URL`
- `VITE_SUPABASE_ANON_KEY`
- `VITE_API_BASE_URL`
- `SUPABASE_URL`
- `SUPABASE_SERVICE_ROLE_KEY`
- `CORS_ORIGIN`

Keep `SUPABASE_SERVICE_ROLE_KEY` only in the backend's private environment settings. Never add it to a `VITE_` variable or commit it.

Optional AI enrichment:
- `OPENAI_API_KEY` and optionally `OPENAI_MODEL`
- `GROQ_API_KEY` and optionally `GROQ_MODEL`

Without an AI key, the deterministic risk engine and built-in assistant guidance remain available. AI provider quotas, latency, and pricing depend on the provider and account.

## C. Local validation

Run:
```bash
npm install
npm run typecheck
npm run build
npm run dev:server
```
In another terminal:
```bash
npm run dev
```
Check sign-up, email verification, admin approval, normal-user access, password change, App Lock, refresh-to-lock, vault encryption/decryption, security dashboard, and API health.

## D. Render

The repository contains `render.yaml`. Create the services from the Blueprint or configure them manually. This deployment uses npm consistently (the pnpm lock/workspace files are intentionally omitted to avoid Render selecting pnpm with an out-of-date lockfile):
- Backend service: private variables `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `CORS_ORIGIN`; optional AI keys. Let Render provide `PORT`.
- Frontend static service: `VITE_SUPABASE_URL`, `VITE_SUPABASE_ANON_KEY`, `VITE_API_BASE_URL` (the deployed backend URL).

Configure the URL variables in this order:
1. Deploy the backend and frontend services.
2. Copy the backend service's `https://...onrender.com` URL.
3. Set the frontend's `VITE_API_BASE_URL` to that backend URL (no trailing slash), then trigger a new frontend deploy.
4. Copy the frontend service's `https://...onrender.com` URL.
5. Set the backend's `CORS_ORIGIN` to that exact frontend origin (no trailing slash), then trigger a new backend deploy.

After deploy:
1. Open `https://YOUR-BACKEND/api/health`.
2. Confirm `ok` and `supabaseConfigured` are `true`.
3. Confirm CORS origin matches the exact frontend origin.
4. Test with two separate user accounts. Verify each user can only read their own vault and account data.
5. Confirm a normal user receives 403 from admin endpoints.

## E. Vercel

Set frontend variables in the Vercel project and private backend variables in the server/runtime environment. The supplied `vercel.json` routes API requests; verify `/api/health` and authenticated API requests after deployment. If the chosen Vercel runtime does not support the Express adapter as configured, deploy the API separately on Render and point `VITE_API_BASE_URL` to it.

## Important limitations before production

- This release has not passed a full dependency install, `tsc --noEmit`, Vite production build, browser E2E, or live Supabase/RLS testing in the build environment.
- The in-memory firewall rate limiter is not distributed. Use a single backend instance until a shared atomic limiter is implemented.
- Passkey/WebAuthn is intentionally disabled pending server-side challenge and signature verification.
- The AI assistant is a limited security assistant, not a general-purpose ChatGPT replacement or a device-wide scanner.
- Session metadata revocation is not proof that every Supabase Auth refresh token has been revoked.
