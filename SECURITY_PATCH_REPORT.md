# Chakravyuh AI v2.5.0 — Security & Architecture Upgrade Report

## Upgrades implemented in v2.5.0

- **Generative Multi-Provider AI Engine (`server/services/aiProvider.ts`, `server/services/aiIntelligence.ts`, `SecurityAssistant.tsx`, `AdminDashboard.tsx`)**:
  - Replaced template/predefined Q&A dependency with a context-grounded generative AI engine supporting configurable priority & fallback routing (`AI_PRIMARY_PROVIDER` / `AI_FALLBACK_PROVIDERS`: **Groq** `llama-3.3-70b-versatile` → **Gemini** `gemini-4-hydrogen` via `@google/genai` → **OpenAI** `gpt-4o-mini`).
  - Added timeouts, exponential backoff retries on `429`/`5xx`, `ai_usage_logs` persistence, live provider health telemetry, and honest error banners when no provider key is configured or all providers fail.
- **Admin AI Security Analyst, 15-Section Intelligent Audit & Action Gate (`aiIntelligence.ts`, `api.ts`, `AdminDashboard.tsx`, `007_full_production_upgrade.sql`)**:
  - Added **Run AI Intelligent** (`POST /api/admin/ai/intelligent-report`) producing a 15-section structured system audit report across live traffic, errors, firewall/IDS incidents, auth, AI usage, and storage health, with browser `window.speechSynthesis` Voice Report playback (executive & full read-aloud, pause/resume, replay, stop).
  - Added confirmation-gated **AI Action Proposals** (`ai_action_proposals`): AI proposals never auto-execute and require explicit administrator confirmation showing action, target, purpose, and impact.
- **User Lifecycle Governance & Hardened Step-Up (`AdminDashboard.tsx`, `AdminAuth.tsx`, `stepUpService.ts`, `webauthn.ts`, `api.ts`, `007_full_production_upgrade.sql`)**:
  - Added Admin **+ Add Authorized User** (`POST /api/admin/users/create`), role promotion/demotion (`user` ↔ `admin`), soft delete (`deleted_at`) & restore, and username-confirmed permanent deletion.
  - Added server-verified step-up authentication (`POST /api/auth/verify-pin`, `POST /api/auth/verify-recovery-code`, single-use `stepUpToken`) protecting multi-device WebAuthn passkey enrollment.
- **Real-Time Error Capture & Independent Themes (`errorMonitor.ts`, `App.tsx`, `AdminDashboard.tsx`)**:
  - Added persistent `application_error_logs` capture across backend, DB, auth, AI providers, and storage alongside SSE streaming (`system_error`, `ai_proposal_updated`, `user_updated`).
  - Separated User/Landing theme (`chakravyuh_theme`) and Admin Portal theme (`chakravyuh_admin_theme` + `user_settings.admin_theme` via `POST /api/admin/preferences/theme`).
- **Owner-Only Private Photo Album (`PhotoAlbum.tsx`, `photoValidator.ts`, `UserDashboard.tsx`, `007_full_production_upgrade.sql`)**:
  - Preserved all 5 existing User Portal tabs (`Dashboard`, `My Digital Vault`, `Security`, `Notifications`, `Settings`) and added dedicated **`Album`** tab backed by `album_photos` and private Supabase Storage bucket `user-albums`.
  - Enforces strict server-side magic-byte validation (`JPG`/`JPEG`/`PNG`/`WebP`, `<= 10 MB`), firewall exemption for binary `dataBase64` while still scanning `fileName`/`caption`, XHR real-time upload progress bar, fullscreen lightbox, owner-signed downloads, delete confirmation, and strict owner-only isolation (zero admin visibility, never sent to AI).

## Verification status (v2.5.0)

- **Passed**:
  - `tsc --noEmit` (`npm run lint`) passed with zero TypeScript errors.
  - `vite build` (`compile_applet`) production bundle succeeded.
  - Live HTTP Express gateway checks on `http://localhost:3000`: `GET /` (200 HTML), `GET /api/health` (200 JSON with 3 `aiProviders`, `storageBucket: "user-albums"`, `firewallEnabled: true`, `emergencyLockdown: false`), unauthenticated `401` auth rejection across `/api/album`, `/api/admin/overview`, `/api/admin/ai/intelligent-report`, `/api/admin/ai/proposals`, `/api/admin/users/create`, `/api/ai/assistant`, SQLi `403` block, and `/api/album/upload` `dataBase64` pixel-payload exemption (`401` unauthenticated) while `<script>` in `caption` returned `403`.
  - Programmatic `tsx` verification: `photoValidator` magic-byte allow/reject checks (`JPEG`/`PNG`/`WebP` pass; SVG/EXE/MIME-mismatch reject), `stepUpService` PBKDF2 SHA-256 recovery-code hash & single-use replay rejection + single-use `stepUpToken` consumption, and `aiProvider` unconfigured error handling, `429 -> 200` retry on mock HTTP server, and primary-to-fallback failover (`groq` `502` → `openai` `200`).
- **Failed**: None among executed build, typecheck, gateway, and service tests.
- **Not Tested (Requires external SaaS credentials not configured in local sandbox)**:
  - Live Supabase PostgreSQL migration `007` execution, live Supabase Auth/Storage uploads to `user-albums`, multi-user RLS isolation across live sessions, and live external Groq/Gemini/OpenAI API completions.

## Upgrades implemented in v2.4.0

- **User Portal & Privacy (`DataVault.tsx`, `UserDashboard.tsx`, `AccountSettings.tsx`, `006_vault_folders_and_monitoring.sql`)**:
  - Reorganized navigation into `Dashboard`, `My Digital Vault`, `Security`, `Notifications`, and `Settings`.
  - Added owner-only `vault_folders` table (RLS `auth.uid() = user_id`, zero admin policies), structured Vault categories (`bank_account`, `digital_id`, `secret_credential`, `confidential_note`, `uploaded_file`), per-item salt AAD v2 encryption (`{userId}:v2:{itemSalt}`), and broader document support (PDF, PPT/PPTX, DOC/DOCX, JPG, PNG, WebP, TXT, CSV, JSON).
  - Enforced hidden-by-default secrets, Copy after mandatory 60-second owner re-authentication (no plaintext secret download/export), and `.chakravyuh.enc.json` AES-256-GCM encrypted file download packages with owner-verified decryption.
- **AI Personal Security Assistant (`aiIntelligence.ts`, `securityEngine.ts`, `urlAnalyzer.ts`, `SecurityAssistant.tsx`, `SecurityLayers.tsx`)**:
  - Grounded responses in authorized user telemetry with clear separation of **Verified Facts**, **Suspicious Indicators**, and **Recommended Actions**.
  - Added zero-SSRF static URL/phishing syntax inspection (`/api/security/url-check`) and honest 4-tier Monitoring Layer Boundary disclosure (Application / Backend API / Limited Device / Unavailable Network PCAP).
- **Admin Governance Console (`AdminDashboard.tsx`, `trafficMonitor.ts`, `firewall.ts`, `idsService.ts`, `api.ts`)**:
  - Added **Traffic Monitor** capturing genuine incoming HTTP/API requests and measurable outgoing backend service calls with real latency, status codes, and SSE live streaming (`traffic_event`).
  - Added configurable Layer 1 Firewall rule toggles (SQLi, XSS, Path Traversal, Command Injection, Null-Byte, Scanner UA, Rate Limiting), adjustable rate thresholds, master Firewall/IDS toggles (`/api/admin/firewall/config`), 3-tier IDS classification, and labeled controlled diagnostic self-tests (`POST /api/admin/ids/controlled-test` with `is_test_event: true`).
  - Fixed all 4 silent Supabase fallback error handlers (`ids_alerts` resolve and `blocked_ips` add/quick-block/unblock) and ordered Bearer authentication checks ahead of backend DB config checks in `requireAuth`.
  - Live `/api/health` endpoint now pings PostgreSQL DB connectivity/latency, reports Auth service state, and exposes real gateway traffic & active policy state.

## Verification status (v2.4.0)

- **Passed**:
  - `npx tsc --noEmit` (zero TypeScript errors).
  - `npm run build` (`vite build` production bundle succeeded).
  - Live runtime HTTP tests against Express Security Gateway on port 3000: `/api/health` live status + traffic counter tracking, `401` rejection on unauthenticated `/api/admin/traffic`, `/api/admin/firewall/config`, and `/api/security/url-check`, and `403` Firewall blocks on SQLi, XSS, path traversal, and `sqlmap` scanner User-Agent.
  - Programmatic `tsx` verification: firewall signature toggles, static URL phishing analyzer, 3-tier IDS classification + diagnostic test metadata, and Web Crypto AES-256-GCM + AAD v2 + `.chakravyuh.enc.json` encrypted file owner verification & wrong-owner/wrong-passphrase/tampered-AAD rejection.
- **Failed**: None among executed build, static, HTTP gateway, and cryptographic tests.
- **Not Tested (Requires live Supabase & optional AI provider credentials)**:
  - Live PostgreSQL migration execution (`001`–`006`), multi-account Supabase RLS isolation across two distinct authenticated user sessions, Resend recovery email delivery, and live Groq/OpenAI LLM completion calls.

## Additional changes in v2.2

- Added reload-triggered App Lock: when enabled, a full page reload re-locks the user dashboard while preserving the Supabase Auth session.
- App Lock now fails closed if enabled but its PIN hash/salt is missing; it no longer unlocks automatically in that state.
- Added Change Password in Account Settings. It reauthenticates with the current password before calling Supabase Auth password update and enforces a 12-character minimum in the UI.
- Documented the session revocation limitation: revoking a metadata row is not equivalent to revoking every Supabase refresh token.

## Changes made in v2.1

- Replaced the unsafe `current_user` check in the SECURITY DEFINER profile trigger. The trigger now relies on the verified JWT role claim and `auth.uid()`, with a trusted database-session exception for operator-run SQL migrations/bootstrap.
- Added migration `004_security_hardening.sql`.
- Revoked browser execution of `resolve_login_email` and `record_failed_login`; login now uses email only to avoid public email discovery.
- Restricted `blocked_ips` to approved administrators.
- Removed browser inserts into trusted login/firewall/IDS/security telemetry tables. Backend endpoints now record login/session metadata; limited vault UI events are clearly labelled client-reported and not independently verified.
- Removed client-only WebAuthn assertion as a login factor. Passkey enrollment is disabled until server-side challenge and signature verification exists. Migration 004 clears the previous unverified credential records and resets the flag.
- Tightened Express CORS to an explicit origin allowlist.
- Tightened the Supabase Edge Function with JWT verification, explicit origin allowlisting, POST-only behaviour, and a request-size limit.
- Changed backend IP extraction to use Express's trusted-proxy-resolved `req.ip` instead of trusting the raw left-most `X-Forwarded-For` value.
- Corrected malformed newline delimiters in the rule-based assistant response builder.
- Updated `.env.example`, README deployment steps, first-admin bootstrap steps, and known limitations.

## Checks performed

- ZIP archive opened and extracted successfully.
- TypeScript/TSX syntax transpilation check passed across the project using the globally available TypeScript transpiler.
- Static checks confirmed no remaining browser calls to the revoked login RPCs and no wildcard CORS origin in the patched Express/Edge Function files.
- `.env.example` contains placeholders only; no real deployment secrets were added.

## Checks not completed

- `npm install` could not complete: dependencies were not available in the local npm cache and the registry connection did not complete within the execution window.
- Consequently, full `tsc --noEmit`, Vite production build, backend runtime tests, and browser tests were not completed.
- Supabase migrations and RLS policies were not applied to a live project; real two-user isolation and admin-approval tests remain to be run with the owner's Supabase project.
- The firewall's rate limiter and repeat-violation tracking still use in-memory maps. They reset on restart and are not shared across multiple instances. Deploy as a single backend instance until a shared atomic limiter (for example Redis) is added.
- Failed password attempts against Supabase Auth are no longer recorded by a public RPC. To produce authoritative failed-login IDS events, authentication must be proxied through a trusted server-side sign-in flow.
- The AI assistant remains deterministic/rule-based unless a backend AI provider key is configured. It is not a device-wide Wi-Fi/Bluetooth/process scanner.

## Deployment status

This archive is a patched deployment candidate, **not yet verified as production-ready**. Apply all four SQL migrations in order, configure the environment variables, and complete the outstanding build and live Supabase tests before exposing it to users.

## Final v2.2.1 correction

- Corrected the App Lock PIN input validation regex so valid 4–8 digit numeric PINs can pass the client-side format check before PBKDF2 verification.
- This is an app-level lock for privacy/convenience; it is not a substitute for server-side authentication and should not be treated as protection against a user with developer-tools access to their own browser session.
