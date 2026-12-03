# Chakravyuh AI v2.2 — Security Patch Report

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
