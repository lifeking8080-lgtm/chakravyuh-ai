# Chakravyuh AI v2.2.1 — deployment repair notes

Changes made to this archive:
- Moved `tsx` from `devDependencies` to `dependencies`, because the backend starts with `tsx server/index.ts` in production.
- Switched the Render build commands to `npm install --include=dev` and made npm the declared package manager.
- Removed `pnpm-lock.yaml` and `pnpm-workspace.yaml` so Render does not choose pnpm and fail with `ERR_PNPM_OUTDATED_LOCKFILE`. npm will resolve dependencies from `package.json` during each build.
- Removed the hard-coded `PORT=8787` from the Render Blueprint. Render supplies the service port; the backend still defaults to 8787 for local development.
- Updated the Render deployment guide with the correct order for setting the backend/frontend URLs and CORS origin.

Important:
- This archive contains no real API keys or passwords. Re-enter secrets only in Render's private environment settings.
- Keep `SUPABASE_SERVICE_ROLE_KEY` only on the backend. Never put it in a `VITE_` variable.
- After both services deploy, set `VITE_API_BASE_URL` to the backend URL and redeploy the frontend; then set `CORS_ORIGIN` to the frontend URL and redeploy the backend.
- `OPENAI_API_KEY` and `GROQ_API_KEY` are optional; without them the app uses its deterministic rule engine.
- This repair addresses the observed Render package-manager and production `tsx` startup errors. It is not a claim that the entire app has passed a full production security audit or live end-to-end test. Apply and verify all four Supabase migrations and test authentication/RLS before real users use the app.
