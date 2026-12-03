import {
  Shield,
  Lock,
  Eye,
  Cpu,
  UserCheck,
  UserPlus,
  AlertTriangle,
  Sun,
  Moon,
  Monitor,
  CheckCircle2,
  Database,
  KeyRound,
  Fingerprint,
} from 'lucide-react';
import type { AppView, ThemePreference } from '@/lib/types';

interface LandingPageProps {
  onNavigate: (view: AppView) => void;
  themePreference: ThemePreference;
  onChangeTheme: (theme: ThemePreference) => void;
  isSupabaseConfigured: boolean;
}

export function LandingPage({
  onNavigate,
  themePreference,
  onChangeTheme,
  isSupabaseConfigured,
}: LandingPageProps) {
  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100 transition-colors">
      <header className="sticky top-0 z-30 border-b border-slate-200/80 dark:border-slate-800/80 bg-white/80 dark:bg-slate-950/85 backdrop-blur-md">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-cyan-500/10 border border-cyan-500/30">
              <Shield className="w-6 h-6 text-cyan-600 dark:text-cyan-400" />
            </div>
            <div>
              <span className="font-bold tracking-tight text-slate-900 dark:text-white text-lg">
                Chakravyuh AI
              </span>
              <span className="hidden sm:inline-block ml-2 text-xs px-2 py-0.5 rounded-full bg-cyan-500/10 text-cyan-700 dark:text-cyan-300 border border-cyan-500/20 font-medium">
                v2.0 Defense Architecture
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 sm:gap-3">
            <div
              className="flex items-center rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-100 dark:bg-slate-900 p-1"
              role="group"
              aria-label="Theme preference"
            >
              <button
                type="button"
                onClick={() => onChangeTheme('light')}
                title="Light theme"
                className={`p-1.5 rounded-md transition-colors ${
                  themePreference === 'light'
                    ? 'bg-white text-cyan-600 shadow-sm'
                    : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                }`}
              >
                <Sun className="w-4 h-4" />
              </button>
              <button
                type="button"
                onClick={() => onChangeTheme('system')}
                title="System theme"
                className={`p-1.5 rounded-md transition-colors ${
                  themePreference === 'system'
                    ? 'bg-white dark:bg-slate-800 text-cyan-600 dark:text-cyan-400 shadow-sm'
                    : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                }`}
              >
                <Monitor className="w-4 h-4" />
              </button>
              <button
                type="button"
                onClick={() => onChangeTheme('dark')}
                title="Dark theme"
                className={`p-1.5 rounded-md transition-colors ${
                  themePreference === 'dark'
                    ? 'bg-slate-800 text-cyan-400 shadow-sm'
                    : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                }`}
              >
                <Moon className="w-4 h-4" />
              </button>
            </div>

            <button
              type="button"
              onClick={() => onNavigate('user-auth')}
              className="px-3.5 py-2 rounded-lg text-sm font-medium bg-cyan-600 hover:bg-cyan-500 text-white transition-colors"
            >
              User Portal
            </button>
            <button
              type="button"
              onClick={() => onNavigate('admin-auth')}
              className="px-3.5 py-2 rounded-lg text-sm font-medium border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-900 transition-colors"
            >
              Admin Portal
            </button>
          </div>
        </div>
      </header>

      {!isSupabaseConfigured && (
        <div className="bg-amber-500/10 border-b border-amber-500/30 px-4 py-3">
          <div className="max-w-7xl mx-auto flex items-start sm:items-center gap-3 text-sm text-amber-800 dark:text-amber-200">
            <AlertTriangle className="w-5 h-5 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5 sm:mt-0" />
            <div>
              <strong>Supabase Environment Not Configured:</strong> Set{' '}
              <code className="px-1.5 py-0.5 rounded bg-amber-500/20 font-mono text-xs">
                VITE_SUPABASE_URL
              </code>{' '}
              and{' '}
              <code className="px-1.5 py-0.5 rounded bg-amber-500/20 font-mono text-xs">
                VITE_SUPABASE_ANON_KEY
              </code>{' '}
              in your <code className="font-mono text-xs">.env</code> file to enable live PostgreSQL authentication, RLS vault storage, and administrator workflows.
            </div>
          </div>
        </div>
      )}

      <main className="max-w-7xl mx-auto px-4 sm:px-6 py-12 sm:py-16">
        <div className="text-center max-w-3xl mx-auto mb-14">
          <div className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full bg-cyan-500/10 border border-cyan-500/25 text-cyan-700 dark:text-cyan-300 text-xs font-semibold tracking-wide uppercase mb-6">
            <Shield className="w-3.5 h-3.5" />
            Zero-Knowledge Vault &bull; Multi-Layer Defense &bull; RLS Enforced
          </div>

          <h1 className="text-4xl sm:text-5xl font-extrabold tracking-tight text-slate-900 dark:text-white mb-5 leading-tight">
            Chakravyuh AI{' '}
            <span className="bg-gradient-to-r from-cyan-600 to-blue-600 dark:from-cyan-400 dark:to-blue-500 bg-clip-text text-transparent">
              Multi-Layer Cyber Defense
            </span>
          </h1>

          <p className="text-base sm:text-lg text-slate-600 dark:text-slate-300 leading-relaxed mb-8">
            Inspired by the concentric Chakravyuh formation, every account and secret passes through four verifiable security layers—backed by Supabase PostgreSQL Row Level Security, real server-side firewall inspection, and client-side Web Crypto AES-256-GCM encryption.
          </p>

          <div className="flex flex-wrap items-center justify-center gap-4">
            <button
              type="button"
              onClick={() => onNavigate('user-auth')}
              className="inline-flex items-center gap-2 px-6 py-3.5 rounded-xl bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white font-semibold shadow-lg shadow-cyan-500/20 transition-all"
            >
              <UserPlus className="w-5 h-5" />
              User Registration &amp; Login
            </button>
            <button
              type="button"
              onClick={() => onNavigate('admin-auth')}
              className="inline-flex items-center gap-2 px-6 py-3.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 hover:border-purple-500/50 text-slate-900 dark:text-white font-semibold transition-all"
            >
              <UserCheck className="w-5 h-5 text-purple-600 dark:text-purple-400" />
              Administrator Login
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-5 mb-14">
          <div className="rounded-2xl p-6 bg-white dark:bg-slate-900/80 border border-slate-200 dark:border-slate-800 shadow-sm">
            <div className="w-11 h-11 rounded-xl bg-cyan-500/10 border border-cyan-500/25 flex items-center justify-center mb-4">
              <Shield className="w-6 h-6 text-cyan-600 dark:text-cyan-400" />
            </div>
            <div className="text-xs font-semibold uppercase tracking-wider text-cyan-600 dark:text-cyan-400 mb-1">
              Layer 1 &bull; Edge &amp; API
            </div>
            <h2 className="text-lg font-bold mb-2">Active Request Firewall</h2>
            <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
              Inspects API payloads for SQL injection, XSS, path traversal, and command injection signatures, enforcing rate limits and IP blocklists in PostgreSQL.
            </p>
          </div>

          <div className="rounded-2xl p-6 bg-white dark:bg-slate-900/80 border border-slate-200 dark:border-slate-800 shadow-sm">
            <div className="w-11 h-11 rounded-xl bg-blue-500/10 border border-blue-500/25 flex items-center justify-center mb-4">
              <Eye className="w-6 h-6 text-blue-600 dark:text-blue-400" />
            </div>
            <div className="text-xs font-semibold uppercase tracking-wider text-blue-600 dark:text-blue-400 mb-1">
              Layer 2 &bull; Behavioral IDS
            </div>
            <h2 className="text-lg font-bold mb-2">Intrusion Detection</h2>
            <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
              Detects brute-force login spikes, unseen device fingerprints, and unauthorized admin elevation attempts with persistent alert triage.
            </p>
          </div>

          <div className="rounded-2xl p-6 bg-white dark:bg-slate-900/80 border border-slate-200 dark:border-slate-800 shadow-sm">
            <div className="w-11 h-11 rounded-xl bg-purple-500/10 border border-purple-500/25 flex items-center justify-center mb-4">
              <Lock className="w-6 h-6 text-purple-600 dark:text-purple-400" />
            </div>
            <div className="text-xs font-semibold uppercase tracking-wider text-purple-600 dark:text-purple-400 mb-1">
              Layer 3 &bull; Zero-Knowledge
            </div>
            <h2 className="text-lg font-bold mb-2">AES-256-GCM Vault</h2>
            <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
              Derives keys client-side via PBKDF2-SHA256 (310,000 iterations). Only ciphertext, IV, and salt reach Supabase—strictly isolated from admins by RLS.
            </p>
          </div>

          <div className="rounded-2xl p-6 bg-white dark:bg-slate-900/80 border border-slate-200 dark:border-slate-800 shadow-sm">
            <div className="w-11 h-11 rounded-xl bg-emerald-500/10 border border-emerald-500/25 flex items-center justify-center mb-4">
              <Cpu className="w-6 h-6 text-emerald-600 dark:text-emerald-400" />
            </div>
            <div className="text-xs font-semibold uppercase tracking-wider text-emerald-600 dark:text-emerald-400 mb-1">
              Layer 4 &bull; Explainable AI
            </div>
            <h2 className="text-lg font-bold mb-2">Security Intelligence</h2>
            <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
              Computes transparent 0–100 risk scores from real account telemetry with optional server-side LLM enrichment and an interactive assistant.
            </p>
          </div>
        </div>

        <div className="rounded-2xl p-6 sm:p-8 bg-white dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-6">
            <div>
              <h3 className="text-xl font-bold mb-2">Strict Zero-Knowledge Privacy Guarantee</h3>
              <p className="text-sm text-slate-600 dark:text-slate-400 max-w-2xl">
                Administrators govern account approvals, session revocations, firewall IP rules, and system-wide IDS alerts—but have <strong>zero database or application access</strong> to user vault items, encryption keys, or passphrases.
              </p>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 shrink-0">
              <div className="flex items-center gap-2.5 px-3.5 py-2.5 rounded-xl bg-slate-100 dark:bg-slate-800/80 text-xs font-medium">
                <Database className="w-4 h-4 text-cyan-600 dark:text-cyan-400 shrink-0" />
                <span>PostgreSQL RLS Isolated</span>
              </div>
              <div className="flex items-center gap-2.5 px-3.5 py-2.5 rounded-xl bg-slate-100 dark:bg-slate-800/80 text-xs font-medium">
                <KeyRound className="w-4 h-4 text-purple-600 dark:text-purple-400 shrink-0" />
                <span>PBKDF2 + AES-256-GCM</span>
              </div>
              <div className="flex items-center gap-2.5 px-3.5 py-2.5 rounded-xl bg-slate-100 dark:bg-slate-800/80 text-xs font-medium">
                <Fingerprint className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                <span>W3C WebAuthn Passkeys</span>
              </div>
            </div>
          </div>
          <div className="mt-6 pt-5 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center gap-6 text-xs text-slate-500 dark:text-slate-400">
            <span className="inline-flex items-center gap-1.5">
              <CheckCircle2 className="w-4 h-4 text-emerald-500" /> Admin-gated user onboarding
            </span>
            <span className="inline-flex items-center gap-1.5">
              <CheckCircle2 className="w-4 h-4 text-emerald-500" /> Auto-lock PIN &amp; session revocation
            </span>
            <span className="inline-flex items-center gap-1.5">
              <CheckCircle2 className="w-4 h-4 text-emerald-500" /> Honest browser-sandbox boundaries
            </span>
          </div>
        </div>
      </main>
    </div>
  );
}
