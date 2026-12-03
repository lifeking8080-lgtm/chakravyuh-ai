import { useState } from 'react';
import {
  ShieldAlert,
  ArrowLeft,
  Mail,
  Lock,
  LogIn,
  AlertCircle,
  Loader2,
  ShieldCheck,
} from 'lucide-react';
import { supabase, isSupabaseConfigured, apiRequest } from '@/lib/supabase';
import type { AppView, UserProfile } from '@/lib/types';

interface AdminAuthProps {
  onBack: () => void;
  onAdminAuthenticated: (profile: UserProfile) => void;
  onNavigate: (view: AppView) => void;
}

export function AdminAuth({ onBack, onAdminAuthenticated, onNavigate }: AdminAuthProps) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const handleAdminSignIn = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');

    if (!isSupabaseConfigured) {
      setError('Supabase environment variables are missing. Configure VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY.');
      return;
    }

    const cleanEmail = email.trim().toLowerCase();
    if (!cleanEmail || !password) {
      setError('Enter your administrator email and password.');
      return;
    }

    setLoading(true);
    try {
      const { data: authData, error: authErr } = await supabase.auth.signInWithPassword({
        email: cleanEmail,
        password,
      });

      if (authErr || !authData.user) {
        setError('Invalid administrator credentials.');
        return;
      }

      const { data: profile, error: profErr } = await supabase
        .from('profiles')
        .select('*')
        .eq('id', authData.user.id)
        .single();

      if (profErr || !profile) {
        await supabase.auth.signOut();
        setError('Administrator profile record not found.');
        return;
      }

      const typedProfile = profile as UserProfile;

      if (typedProfile.role !== 'admin' || typedProfile.status !== 'approved') {
        await supabase.auth.signOut();
        setError(
          'Access Denied: This account does not have approved administrator privileges in PostgreSQL (`role = admin`). No administrator session was created.'
        );
        return;
      }

      const telemetry = await apiRequest('/api/admin/login-event', {
        method: 'POST',
      });
      if (!telemetry.ok) {
        await supabase.auth.signOut();
        setError(telemetry.error || 'Unable to record administrator sign-in.');
        return;
      }

      onAdminAuthenticated(typedProfile);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex flex-col justify-center px-4 py-10">
      <div className="max-w-md w-full mx-auto">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-2 text-sm text-slate-600 dark:text-slate-400 hover:text-purple-600 dark:hover:text-purple-400 mb-6"
        >
          <ArrowLeft className="w-4 h-4" />
          Back to Chakravyuh Overview
        </button>

        <div className="rounded-2xl bg-white dark:bg-slate-900 border border-purple-500/30 shadow-xl p-6 sm:p-8">
          <div className="flex items-center gap-3 mb-6">
            <div className="p-2.5 rounded-xl bg-purple-500/10 border border-purple-500/30">
              <ShieldAlert className="w-6 h-6 text-purple-600 dark:text-purple-400" />
            </div>
            <div>
              <h1 className="text-xl font-bold">Administrator Governance Portal</h1>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Database-Verified Role &bull; Zero Access to User Vault Secrets
              </p>
            </div>
          </div>

          <div className="mb-5 p-3.5 rounded-xl bg-purple-500/10 border border-purple-500/25 text-xs text-purple-900 dark:text-purple-200 flex items-start gap-2.5">
            <ShieldCheck className="w-4 h-4 text-purple-600 dark:text-purple-400 shrink-0 mt-0.5" />
            <span>
              Administrator identity is verified directly against <code className="font-mono">public.profiles.role = &apos;admin&apos;</code> in Supabase PostgreSQL. No client-side bypasses exist.
            </span>
          </div>

          {error && (
            <div className="mb-5 p-3.5 rounded-xl bg-red-500/10 border border-red-500/30 text-red-700 dark:text-red-300 text-xs flex items-start gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleAdminSignIn} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Administrator Email
              </label>
              <div className="relative">
                <Mail className="w-4 h-4 text-slate-400 absolute left-3.5 top-3" />
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="admin@organization.com"
                  className="w-full pl-10 pr-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm focus:outline-none focus:border-purple-500"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Administrator Password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-slate-400 absolute left-3.5 top-3" />
                <input
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full pl-10 pr-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm focus:outline-none focus:border-purple-500"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full py-3 rounded-xl bg-gradient-to-r from-purple-600 to-indigo-600 hover:from-purple-500 hover:to-indigo-500 disabled:opacity-50 text-white font-semibold text-sm flex items-center justify-center gap-2 shadow-md shadow-purple-500/20"
            >
              {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <LogIn className="w-4 h-4" />}
              Verify &amp; Enter Governance Console
            </button>
          </form>

          <div className="mt-6 pt-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs text-slate-500">
            <span>Standard Account?</span>
            <button
              type="button"
              onClick={() => onNavigate('user-auth')}
              className="font-semibold text-cyan-600 dark:text-cyan-400 hover:underline"
            >
              Go to User Portal &rarr;
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
