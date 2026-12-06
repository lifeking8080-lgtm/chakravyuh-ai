import { useEffect, useState } from 'react';
import { Loader2, Shield, KeyRound, CheckCircle2, AlertCircle } from 'lucide-react';
import { supabase, isSupabaseConfigured, apiRequest } from '@/lib/supabase';
import { LandingPage } from './components/LandingPage';
import { UserAuth } from './components/UserAuth';
import { AdminAuth } from './components/AdminAuth';
import { UserDashboard } from './components/UserDashboard';
import { AdminDashboard } from './components/AdminDashboard';
import type { AppView, ThemePreference, UserProfile } from '@/lib/types';

export default function App() {
  const [view, setView] = useState<AppView>('landing');
  const [profile, setProfile] = useState<UserProfile | null>(null);
  const [initializing, setInitializing] = useState(true);
  const [themePreference, setThemePreference] = useState<ThemePreference>(() => {
    const saved = localStorage.getItem('chakravyuh_theme');
    return saved === 'light' || saved === 'dark' || saved === 'system' ? saved : 'dark';
  });
  const [adminThemePreference, setAdminThemePreference] = useState<ThemePreference>(() => {
    const saved = localStorage.getItem('chakravyuh_admin_theme');
    return saved === 'light' || saved === 'dark' || saved === 'system' ? saved : 'dark';
  });

  // Password recovery state (when user arrives from Supabase recovery email link)
  const [recoveryPassword, setRecoveryPassword] = useState('');
  const [recoveryConfirm, setRecoveryConfirm] = useState('');
  const [recoveryBusy, setRecoveryBusy] = useState(false);
  const [recoveryMsg, setRecoveryMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  useEffect(() => {
    localStorage.setItem('chakravyuh_theme', themePreference);
    localStorage.setItem('chakravyuh_admin_theme', adminThemePreference);
    const activePref =
      view === 'admin-dashboard' || view === 'admin-auth'
        ? adminThemePreference
        : themePreference;
    const root = document.documentElement;
    const applyDark =
      activePref === 'dark' ||
      (activePref === 'system' &&
        window.matchMedia('(prefers-color-scheme: dark)').matches);

    if (applyDark) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [themePreference, adminThemePreference, view]);

  useEffect(() => {
    let active = true;

    const bootstrapSession = async () => {
      if (!isSupabaseConfigured) {
        if (active) setInitializing(false);
        return;
      }

      try {
        const searchParams = new URLSearchParams(window.location.search);
        const hashStr = window.location.hash || '';
        const hashParams = new URLSearchParams(hashStr.startsWith('#') ? hashStr.slice(1) : hashStr);
        const isRecoveryUrl =
          searchParams.get('type') === 'recovery' ||
          hashParams.get('type') === 'recovery' ||
          hashStr.includes('type=recovery');
        const tokenHash = searchParams.get('token_hash');

        if (isRecoveryUrl && tokenHash) {
          const { error: otpErr } = await supabase.auth.verifyOtp({
            token_hash: tokenHash,
            type: 'recovery',
          });
          if (otpErr && active) {
            setRecoveryMsg({
              type: 'err',
              text: `Recovery link could not be verified: ${otpErr.message}. Request a fresh link from Sign In → Recover.`,
            });
          }
        }

        if (isRecoveryUrl) {
          if (active) setView('password-recovery');
          return;
        }

        const { data } = await supabase.auth.getSession();
        const user = data.session?.user;
        if (!user) {
          if (active) setInitializing(false);
          return;
        }

        const [{ data: prof }, { data: settings }] = await Promise.all([
          supabase.from('profiles').select('*').eq('id', user.id).single(),
          supabase.from('user_settings').select('theme, admin_theme').eq('user_id', user.id).maybeSingle(),
        ]);

        if (settings?.theme && active) {
          const t = settings.theme as ThemePreference;
          if (t === 'light' || t === 'dark' || t === 'system') {
            setThemePreference(t);
          }
        }
        if ((settings as { admin_theme?: ThemePreference } | null)?.admin_theme && active) {
          const at = (settings as { admin_theme?: ThemePreference }).admin_theme;
          if (at === 'light' || at === 'dark' || at === 'system') {
            setAdminThemePreference(at);
          }
        }

        if (prof && active) {
          const typed = prof as UserProfile;
          if (typed.status === 'approved' && !typed.deleted_at) {
            setProfile(typed);
            setView(typed.role === 'admin' ? 'admin-dashboard' : 'user-dashboard');
          } else {
            await supabase.auth.signOut();
          }
        }
      } finally {
        if (active) setInitializing(false);
      }
    };

    bootstrapSession();

    const { data: listener } = supabase.auth.onAuthStateChange((event) => {
      if (event === 'PASSWORD_RECOVERY') {
        setView('password-recovery');
      } else if (event === 'SIGNED_OUT') {
        setProfile(null);
        setView((prev) => (prev === 'password-recovery' ? 'user-auth' : 'landing'));
      }
    });

    return () => {
      active = false;
      listener.subscription.unsubscribe();
    };
  }, []);

  const handleChangeTheme = async (nextTheme: ThemePreference) => {
    setThemePreference(nextTheme);
    if (profile) {
      await supabase
        .from('user_settings')
        .upsert({ user_id: profile.id, theme: nextTheme }, { onConflict: 'user_id' });
    }
  };

  const handleChangeAdminTheme = async (nextTheme: ThemePreference) => {
    setAdminThemePreference(nextTheme);
    if (profile) {
      await apiRequest('/api/admin/preferences/theme', {
        method: 'POST',
        body: JSON.stringify({ adminTheme: nextTheme }),
      });
    }
  };

  const handleSignOut = async () => {
    await supabase.auth.signOut();
    setProfile(null);
    setView('landing');
  };

  const handleCompleteRecovery = async (e: React.FormEvent) => {
    e.preventDefault();
    setRecoveryMsg(null);
    if (recoveryPassword.length < 12) {
      setRecoveryMsg({ type: 'err', text: 'Password must be at least 12 characters long.' });
      return;
    }
    if (recoveryPassword !== recoveryConfirm) {
      setRecoveryMsg({ type: 'err', text: 'Passwords do not match.' });
      return;
    }
    setRecoveryBusy(true);
    try {
      const { error } = await supabase.auth.updateUser({ password: recoveryPassword });
      if (error) {
        setRecoveryMsg({ type: 'err', text: error.message });
        return;
      }
      setRecoveryPassword('');
      setRecoveryConfirm('');
      setRecoveryMsg({ type: 'ok', text: 'Password reset successfully. Redirecting to sign in...' });
      if (window.location.hash || window.location.search) {
        window.history.replaceState({}, '', window.location.pathname);
      }
      await supabase.auth.signOut();
      setTimeout(() => setView('user-auth'), 1200);
    } finally {
      setRecoveryBusy(false);
    }
  };

  if (initializing) {
    return (
      <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col items-center justify-center gap-3">
        <div className="p-3 rounded-2xl bg-cyan-500/10 border border-cyan-500/30">
          <Shield className="w-8 h-8 text-cyan-400 animate-pulse" />
        </div>
        <div className="flex items-center gap-2 text-sm text-slate-400">
          <Loader2 className="w-4 h-4 animate-spin text-cyan-400" />
          Initializing Chakravyuh Security Context...
        </div>
      </div>
    );
  }

  if (view === 'password-recovery') {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex items-center justify-center p-4">
        <div className="max-w-md w-full rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 sm:p-8 shadow-xl">
          <div className="flex items-center gap-3 mb-4">
            <div className="p-2.5 rounded-xl bg-cyan-500/10 border border-cyan-500/30">
              <KeyRound className="w-6 h-6 text-cyan-600 dark:text-cyan-400" />
            </div>
            <div>
              <h1 className="text-lg font-bold">Reset Account Password</h1>
              <p className="text-xs text-slate-500">Supabase Auth Recovery Session</p>
            </div>
          </div>

          {recoveryMsg && (
            <div
              className={`mb-4 p-3 rounded-xl border text-xs flex items-center gap-2 ${
                recoveryMsg.type === 'ok'
                  ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-700 dark:text-emerald-300'
                  : 'bg-red-500/10 border-red-500/30 text-red-700 dark:text-red-300'
              }`}
            >
              {recoveryMsg.type === 'ok' ? (
                <CheckCircle2 className="w-4 h-4 shrink-0" />
              ) : (
                <AlertCircle className="w-4 h-4 shrink-0" />
              )}
              <span>{recoveryMsg.text}</span>
            </div>
          )}

          <form onSubmit={handleCompleteRecovery} className="space-y-4">
            <input
              type="password"
              required
              minLength={12}
              value={recoveryPassword}
              onChange={(e) => setRecoveryPassword(e.target.value)}
              placeholder="New password (min. 12 characters)"
              className="w-full px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm"
            />
            <input
              type="password"
              required
              minLength={12}
              value={recoveryConfirm}
              onChange={(e) => setRecoveryConfirm(e.target.value)}
              placeholder="Confirm new password"
              className="w-full px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm"
            />
            <button
              type="submit"
              disabled={recoveryBusy}
              className="w-full py-3 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-sm"
            >
              {recoveryBusy ? 'Updating Password...' : 'Save New Password'}
            </button>
          </form>
        </div>
      </div>
    );
  }

  if (view === 'user-dashboard' && profile && profile.status === 'approved') {
    return (
      <UserDashboard
        profile={profile}
        themePreference={themePreference}
        onChangeTheme={handleChangeTheme}
        onProfileUpdated={setProfile}
        onSignOut={handleSignOut}
      />
    );
  }

  if (view === 'admin-dashboard' && profile && profile.role === 'admin' && profile.status === 'approved') {
    return (
      <AdminDashboard
        adminProfile={profile}
        themePreference={adminThemePreference}
        onChangeTheme={handleChangeAdminTheme}
        onSignOut={handleSignOut}
      />
    );
  }

  if (view === 'user-auth') {
    return (
      <UserAuth
        onBack={() => setView('landing')}
        onAuthenticated={(p) => {
          setProfile(p);
          setView(p.role === 'admin' ? 'admin-dashboard' : 'user-dashboard');
        }}
      />
    );
  }

  if (view === 'admin-auth') {
    return (
      <AdminAuth
        onBack={() => setView('landing')}
        onAdminAuthenticated={(p) => {
          setProfile(p);
          setView('admin-dashboard');
        }}
      />
    );
  }

  return (
    <LandingPage
      onNavigate={setView}
      themePreference={themePreference}
      onChangeTheme={handleChangeTheme}
      isSupabaseConfigured={isSupabaseConfigured}
    />
  );
}
