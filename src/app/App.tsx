import { useEffect, useState } from 'react';
import { Loader2, Shield } from 'lucide-react';
import { supabase, isSupabaseConfigured } from '@/lib/supabase';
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

  useEffect(() => {
    localStorage.setItem('chakravyuh_theme', themePreference);
    const root = document.documentElement;
    const applyDark =
      themePreference === 'dark' ||
      (themePreference === 'system' &&
        window.matchMedia('(prefers-color-scheme: dark)').matches);

    if (applyDark) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [themePreference]);

  useEffect(() => {
    let active = true;

    const bootstrapSession = async () => {
      if (!isSupabaseConfigured) {
        if (active) setInitializing(false);
        return;
      }

      try {
        const { data } = await supabase.auth.getSession();
        const user = data.session?.user;
        if (!user) {
          if (active) setInitializing(false);
          return;
        }

        const { data: prof } = await supabase
          .from('profiles')
          .select('*')
          .eq('id', user.id)
          .single();

        if (prof && active) {
          const typed = prof as UserProfile;
          if (typed.status === 'approved') {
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
      if (event === 'SIGNED_OUT') {
        setProfile(null);
        setView('landing');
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

  const handleSignOut = async () => {
    await supabase.auth.signOut();
    setProfile(null);
    setView('landing');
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
    return <AdminDashboard adminProfile={profile} onSignOut={handleSignOut} />;
  }

  if (view === 'user-auth') {
    return (
      <UserAuth
        onBack={() => setView('landing')}
        onNavigate={setView}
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
        onNavigate={setView}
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
