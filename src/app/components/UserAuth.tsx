import { useState } from 'react';
import {
  Shield,
  ArrowLeft,
  UserPlus,
  LogIn,
  Lock,
  Mail,
  User,
  CheckCircle2,
  AlertCircle,
  Clock,
  Loader2,
} from 'lucide-react';
import { supabase, isSupabaseConfigured, apiRequest } from '@/lib/supabase';
import { inspectClientInput } from '@/lib/securityEngine';
import type { AppView, UserProfile } from '@/lib/types';

interface UserAuthProps {
  onBack: () => void;
  onAuthenticated: (profile: UserProfile) => void;
  onNavigate: (view: AppView) => void;
}

export function UserAuth({ onBack, onAuthenticated, onNavigate }: UserAuthProps) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [identifier, setIdentifier] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState<{
    type: 'pending' | 'rejected' | 'revoked' | 'info';
    title: string;
    message: string;
  } | null>(null);

  const finalizeSessionAndEnter = async (profile: UserProfile, authMethod: string) => {
    await apiRequest('/api/security/evaluate-login', {
      method: 'POST',
      body: JSON.stringify({ authMethod }),
    });

    onAuthenticated(profile);
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice(null);

    if (!isSupabaseConfigured) {
      setError('Supabase environment variables are missing. Configure VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY.');
      return;
    }

    const cleanUsername = username.trim().toLowerCase();
    const cleanEmail = email.trim().toLowerCase();

    const fwCheck = inspectClientInput(`${cleanUsername} ${cleanEmail}`);
    if (fwCheck.blocked) {
      setError(`Input blocked by Layer 1 Firewall (${fwCheck.rule}).`);
      return;
    }

    if (!/^[a-z0-9_]{3,24}$/.test(cleanUsername)) {
      setError('Username must be 3–24 characters using lowercase letters, numbers, or underscores.');
      return;
    }

    if (password.length < 8) {
      setError('Password must be at least 8 characters long.');
      return;
    }

    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    setLoading(true);
    try {
      const { data, error: signUpErr } = await supabase.auth.signUp({
        email: cleanEmail,
        password,
        options: {
          data: {
            username: cleanUsername,
            user_agent: navigator.userAgent.slice(0, 180),
          },
        },
      });

      if (signUpErr) {
        setError(signUpErr.message);
        return;
      }

      if (data.session) {
        await supabase.auth.signOut();
      }

      setNotice({
        type: 'pending',
        title: 'Registration Submitted — Awaiting Administrator Approval',
        message: `Account @${cleanUsername} (${cleanEmail}) has been recorded in PostgreSQL with status PENDING. An administrator must approve your request before you can sign in.`,
      });
      setMode('login');
      setIdentifier(cleanEmail);
      setPassword('');
      setConfirmPassword('');
    } finally {
      setLoading(false);
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice(null);

    if (!isSupabaseConfigured) {
      setError('Supabase environment variables are missing. Configure VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY.');
      return;
    }

    const rawId = identifier.trim();
    const fwCheck = inspectClientInput(rawId);
    if (fwCheck.blocked) {
      setError(`Input blocked by Layer 1 Firewall (${fwCheck.rule}).`);
      return;
    }

    if (!rawId || !password) {
      setError('Enter your email or username and password.');
      return;
    }

    setLoading(true);
    try {
      if (!rawId.includes('@')) {
        setError('Sign in with your registered email address. Username-to-email lookup is disabled to protect account privacy.');
        return;
      }

      const resolvedEmail = rawId.toLowerCase();
      const { data: signInData, error: signInErr } = await supabase.auth.signInWithPassword({
        email: resolvedEmail,
        password,
      });

      if (signInErr || !signInData.user) {
        setError('Invalid email or password.');
        return;
      }

      const { data: profile, error: profErr } = await supabase
        .from('profiles')
        .select('*')
        .eq('id', signInData.user.id)
        .single();

      if (profErr || !profile) {
        await supabase.auth.signOut();
        setError('Account profile record is missing. Contact an administrator.');
        return;
      }

      const typedProfile = profile as UserProfile;

      if (typedProfile.status === 'pending') {
        await supabase.auth.signOut();
        setNotice({
          type: 'pending',
          title: 'Account Pending Administrator Approval',
          message: `Your account @${typedProfile.username} is registered and awaiting approval in the Administrator Governance Portal.`,
        });
        return;
      }

      if (typedProfile.status === 'rejected') {
        await supabase.auth.signOut();
        setNotice({
          type: 'rejected',
          title: 'Access Request Rejected',
          message: `Your access request for @${typedProfile.username} was declined by an administrator.`,
        });
        return;
      }

      if (typedProfile.status === 'revoked' || typedProfile.status === 'suspended') {
        await supabase.auth.signOut();
        setNotice({
          type: 'revoked',
          title: `Account ${typedProfile.status.toUpperCase()}`,
          message: `Access for @${typedProfile.username} has been ${typedProfile.status} by an administrator.`,
        });
        return;
      }

      await finalizeSessionAndEnter(typedProfile, 'password');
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
          className="inline-flex items-center gap-2 text-sm text-slate-600 dark:text-slate-400 hover:text-cyan-600 dark:hover:text-cyan-400 mb-6"
        >
          <ArrowLeft className="w-4 h-4" />
          Back to Chakravyuh Overview
        </button>

        <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-xl p-6 sm:p-8">
          <div className="flex items-center gap-3 mb-6">
            <div className="p-2.5 rounded-xl bg-cyan-500/10 border border-cyan-500/30">
              <Shield className="w-6 h-6 text-cyan-600 dark:text-cyan-400" />
            </div>
            <div>
              <h1 className="text-xl font-bold">User Security Portal</h1>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Supabase Auth &bull; RLS Protected &bull; Admin-Gated Onboarding
              </p>
            </div>
          </div>

          {notice && (
            <div
              className={`mb-5 p-4 rounded-xl border text-sm ${
                notice.type === 'pending'
                  ? 'bg-amber-500/10 border-amber-500/30 text-amber-800 dark:text-amber-200'
                  : 'bg-red-500/10 border-red-500/30 text-red-800 dark:text-red-200'
              }`}
            >
              <div className="flex items-start gap-2.5">
                <Clock className="w-5 h-5 shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold mb-1">{notice.title}</div>
                  <p className="text-xs leading-relaxed opacity-90">{notice.message}</p>
                </div>
              </div>
            </div>
          )}

          {error && (
            <div className="mb-5 p-3.5 rounded-xl bg-red-500/10 border border-red-500/30 text-red-700 dark:text-red-300 text-xs flex items-start gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          <>
            <div className="grid grid-cols-2 gap-2 p-1 rounded-xl bg-slate-100 dark:bg-slate-800/80 mb-6">
                <button
                  type="button"
                  onClick={() => {
                    setMode('login');
                    setError('');
                  }}
                  className={`py-2 rounded-lg text-sm font-medium transition-colors flex items-center justify-center gap-1.5 ${
                    mode === 'login'
                      ? 'bg-white dark:bg-slate-900 text-cyan-600 dark:text-cyan-400 shadow-sm'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  <LogIn className="w-4 h-4" />
                  Sign In
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMode('register');
                    setError('');
                  }}
                  className={`py-2 rounded-lg text-sm font-medium transition-colors flex items-center justify-center gap-1.5 ${
                    mode === 'register'
                      ? 'bg-white dark:bg-slate-900 text-cyan-600 dark:text-cyan-400 shadow-sm'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  <UserPlus className="w-4 h-4" />
                  Register
                </button>
              </div>

              {mode === 'login' ? (
                <form onSubmit={handleLogin} className="space-y-4">
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      Email Address
                    </label>
                    <div className="relative">
                      <Mail className="w-4 h-4 text-slate-400 absolute left-3.5 top-3" />
                      <input
                        type="text"
                        required
                        value={identifier}
                        onChange={(e) => setIdentifier(e.target.value)}
                        placeholder="you@domain.com"
                        className="w-full pl-10 pr-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm focus:outline-none focus:border-cyan-500"
                      />
                    </div>
                  </div>

                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      Password
                    </label>
                    <div className="relative">
                      <Lock className="w-4 h-4 text-slate-400 absolute left-3.5 top-3" />
                      <input
                        type="password"
                        required
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        placeholder="••••••••••••"
                        className="w-full pl-10 pr-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm focus:outline-none focus:border-cyan-500"
                      />
                    </div>
                  </div>

                  <button
                    type="submit"
                    disabled={loading}
                    className="w-full py-3 rounded-xl bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 disabled:opacity-50 text-white font-semibold text-sm flex items-center justify-center gap-2 shadow-md shadow-cyan-500/20"
                  >
                    {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <LogIn className="w-4 h-4" />}
                    Authenticate Session
                  </button>
                </form>
              ) : (
                <form onSubmit={handleRegister} className="space-y-4">
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      Username
                    </label>
                    <div className="relative">
                      <User className="w-4 h-4 text-slate-400 absolute left-3.5 top-3" />
                      <input
                        type="text"
                        required
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                        placeholder="e.g. aarav_sec"
                        className="w-full pl-10 pr-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm focus:outline-none focus:border-cyan-500"
                      />
                    </div>
                  </div>

                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      Email Address
                    </label>
                    <div className="relative">
                      <Mail className="w-4 h-4 text-slate-400 absolute left-3.5 top-3" />
                      <input
                        type="email"
                        required
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder="you@domain.com"
                        className="w-full pl-10 pr-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm focus:outline-none focus:border-cyan-500"
                      />
                    </div>
                  </div>

                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      Password (min. 8 characters)
                    </label>
                    <div className="relative">
                      <Lock className="w-4 h-4 text-slate-400 absolute left-3.5 top-3" />
                      <input
                        type="password"
                        required
                        minLength={8}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        placeholder="Create strong password"
                        className="w-full pl-10 pr-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm focus:outline-none focus:border-cyan-500"
                      />
                    </div>
                  </div>

                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      Confirm Password
                    </label>
                    <div className="relative">
                      <CheckCircle2 className="w-4 h-4 text-slate-400 absolute left-3.5 top-3" />
                      <input
                        type="password"
                        required
                        minLength={8}
                        value={confirmPassword}
                        onChange={(e) => setConfirmPassword(e.target.value)}
                        placeholder="Re-enter password"
                        className="w-full pl-10 pr-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm focus:outline-none focus:border-cyan-500"
                      />
                    </div>
                  </div>

                  <div className="p-3 rounded-xl bg-slate-100 dark:bg-slate-800/70 text-xs text-slate-600 dark:text-slate-300">
                    New accounts are created with <strong>PENDING</strong> status and require approval from an authorized administrator before dashboard access is granted.
                  </div>

                  <button
                    type="submit"
                    disabled={loading}
                    className="w-full py-3 rounded-xl bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 disabled:opacity-50 text-white font-semibold text-sm flex items-center justify-center gap-2 shadow-md shadow-cyan-500/20"
                  >
                    {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <UserPlus className="w-4 h-4" />}
                    Create Account &amp; Request Approval
                  </button>
                </form>
              )}
          </>

          <div className="mt-6 pt-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs text-slate-500">
            <span>System Administrator?</span>
            <button
              type="button"
              onClick={() => onNavigate('admin-auth')}
              className="font-semibold text-purple-600 dark:text-purple-400 hover:underline"
            >
              Switch to Admin Portal &rarr;
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
