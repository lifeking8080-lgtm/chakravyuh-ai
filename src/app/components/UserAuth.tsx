import { useEffect, useState } from 'react';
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
  KeyRound,
} from 'lucide-react';
import { supabase, isSupabaseConfigured, supabaseConfigError, apiRequest } from '@/lib/supabase';
import { inspectClientInput } from '@/lib/securityEngine';
import type { UserProfile } from '@/lib/types';

interface UserAuthProps {
  onBack: () => void;
  onAuthenticated: (profile: UserProfile) => void;
}

export function UserAuth({ onBack, onAuthenticated }: UserAuthProps) {
  const [mode, setMode] = useState<'login' | 'register' | 'recovery'>('login');
  const [identifier, setIdentifier] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [recoveryEmail, setRecoveryEmail] = useState('');
  const [recoveryCooldown, setRecoveryCooldown] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState<{
    type: 'pending' | 'rejected' | 'revoked' | 'info';
    title: string;
    message: string;
  } | null>(null);

  useEffect(() => {
    if (recoveryCooldown <= 0) return;
    const timer = window.setInterval(() => {
      setRecoveryCooldown((prev) => (prev > 1 ? prev - 1 : 0));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [recoveryCooldown]);

  const handleStatusNotice = (typedProfile: UserProfile): boolean => {
    if (typedProfile.status === 'pending') {
      setNotice({
        type: 'pending',
        title: 'Account Pending Administrator Approval',
        message: `Your account @${typedProfile.username} is registered and awaiting approval in the Governance Portal.`,
      });
      return true;
    }
    if (typedProfile.status === 'rejected') {
      setNotice({
        type: 'rejected',
        title: 'Access Request Rejected',
        message: `Your access request for @${typedProfile.username} was declined by an administrator.`,
      });
      return true;
    }
    if (typedProfile.status === 'revoked' || typedProfile.status === 'suspended') {
      setNotice({
        type: 'revoked',
        title: `Account ${typedProfile.status.toUpperCase()}`,
        message: `Access for @${typedProfile.username} has been ${typedProfile.status} by an administrator.`,
      });
      return true;
    }
    return false;
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice(null);

    if (!isSupabaseConfigured) {
      setError(
        supabaseConfigError ||
          'Supabase environment variables are missing. Configure VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY.'
      );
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
      const regRes = await apiRequest<{
        ok?: boolean;
        username?: string;
        email?: string;
        requestCode?: string | null;
      }>('/api/auth/register', {
        method: 'POST',
        body: JSON.stringify({
          username: cleanUsername,
          email: cleanEmail,
          password,
        }),
      });

      if (regRes.ok) {
        setNotice({
          type: 'pending',
          title: 'Registration Submitted — Awaiting Approval',
          message: `Account @${regRes.data?.username || cleanUsername} (${cleanEmail})${
            regRes.data?.requestCode ? ` [${regRes.data.requestCode}]` : ''
          } has been queued with status PENDING. Once approved by an administrator, sign in using your email or username and password.`,
        });
        setMode('login');
        setIdentifier(cleanEmail);
        setPassword('');
        setConfirmPassword('');
        return;
      }

      if (regRes.status !== 0 && regRes.status !== 503) {
        setError(regRes.error || 'Unable to register account.');
        return;
      }

      // Direct Supabase fallback if backend API is unavailable
      const { data, error: signUpErr } = await supabase.auth.signUp({
        email: cleanEmail,
        password,
        options: {
          emailRedirectTo: window.location.origin,
          data: {
            username: cleanUsername,
            user_agent: navigator.userAgent.slice(0, 180),
          },
        },
      });

      if (signUpErr) {
        if (/rate limit|too many/i.test(signUpErr.message)) {
          setError(
            'Supabase email rate limit reached (2/hr on default SMTP). Retry later or ensure backend registration proxy is running.'
          );
        } else {
          setError(signUpErr.message);
        }
        return;
      }

      if (data.session) {
        await supabase.auth.signOut();
      }

      setNotice({
        type: 'pending',
        title: 'Registration Submitted — Awaiting Approval',
        message: `Account @${cleanUsername} (${cleanEmail}) has been created with status PENDING. Wait for administrator approval before signing in.`,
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
      setError(
        supabaseConfigError ||
          'Supabase environment variables are missing. Configure VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY.'
      );
      return;
    }

    const rawId = identifier.trim();
    const fwCheck = inspectClientInput(rawId);
    if (fwCheck.blocked) {
      setError(`Input blocked by Layer 1 Firewall (${fwCheck.rule}).`);
      return;
    }

    if (!rawId || !password) {
      setError('Enter your registered email address (or username) and password.');
      return;
    }

    setLoading(true);
    try {
      // Primary path: Server-side auth proxy (supports email or username, approval email sync, lockout, and IDS)
      const proxyRes = await apiRequest<{
        ok?: boolean;
        profile?: UserProfile;
        status?: string;
        session?: { access_token: string; refresh_token: string };
      }>('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          identifier: rawId,
          email: rawId.includes('@') ? rawId.toLowerCase() : undefined,
          password,
        }),
      });

      if (proxyRes.ok && proxyRes.data?.profile && proxyRes.data.session) {
        const { error: setSessErr } = await supabase.auth.setSession({
          access_token: proxyRes.data.session.access_token,
          refresh_token: proxyRes.data.session.refresh_token,
        });
        if (setSessErr) {
          setError(setSessErr.message);
          return;
        }
        onAuthenticated(proxyRes.data.profile);
        return;
      }

      // Handle server-detected status blocks, lockouts, or invalid credentials
      if (proxyRes.status === 401 || proxyRes.status === 429 || proxyRes.status === 423) {
        setError(proxyRes.error || 'Authentication blocked.');
        return;
      }

      if (proxyRes.status === 403) {
        if (proxyRes.data?.profile) {
          handleStatusNotice(proxyRes.data.profile);
        } else {
          setError(proxyRes.error || 'Access denied by Chakravyuh AI Security Gateway.');
        }
        return;
      }

      if (!proxyRes.ok && proxyRes.status !== 0 && proxyRes.status !== 503) {
        setError(proxyRes.error || 'Authentication failed.');
        return;
      }

      // Fallback when backend service role isn't configured (status 503 / 0)
      let fallbackEmail = rawId.toLowerCase();
      if (!rawId.includes('@')) {
        const { data: resolved } = await supabase.rpc('resolve_login_email', {
          p_identifier: rawId.replace(/^@/, ''),
        });
        if (typeof resolved === 'string' && resolved.includes('@')) {
          fallbackEmail = resolved.toLowerCase();
        } else {
          setError('No account found for that username. Try signing in with your email address.');
          return;
        }
      }

      const { data: signInData, error: signInErr } = await supabase.auth.signInWithPassword({
        email: fallbackEmail,
        password,
      });

      if (signInErr || !signInData.user) {
        if (signInErr && /email not confirmed/i.test(signInErr.message)) {
          setError(
            'Your email address is not yet confirmed in Supabase Auth, and the backend authentication gateway is offline. Verify your email or retry when the gateway is reachable.'
          );
        } else {
          setError('Invalid email or password.');
        }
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
      if (handleStatusNotice(typedProfile)) {
        await supabase.auth.signOut();
        return;
      }

      await apiRequest('/api/security/evaluate-login', {
        method: 'POST',
        body: JSON.stringify({ authMethod: 'password' }),
      });

      onAuthenticated(typedProfile);
    } finally {
      setLoading(false);
    }
  };

  const handlePasswordRecovery = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice(null);

    if (!isSupabaseConfigured) {
      setError(supabaseConfigError || 'Supabase environment variables are missing.');
      return;
    }

    if (recoveryCooldown > 0) {
      setError(`Please wait ${recoveryCooldown}s before requesting another recovery email.`);
      return;
    }

    const cleanEmail = recoveryEmail.trim().toLowerCase();
    if (!cleanEmail || !cleanEmail.includes('@')) {
      setError('Enter a valid email address.');
      return;
    }

    setLoading(true);
    try {
      const recoveryRes = await apiRequest<{
        ok?: boolean;
        cooldownSeconds?: number;
        retryAfterSeconds?: number;
        message?: string;
      }>('/api/auth/password-recovery', {
        method: 'POST',
        body: JSON.stringify({
          email: cleanEmail,
          redirectTo: window.location.origin,
        }),
      });

      if (recoveryRes.ok) {
        setRecoveryCooldown(recoveryRes.data?.cooldownSeconds || 60);
        setNotice({
          type: 'info',
          title: 'Password Recovery Email Sent',
          message:
            recoveryRes.data?.message ||
            `If an account exists for ${cleanEmail}, a secure recovery link has been dispatched. Open the link in this browser to set a new password.`,
        });
        return;
      }

      if (recoveryRes.status === 429) {
        const retrySec = recoveryRes.data?.retryAfterSeconds || 60;
        setRecoveryCooldown(retrySec);
        setError(recoveryRes.error || `Rate limit active. Try again in ${retrySec}s.`);
        return;
      }

      if (recoveryRes.status !== 0 && recoveryRes.status !== 503) {
        setError(recoveryRes.error || 'Unable to dispatch password recovery email.');
        return;
      }

      // Direct Supabase fallback if backend API is unavailable
      const { error: resetErr } = await supabase.auth.resetPasswordForEmail(cleanEmail, {
        redirectTo: window.location.origin,
      });

      if (resetErr) {
        if (/rate limit|too many/i.test(resetErr.message)) {
          setRecoveryCooldown(120);
          setError(
            'Email rate limit exceeded on Supabase built-in email service (2 emails/hour max). Wait before retrying or configure Custom SMTP in Supabase.'
          );
        } else {
          setError(resetErr.message);
        }
        return;
      }

      setRecoveryCooldown(60);
      setNotice({
        type: 'info',
        title: 'Password Recovery Email Sent',
        message: `If an account exists for ${cleanEmail}, a secure Supabase recovery link has been dispatched. Open the link in this browser to set a new password.`,
      });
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
                Supabase Auth &bull; RLS Protected &bull; Intrusion Monitored
              </p>
            </div>
          </div>

          {notice && (
            <div
              className={`mb-5 p-4 rounded-xl border text-sm ${
                notice.type === 'pending'
                  ? 'bg-amber-500/10 border-amber-500/30 text-amber-800 dark:text-amber-200'
                  : notice.type === 'info'
                  ? 'bg-cyan-500/10 border-cyan-500/30 text-cyan-800 dark:text-cyan-200'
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

          <div className="grid grid-cols-3 gap-1.5 p-1 rounded-xl bg-slate-100 dark:bg-slate-800/80 mb-6">
            <button
              type="button"
              onClick={() => {
                setMode('login');
                setError('');
              }}
              className={`py-2 rounded-lg text-xs font-medium transition-colors flex items-center justify-center gap-1.5 ${
                mode === 'login'
                  ? 'bg-white dark:bg-slate-900 text-cyan-600 dark:text-cyan-400 shadow-sm'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              <LogIn className="w-3.5 h-3.5" />
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setError('');
              }}
              className={`py-2 rounded-lg text-xs font-medium transition-colors flex items-center justify-center gap-1.5 ${
                mode === 'register'
                  ? 'bg-white dark:bg-slate-900 text-cyan-600 dark:text-cyan-400 shadow-sm'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              <UserPlus className="w-3.5 h-3.5" />
              Register
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('recovery');
                setError('');
              }}
              className={`py-2 rounded-lg text-xs font-medium transition-colors flex items-center justify-center gap-1.5 ${
                mode === 'recovery'
                  ? 'bg-white dark:bg-slate-900 text-cyan-600 dark:text-cyan-400 shadow-sm'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              <KeyRound className="w-3.5 h-3.5" />
              Recover
            </button>
          </div>

          {mode === 'login' && (
            <form onSubmit={handleLogin} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Email Address or Username
                </label>
                <div className="relative">
                  <Mail className="w-4 h-4 text-slate-400 absolute left-3.5 top-3" />
                  <input
                    type="text"
                    required
                    value={identifier}
                    onChange={(e) => setIdentifier(e.target.value)}
                    placeholder="you@domain.com or username"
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
          )}

          {mode === 'register' && (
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
                New accounts are created with <strong>PENDING</strong> status and require administrator approval before dashboard access is granted.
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

          {mode === 'recovery' && (
            <form onSubmit={handlePasswordRecovery} className="space-y-4">
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                Enter your registered email address to receive a Supabase Auth password recovery link.
              </p>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Registered Email Address
                </label>
                <div className="relative">
                  <Mail className="w-4 h-4 text-slate-400 absolute left-3.5 top-3" />
                  <input
                    type="email"
                    required
                    value={recoveryEmail}
                    onChange={(e) => setRecoveryEmail(e.target.value)}
                    placeholder="you@domain.com"
                    className="w-full pl-10 pr-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={loading || recoveryCooldown > 0}
                className="w-full py-3 rounded-xl bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white font-semibold text-sm flex items-center justify-center gap-2"
              >
                {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <KeyRound className="w-4 h-4" />}
                {recoveryCooldown > 0
                  ? `Wait ${recoveryCooldown}s Before Retry`
                  : 'Send Password Recovery Link'}
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
