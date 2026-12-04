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
  Fingerprint,
  KeyRound,
  CheckCircle2,
} from 'lucide-react';
import { supabase, isSupabaseConfigured, supabaseConfigError, apiRequest } from '@/lib/supabase';
import { verifyAppLockPin } from '@/lib/crypto';
import {
  isPlatformAuthenticatorAvailable,
  registerServerVerifiedPasskey,
  verifyServerPasskeyAssertion,
} from '@/lib/webauthn';
import type { UserProfile } from '@/lib/types';

interface AdminAuthProps {
  onBack: () => void;
  onAdminAuthenticated: (profile: UserProfile) => void;
}

export function AdminAuth({ onBack, onAdminAuthenticated }: AdminAuthProps) {
  const [step, setStep] = useState<'credentials' | 'biometric' | 'enroll-offer'>('credentials');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [infoMsg, setInfoMsg] = useState('');

  // Step 2 state
  const [verifiedProfile, setVerifiedProfile] = useState<UserProfile | null>(null);
  const [recoveryMode, setRecoveryMode] = useState<'biometric' | 'pin'>('biometric');
  const [pinInput, setPinInput] = useState('');
  const [platformSupported, setPlatformSupported] = useState<boolean>(false);

  const handleAdminSignIn = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setInfoMsg('');

    if (!isSupabaseConfigured) {
      setError(
        supabaseConfigError ||
          'Supabase environment variables are missing. Configure VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY.'
      );
      return;
    }

    const cleanEmail = email.trim().toLowerCase();
    if (!cleanEmail || !password) {
      setError('Enter your administrator email and password.');
      return;
    }

    setLoading(true);
    try {
      const supported = await isPlatformAuthenticatorAvailable();
      setPlatformSupported(supported);

      // Prefer server-side admin-login endpoint (brute-force lockout + IDS alerts + passkey count)
      const apiRes = await apiRequest<{
        ok?: boolean;
        profile?: UserProfile;
        requiresBiometric?: boolean;
        passkeyCount?: number;
        session?: { access_token?: string; refresh_token?: string };
      }>('/api/auth/admin-login', {
        method: 'POST',
        body: JSON.stringify({ email: cleanEmail, password }),
      });

      const accessToken = apiRes.data?.session?.access_token;
      const refreshToken = apiRes.data?.session?.refresh_token;

      if (apiRes.ok && apiRes.data?.profile && accessToken && refreshToken) {
        const { profile, requiresBiometric, passkeyCount = 0 } = apiRes.data;
        const { error: setSessErr } = await supabase.auth.setSession({
          access_token: accessToken,
          refresh_token: refreshToken,
        });
        if (setSessErr) {
          setError(setSessErr.message);
          return;
        }

        setVerifiedProfile(profile);

        if (requiresBiometric && passkeyCount > 0) {
          setStep('biometric');
          return;
        }

        if (passkeyCount === 0 && supported) {
          setStep('enroll-offer');
          return;
        }

        await apiRequest('/api/admin/login-event', { method: 'POST' });
        onAdminAuthenticated(profile);
        return;
      }

      // Hard reject if backend explicitly denied (401/403/429)
      if (!apiRes.ok && apiRes.status !== 0 && apiRes.status !== 503) {
        setError(apiRes.error || 'Administrator authentication denied.');
        return;
      }

      // Direct Supabase fallback only when backend service is unreachable/unconfigured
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

      setVerifiedProfile(typedProfile);
      const { data: creds } = await supabase
        .from('webauthn_credentials')
        .select('id')
        .eq('user_id', typedProfile.id);

      if (typedProfile.webauthn_enabled && creds && creds.length > 0) {
        setStep('biometric');
        return;
      }

      onAdminAuthenticated(typedProfile);
    } finally {
      setLoading(false);
    }
  };

  const handleBiometricVerify = async () => {
    if (!verifiedProfile) return;
    setError('');
    setLoading(true);
    try {
      const res = await verifyServerPasskeyAssertion({ adminOnly: true });
      if (res.verified) {
        await apiRequest('/api/admin/login-event', { method: 'POST' });
        onAdminAuthenticated(verifiedProfile);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Owner biometric verification failed.');
    } finally {
      setLoading(false);
    }
  };

  const handlePinFallbackVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!verifiedProfile) return;
    setError('');

    if (
      !verifiedProfile.app_lock_enabled ||
      !verifiedProfile.app_lock_pin_hash ||
      !verifiedProfile.app_lock_salt
    ) {
      setError('No Admin App-Lock PIN is configured on this account. Use your enrolled Biometric Passkey.');
      return;
    }

    setLoading(true);
    try {
      const valid = await verifyAppLockPin(
        pinInput,
        verifiedProfile.app_lock_pin_hash,
        verifiedProfile.app_lock_salt
      );
      if (!valid) {
        setError('Incorrect Administrator App-Lock PIN.');
        setPinInput('');
        return;
      }
      await apiRequest('/api/admin/login-event', { method: 'POST' });
      onAdminAuthenticated(verifiedProfile);
    } finally {
      setLoading(false);
    }
  };

  const handleEnrollAndEnter = async () => {
    if (!verifiedProfile) return;
    setError('');
    setLoading(true);
    try {
      const res = await registerServerVerifiedPasskey('Owner Admin Biometric Passkey');
      const updatedProfile: UserProfile = { ...verifiedProfile, webauthn_enabled: true };
      setInfoMsg(`Enrolled owner passkey: ${res.deviceLabel}`);
      await apiRequest('/api/admin/login-event', { method: 'POST' });
      onAdminAuthenticated(updatedProfile);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to enroll platform passkey.');
    } finally {
      setLoading(false);
    }
  };

  const handleCancelSecondStep = async () => {
    await supabase.auth.signOut();
    setVerifiedProfile(null);
    setPassword('');
    setPinInput('');
    setError('');
    setStep('credentials');
  };

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex flex-col justify-center px-4 py-10">
      <div className="max-w-md w-full mx-auto">
        <button
          type="button"
          onClick={step === 'credentials' ? onBack : handleCancelSecondStep}
          className="inline-flex items-center gap-2 text-sm text-slate-600 dark:text-slate-400 hover:text-purple-600 dark:hover:text-purple-400 mb-6"
        >
          <ArrowLeft className="w-4 h-4" />
          {step === 'credentials' ? 'Back to Chakravyuh Overview' : 'Cancel & Sign Out'}
        </button>

        <div className="rounded-2xl bg-white dark:bg-slate-900 border border-purple-500/30 shadow-xl p-6 sm:p-8">
          <div className="flex items-center gap-3 mb-6">
            <div className="p-2.5 rounded-xl bg-purple-500/10 border border-purple-500/30">
              <ShieldAlert className="w-6 h-6 text-purple-600 dark:text-purple-400" />
            </div>
            <div>
              <h1 className="text-xl font-bold">Administrator Governance Portal</h1>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Owner-Verified Auth &bull; Zero Access to User Vault Secrets
              </p>
            </div>
          </div>

          <div className="mb-5 p-3.5 rounded-xl bg-purple-500/10 border border-purple-500/25 text-xs text-purple-900 dark:text-purple-200 flex items-start gap-2.5">
            <ShieldCheck className="w-4 h-4 text-purple-600 dark:text-purple-400 shrink-0 mt-0.5" />
            <span>
              Protected by brute-force IDS lockout, database-verified <code className="font-mono">role = &apos;admin&apos;</code> enforcement, and hardware WebAuthn/Passkey owner authentication (no raw biometric storage or photo uploads).
            </span>
          </div>

          {error && (
            <div className="mb-5 p-3.5 rounded-xl bg-red-500/10 border border-red-500/30 text-red-700 dark:text-red-300 text-xs flex items-start gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {infoMsg && (
            <div className="mb-5 p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-700 dark:text-emerald-300 text-xs flex items-start gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{infoMsg}</span>
            </div>
          )}

          {step === 'credentials' && (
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
                Verify Credentials &amp; Continue
              </button>
            </form>
          )}

          {step === 'biometric' && verifiedProfile && (
            <div className="space-y-4">
              <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs">
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  Owner Step-Up Verification Required
                </div>
                <div className="text-slate-500 mt-1">
                  Account <span className="font-mono">{verifiedProfile.email}</span> requires your enrolled biometric passkey (Windows Hello / Face ID / Fingerprint) or Admin PIN on a new device.
                </div>
              </div>

              <div className="grid grid-cols-2 gap-1.5 p-1 rounded-xl bg-slate-100 dark:bg-slate-800">
                <button
                  type="button"
                  onClick={() => {
                    setRecoveryMode('biometric');
                    setError('');
                  }}
                  className={`py-2 rounded-lg text-xs font-medium inline-flex items-center justify-center gap-1.5 ${
                    recoveryMode === 'biometric'
                      ? 'bg-white dark:bg-slate-900 text-purple-600 dark:text-purple-400 shadow-sm'
                      : 'text-slate-500'
                  }`}
                >
                  <Fingerprint className="w-3.5 h-3.5" />
                  Face / Biometric
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setRecoveryMode('pin');
                    setError('');
                  }}
                  className={`py-2 rounded-lg text-xs font-medium inline-flex items-center justify-center gap-1.5 ${
                    recoveryMode === 'pin'
                      ? 'bg-white dark:bg-slate-900 text-purple-600 dark:text-purple-400 shadow-sm'
                      : 'text-slate-500'
                  }`}
                >
                  <KeyRound className="w-3.5 h-3.5" />
                  New Device / PIN
                </button>
              </div>

              {recoveryMode === 'biometric' ? (
                <div className="space-y-3">
                  <button
                    type="button"
                    disabled={loading}
                    onClick={handleBiometricVerify}
                    className="w-full py-3 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-semibold text-sm flex items-center justify-center gap-2 shadow-md shadow-emerald-500/20"
                  >
                    {loading ? (
                      <Loader2 className="w-4 h-4 animate-spin" />
                    ) : (
                      <Fingerprint className="w-4 h-4" />
                    )}
                    Verify Owner Passkey (Face ID / Hello)
                  </button>
                  {!platformSupported && (
                    <p className="text-[11px] text-amber-600 dark:text-amber-400">
                      Platform authenticator was not detected on this browser. Switch to &quot;New Device / PIN&quot; if accessing from an un-enrolled workstation.
                    </p>
                  )}
                </div>
              ) : (
                <form onSubmit={handlePinFallbackVerify} className="space-y-3">
                  <input
                    type="password"
                    inputMode="numeric"
                    required
                    value={pinInput}
                    onChange={(e) => setPinInput(e.target.value)}
                    placeholder="Enter 4–8 digit Admin PIN"
                    className="w-full px-4 py-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-center text-lg tracking-[0.4em] font-mono focus:outline-none focus:border-purple-500"
                  />
                  <button
                    type="submit"
                    disabled={loading}
                    className="w-full py-3 rounded-xl bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white font-semibold text-sm flex items-center justify-center gap-2"
                  >
                    {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <KeyRound className="w-4 h-4" />}
                    Verify Recovery PIN &amp; Enter
                  </button>
                </form>
              )}
            </div>
          )}

          {step === 'enroll-offer' && verifiedProfile && (
            <div className="space-y-4">
              <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/25 text-xs text-emerald-800 dark:text-emerald-200">
                <div className="font-semibold mb-1">Enroll Owner-Only Face / Biometric Passkey</div>
                <p>
                  Your administrator password is verified, and this device supports hardware WebAuthn (Windows Hello / Face ID / Fingerprint). Enroll your owner passkey now to lock future admin sign-ins to your device biometric credential.
                </p>
              </div>
              <button
                type="button"
                disabled={loading}
                onClick={handleEnrollAndEnter}
                className="w-full py-3 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-semibold text-sm flex items-center justify-center gap-2"
              >
                {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Fingerprint className="w-4 h-4" />}
                Enroll Owner Passkey &amp; Enter Console
              </button>
              <button
                type="button"
                disabled={loading}
                onClick={async () => {
                  await apiRequest('/api/admin/login-event', { method: 'POST' });
                  onAdminAuthenticated(verifiedProfile);
                }}
                className="w-full py-2.5 rounded-xl border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                Skip for Now &amp; Enter Governance Console
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
