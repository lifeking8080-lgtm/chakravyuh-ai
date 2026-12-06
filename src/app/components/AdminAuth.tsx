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
  ShieldQuestion,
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
  const [stepUpMode, setStepUpMode] = useState<'biometric' | 'pin' | 'recovery'>('biometric');
  const [pinInput, setPinInput] = useState('');
  const [recoveryCodeInput, setRecoveryCodeInput] = useState('');
  const [platformSupported, setPlatformSupported] = useState<boolean>(false);
  const [hasAdminPin, setHasAdminPin] = useState<boolean>(false);
  const [hasRecoveryCodes, setHasRecoveryCodes] = useState<boolean>(false);
  const [verifiedStepUpToken, setVerifiedStepUpToken] = useState<string | null>(null);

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

      const apiRes = await apiRequest<{
        ok?: boolean;
        profile?: UserProfile;
        requiresBiometric?: boolean;
        passkeyCount?: number;
        hasAdminPin?: boolean;
        hasRecoveryCodes?: boolean;
        session?: { access_token?: string; refresh_token?: string };
      }>('/api/auth/admin-login', {
        method: 'POST',
        body: JSON.stringify({ email: cleanEmail, password }),
      });

      const accessToken = apiRes.data?.session?.access_token;
      const refreshToken = apiRes.data?.session?.refresh_token;

      if (apiRes.ok && apiRes.data?.profile && accessToken && refreshToken) {
        const {
          profile,
          requiresBiometric,
          passkeyCount = 0,
          hasAdminPin: serverHasPin = false,
          hasRecoveryCodes: serverHasCodes = false,
        } = apiRes.data;
        const { error: setSessErr } = await supabase.auth.setSession({
          access_token: accessToken,
          refresh_token: refreshToken,
        });
        if (setSessErr) {
          setError(setSessErr.message);
          return;
        }

        setVerifiedProfile(profile);
        setHasAdminPin(Boolean(serverHasPin || profile.app_lock_enabled));
        setHasRecoveryCodes(Boolean(serverHasCodes || profile.recovery_code_hash));

        if (requiresBiometric || passkeyCount > 0) {
          setStepUpMode(supported ? 'biometric' : serverHasPin ? 'pin' : 'recovery');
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

      if (!apiRes.ok && apiRes.status !== 0 && apiRes.status !== 503) {
        setError(apiRes.error || 'Administrator authentication denied.');
        return;
      }

      // Direct Supabase fallback ONLY when backend gateway is unreachable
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
      if (typedProfile.deleted_at || typedProfile.role !== 'admin' || typedProfile.status !== 'approved') {
        await supabase.auth.signOut();
        setError(
          'Access Denied: This account does not have approved administrator privileges in PostgreSQL (`role = admin`). No administrator session was created.'
        );
        return;
      }

      setVerifiedProfile(typedProfile);
      setHasAdminPin(Boolean(typedProfile.app_lock_enabled));
      setHasRecoveryCodes(Boolean(typedProfile.recovery_code_hash));

      const { data: creds } = await supabase
        .from('webauthn_credentials')
        .select('id')
        .eq('user_id', typedProfile.id);

      if (typedProfile.webauthn_enabled && creds && creds.length > 0) {
        setStepUpMode(supported ? 'biometric' : 'pin');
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

  const handlePinStepUpVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!verifiedProfile) return;
    setError('');
    setLoading(true);
    try {
      const serverCheck = await apiRequest<{
        ok?: boolean;
        verified?: boolean;
        stepUpToken?: string;
      }>('/api/auth/verify-recovery-code', {
        method: 'POST',
        body: JSON.stringify({ method: 'pin', pin: pinInput.trim() }),
      });

      if (serverCheck.ok && serverCheck.data?.verified) {
        setVerifiedStepUpToken(serverCheck.data.stepUpToken || null);
        setInfoMsg('Admin PIN verified cleanly for this device.');
        if (platformSupported) {
          setStep('enroll-offer');
          return;
        }
        await apiRequest('/api/admin/login-event', { method: 'POST' });
        onAdminAuthenticated(verifiedProfile);
        return;
      }

      if (serverCheck.status !== 0 && serverCheck.status !== 503) {
        setError(serverCheck.error || 'Incorrect Administrator App-Lock PIN.');
        setPinInput('');
        return;
      }

      // Offline fallback if server unreachable
      if (
        !verifiedProfile.app_lock_enabled ||
        !verifiedProfile.app_lock_pin_hash ||
        !verifiedProfile.app_lock_salt
      ) {
        setError('No Admin App-Lock PIN is configured on this account.');
        return;
      }
      const valid = await verifyAppLockPin(
        pinInput.trim(),
        verifiedProfile.app_lock_pin_hash,
        verifiedProfile.app_lock_salt
      );
      if (!valid) {
        setError('Incorrect Administrator App-Lock PIN.');
        setPinInput('');
        return;
      }
      onAdminAuthenticated(verifiedProfile);
    } finally {
      setLoading(false);
    }
  };

  const handleRecoveryCodeVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!verifiedProfile) return;
    setError('');
    setLoading(true);
    try {
      const serverCheck = await apiRequest<{
        ok?: boolean;
        verified?: boolean;
        stepUpToken?: string;
        remainingCodes?: number;
      }>('/api/auth/verify-recovery-code', {
        method: 'POST',
        body: JSON.stringify({
          method: 'recovery_code',
          code: recoveryCodeInput.trim().toUpperCase(),
        }),
      });

      if (!serverCheck.ok || !serverCheck.data?.verified) {
        setError(serverCheck.error || 'Invalid or already used emergency recovery code.');
        return;
      }

      setVerifiedStepUpToken(serverCheck.data.stepUpToken || null);
      setInfoMsg(
        `Emergency recovery code verified (${serverCheck.data.remainingCodes ?? 0} unused code(s) remaining).`
      );
      if (platformSupported) {
        setStep('enroll-offer');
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
      const res = await registerServerVerifiedPasskey(
        'Owner Admin Biometric Passkey',
        verifiedStepUpToken || undefined
      );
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
    setVerifiedStepUpToken(null);
    setPassword('');
    setPinInput('');
    setRecoveryCodeInput('');
    setError('');
    setInfoMsg('');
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
                Owner-Verified Auth &bull; Zero Access to User Vault or Photo Albums
              </p>
            </div>
          </div>

          <div className="mb-5 p-3.5 rounded-xl bg-purple-500/10 border border-purple-500/25 text-xs text-purple-900 dark:text-purple-200 flex items-start gap-2.5">
            <ShieldCheck className="w-4 h-4 text-purple-600 dark:text-purple-400 shrink-0 mt-0.5" />
            <span>
              Protected by brute-force IDS lockout, database-verified <code className="font-mono">role = &apos;admin&apos;</code> enforcement, and hardware WebAuthn/Passkey step-up authentication (Windows Hello / Face ID / Touch ID — zero raw face image storage).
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
                  Mandatory Owner Step-Up Verification
                </div>
                <div className="text-slate-500 mt-1">
                  Account <span className="font-mono">{verifiedProfile.email}</span> has enrolled passkeys. Verify with your registered Face ID / Touch ID / Windows Hello, Admin PIN, or a one-time Emergency Recovery Code.
                </div>
              </div>

              <div className="grid grid-cols-3 gap-1 p-1 rounded-xl bg-slate-100 dark:bg-slate-800">
                <button
                  type="button"
                  onClick={() => {
                    setStepUpMode('biometric');
                    setError('');
                  }}
                  className={`py-2 rounded-lg text-[11px] font-medium inline-flex items-center justify-center gap-1 ${
                    stepUpMode === 'biometric'
                      ? 'bg-white dark:bg-slate-900 text-purple-600 dark:text-purple-400 shadow-sm'
                      : 'text-slate-500'
                  }`}
                >
                  <Fingerprint className="w-3.5 h-3.5" />
                  Passkey
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setStepUpMode('pin');
                    setError('');
                  }}
                  className={`py-2 rounded-lg text-[11px] font-medium inline-flex items-center justify-center gap-1 ${
                    stepUpMode === 'pin'
                      ? 'bg-white dark:bg-slate-900 text-purple-600 dark:text-purple-400 shadow-sm'
                      : 'text-slate-500'
                  }`}
                >
                  <KeyRound className="w-3.5 h-3.5" />
                  Admin PIN
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setStepUpMode('recovery');
                    setError('');
                  }}
                  className={`py-2 rounded-lg text-[11px] font-medium inline-flex items-center justify-center gap-1 ${
                    stepUpMode === 'recovery'
                      ? 'bg-white dark:bg-slate-900 text-purple-600 dark:text-purple-400 shadow-sm'
                      : 'text-slate-500'
                  }`}
                >
                  <ShieldQuestion className="w-3.5 h-3.5" />
                  Recovery
                </button>
              </div>

              {stepUpMode === 'biometric' && (
                <div className="space-y-3">
                  <button
                    type="button"
                    disabled={loading || !platformSupported}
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
                      This browser or device does not expose hardware WebAuthn biometrics. Switch to &quot;Admin PIN&quot; or &quot;Recovery&quot; to authorize this new device.
                    </p>
                  )}
                </div>
              )}

              {stepUpMode === 'pin' && (
                <form onSubmit={handlePinStepUpVerify} className="space-y-3">
                  {!hasAdminPin && (
                    <p className="text-[11px] text-amber-600 dark:text-amber-400">
                      Admin App-Lock PIN has not been set on this account yet. Use Passkey or Recovery Code.
                    </p>
                  )}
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
                    Verify Admin PIN
                  </button>
                </form>
              )}

              {stepUpMode === 'recovery' && (
                <form onSubmit={handleRecoveryCodeVerify} className="space-y-3">
                  {!hasRecoveryCodes && (
                    <p className="text-[11px] text-amber-600 dark:text-amber-400">
                      Generate Emergency Recovery Codes inside Settings &rarr; Profile &amp; Recovery after signing in.
                    </p>
                  )}
                  <input
                    type="text"
                    required
                    value={recoveryCodeInput}
                    onChange={(e) => setRecoveryCodeInput(e.target.value.toUpperCase())}
                    placeholder="XXXXX-XXXXX"
                    className="w-full px-4 py-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-center text-base tracking-[0.2em] font-mono uppercase focus:outline-none focus:border-purple-500"
                  />
                  <button
                    type="submit"
                    disabled={loading}
                    className="w-full py-3 rounded-xl bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white font-semibold text-sm flex items-center justify-center gap-2"
                  >
                    {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <ShieldQuestion className="w-4 h-4" />}
                    Verify One-Time Recovery Code
                  </button>
                </form>
              )}
            </div>
          )}

          {step === 'enroll-offer' && verifiedProfile && (
            <div className="space-y-4">
              <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/25 text-xs text-emerald-800 dark:text-emerald-200">
                <div className="font-semibold mb-1">
                  {verifiedStepUpToken
                    ? 'Register This New Device Passkey'
                    : 'Enroll Owner-Only Face / Biometric Passkey'}
                </div>
                <p>
                  {verifiedStepUpToken
                    ? 'Your identity step-up check succeeded. Bind this device’s Windows Hello / Face ID / Touch ID passkey now, or continue directly into the Governance Console.'
                    : 'Your administrator password is verified, and this device supports hardware WebAuthn. Enroll your owner passkey now to protect future admin sign-ins.'}
                </p>
              </div>
              {platformSupported ? (
                <button
                  type="button"
                  disabled={loading}
                  onClick={handleEnrollAndEnter}
                  className="w-full py-3 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-semibold text-sm flex items-center justify-center gap-2"
                >
                  {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Fingerprint className="w-4 h-4" />}
                  Enroll Owner Passkey &amp; Enter Console
                </button>
              ) : (
                <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/25 text-xs text-amber-800 dark:text-amber-200">
                  Hardware WebAuthn / Face Unlock is unavailable on this browser or device.
                </div>
              )}
              {(!platformSupported || Boolean(verifiedStepUpToken)) && (
                <button
                  type="button"
                  disabled={loading}
                  onClick={async () => {
                    await apiRequest('/api/admin/login-event', { method: 'POST' });
                    onAdminAuthenticated(verifiedProfile);
                  }}
                  className="w-full py-2.5 rounded-xl border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  Continue to Governance Console
                </button>
              )}
              {platformSupported && !verifiedStepUpToken && (
                <button
                  type="button"
                  disabled={loading}
                  onClick={async () => {
                    await apiRequest('/api/admin/login-event', { method: 'POST' });
                    onAdminAuthenticated(verifiedProfile);
                  }}
                  className="w-full py-2.5 rounded-xl border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  Continue Without Passkey (Enroll in Owner Security)
                </button>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
