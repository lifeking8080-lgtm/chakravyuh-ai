import { useState } from 'react';
import { Lock, Unlock, LogOut, AlertCircle, Fingerprint, KeyRound, Loader2, ShieldCheck } from 'lucide-react';
import { supabase } from '@/lib/supabase';
import { verifyAppLockPin } from '@/lib/crypto';
import { verifyServerPasskeyAssertion } from '@/lib/webauthn';
import type { UserProfile } from '@/lib/types';

interface AppLockModalProps {
  profile: UserProfile;
  lockReason?: string;
  onUnlock: () => void;
  onSignOut: () => void;
  onProfileUpdated?: (updated: UserProfile) => void;
}

export function AppLockModal({
  profile,
  lockReason,
  onUnlock,
  onSignOut,
  onProfileUpdated,
}: AppLockModalProps) {
  const hasPin = Boolean(profile.app_lock_enabled && profile.app_lock_pin_hash && profile.app_lock_salt);
  const hasPasskey = Boolean(profile.webauthn_enabled);
  const recoveryHashes = (profile.recovery_code_hash || '')
    .split(':')
    .map((h) => h.trim())
    .filter(Boolean);
  const hasRecoveryCodes = Boolean(recoveryHashes.length > 0 && profile.recovery_code_salt);

  const [mode, setMode] = useState<'pin' | 'password' | 'recovery'>(hasPin ? 'pin' : 'password');
  const [pin, setPin] = useState('');
  const [password, setPassword] = useState('');
  const [recoveryCode, setRecoveryCode] = useState('');
  const [error, setError] = useState('');
  const [verifying, setVerifying] = useState(false);

  const handlePinSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (!hasPin || !profile.app_lock_pin_hash || !profile.app_lock_salt) {
      setError('No App Lock PIN is configured. Use your account password or biometric passkey to unlock.');
      setMode('password');
      return;
    }
    if (!/^\d{4,8}$/.test(pin)) {
      setError('Enter your 4–8 digit App Lock PIN.');
      return;
    }

    setVerifying(true);
    try {
      const valid = await verifyAppLockPin(pin, profile.app_lock_pin_hash, profile.app_lock_salt);
      if (!valid) {
        setError('Incorrect App Lock PIN.');
        setPin('');
        return;
      }
      setPin('');
      onUnlock();
    } finally {
      setVerifying(false);
    }
  };

  const handlePasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (!password) {
      setError('Enter your account password to re-authenticate.');
      return;
    }

    setVerifying(true);
    try {
      const { error: authErr } = await supabase.auth.signInWithPassword({
        email: profile.email,
        password,
      });
      if (authErr) {
        setError('Incorrect account password.');
        setPassword('');
        return;
      }
      setPassword('');
      onUnlock();
    } finally {
      setVerifying(false);
    }
  };

  const handleRecoverySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    const normalized = recoveryCode.trim().toUpperCase();
    if (!hasRecoveryCodes || !profile.recovery_code_salt) {
      setError('No offline recovery codes are configured on this account.');
      setMode('password');
      return;
    }
    if (!/^[A-F0-9]{5}-[A-F0-9]{5}$/.test(normalized)) {
      setError('Enter a valid recovery code in XXXXX-XXXXX format.');
      return;
    }

    setVerifying(true);
    try {
      let matchedIndex = -1;
      for (let i = 0; i < recoveryHashes.length; i++) {
        if (await verifyAppLockPin(normalized, recoveryHashes[i], profile.recovery_code_salt)) {
          matchedIndex = i;
          break;
        }
      }
      if (matchedIndex === -1) {
        setError('Invalid or already used recovery code.');
        setRecoveryCode('');
        return;
      }

      const remaining = recoveryHashes.filter((_, idx) => idx !== matchedIndex);
      const { data: updated } = await supabase
        .from('profiles')
        .update({
          recovery_code_hash: remaining.length > 0 ? remaining.join(':') : null,
          recovery_code_salt: remaining.length > 0 ? profile.recovery_code_salt : null,
        })
        .eq('id', profile.id)
        .select('*')
        .single();

      if (updated && onProfileUpdated) {
        onProfileUpdated(updated as UserProfile);
      }
      setRecoveryCode('');
      onUnlock();
    } finally {
      setVerifying(false);
    }
  };

  const handlePasskeyUnlock = async () => {
    setError('');
    setVerifying(true);
    try {
      const res = await verifyServerPasskeyAssertion({
        adminOnly: profile.role === 'admin',
      });
      if (res.verified) {
        onUnlock();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Biometric passkey verification failed.');
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/90 backdrop-blur-md flex items-center justify-center p-4">
      <div className="max-w-sm w-full rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 shadow-2xl">
        <div className="flex items-center gap-3 mb-4">
          <div className="p-2.5 rounded-xl bg-purple-500/10 border border-purple-500/30">
            <Lock className="w-6 h-6 text-purple-500" />
          </div>
          <div>
            <h2 className="text-lg font-bold text-slate-900 dark:text-white">
              {profile.role === 'admin' ? 'Admin Console Locked' : 'Session Locked'}
            </h2>
            <p className="text-xs text-slate-500">
              @{profile.username} &bull; {profile.role.toUpperCase()}
            </p>
          </div>
        </div>

        <p className="text-xs text-slate-600 dark:text-slate-400 mb-4">
          {lockReason || 'Portal locked automatically after inactivity. Re-authenticate to resume.'}
        </p>

        {error && (
          <div className="mb-4 p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-red-600 dark:text-red-300 text-xs flex items-start gap-2">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}

        {hasPasskey && (
          <button
            type="button"
            disabled={verifying}
            onClick={handlePasskeyUnlock}
            className="w-full mb-4 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-semibold text-xs flex items-center justify-center gap-2"
          >
            {verifying ? <Loader2 className="w-4 h-4 animate-spin" /> : <Fingerprint className="w-4 h-4" />}
            Unlock with Biometric Passkey
          </button>
        )}

        {(hasPin || hasRecoveryCodes) && (
          <div
            className={`grid gap-1.5 p-1 rounded-xl bg-slate-100 dark:bg-slate-800 mb-4 ${
              hasPin && hasRecoveryCodes ? 'grid-cols-3' : 'grid-cols-2'
            }`}
          >
            {hasPin && (
              <button
                type="button"
                onClick={() => {
                  setMode('pin');
                  setError('');
                }}
                className={`py-1.5 rounded-lg text-xs font-medium ${
                  mode === 'pin'
                    ? 'bg-white dark:bg-slate-900 text-purple-600 dark:text-purple-400 shadow-sm'
                    : 'text-slate-500'
                }`}
              >
                App Lock PIN
              </button>
            )}
            <button
              type="button"
              onClick={() => {
                setMode('password');
                setError('');
              }}
              className={`py-1.5 rounded-lg text-xs font-medium ${
                mode === 'password'
                  ? 'bg-white dark:bg-slate-900 text-purple-600 dark:text-purple-400 shadow-sm'
                  : 'text-slate-500'
              }`}
            >
              Password
            </button>
            {hasRecoveryCodes && (
              <button
                type="button"
                onClick={() => {
                  setMode('recovery');
                  setError('');
                }}
                className={`py-1.5 rounded-lg text-xs font-medium ${
                  mode === 'recovery'
                    ? 'bg-white dark:bg-slate-900 text-purple-600 dark:text-purple-400 shadow-sm'
                    : 'text-slate-500'
                }`}
              >
                Recovery
              </button>
            )}
          </div>
        )}

        {mode === 'pin' && hasPin ? (
          <form onSubmit={handlePinSubmit} className="space-y-4">
            <input
              type="password"
              inputMode="numeric"
              autoFocus
              required
              value={pin}
              onChange={(e) => setPin(e.target.value)}
              placeholder="Enter 4–8 digit PIN"
              className="w-full px-4 py-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-center text-lg tracking-[0.4em] font-mono focus:outline-none focus:border-purple-500"
            />
            <button
              type="submit"
              disabled={verifying}
              className="w-full py-3 rounded-xl bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white font-semibold text-sm flex items-center justify-center gap-2"
            >
              <Unlock className="w-4 h-4" />
              {verifying ? 'Verifying...' : 'Unlock with PIN'}
            </button>
          </form>
        ) : mode === 'recovery' && hasRecoveryCodes ? (
          <form onSubmit={handleRecoverySubmit} className="space-y-4">
            <input
              type="text"
              autoFocus
              required
              value={recoveryCode}
              onChange={(e) => setRecoveryCode(e.target.value)}
              placeholder="XXXXX-XXXXX"
              className="w-full px-4 py-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-center text-sm tracking-[0.2em] uppercase font-mono focus:outline-none focus:border-purple-500"
            />
            <button
              type="submit"
              disabled={verifying}
              className="w-full py-3 rounded-xl bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white font-semibold text-sm flex items-center justify-center gap-2"
            >
              <ShieldCheck className="w-4 h-4" />
              {verifying ? 'Verifying...' : 'Verify Single-Use Code'}
            </button>
          </form>
        ) : (
          <form onSubmit={handlePasswordSubmit} className="space-y-4">
            <input
              type="password"
              autoFocus
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Re-enter account password"
              className="w-full px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm focus:outline-none focus:border-purple-500"
            />
            <button
              type="submit"
              disabled={verifying}
              className="w-full py-3 rounded-xl bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white font-semibold text-sm flex items-center justify-center gap-2"
            >
              <KeyRound className="w-4 h-4" />
              {verifying ? 'Verifying...' : 'Re-Authenticate & Unlock'}
            </button>
          </form>
        )}

        <button
          type="button"
          onClick={onSignOut}
          className="mt-4 w-full py-2 text-xs text-slate-500 hover:text-red-500 inline-flex items-center justify-center gap-1.5"
        >
          <LogOut className="w-3.5 h-3.5" />
          Sign Out Completely
        </button>
      </div>
    </div>
  );
}
