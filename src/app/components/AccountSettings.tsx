import { useEffect, useState } from 'react';
import {
  Fingerprint,
  Lock,
  Smartphone,
  Trash2,
  Plus,
  Sun,
  Moon,
  Monitor,
  CheckCircle2,
  AlertCircle,
  Loader2,
  LogOut,
  KeyRound,
} from 'lucide-react';
import { supabase } from '@/lib/supabase';
import { hashAppLockPin } from '@/lib/crypto';
import { isPlatformAuthenticatorAvailable } from '@/lib/webauthn';
import { logSecurityEvent } from '@/lib/securityEngine';
import type {
  UserProfile,
  WebAuthnCredentialRecord,
  UserSessionRecord,
  LoginHistoryRecord,
  ThemePreference,
} from '@/lib/types';

interface AccountSettingsProps {
  profile: UserProfile;
  passkeys: WebAuthnCredentialRecord[];
  sessions: UserSessionRecord[];
  loginHistory: LoginHistoryRecord[];
  themePreference: ThemePreference;
  onChangeTheme: (t: ThemePreference) => void;
  onProfileUpdated: (p: UserProfile) => void;
  onRefreshAccountData: () => Promise<void>;
}

export function AccountSettings({
  profile,
  passkeys,
  sessions,
  loginHistory,
  themePreference,
  onChangeTheme,
  onProfileUpdated,
  onRefreshAccountData,
}: AccountSettingsProps) {
  const [webauthnSupported, setWebauthnSupported] = useState<boolean | null>(null);
  const [enrollingPasskey, setEnrollingPasskey] = useState(false);

  const [newPin, setNewPin] = useState('');
  const [confirmPin, setConfirmPin] = useState('');
  const [timeoutSec, setTimeoutSec] = useState(profile.app_lock_timeout_sec || 300);
  const [savingPin, setSavingPin] = useState(false);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [changingPassword, setChangingPassword] = useState(false);

  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  useEffect(() => {
    isPlatformAuthenticatorAvailable().then(setWebauthnSupported);
  }, []);

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);

    if (newPassword.length < 12) {
      setFeedback({ type: 'err', text: 'Use at least 12 characters for your new password.' });
      return;
    }
    if (newPassword !== confirmPassword) {
      setFeedback({ type: 'err', text: 'New password and confirmation do not match.' });
      return;
    }
    if (!profile.email) {
      setFeedback({ type: 'err', text: 'Account email is unavailable; please sign out and sign in again.' });
      return;
    }

    setChangingPassword(true);
    try {
      const { error: reauthError } = await supabase.auth.signInWithPassword({
        email: profile.email,
        password: currentPassword,
      });
      if (reauthError) {
        setFeedback({ type: 'err', text: 'Current password is incorrect. Password was not changed.' });
        return;
      }

      const { error: updateError } = await supabase.auth.updateUser({ password: newPassword });
      if (updateError) {
        setFeedback({ type: 'err', text: updateError.message });
        return;
      }

      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setFeedback({ type: 'ok', text: 'Password updated successfully. Use the new password next time you sign in.' });
      await logSecurityEvent({
        userId: profile.id,
        layer: 'auth',
        eventType: 'PASSWORD_CHANGED',
        status: 'success',
        severity: 'medium',
        actor: profile.username,
        details: 'Account password changed after current-password reauthentication.',
      });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Unable to change password.' });
    } finally {
      setChangingPassword(false);
    }
  };

  const handleEnrollPasskey = async () => {
    setFeedback({
      type: 'err',
      text: 'Passkey enrollment is temporarily disabled until server-side WebAuthn challenge and signature verification is deployed.',
    });
  };

  const handleDeletePasskey = async (id: string) => {
    await supabase.from('webauthn_credentials').delete().eq('id', id);
    const remaining = passkeys.filter((p) => p.id !== id).length;
    if (remaining === 0) {
      const { data: updated } = await supabase
        .from('profiles')
        .update({ webauthn_enabled: false })
        .eq('id', profile.id)
        .select('*')
        .single();
      if (updated) onProfileUpdated(updated as UserProfile);
    }
    await onRefreshAccountData();
  };

  const handleSaveAppLock = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);

    if (!/^\d{4,8}$/.test(newPin)) {
      setFeedback({ type: 'err', text: 'App Lock PIN must be 4 to 8 numeric digits.' });
      return;
    }
    if (newPin !== confirmPin) {
      setFeedback({ type: 'err', text: 'PIN entries do not match.' });
      return;
    }

    setSavingPin(true);
    try {
      const { hash, salt } = await hashAppLockPin(newPin);
      const { data: updated, error } = await supabase
        .from('profiles')
        .update({
          app_lock_enabled: true,
          app_lock_pin_hash: hash,
          app_lock_salt: salt,
          app_lock_timeout_sec: timeoutSec,
        })
        .eq('id', profile.id)
        .select('*')
        .single();

      if (error || !updated) {
        setFeedback({ type: 'err', text: error?.message || 'Failed to save App Lock PIN.' });
        return;
      }

      onProfileUpdated(updated as UserProfile);
      setNewPin('');
      setConfirmPin('');
      setFeedback({ type: 'ok', text: 'App Lock PIN enabled and stored as a PBKDF2-SHA256 hash.' });
    } finally {
      setSavingPin(false);
    }
  };

  const handleDisableAppLock = async () => {
    const { data: updated } = await supabase
      .from('profiles')
      .update({
        app_lock_enabled: false,
        app_lock_pin_hash: null,
        app_lock_salt: null,
      })
      .eq('id', profile.id)
      .select('*')
      .single();

    if (updated) onProfileUpdated(updated as UserProfile);
    setFeedback({ type: 'ok', text: 'App Lock PIN disabled.' });
  };

  const handleRevokeSession = async (sessionId: string) => {
    await supabase
      .from('user_sessions')
      .update({ is_active: false, revoked_at: new Date().toISOString() })
      .eq('id', sessionId);
    await onRefreshAccountData();
  };

  return (
    <div className="space-y-6">
      {feedback && (
        <div
          className={`p-3.5 rounded-xl border text-xs flex items-center gap-2 ${
            feedback.type === 'ok'
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-700 dark:text-emerald-300'
              : 'bg-red-500/10 border-red-500/30 text-red-700 dark:text-red-300'
          }`}
        >
          {feedback.type === 'ok' ? (
            <CheckCircle2 className="w-4 h-4 shrink-0" />
          ) : (
            <AlertCircle className="w-4 h-4 shrink-0" />
          )}
          <span>{feedback.text}</span>
        </div>
      )}

      <section className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
        <div className="flex items-center gap-3 mb-4">
          <div className="p-2.5 rounded-xl bg-cyan-500/10 border border-cyan-500/25">
            <KeyRound className="w-5 h-5 text-cyan-600 dark:text-cyan-400" />
          </div>
          <div>
            <h3 className="font-bold text-base">Change Password</h3>
            <p className="text-xs text-slate-500">Confirm your current password before setting a new one (minimum 12 characters).</p>
          </div>
        </div>
        <form onSubmit={handleChangePassword} className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <input
            type="password"
            autoComplete="current-password"
            required
            value={currentPassword}
            onChange={(e) => setCurrentPassword(e.target.value)}
            placeholder="Current password"
            className="px-3 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
          />
          <input
            type="password"
            autoComplete="new-password"
            minLength={12}
            required
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            placeholder="New password (12+ characters)"
            className="px-3 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
          />
          <input
            type="password"
            autoComplete="new-password"
            minLength={12}
            required
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            placeholder="Confirm new password"
            className="px-3 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
          />
          <div className="md:col-span-3 flex justify-end">
            <button
              type="submit"
              disabled={changingPassword || !currentPassword || !newPassword || !confirmPassword}
              className="px-4 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white text-xs font-semibold"
            >
              {changingPassword ? 'Updating password…' : 'Update Password'}
            </button>
          </div>
        </form>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-3">
              <div className="p-2.5 rounded-xl bg-cyan-500/10 border border-cyan-500/25">
                <Fingerprint className="w-5 h-5 text-cyan-600 dark:text-cyan-400" />
              </div>
              <div>
                <h3 className="font-bold text-base">WebAuthn / Biometric Passkeys (not enabled)</h3>
                <p className="text-xs text-slate-500">Touch ID, Face ID, Windows Hello, Android Biometrics</p>
              </div>
            </div>
            <button
              type="button"
              onClick={handleEnrollPasskey}
              disabled={true}
              className="px-3 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5"
            >
              {enrollingPasskey ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Plus className="w-3.5 h-3.5" />
              )}
              Unavailable — server verification required
            </button>
          </div>

          {webauthnSupported === false && (
            <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/25 text-xs text-amber-800 dark:text-amber-200 mb-4">
              Platform biometric authenticator is not exposed by this browser/device. Password + App Lock PIN remain fully available.
            </div>
          )}

          {passkeys.length === 0 ? (
            <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs text-slate-500">
              Passkey MFA is currently unavailable. Enrollment and sign-in will be enabled only after server-side WebAuthn challenge and signature verification is deployed.
            </div>
          ) : (
            <div className="space-y-2.5">
              {passkeys.map((pk) => (
                <div
                  key={pk.id}
                  className="flex items-center justify-between p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs"
                >
                  <div>
                    <div className="font-semibold">{pk.device_label}</div>
                    <div className="text-[11px] text-slate-500">
                      Added {new Date(pk.created_at).toLocaleDateString()}
                      {pk.last_used_at ? ` • Last used ${new Date(pk.last_used_at).toLocaleDateString()}` : ''}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleDeletePasskey(pk.id)}
                    className="p-1.5 rounded-lg text-red-500 hover:bg-red-500/10"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-3">
              <div className="p-2.5 rounded-xl bg-purple-500/10 border border-purple-500/25">
                <Lock className="w-5 h-5 text-purple-600 dark:text-purple-400" />
              </div>
              <div>
                <h3 className="font-bold text-base">App Lock PIN &amp; Appearance</h3>
                <p className="text-xs text-slate-500">Inactivity screen lock &amp; theme preference</p>
              </div>
            </div>
            {profile.app_lock_enabled && (
              <button
                type="button"
                onClick={handleDisableAppLock}
                className="px-3 py-1.5 rounded-lg border border-red-500/30 text-red-600 dark:text-red-400 text-xs font-medium"
              >
                Disable Lock
              </button>
            )}
          </div>

          <form onSubmit={handleSaveAppLock} className="space-y-3 mb-5">
            <div className="grid grid-cols-2 gap-3">
              <input
                type="password"
                inputMode="numeric"
                pattern="\d{4,8}"
                value={newPin}
                onChange={(e) => setNewPin(e.target.value)}
                placeholder="New PIN (4-8 digits)"
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
              />
              <input
                type="password"
                inputMode="numeric"
                pattern="\d{4,8}"
                value={confirmPin}
                onChange={(e) => setConfirmPin(e.target.value)}
                placeholder="Confirm PIN"
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
              />
            </div>

            <div className="flex items-center justify-between gap-3">
              <label className="text-xs text-slate-600 dark:text-slate-400">Auto-lock after:</label>
              <select
                value={timeoutSec}
                onChange={(e) => setTimeoutSec(Number(e.target.value))}
                className="px-3 py-1.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
              >
                <option value={60}>1 minute</option>
                <option value={300}>5 minutes</option>
                <option value={900}>15 minutes</option>
                <option value={1800}>30 minutes</option>
              </select>
              <button
                type="submit"
                disabled={savingPin}
                className="px-4 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 text-white text-xs font-semibold"
              >
                {savingPin ? 'Saving...' : profile.app_lock_enabled ? 'Update PIN' : 'Enable App Lock'}
              </button>
            </div>
          </form>

          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between">
            <span className="text-xs font-medium">Interface Theme</span>
            <div className="flex items-center gap-1.5">
              {(['light', 'system', 'dark'] as ThemePreference[]).map((t) => (
                <button
                  key={t}
                  type="button"
                  onClick={() => onChangeTheme(t)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium capitalize inline-flex items-center gap-1.5 border ${
                    themePreference === t
                      ? 'bg-cyan-500/10 border-cyan-500 text-cyan-700 dark:text-cyan-300'
                      : 'border-slate-200 dark:border-slate-800 text-slate-500'
                  }`}
                >
                  {t === 'light' && <Sun className="w-3.5 h-3.5" />}
                  {t === 'system' && <Monitor className="w-3.5 h-3.5" />}
                  {t === 'dark' && <Moon className="w-3.5 h-3.5" />}
                  {t}
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
          <h3 className="font-bold text-base mb-4 flex items-center gap-2">
            <Smartphone className="w-4 h-4 text-cyan-500" />
            Active Sessions ({sessions.filter((s) => s.is_active).length})
          </h3>
          <div className="space-y-2.5 max-h-64 overflow-y-auto pr-1">
            {sessions.filter((s) => s.is_active).length === 0 ? (
              <p className="text-xs text-slate-500">No active session records.</p>
            ) : (
              sessions
                .filter((s) => s.is_active)
                .map((s) => (
                  <div
                    key={s.id}
                    className="flex items-center justify-between gap-3 p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="font-medium truncate">{s.session_fingerprint}</div>
                      <div className="text-[11px] text-slate-500">
                        Started {new Date(s.created_at).toLocaleString()}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleRevokeSession(s.id)}
                      className="px-2.5 py-1.5 rounded-lg bg-red-500/10 text-red-600 dark:text-red-400 hover:bg-red-500/20 text-xs font-medium inline-flex items-center gap-1 shrink-0"
                    >
                      <LogOut className="w-3.5 h-3.5" />
                      Revoke
                    </button>
                  </div>
                ))
            )}
          </div>
        </div>

        <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
          <h3 className="font-bold text-base mb-4">Recent Login History</h3>
          <div className="space-y-2 max-h-64 overflow-y-auto pr-1">
            {loginHistory.length === 0 ? (
              <p className="text-xs text-slate-500">No login records found.</p>
            ) : (
              loginHistory.slice(0, 12).map((item) => (
                <div
                  key={item.id}
                  className="flex items-center justify-between p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs"
                >
                  <div>
                    <div className="font-medium">
                      {item.success ? 'Successful Sign-In' : `Failed: ${item.failure_reason || 'Invalid'}`}
                    </div>
                    <div className="text-[11px] text-slate-500">
                      {new Date(item.created_at).toLocaleString()} &bull; {item.auth_method}
                    </div>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-semibold uppercase ${
                      item.success
                        ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                        : 'bg-red-500/10 text-red-600 dark:text-red-400'
                    }`}
                  >
                    {item.success ? 'OK' : 'FAIL'}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
