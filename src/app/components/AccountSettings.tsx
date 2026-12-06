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
  User,
  ShieldCheck,
  Bell,
  Volume2,
  Download,
  Upload,
  Activity,
  FileSpreadsheet,
  FileText,
  RefreshCw,
} from 'lucide-react';
import { supabase, apiRequest } from '@/lib/supabase';
import { generateSaltBase64, hashAppLockPin, verifyAppLockPin } from '@/lib/crypto';
import {
  isPlatformAuthenticatorAvailable,
  registerServerVerifiedPasskey,
  verifyServerPasskeyAssertion,
} from '@/lib/webauthn';
import { logSecurityEvent, parseDeviceInfo } from '@/lib/securityEngine';
import {
  exportSecurityReportCsv,
  exportSecurityReportPdf,
  exportAccountDataJson,
  exportEncryptedVaultBackup,
} from '@/lib/reportExport';
import type {
  UserProfile,
  UserSettingsRecord,
  WebAuthnCredentialRecord,
  UserSessionRecord,
  LoginHistoryRecord,
  IdsAlertRecord,
  FirewallEventRecord,
  VaultItemRecord,
  RiskAssessment,
  HealthStatus,
  ThemePreference,
} from '@/lib/types';

interface AccountSettingsProps {
  profile: UserProfile;
  settings: UserSettingsRecord | null;
  passkeys: WebAuthnCredentialRecord[];
  sessions: UserSessionRecord[];
  loginHistory: LoginHistoryRecord[];
  idsAlerts: IdsAlertRecord[];
  firewallEvents: FirewallEventRecord[];
  vaultItems: VaultItemRecord[];
  riskAssessment: RiskAssessment;
  healthStatus: HealthStatus | null;
  themePreference: ThemePreference;
  onChangeTheme: (t: ThemePreference) => void;
  onProfileUpdated: (p: UserProfile) => void;
  onSettingsUpdated: (s: UserSettingsRecord) => void;
  onRefreshAccountData: () => Promise<void>;
  onRefreshHealth: () => Promise<void>;
  onSignOut: () => Promise<void>;
}

type SettingsSection = 'profile' | 'security' | 'devices' | 'preferences' | 'backup';

export function AccountSettings({
  profile,
  settings,
  passkeys,
  sessions,
  loginHistory,
  idsAlerts,
  firewallEvents,
  vaultItems,
  riskAssessment,
  healthStatus,
  themePreference,
  onChangeTheme,
  onProfileUpdated,
  onSettingsUpdated,
  onRefreshAccountData,
  onRefreshHealth,
  onSignOut,
}: AccountSettingsProps) {
  const [section, setSection] = useState<SettingsSection>('profile');
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  // Profile & Recovery
  const [displayName, setDisplayName] = useState(profile.display_name || '');
  const [recoveryEmail, setRecoveryEmail] = useState(settings?.emergency_recovery_email || '');
  const [savingProfile, setSavingProfile] = useState(false);
  const [sendingReset, setSendingReset] = useState(false);
  const [resetCooldownSec, setResetCooldownSec] = useState(0);
  const [generatedRecoveryCodes, setGeneratedRecoveryCodes] = useState<string[] | null>(null);
  const [generatingCodes, setGeneratingCodes] = useState(false);

  // Change Password
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [changingPassword, setChangingPassword] = useState(false);

  // WebAuthn / Passkeys
  const [webauthnSupported, setWebauthnSupported] = useState<boolean | null>(null);
  const [enrollingPasskey, setEnrollingPasskey] = useState(false);
  const [testingPasskey, setTestingPasskey] = useState(false);
  const [passkeyLabel, setPasskeyLabel] = useState('');

  // Supabase TOTP 2FA
  const [totpFactors, setTotpFactors] = useState<Array<{ id: string; friendly_name?: string; status: string }>>([]);
  const [totpEnrollment, setTotpEnrollment] = useState<{
    factorId: string;
    qrCode: string;
    secret: string;
  } | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [totpBusy, setTotpBusy] = useState(false);

  // App-Lock PIN
  const [currentPin, setCurrentPin] = useState('');
  const [newPin, setNewPin] = useState('');
  const [confirmPin, setConfirmPin] = useState('');
  const [timeoutSec, setTimeoutSec] = useState(profile.app_lock_timeout_sec || 30);
  const [savingPin, setSavingPin] = useState(false);

  // Preferences (AI + Alerts)
  const [voiceEnabled, setVoiceEnabled] = useState(settings?.voice_assistant_enabled ?? true);
  const [autoSpeak, setAutoSpeak] = useState(settings?.auto_speak_replies ?? false);
  const [assistantLanguage, setAssistantLanguage] = useState(settings?.assistant_language || 'en-US');
  const [securityNotifications, setSecurityNotifications] = useState(settings?.security_notifications ?? true);
  const [alertNewDevice, setAlertNewDevice] = useState(settings?.alert_on_new_device ?? true);
  const [alertFailedLogin, setAlertFailedLogin] = useState(settings?.alert_on_failed_login ?? true);
  const [savingPrefs, setSavingPrefs] = useState(false);

  // Sessions & Vault Backup
  const [revokingAll, setRevokingAll] = useState(false);
  const [restoringVault, setRestoringVault] = useState(false);

  useEffect(() => {
    isPlatformAuthenticatorAvailable().then(setWebauthnSupported);
    loadTotpFactors();
  }, []);

  useEffect(() => {
    if (resetCooldownSec <= 0) return;
    const t = window.setInterval(() => {
      setResetCooldownSec((prev) => (prev > 1 ? prev - 1 : 0));
    }, 1000);
    return () => window.clearInterval(t);
  }, [resetCooldownSec]);

  const loadTotpFactors = async () => {
    try {
      const { data } = await supabase.auth.mfa.listFactors();
      if (data?.totp) {
        setTotpFactors(
          data.totp.map((f) => ({
            id: f.id,
            friendly_name: f.friendly_name,
            status: f.status,
          }))
        );
      }
    } catch {
      // TOTP MFA may not be enabled on the Supabase project
    }
  };

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    setSavingProfile(true);
    try {
      const { data: updated, error } = await supabase
        .from('profiles')
        .update({ display_name: displayName.trim() || null })
        .eq('id', profile.id)
        .select('*')
        .single();

      if (error) {
        setFeedback({ type: 'err', text: error.message });
        return;
      }

      const { data: updatedSettings, error: setErr } = await supabase
        .from('user_settings')
        .upsert(
          {
            user_id: profile.id,
            emergency_recovery_email: recoveryEmail.trim() || null,
            theme: themePreference,
          },
          { onConflict: 'user_id' }
        )
        .select('*')
        .single();

      if (updated) onProfileUpdated(updated as UserProfile);
      if (updatedSettings && !setErr) onSettingsUpdated(updatedSettings as UserSettingsRecord);
      setFeedback({ type: 'ok', text: 'Profile and recovery contact preferences saved.' });
    } finally {
      setSavingProfile(false);
    }
  };

  const handleSendPasswordReset = async () => {
    if (resetCooldownSec > 0) {
      setFeedback({
        type: 'err',
        text: `Please wait ${resetCooldownSec}s before requesting another password recovery email.`,
      });
      return;
    }
    setFeedback(null);
    setSendingReset(true);
    try {
      const res = await apiRequest<{
        ok?: boolean;
        cooldownSeconds?: number;
        retryAfterSeconds?: number;
        message?: string;
      }>('/api/auth/password-recovery', {
        method: 'POST',
        body: JSON.stringify({
          email: profile.email,
          redirectTo: window.location.origin,
        }),
      });

      if (res.ok) {
        setResetCooldownSec(res.data?.cooldownSeconds || 60);
        setFeedback({
          type: 'ok',
          text:
            res.data?.message ||
            `Password recovery email sent to ${profile.email}. Check your inbox.`,
        });
        return;
      }

      if (res.status === 429) {
        const retrySec = res.data?.retryAfterSeconds || 60;
        setResetCooldownSec(retrySec);
        setFeedback({
          type: 'err',
          text: res.error || `Email rate limit reached. Wait ${retrySec}s before retrying.`,
        });
        return;
      }

      if (res.status !== 0 && res.status !== 503) {
        setFeedback({ type: 'err', text: res.error || 'Failed to send password recovery email.' });
        return;
      }

      const { error } = await supabase.auth.resetPasswordForEmail(profile.email, {
        redirectTo: window.location.origin,
      });
      if (error) {
        if (/rate limit|too many/i.test(error.message)) {
          setResetCooldownSec(120);
          setFeedback({
            type: 'err',
            text: 'Supabase built-in email rate limit exceeded (2 emails/hour). Wait before retrying or configure Custom SMTP.',
          });
        } else {
          setFeedback({ type: 'err', text: error.message });
        }
        return;
      }
      setResetCooldownSec(60);
      setFeedback({
        type: 'ok',
        text: `Password recovery email sent to ${profile.email}. Check your inbox.`,
      });
    } finally {
      setSendingReset(false);
    }
  };

  const handleGenerateRecoveryCodes = async () => {
    setFeedback(null);
    setGeneratingCodes(true);
    try {
      const codes: string[] = [];
      for (let i = 0; i < 6; i++) {
        const bytes = new Uint8Array(5);
        crypto.getRandomValues(bytes);
        const hex = Array.from(bytes)
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('')
          .toUpperCase();
        codes.push(`${hex.slice(0, 5)}-${hex.slice(5, 10)}`);
      }
      const salt = generateSaltBase64(16);
      const hashedCodes = await Promise.all(
        codes.map(async (code) => {
          const res = await hashAppLockPin(code, salt);
          return res.hash;
        })
      );
      const hash = hashedCodes.join(':');

      const { data: updated, error } = await supabase
        .from('profiles')
        .update({ recovery_code_hash: hash, recovery_code_salt: salt })
        .eq('id', profile.id)
        .select('*')
        .single();

      if (error) {
        setFeedback({
          type: 'err',
          text: error.message.includes('recovery_code')
            ? 'Run migration 005_production_upgrades.sql to persist recovery code hashes in PostgreSQL.'
            : error.message,
        });
        return;
      }

      if (updated) onProfileUpdated(updated as UserProfile);
      setGeneratedRecoveryCodes(codes);
      await logSecurityEvent({
        userId: profile.id,
        layer: 'auth',
        eventType: 'RECOVERY_CODES_GENERATED',
        status: 'success',
        severity: 'medium',
        actor: profile.username,
        details: 'Generated fresh emergency backup recovery codes (PBKDF2-SHA256 hashed).',
      });
      setFeedback({
        type: 'ok',
        text: 'Emergency recovery codes generated. Save them offline now—they will not be shown again.',
      });
    } finally {
      setGeneratingCodes(false);
    }
  };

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
      setFeedback({ type: 'ok', text: 'Password updated successfully.' });
      await logSecurityEvent({
        userId: profile.id,
        layer: 'auth',
        eventType: 'PASSWORD_CHANGED',
        status: 'success',
        severity: 'medium',
        actor: profile.username,
        details: 'Account password changed after current-password verification.',
      });
    } finally {
      setChangingPassword(false);
    }
  };

  const handleEnrollPasskey = async () => {
    setFeedback(null);
    setEnrollingPasskey(true);
    try {
      const result = await registerServerVerifiedPasskey(passkeyLabel || undefined);
      setPasskeyLabel('');
      setFeedback({
        type: 'ok',
        text: `Enrolled server-verified biometric passkey: ${result.deviceLabel}.`,
      });
      const { data: updatedProf } = await supabase
        .from('profiles')
        .select('*')
        .eq('id', profile.id)
        .single();
      if (updatedProf) onProfileUpdated(updatedProf as UserProfile);
      await onRefreshAccountData();
    } catch (err) {
      setFeedback({
        type: 'err',
        text: err instanceof Error ? err.message : 'Unable to enroll biometric passkey.',
      });
    } finally {
      setEnrollingPasskey(false);
    }
  };

  const handleTestPasskey = async () => {
    setFeedback(null);
    setTestingPasskey(true);
    try {
      const res = await verifyServerPasskeyAssertion({ adminOnly: false });
      setFeedback({
        type: 'ok',
        text: `Cryptographic WebAuthn assertion verified for ${res.deviceLabel}.`,
      });
      await onRefreshAccountData();
    } catch (err) {
      setFeedback({
        type: 'err',
        text: err instanceof Error ? err.message : 'Passkey verification failed.',
      });
    } finally {
      setTestingPasskey(false);
    }
  };

  const handleDeletePasskey = async (id: string) => {
    setFeedback(null);
    const res = await apiRequest(`/api/webauthn/credentials/${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (!res.ok) {
      if (res.status !== 0 && res.status !== 503) {
        setFeedback({ type: 'err', text: res.error || 'Failed to delete passkey.' });
        return;
      }
      const { error: delErr } = await supabase
        .from('webauthn_credentials')
        .delete()
        .eq('id', id)
        .eq('user_id', profile.id);
      if (delErr) {
        setFeedback({ type: 'err', text: delErr.message });
        return;
      }
    }
    const { data: updatedProf } = await supabase
      .from('profiles')
      .select('*')
      .eq('id', profile.id)
      .single();
    if (updatedProf) onProfileUpdated(updatedProf as UserProfile);
    await onRefreshAccountData();
    setFeedback({ type: 'ok', text: 'Passkey removed from account.' });
  };

  const handleStartTotpEnroll = async () => {
    setFeedback(null);
    setTotpBusy(true);
    try {
      const { data, error } = await supabase.auth.mfa.enroll({
        factorType: 'totp',
        friendlyName: `Chakravyuh-${profile.username}`,
      });
      if (error || !data) {
        setFeedback({
          type: 'err',
          text: error?.message || 'TOTP MFA is not enabled in your Supabase Auth configuration.',
        });
        return;
      }
      setTotpEnrollment({
        factorId: data.id,
        qrCode: data.totp.qr_code,
        secret: data.totp.secret,
      });
    } finally {
      setTotpBusy(false);
    }
  };

  const handleVerifyTotpEnroll = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!totpEnrollment) return;
    setFeedback(null);
    setTotpBusy(true);
    try {
      const { error } = await supabase.auth.mfa.challengeAndVerify({
        factorId: totpEnrollment.factorId,
        code: totpCode.trim(),
      });
      if (error) {
        setFeedback({ type: 'err', text: error.message });
        return;
      }
      setTotpEnrollment(null);
      setTotpCode('');
      await loadTotpFactors();
      setFeedback({ type: 'ok', text: 'Two-factor TOTP authenticator enabled!' });
    } finally {
      setTotpBusy(false);
    }
  };

  const handleUnenrollTotp = async (factorId: string) => {
    setTotpBusy(true);
    try {
      const { error } = await supabase.auth.mfa.unenroll({ factorId });
      if (error) {
        setFeedback({ type: 'err', text: error.message });
        return;
      }
      await loadTotpFactors();
      setFeedback({ type: 'ok', text: 'TOTP 2FA factor removed.' });
    } finally {
      setTotpBusy(false);
    }
  };

  const handleSaveAppLock = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);

    if (profile.app_lock_enabled && profile.app_lock_pin_hash && profile.app_lock_salt) {
      if (!currentPin) {
        setFeedback({ type: 'err', text: 'Enter your current PIN before changing it.' });
        return;
      }
      const validCurrent = await verifyAppLockPin(
        currentPin,
        profile.app_lock_pin_hash,
        profile.app_lock_salt
      );
      if (!validCurrent) {
        setFeedback({ type: 'err', text: 'Current App Lock PIN is incorrect.' });
        return;
      }
    }

    if (!/^\d{4,8}$/.test(newPin)) {
      setFeedback({ type: 'err', text: 'App Lock PIN must be 4 to 8 numeric digits.' });
      return;
    }
    if (newPin !== confirmPin) {
      setFeedback({ type: 'err', text: 'New PIN and confirmation PIN do not match.' });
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
      setCurrentPin('');
      setNewPin('');
      setConfirmPin('');
      await logSecurityEvent({
        userId: profile.id,
        layer: 'auth',
        eventType: 'APP_LOCK_PIN_UPDATED',
        status: 'success',
        severity: 'low',
        actor: profile.username,
        details: `Updated App Lock PIN and ${timeoutSec}s auto-lock timeout.`,
      });
      setFeedback({
        type: 'ok',
        text: `App Lock PIN saved (auto-lock ${timeoutSec}s, PBKDF2-SHA256 hashed).`,
      });
    } finally {
      setSavingPin(false);
    }
  };

  const handleDisableAppLock = async () => {
    setFeedback(null);
    const { data: updated, error } = await supabase
      .from('profiles')
      .update({
        app_lock_enabled: false,
        app_lock_pin_hash: null,
        app_lock_salt: null,
      })
      .eq('id', profile.id)
      .select('*')
      .single();

    if (error || !updated) {
      setFeedback({ type: 'err', text: error?.message || 'Failed to disable App Lock PIN.' });
      return;
    }
    onProfileUpdated(updated as UserProfile);
    setFeedback({ type: 'ok', text: 'App Lock PIN disabled. Password re-authentication remains active for 30s auto-lock.' });
  };

  const handleToggleTrustedDevice = async (session: UserSessionRecord) => {
    setFeedback(null);
    const nextTrusted = !Boolean(session.is_trusted);
    const { error } = await supabase
      .from('user_sessions')
      .update({ is_trusted: nextTrusted })
      .eq('id', session.id)
      .eq('user_id', profile.id);

    if (error) {
      setFeedback({
        type: 'err',
        text: error.message.includes('is_trusted')
          ? 'Apply migration 005_production_upgrades.sql to persist trusted device flags.'
          : error.message,
      });
      return;
    }
    await onRefreshAccountData();
  };

  const handleRevokeSession = async (sessionId: string) => {
    setFeedback(null);
    const { error } = await supabase
      .from('user_sessions')
      .update({ is_active: false, revoked_at: new Date().toISOString() })
      .eq('id', sessionId)
      .eq('user_id', profile.id);
    if (error) {
      setFeedback({ type: 'err', text: error.message });
      return;
    }
    await onRefreshAccountData();
    setFeedback({ type: 'ok', text: 'Session revoked.' });
  };

  const handleSignOutAllDevices = async () => {
    setFeedback(null);
    setRevokingAll(true);
    try {
      await apiRequest('/api/auth/logout-all', { method: 'POST' });
      await supabase.auth.signOut({ scope: 'global' });
      await onSignOut();
    } finally {
      setRevokingAll(false);
    }
  };

  const handleSavePreferences = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    setSavingPrefs(true);
    try {
      const { data: updated, error } = await supabase
        .from('user_settings')
        .upsert(
          {
            user_id: profile.id,
            theme: themePreference,
            voice_assistant_enabled: voiceEnabled,
            auto_speak_replies: autoSpeak,
            assistant_language: assistantLanguage,
            security_notifications: securityNotifications,
            alert_on_new_device: alertNewDevice,
            alert_on_failed_login: alertFailedLogin,
          },
          { onConflict: 'user_id' }
        )
        .select('*')
        .single();

      if (error) {
        setFeedback({ type: 'err', text: error.message });
        return;
      }
      if (updated) onSettingsUpdated(updated as UserSettingsRecord);
      setFeedback({ type: 'ok', text: 'AI Assistant, alert, and theme preferences saved.' });
    } finally {
      setSavingPrefs(false);
    }
  };

  const handleImportVaultBackup = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setFeedback(null);
    setRestoringVault(true);
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as {
        format?: string;
        items?: Array<{
          label: string;
          item_type: 'text' | 'image' | 'document';
          folder_id?: string | null;
          category?: string | null;
          aad_version?: number | null;
          ciphertext: string;
          iv: string;
          salt: string;
          algorithm?: string;
          kdf_iterations?: number;
          integrity_hash: string;
          file_name?: string | null;
          mime_type?: string | null;
          size_bytes?: number | null;
        }>;
      };

      if (parsed.format !== 'chakravyuh-zk-vault-backup-v1' || !Array.isArray(parsed.items)) {
        setFeedback({ type: 'err', text: 'Invalid Chakravyuh encrypted vault backup format.' });
        return;
      }

      if (parsed.items.length === 0) {
        setFeedback({ type: 'err', text: 'Backup file contains 0 vault items.' });
        return;
      }

      if (parsed.items.length > 200) {
        setFeedback({ type: 'err', text: 'Backup file exceeds the 200-item import limit per batch.' });
        return;
      }

      const allowedTypes = new Set(['text', 'image', 'document']);
      const rowsToInsert = [];
      for (const item of parsed.items) {
        if (
          !item ||
          typeof item !== 'object' ||
          typeof item.label !== 'string' ||
          !item.label.trim() ||
          !allowedTypes.has(item.item_type) ||
          typeof item.ciphertext !== 'string' ||
          !item.ciphertext.trim() ||
          typeof item.iv !== 'string' ||
          !item.iv.trim() ||
          typeof item.salt !== 'string' ||
          !item.salt.trim() ||
          typeof item.integrity_hash !== 'string' ||
          !item.integrity_hash.trim()
        ) {
          setFeedback({
            type: 'err',
            text: 'Backup JSON contains malformed or incomplete encrypted item records.',
          });
          return;
        }
        rowsToInsert.push({
          user_id: profile.id,
          label: item.label.trim().slice(0, 120),
          item_type: item.item_type,
          category: typeof item.category === 'string' ? item.category.slice(0, 40) : null,
          aad_version: typeof item.aad_version === 'number' ? item.aad_version : 1,
          ciphertext: item.ciphertext,
          iv: item.iv,
          salt: item.salt,
          algorithm: typeof item.algorithm === 'string' && item.algorithm ? item.algorithm.slice(0, 40) : 'AES-256-GCM',
          kdf_iterations:
            typeof item.kdf_iterations === 'number' && Number.isFinite(item.kdf_iterations) && item.kdf_iterations >= 100_000
              ? Math.floor(item.kdf_iterations)
              : 310_000,
          integrity_hash: item.integrity_hash,
          file_name: typeof item.file_name === 'string' ? item.file_name.slice(0, 180) : null,
          mime_type: typeof item.mime_type === 'string' ? item.mime_type.slice(0, 120) : null,
          size_bytes:
            typeof item.size_bytes === 'number' && Number.isFinite(item.size_bytes) && item.size_bytes >= 0
              ? Math.floor(item.size_bytes)
              : null,
        });
      }

      let insertRes = await supabase.from('vault_items').insert(rowsToInsert);
      if (insertRes.error && /column|category|aad_version/i.test(insertRes.error.message)) {
        const legacyRows = rowsToInsert.map(({ category: _c, aad_version: _a, ...rest }) => rest);
        insertRes = await supabase.from('vault_items').insert(legacyRows);
      }
      if (insertRes.error) {
        setFeedback({ type: 'err', text: insertRes.error.message });
        return;
      }

      await onRefreshAccountData();
      setFeedback({
        type: 'ok',
        text: `Imported ${rowsToInsert.length} encrypted item(s) into your Zero-Knowledge Vault.`,
      });
    } catch {
      setFeedback({ type: 'err', text: 'Failed to parse encrypted vault backup JSON.' });
    } finally {
      setRestoringVault(false);
      e.target.value = '';
    }
  };

  const reportPayload = {
    profile,
    risk: riskAssessment,
    loginHistory,
    idsAlerts,
    firewallEvents,
    sessions,
    vaultCount: vaultItems.length,
    passkeyCount: passkeys.length,
  };

  const sectionTabs: Array<{ id: SettingsSection; label: string; icon: typeof User }> = [
    { id: 'profile', label: 'Profile & Recovery', icon: User },
    { id: 'security', label: 'Auth, Passkeys & PIN', icon: Lock },
    { id: 'devices', label: 'Devices & Sessions', icon: Smartphone },
    { id: 'preferences', label: 'AI, Alerts & Theme', icon: Bell },
    { id: 'backup', label: 'Backup, Export & Health', icon: Download },
  ];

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

      <div className="flex flex-wrap gap-2">
        {sectionTabs.map((tab) => {
          const Icon = tab.icon;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => {
                setSection(tab.id);
                setFeedback(null);
              }}
              className={`px-3.5 py-2 rounded-xl text-xs font-semibold inline-flex items-center gap-1.5 border transition-colors ${
                section === tab.id
                  ? 'bg-cyan-600 text-white border-cyan-600 shadow-sm'
                  : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:border-cyan-500/40'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* 1. PROFILE & RECOVERY */}
      {section === 'profile' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <section className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
            <h3 className="font-bold text-base mb-1 flex items-center gap-2">
              <User className="w-4 h-4 text-cyan-500" />
              Account &amp; Profile
            </h3>
            <p className="text-xs text-slate-500 mb-4">Manage your display label and recovery contact info.</p>

            <form onSubmit={handleSaveProfile} className="space-y-4">
              <div className="grid grid-cols-2 gap-3 text-xs">
                <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                  <div className="text-slate-400">Username</div>
                  <div className="font-mono font-semibold mt-0.5">@{profile.username}</div>
                </div>
                <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                  <div className="text-slate-400">Status &amp; Role</div>
                  <div className="font-semibold uppercase mt-0.5 text-emerald-600 dark:text-emerald-400">
                    {profile.status} &bull; {profile.role}
                  </div>
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium mb-1">Registered Email</label>
                <input
                  type="email"
                  disabled
                  value={profile.email}
                  className="w-full px-3 py-2 rounded-xl bg-slate-100 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 text-xs text-slate-500"
                />
              </div>

              <div>
                <label className="block text-xs font-medium mb-1">Display Name</label>
                <input
                  type="text"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="Optional display name"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
                />
              </div>

              <div>
                <label className="block text-xs font-medium mb-1">Emergency Recovery Email (Reference)</label>
                <input
                  type="email"
                  value={recoveryEmail}
                  onChange={(e) => setRecoveryEmail(e.target.value)}
                  placeholder="backup-contact@domain.com"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
                />
              </div>

              <button
                type="submit"
                disabled={savingProfile}
                className="px-4 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold"
              >
                {savingProfile ? 'Saving...' : 'Save Profile'}
              </button>
            </form>
          </section>

          <section className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 space-y-5">
            <div>
              <h3 className="font-bold text-base mb-1 flex items-center gap-2">
                <KeyRound className="w-4 h-4 text-purple-500" />
                Account Recovery &amp; Emergency Codes
              </h3>
              <p className="text-xs text-slate-500">
                Trigger a Supabase password reset email or generate offline recovery codes.
              </p>
            </div>

            <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-3">
              <div className="text-xs font-semibold">Email Password Recovery</div>
              <p className="text-xs text-slate-500">
                Dispatches a secure one-time recovery link to <strong>{profile.email}</strong>.
              </p>
              <button
                type="button"
                disabled={sendingReset || resetCooldownSec > 0}
                onClick={handleSendPasswordReset}
                className="px-3.5 py-2 rounded-xl bg-slate-900 dark:bg-slate-800 hover:bg-cyan-600 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5"
              >
                {sendingReset ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <KeyRound className="w-3.5 h-3.5" />}
                {resetCooldownSec > 0
                  ? `Wait ${resetCooldownSec}s to Resend`
                  : 'Send Password Recovery Email'}
              </button>
            </div>

            <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-3">
              <div className="flex items-center justify-between">
                <div className="text-xs font-semibold">Emergency Recovery Codes</div>
                <span className="text-[11px] text-slate-500">
                  {profile.recovery_code_hash ? 'Configured' : 'Not Generated'}
                </span>
              </div>
              <button
                type="button"
                disabled={generatingCodes}
                onClick={handleGenerateRecoveryCodes}
                className="px-3.5 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 text-white text-xs font-semibold"
              >
                {generatingCodes ? 'Generating...' : 'Generate New Recovery Codes'}
              </button>

              {generatedRecoveryCodes && (
                <div className="mt-3 p-3 rounded-lg bg-white dark:bg-slate-900 border border-purple-500/30 grid grid-cols-2 gap-2 font-mono text-xs">
                  {generatedRecoveryCodes.map((c) => (
                    <div key={c} className="px-2 py-1 rounded bg-purple-500/10 text-center">
                      {c}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </section>
        </div>
      )}

      {/* 2. AUTH, PASSKEYS, 2FA & APP-LOCK PIN */}
      {section === 'security' && (
        <div className="space-y-6">
          <section className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
            <div className="flex items-center gap-3 mb-4">
              <div className="p-2.5 rounded-xl bg-cyan-500/10 border border-cyan-500/25">
                <KeyRound className="w-5 h-5 text-cyan-600 dark:text-cyan-400" />
              </div>
              <div>
                <h3 className="font-bold text-base">Change Password</h3>
                <p className="text-xs text-slate-500">
                  Confirm your current password before setting a new one (minimum 12 characters).
                </p>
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
            {/* WebAuthn Passkeys */}
            <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
              <div className="flex items-center justify-between mb-4">
                <div className="flex items-center gap-3">
                  <div className="p-2.5 rounded-xl bg-cyan-500/10 border border-cyan-500/25">
                    <Fingerprint className="w-5 h-5 text-cyan-600 dark:text-cyan-400" />
                  </div>
                  <div>
                    <h3 className="font-bold text-base">Face Authentication &amp; Passkeys</h3>
                    <p className="text-xs text-slate-500">
                      Server-Verified WebAuthn (Windows Hello, Face ID, Touch ID)
                    </p>
                  </div>
                </div>
              </div>

              {webauthnSupported === false && (
                <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/25 text-xs text-amber-800 dark:text-amber-200 mb-4">
                  Platform biometric authenticator is not exposed in this browser/device environment.
                </div>
              )}

              <div className="flex gap-2 mb-4">
                <input
                  type="text"
                  value={passkeyLabel}
                  onChange={(e) => setPasskeyLabel(e.target.value)}
                  placeholder="Optional device label (e.g. MacBook Touch ID)"
                  className="flex-1 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
                />
                <button
                  type="button"
                  onClick={handleEnrollPasskey}
                  disabled={enrollingPasskey || webauthnSupported === false}
                  className="px-3 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5 shrink-0"
                >
                  {enrollingPasskey ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Plus className="w-3.5 h-3.5" />
                  )}
                  Enroll Passkey
                </button>
              </div>

              {passkeys.length === 0 ? (
                <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs text-slate-500">
                  No passkeys enrolled yet. Raw biometric data is never stored—only your hardware SPKI public key is verified by the server.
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
                          {pk.last_used_at ? ` • Last verified ${new Date(pk.last_used_at).toLocaleDateString()}` : ''}
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={handleTestPasskey}
                          disabled={testingPasskey}
                          className="px-2.5 py-1 rounded-lg bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 text-[11px] font-semibold"
                        >
                          {testingPasskey ? 'Verifying...' : 'Verify'}
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDeletePasskey(pk.id)}
                          className="p-1.5 rounded-lg text-red-500 hover:bg-red-500/10"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* App Lock PIN */}
            <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
              <div className="flex items-center justify-between mb-4">
                <div className="flex items-center gap-3">
                  <div className="p-2.5 rounded-xl bg-purple-500/10 border border-purple-500/25">
                    <Lock className="w-5 h-5 text-purple-600 dark:text-purple-400" />
                  </div>
                  <div>
                    <h3 className="font-bold text-base">App-Lock PIN &amp; Auto-Lock</h3>
                    <p className="text-xs text-slate-500">Default 30s inactivity lock &amp; PBKDF2-SHA256 PIN</p>
                  </div>
                </div>
                {profile.app_lock_enabled && (
                  <button
                    type="button"
                    onClick={handleDisableAppLock}
                    className="px-3 py-1.5 rounded-lg border border-red-500/30 text-red-600 dark:text-red-400 text-xs font-medium"
                  >
                    Disable PIN
                  </button>
                )}
              </div>

              <form onSubmit={handleSaveAppLock} className="space-y-3">
                {profile.app_lock_enabled && (
                  <input
                    type="password"
                    inputMode="numeric"
                    value={currentPin}
                    onChange={(e) => setCurrentPin(e.target.value)}
                    placeholder="Current PIN (required to change PIN)"
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
                  />
                )}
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
                    <option value={30}>30 seconds (Recommended)</option>
                    <option value={60}>1 minute</option>
                    <option value={300}>5 minutes</option>
                    <option value={900}>15 minutes</option>
                  </select>
                  <button
                    type="submit"
                    disabled={savingPin}
                    className="px-4 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 text-white text-xs font-semibold"
                  >
                    {savingPin ? 'Saving...' : profile.app_lock_enabled ? 'Change PIN' : 'Enable PIN'}
                  </button>
                </div>
              </form>
            </div>
          </div>

          {/* 2FA TOTP MFA */}
          <section className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
            <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
              <div className="flex items-center gap-3">
                <div className="p-2.5 rounded-xl bg-emerald-500/10 border border-emerald-500/25">
                  <ShieldCheck className="w-5 h-5 text-emerald-600 dark:text-emerald-400" />
                </div>
                <div>
                  <h3 className="font-bold text-base">Two-Factor Authentication (TOTP Authenticator)</h3>
                  <p className="text-xs text-slate-500">
                    Supabase Auth TOTP factor (Google Authenticator, Authy, 1Password)
                  </p>
                </div>
              </div>
              {!totpEnrollment && (
                <button
                  type="button"
                  disabled={totpBusy}
                  onClick={handleStartTotpEnroll}
                  className="px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold"
                >
                  {totpBusy ? 'Starting...' : 'Enroll TOTP 2FA'}
                </button>
              )}
            </div>

            {totpEnrollment && (
              <form onSubmit={handleVerifyTotpEnroll} className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-emerald-500/30 space-y-3 mb-4">
                <div className="flex flex-col sm:flex-row gap-4 items-center">
                  <img
                    src={totpEnrollment.qrCode}
                    alt="TOTP QR Code"
                    className="w-32 h-32 rounded-lg bg-white p-1 border"
                  />
                  <div className="space-y-2 text-xs">
                    <div className="font-semibold">Scan QR Code in your authenticator app</div>
                    <div className="font-mono text-[11px] break-all text-slate-500">
                      Secret: {totpEnrollment.secret}
                    </div>
                    <div className="flex gap-2">
                      <input
                        type="text"
                        required
                        value={totpCode}
                        onChange={(e) => setTotpCode(e.target.value)}
                        placeholder="6-digit code"
                        className="px-3 py-2 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                      />
                      <button
                        type="submit"
                        disabled={totpBusy}
                        className="px-3.5 py-2 rounded-lg bg-emerald-600 text-white text-xs font-semibold"
                      >
                        Verify &amp; Activate
                      </button>
                    </div>
                  </div>
                </div>
              </form>
            )}

            {totpFactors.length === 0 ? (
              <p className="text-xs text-slate-500">No TOTP authenticator factors enrolled.</p>
            ) : (
              <div className="space-y-2">
                {totpFactors.map((f) => (
                  <div
                    key={f.id}
                    className="flex items-center justify-between p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs"
                  >
                    <div>
                      <span className="font-semibold">{f.friendly_name || 'Authenticator App'}</span>
                      <span className="ml-2 px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 text-[10px] uppercase">
                        {f.status}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleUnenrollTotp(f.id)}
                      className="text-red-500 hover:underline text-xs"
                    >
                      Remove
                    </button>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}

      {/* 3. TRUSTED DEVICES & ACTIVE SESSIONS */}
      {section === 'devices' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
              <h3 className="font-bold text-base flex items-center gap-2">
                <Smartphone className="w-4 h-4 text-cyan-500" />
                Trusted Devices &amp; Active Sessions ({sessions.filter((s) => s.is_active).length})
              </h3>
              <button
                type="button"
                disabled={revokingAll}
                onClick={handleSignOutAllDevices}
                className="px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
              >
                <LogOut className="w-3.5 h-3.5" />
                {revokingAll ? 'Signing Out...' : 'Sign Out All Devices'}
              </button>
            </div>
            <div className="space-y-2.5 max-h-80 overflow-y-auto pr-1">
              {sessions.filter((s) => s.is_active).length === 0 ? (
                <p className="text-xs text-slate-500">No active session records.</p>
              ) : (
                sessions
                  .filter((s) => s.is_active)
                  .map((s) => {
                    const parsed = parseDeviceInfo(s.device_info || s.session_fingerprint);
                    return (
                      <div
                        key={s.id}
                        className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs"
                      >
                        <div className="min-w-0">
                          <div className="font-semibold flex items-center gap-2">
                            <span>{parsed.summary}</span>
                            {s.is_trusted && (
                              <span className="px-2 py-0.5 rounded-full bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 text-[10px] font-bold">
                                TRUSTED
                              </span>
                            )}
                          </div>
                          <div className="text-[11px] text-slate-500">
                            IP: {s.ip_address || 'unknown'} &bull; Started {new Date(s.created_at).toLocaleString()}
                          </div>
                        </div>
                        <div className="flex items-center gap-1.5 shrink-0">
                          <button
                            type="button"
                            onClick={() => handleToggleTrustedDevice(s)}
                            className="px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium"
                          >
                            {s.is_trusted ? 'Untrust' : 'Trust Device'}
                          </button>
                          <button
                            type="button"
                            onClick={() => handleRevokeSession(s.id)}
                            className="px-2.5 py-1.5 rounded-lg bg-red-500/10 text-red-600 dark:text-red-400 hover:bg-red-500/20 text-xs font-medium inline-flex items-center gap-1"
                          >
                            <LogOut className="w-3.5 h-3.5" />
                            Revoke
                          </button>
                        </div>
                      </div>
                    );
                  })
              )}
            </div>
          </div>

          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
            <h3 className="font-bold text-base mb-4">Authentication &amp; Device History</h3>
            <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
              {loginHistory.length === 0 ? (
                <p className="text-xs text-slate-500">No login records found.</p>
              ) : (
                loginHistory.slice(0, 15).map((item) => {
                  const dev = parseDeviceInfo(item.user_agent);
                  return (
                    <div
                      key={item.id}
                      className="flex items-center justify-between p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs"
                    >
                      <div>
                        <div className="font-medium">
                          {item.success ? 'Successful Sign-In' : `Failed: ${item.failure_reason || 'Invalid'}`}
                        </div>
                        <div className="text-[11px] text-slate-500">
                          {new Date(item.created_at).toLocaleString()} &bull; {item.auth_method} &bull; {dev.summary} &bull;{' '}
                          {item.ip_address || 'unknown'}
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
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}

      {/* 4. AI ASSISTANT VOICE/LANGUAGE, NOTIFICATIONS & THEME */}
      {section === 'preferences' && (
        <form
          onSubmit={handleSavePreferences}
          className="grid grid-cols-1 lg:grid-cols-2 gap-6"
        >
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 space-y-4">
            <h3 className="font-bold text-base flex items-center gap-2">
              <Volume2 className="w-4 h-4 text-emerald-500" />
              AI Assistant Voice &amp; Language
            </h3>

            <label className="flex items-center justify-between p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs cursor-pointer">
              <span>Enable Voice Microphone Input</span>
              <input
                type="checkbox"
                checked={voiceEnabled}
                onChange={(e) => setVoiceEnabled(e.target.checked)}
                className="w-4 h-4 accent-cyan-600"
              />
            </label>

            <label className="flex items-center justify-between p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs cursor-pointer">
              <span>Automatically Speak Assistant Replies</span>
              <input
                type="checkbox"
                checked={autoSpeak}
                onChange={(e) => setAutoSpeak(e.target.checked)}
                className="w-4 h-4 accent-cyan-600"
              />
            </label>

            <div>
              <label className="block text-xs font-medium mb-1.5">Preferred AI &amp; Speech Language</label>
              <select
                value={assistantLanguage}
                onChange={(e) => setAssistantLanguage(e.target.value)}
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
              >
                <option value="en-US">English (US)</option>
                <option value="en-IN">English (India)</option>
                <option value="hi-IN">Hindi (hi-IN)</option>
                <option value="es-ES">Spanish (es-ES)</option>
                <option value="fr-FR">French (fr-FR)</option>
                <option value="de-DE">German (de-DE)</option>
              </select>
            </div>
          </div>

          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 space-y-4">
            <h3 className="font-bold text-base flex items-center gap-2">
              <Bell className="w-4 h-4 text-cyan-500" />
              Security Alerts, Privacy &amp; Appearance
            </h3>

            <label className="flex items-center justify-between p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs cursor-pointer">
              <span>Enable Security Alert Notifications</span>
              <input
                type="checkbox"
                checked={securityNotifications}
                onChange={(e) => setSecurityNotifications(e.target.checked)}
                className="w-4 h-4 accent-cyan-600"
              />
            </label>

            <label className="flex items-center justify-between p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs cursor-pointer">
              <span>Alert on New Device Sign-In</span>
              <input
                type="checkbox"
                checked={alertNewDevice}
                onChange={(e) => setAlertNewDevice(e.target.checked)}
                className="w-4 h-4 accent-cyan-600"
              />
            </label>

            <label className="flex items-center justify-between p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs cursor-pointer">
              <span>Alert on Failed Login Spikes</span>
              <input
                type="checkbox"
                checked={alertFailedLogin}
                onChange={(e) => setAlertFailedLogin(e.target.checked)}
                className="w-4 h-4 accent-cyan-600"
              />
            </label>

            <div className="pt-2 flex items-center justify-between">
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

            <div className="pt-2 flex justify-end">
              <button
                type="submit"
                disabled={savingPrefs}
                className="px-4 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold"
              >
                {savingPrefs ? 'Saving...' : 'Save Preferences'}
              </button>
            </div>
          </div>
        </form>
      )}

      {/* 5. BACKUP, EXPORT & SYSTEM HEALTH */}
      {section === 'backup' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 space-y-4">
            <h3 className="font-bold text-base flex items-center gap-2">
              <Download className="w-4 h-4 text-purple-500" />
              Backup, Reports &amp; Account Data Export
            </h3>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() => exportSecurityReportPdf(reportPayload)}
                className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 hover:border-cyan-500/50 text-left text-xs space-y-1"
              >
                <div className="font-semibold flex items-center gap-1.5 text-cyan-600 dark:text-cyan-400">
                  <FileText className="w-4 h-4" />
                  Export Security Report (PDF)
                </div>
                <div className="text-[11px] text-slate-500">Risk score, IDS alerts &amp; posture</div>
              </button>

              <button
                type="button"
                onClick={() => exportSecurityReportCsv(reportPayload)}
                className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 hover:border-emerald-500/50 text-left text-xs space-y-1"
              >
                <div className="font-semibold flex items-center gap-1.5 text-emerald-600 dark:text-emerald-400">
                  <FileSpreadsheet className="w-4 h-4" />
                  Export Telemetry (CSV)
                </div>
                <div className="text-[11px] text-slate-500">Spreadsheet-ready security logs</div>
              </button>

              <button
                type="button"
                onClick={() => exportAccountDataJson(reportPayload)}
                className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 hover:border-blue-500/50 text-left text-xs space-y-1"
              >
                <div className="font-semibold flex items-center gap-1.5 text-blue-600 dark:text-blue-400">
                  <Download className="w-4 h-4" />
                  Export Account Data (JSON)
                </div>
                <div className="text-[11px] text-slate-500">Profile, sessions &amp; history</div>
              </button>

              <button
                type="button"
                onClick={() => {
                  exportEncryptedVaultBackup(profile, vaultItems);
                  void logSecurityEvent({
                    userId: profile.id,
                    layer: 'vault',
                    eventType: 'VAULT_BACKUP_EXPORTED',
                    status: 'success',
                    severity: 'low',
                    actor: profile.username,
                    details: `Exported encrypted vault backup (${vaultItems.length} ciphertext items).`,
                  });
                }}
                className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 hover:border-purple-500/50 text-left text-xs space-y-1"
              >
                <div className="font-semibold flex items-center gap-1.5 text-purple-600 dark:text-purple-400">
                  <Lock className="w-4 h-4" />
                  Encrypted Vault Backup
                </div>
                <div className="text-[11px] text-slate-500">Ciphertext-only JSON ({vaultItems.length} items)</div>
              </button>
            </div>

            <div className="pt-2 border-t border-slate-200 dark:border-slate-800">
              <label className="inline-flex items-center gap-2 px-3.5 py-2 rounded-xl border border-dashed border-purple-500/40 bg-purple-500/5 hover:bg-purple-500/10 text-xs font-semibold text-purple-700 dark:text-purple-300 cursor-pointer">
                <Upload className="w-4 h-4" />
                {restoringVault ? 'Importing Vault Backup...' : 'Restore Encrypted Vault Backup (.json)'}
                <input
                  type="file"
                  accept="application/json,.json"
                  onChange={handleImportVaultBackup}
                  className="hidden"
                />
              </label>
            </div>
          </div>

          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="font-bold text-base flex items-center gap-2">
                <Activity className="w-4 h-4 text-emerald-500" />
                System Health &amp; Application Info
              </h3>
              <button
                type="button"
                onClick={onRefreshHealth}
                className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-500 hover:text-cyan-500"
              >
                <RefreshCw className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="space-y-2 text-xs">
              <div className="flex justify-between py-2 border-b border-slate-100 dark:border-slate-800">
                <span className="text-slate-500">Gateway API Status</span>
                <span className={`font-semibold ${healthStatus?.ok ? 'text-emerald-500' : 'text-red-500'}`}>
                  {healthStatus?.ok ? `Healthy (${healthStatus.latencyMs ?? 0} ms)` : 'Unavailable'}
                </span>
              </div>
              <div className="flex justify-between py-2 border-b border-slate-100 dark:border-slate-800">
                <span className="text-slate-500">PostgreSQL &amp; RLS Backend</span>
                <span className="font-semibold">
                  {healthStatus?.supabaseConnected
                    ? `Connected (${healthStatus.supabaseDbLatencyMs ?? 0} ms)`
                    : healthStatus?.supabaseConfigured
                    ? 'Configured (DB Unreachable)'
                    : 'Not Configured'}
                </span>
              </div>
              <div className="flex justify-between py-2 border-b border-slate-100 dark:border-slate-800">
                <span className="text-slate-500">Firewall / IDS Protection</span>
                <span className="font-semibold">
                  FW {healthStatus?.firewallEnabled !== false ? 'ON' : 'OFF'} &bull; IDS {healthStatus?.idsEnabled !== false ? 'ON' : 'OFF'}
                </span>
              </div>
              <div className="flex justify-between py-2 border-b border-slate-100 dark:border-slate-800">
                <span className="text-slate-500">AI Intelligence Mode</span>
                <span className="font-semibold">
                  {healthStatus?.groqConfigured
                    ? 'Groq LLM + Rule Engine'
                    : healthStatus?.aiEngineMode === 'hybrid_llm_assisted'
                    ? 'Hybrid LLM + Rule Engine'
                    : 'Deterministic Rule Engine'}
                </span>
              </div>
              <div className="flex justify-between py-2 border-b border-slate-100 dark:border-slate-800">
                <span className="text-slate-500">Vault Cipher Specification</span>
                <span className="font-mono font-semibold">AES-256-GCM / PBKDF2-SHA256</span>
              </div>
              <div className="flex justify-between py-2">
                <span className="text-slate-500">Application Version</span>
                <span className="font-mono font-semibold">Chakravyuh AI v2.4.0</span>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
