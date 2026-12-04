import { useState } from 'react';
import {
  Lock,
  Unlock,
  KeyRound,
  Plus,
  FileText,
  Image as ImageIcon,
  File,
  Trash2,
  Eye,
  EyeOff,
  Download,
  ShieldCheck,
  AlertCircle,
  Loader2,
  Upload,
} from 'lucide-react';
import { supabase } from '@/lib/supabase';
import {
  VAULT_PBKDF2_ITERATIONS,
  VAULT_VERIFIER_PLAINTEXT,
  generateSaltBase64,
  deriveVaultKey,
  encryptVaultData,
  decryptVaultData,
} from '@/lib/crypto';
import { logSecurityEvent } from '@/lib/securityEngine';
import type { UserProfile, VaultItemRecord, VaultItemType } from '@/lib/types';

interface DataVaultProps {
  profile: UserProfile;
  items: VaultItemRecord[];
  onRefreshVault: () => Promise<void>;
  onProfileUpdated: (updated: UserProfile) => void;
}

const MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024;

const SAFE_IMAGE_DATA_URL_RE =
  /^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i;
const SAFE_DOCUMENT_DATA_URL_RE =
  /^data:(application\/(pdf|msword|vnd\.openxmlformats-officedocument\.wordprocessingml\.document|json|octet-stream)|text\/(plain|csv));base64,[A-Za-z0-9+/=]+$/i;

function getSafeVaultDataUrl(raw: string, itemType: VaultItemType): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (itemType === 'image') {
    return SAFE_IMAGE_DATA_URL_RE.test(trimmed) ? trimmed : null;
  }
  if (itemType === 'document') {
    return SAFE_DOCUMENT_DATA_URL_RE.test(trimmed) ? trimmed : null;
  }
  return null;
}

export function DataVault({
  profile,
  items,
  onRefreshVault,
  onProfileUpdated,
}: DataVaultProps) {
  const [vaultKey, setVaultKey] = useState<CryptoKey | null>(null);
  const [passphrase, setPassphrase] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [unlocking, setUnlocking] = useState(false);
  const [authError, setAuthError] = useState('');

  const [itemType, setItemType] = useState<VaultItemType>('text');
  const [label, setLabel] = useState('');
  const [secretText, setSecretText] = useState('');
  const [selectedFile, setSelectedFile] = useState<{
    name: string;
    mime: string;
    size: number;
    dataUrl: string;
  } | null>(null);
  const [saving, setSaving] = useState(false);
  const [vaultMessage, setVaultMessage] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const [decryptedMap, setDecryptedMap] = useState<
    Record<string, { plaintext: string; mimeType: string | null; fileName: string | null }>
  >({});
  const [decryptingId, setDecryptingId] = useState<string | null>(null);

  const isVaultInitialized = Boolean(
    profile.vault_kdf_salt && profile.vault_verifier_ciphertext && profile.vault_verifier_iv
  );

  const handleInitializeVault = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError('');

    if (passphrase.length < 10) {
      setAuthError('Choose a strong Vault Passphrase of at least 10 characters.');
      return;
    }
    if (passphrase !== confirmPassphrase) {
      setAuthError('Vault passphrases do not match.');
      return;
    }

    setUnlocking(true);
    try {
      const salt = generateSaltBase64(16);
      const derivedKey = await deriveVaultKey(passphrase, salt, VAULT_PBKDF2_ITERATIONS);
      const { ciphertext, iv } = await encryptVaultData(
        VAULT_VERIFIER_PLAINTEXT,
        derivedKey,
        `${profile.id}:verifier`
      );

      const { data: updated, error } = await supabase
        .from('profiles')
        .update({
          vault_kdf_salt: salt,
          vault_kdf_iterations: VAULT_PBKDF2_ITERATIONS,
          vault_verifier_ciphertext: ciphertext,
          vault_verifier_iv: iv,
        })
        .eq('id', profile.id)
        .select('*')
        .single();

      if (error || !updated) {
        setAuthError(error?.message || 'Failed to save vault verifier.');
        return;
      }

      await logSecurityEvent({
        userId: profile.id,
        layer: 'vault',
        eventType: 'VAULT_MASTER_KEY_INITIALIZED',
        status: 'success',
        severity: 'low',
        actor: profile.username,
        details: 'Initialized client-side PBKDF2-SHA256 (310,000 iterations) + AES-256-GCM vault verifier.',
      });

      onProfileUpdated(updated as UserProfile);
      setVaultKey(derivedKey);
      setPassphrase('');
      setConfirmPassphrase('');
    } finally {
      setUnlocking(false);
    }
  };

  const handleUnlockVault = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError('');

    if (!profile.vault_kdf_salt || !profile.vault_verifier_ciphertext || !profile.vault_verifier_iv) {
      setAuthError('Vault is not initialized.');
      return;
    }

    setUnlocking(true);
    try {
      const candidateKey = await deriveVaultKey(
        passphrase,
        profile.vault_kdf_salt,
        profile.vault_kdf_iterations || VAULT_PBKDF2_ITERATIONS
      );

      const decryptedCheck = await decryptVaultData(
        profile.vault_verifier_ciphertext,
        profile.vault_verifier_iv,
        candidateKey,
        `${profile.id}:verifier`
      );

      if (decryptedCheck !== VAULT_VERIFIER_PLAINTEXT) {
        setAuthError('Incorrect Vault Passphrase.');
        return;
      }

      setVaultKey(candidateKey);
      setPassphrase('');
    } catch {
      setAuthError('Incorrect Vault Passphrase — AES-256-GCM authentication tag verification failed.');
    } finally {
      setUnlocking(false);
    }
  };

  const handleLockVault = () => {
    setVaultKey(null);
    setDecryptedMap({});
    setVaultMessage(null);
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    setVaultMessage(null);
    const file = e.target.files?.[0];
    if (!file) {
      setSelectedFile(null);
      return;
    }

    if (file.size > MAX_FILE_SIZE_BYTES) {
      setVaultMessage({
        type: 'err',
        text: 'File exceeds the 2 MB browser encryption limit. Select a smaller file.',
      });
      e.target.value = '';
      return;
    }

    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setSelectedFile({
          name: file.name,
          mime: file.type || 'application/octet-stream',
          size: file.size,
          dataUrl: reader.result,
        });
        if (!label.trim()) {
          setLabel(file.name);
        }
      }
    };
    reader.readAsDataURL(file);
  };

  const handleEncryptAndStore = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!vaultKey) return;
    setVaultMessage(null);

    const cleanLabel = label.trim();
    if (!cleanLabel) {
      setVaultMessage({ type: 'err', text: 'Provide a descriptive label for this vault item.' });
      return;
    }

    let payloadToEncrypt = '';
    let fileName: string | null = null;
    let mimeType: string | null = null;
    let sizeBytes: number | null = null;

    if (itemType === 'text') {
      if (!secretText.trim()) {
        setVaultMessage({ type: 'err', text: 'Enter the secret note or credential text to encrypt.' });
        return;
      }
      payloadToEncrypt = secretText;
      mimeType = 'text/plain';
      sizeBytes = new TextEncoder().encode(secretText).length;
    } else {
      if (!selectedFile) {
        setVaultMessage({
          type: 'err',
          text: `Select ${itemType === 'image' ? 'an image' : 'a document'} file to encrypt.`,
        });
        return;
      }
      payloadToEncrypt = selectedFile.dataUrl;
      fileName = selectedFile.name;
      mimeType = selectedFile.mime;
      sizeBytes = selectedFile.size;
    }

    setSaving(true);
    try {
      const aadContext = `${profile.id}:${itemType}:${cleanLabel}`;
      const { ciphertext, iv, integrityHash } = await encryptVaultData(
        payloadToEncrypt,
        vaultKey,
        aadContext
      );

      const { error } = await supabase.from('vault_items').insert({
        user_id: profile.id,
        label: cleanLabel,
        item_type: itemType,
        ciphertext,
        iv,
        salt: profile.vault_kdf_salt || 'user-profile-salt',
        algorithm: 'AES-256-GCM',
        kdf_iterations: profile.vault_kdf_iterations || VAULT_PBKDF2_ITERATIONS,
        integrity_hash: integrityHash,
        file_name: fileName,
        mime_type: mimeType,
        size_bytes: sizeBytes,
      });

      if (error) {
        setVaultMessage({ type: 'err', text: error.message });
        return;
      }

      await logSecurityEvent({
        userId: profile.id,
        layer: 'encryption',
        eventType: 'VAULT_ITEM_ENCRYPTED',
        status: 'success',
        severity: 'low',
        actor: profile.username,
        details: `Encrypted "${cleanLabel}" (${itemType}) client-side with AES-256-GCM.`,
      });

      setLabel('');
      setSecretText('');
      setSelectedFile(null);
      setVaultMessage({
        type: 'ok',
        text: `Encrypted "${cleanLabel}" in your browser and stored ciphertext in PostgreSQL.`,
      });
      await onRefreshVault();
    } finally {
      setSaving(false);
    }
  };

  const handleToggleDecrypt = async (item: VaultItemRecord) => {
    if (!vaultKey) return;

    if (decryptedMap[item.id]) {
      setDecryptedMap((prev) => {
        const next = { ...prev };
        delete next[item.id];
        return next;
      });
      return;
    }

    setDecryptingId(item.id);
    try {
      const aadContext = `${profile.id}:${item.item_type}:${item.label}`;
      const plaintext = await decryptVaultData(item.ciphertext, item.iv, vaultKey, aadContext);
      setDecryptedMap((prev) => ({
        ...prev,
        [item.id]: {
          plaintext,
          mimeType: item.mime_type,
          fileName: item.file_name,
        },
      }));
    } catch {
      setVaultMessage({
        type: 'err',
        text: `Decryption failed for "${item.label}" — integrity check mismatch or wrong key.`,
      });
    } finally {
      setDecryptingId(null);
    }
  };

  const handleDeleteItem = async (item: VaultItemRecord) => {
    setVaultMessage(null);
    const { error } = await supabase
      .from('vault_items')
      .delete()
      .eq('id', item.id)
      .eq('user_id', profile.id);
    if (error) {
      setVaultMessage({ type: 'err', text: error.message });
      return;
    }
    setDecryptedMap((prev) => {
      const next = { ...prev };
      delete next[item.id];
      return next;
    });
    await logSecurityEvent({
      userId: profile.id,
      layer: 'vault',
      eventType: 'VAULT_ITEM_DELETED',
      status: 'warning',
      severity: 'low',
      actor: profile.username,
      details: `Deleted encrypted vault item "${item.label}".`,
    });
    await onRefreshVault();
  };

  if (!vaultKey) {
    return (
      <div className="max-w-lg mx-auto">
        <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 sm:p-8 shadow-sm">
          <div className="flex items-center gap-3 mb-4">
            <div className="p-3 rounded-xl bg-purple-500/10 border border-purple-500/25">
              <KeyRound className="w-6 h-6 text-purple-600 dark:text-purple-400" />
            </div>
            <div>
              <h2 className="text-lg font-bold">
                {isVaultInitialized ? 'Unlock Zero-Knowledge Vault' : 'Initialize Zero-Knowledge Vault'}
              </h2>
              <p className="text-xs text-slate-500">
                PBKDF2-HMAC-SHA256 (310,000 iterations) &bull; AES-256-GCM
              </p>
            </div>
          </div>

          <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed mb-5">
            {isVaultInitialized
              ? 'Enter your Vault Passphrase to derive your 256-bit decryption key locally in memory. Your passphrase is never sent to any server or visible to administrators.'
              : 'Create a dedicated Vault Passphrase to derive your client-side AES-256-GCM encryption key. Store this passphrase safely—because Chakravyuh AI is zero-knowledge, administrators cannot recover a forgotten vault passphrase.'}
          </p>

          {authError && (
            <div className="mb-4 p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-red-700 dark:text-red-300 text-xs flex items-start gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{authError}</span>
            </div>
          )}

          <form
            onSubmit={isVaultInitialized ? handleUnlockVault : handleInitializeVault}
            className="space-y-4"
          >
            <div>
              <label className="block text-xs font-medium mb-1.5">
                {isVaultInitialized ? 'Vault Passphrase' : 'Create Vault Passphrase (min. 10 chars)'}
              </label>
              <input
                type="password"
                required
                minLength={isVaultInitialized ? 1 : 10}
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Enter zero-knowledge vault passphrase"
                className="w-full px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm focus:outline-none focus:border-purple-500"
              />
            </div>

            {!isVaultInitialized && (
              <div>
                <label className="block text-xs font-medium mb-1.5">Confirm Vault Passphrase</label>
                <input
                  type="password"
                  required
                  minLength={10}
                  value={confirmPassphrase}
                  onChange={(e) => setConfirmPassphrase(e.target.value)}
                  placeholder="Re-enter vault passphrase"
                  className="w-full px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm focus:outline-none focus:border-purple-500"
                />
              </div>
            )}

            <button
              type="submit"
              disabled={unlocking}
              className="w-full py-3 rounded-xl bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white font-semibold text-sm flex items-center justify-center gap-2"
            >
              {unlocking ? <Loader2 className="w-4 h-4 animate-spin" /> : <Unlock className="w-4 h-4" />}
              {isVaultInitialized ? 'Derive Key & Unlock Vault' : 'Initialize AES-256-GCM Vault'}
            </button>
          </form>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 p-4 rounded-2xl bg-purple-500/10 border border-purple-500/25">
        <div className="flex items-center gap-3">
          <ShieldCheck className="w-6 h-6 text-purple-600 dark:text-purple-400 shrink-0" />
          <div>
            <div className="text-sm font-bold text-purple-950 dark:text-purple-100">
              Zero-Knowledge Vault Unlocked (In-Memory Key Active)
            </div>
            <div className="text-xs text-purple-800/80 dark:text-purple-300/80">
              All items are encrypted in your browser before transmission. Administrators have zero RLS access to this table.
            </div>
          </div>
        </div>
        <button
          type="button"
          onClick={handleLockVault}
          className="px-3.5 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
        >
          <Lock className="w-3.5 h-3.5" />
          Lock Vault Now
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
          <h3 className="font-bold text-base mb-4 flex items-center gap-2">
            <Plus className="w-4 h-4 text-purple-500" />
            Encrypt &amp; Store New Item
          </h3>

          {vaultMessage && (
            <div
              className={`mb-4 p-3 rounded-xl border text-xs ${
                vaultMessage.type === 'ok'
                  ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-700 dark:text-emerald-300'
                  : 'bg-red-500/10 border-red-500/30 text-red-700 dark:text-red-300'
              }`}
            >
              {vaultMessage.text}
            </div>
          )}

          <form onSubmit={handleEncryptAndStore} className="space-y-4">
            <div className="grid grid-cols-3 gap-2">
              {(['text', 'image', 'document'] as VaultItemType[]).map((t) => (
                <button
                  key={t}
                  type="button"
                  onClick={() => {
                    setItemType(t);
                    setSelectedFile(null);
                  }}
                  className={`py-2 px-2 rounded-xl border text-xs font-medium capitalize flex items-center justify-center gap-1.5 ${
                    itemType === t
                      ? 'bg-purple-500/10 border-purple-500 text-purple-700 dark:text-purple-300'
                      : 'border-slate-200 dark:border-slate-800 text-slate-500'
                  }`}
                >
                  {t === 'text' && <FileText className="w-3.5 h-3.5" />}
                  {t === 'image' && <ImageIcon className="w-3.5 h-3.5" />}
                  {t === 'document' && <File className="w-3.5 h-3.5" />}
                  {t}
                </button>
              ))}
            </div>

            <div>
              <label className="block text-xs font-medium mb-1.5">Item Label</label>
              <input
                type="text"
                required
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="e.g. Recovery Codes, Passport Scan, API Keys"
                className="w-full px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm focus:outline-none focus:border-purple-500"
              />
            </div>

            {itemType === 'text' ? (
              <div>
                <label className="block text-xs font-medium mb-1.5">Confidential Text</label>
                <textarea
                  rows={5}
                  required
                  value={secretText}
                  onChange={(e) => setSecretText(e.target.value)}
                  placeholder="Enter sensitive notes, recovery phrases, or private credentials..."
                  className="w-full px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs font-mono focus:outline-none focus:border-purple-500"
                />
              </div>
            ) : (
              <div>
                <label className="block text-xs font-medium mb-1.5">
                  Select {itemType === 'image' ? 'Image (PNG/JPG/WebP)' : 'Document (PDF/TXT/DOC)'} &bull; Max 2 MB
                </label>
                <label className="flex flex-col items-center justify-center p-5 rounded-xl border-2 border-dashed border-slate-300 dark:border-slate-700 hover:border-purple-500 cursor-pointer bg-slate-50 dark:bg-slate-950">
                  <Upload className="w-6 h-6 text-slate-400 mb-2" />
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    {selectedFile ? selectedFile.name : 'Click to choose file from device'}
                  </span>
                  {selectedFile && (
                    <span className="text-[11px] text-slate-500 mt-1">
                      {(selectedFile.size / 1024).toFixed(1)} KB &bull; {selectedFile.mime}
                    </span>
                  )}
                  <input
                    type="file"
                    accept={itemType === 'image' ? 'image/*' : '.pdf,.txt,.csv,.json,.doc,.docx'}
                    onChange={handleFileChange}
                    className="hidden"
                  />
                </label>
              </div>
            )}

            <button
              type="submit"
              disabled={saving}
              className="w-full py-2.5 rounded-xl bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white font-semibold text-xs flex items-center justify-center gap-2"
            >
              {saving ? <Loader2 className="w-4 h-4 animate-spin" /> : <Lock className="w-4 h-4" />}
              Encrypt with AES-256-GCM &amp; Save
            </button>
          </form>
        </div>

        <div className="lg:col-span-7 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
          <div className="flex items-center justify-between mb-4">
            <h3 className="font-bold text-base">Encrypted Vault Records ({items.length})</h3>
            <span className="text-xs text-slate-500">Ciphertext stored in Supabase RLS</span>
          </div>

          {items.length === 0 ? (
            <div className="p-8 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-center text-xs text-slate-500">
              Your encrypted vault is empty. Add a text note, image, or document on the left.
            </div>
          ) : (
            <div className="space-y-3">
              {items.map((item) => {
                const decrypted = decryptedMap[item.id];
                return (
                  <div
                    key={item.id}
                    className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-sm">{item.label}</span>
                          <span className="px-2 py-0.5 rounded text-[10px] font-semibold uppercase bg-purple-500/10 text-purple-600 dark:text-purple-400">
                            {item.item_type}
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-500 mt-1">
                          {item.algorithm} &bull; {new Date(item.created_at).toLocaleString()}
                          {item.size_bytes ? ` • ${(item.size_bytes / 1024).toFixed(1)} KB` : ''}
                        </div>
                        <div className="text-[10px] font-mono text-slate-400 mt-1 truncate max-w-md">
                          IV: {item.iv} &bull; Cipher: {item.ciphertext.slice(0, 32)}...
                        </div>
                      </div>

                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={() => handleToggleDecrypt(item)}
                          disabled={decryptingId === item.id}
                          className="px-2.5 py-1.5 rounded-lg bg-cyan-600/10 hover:bg-cyan-600/20 text-cyan-700 dark:text-cyan-300 text-xs font-medium inline-flex items-center gap-1"
                        >
                          {decryptingId === item.id ? (
                            <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          ) : decrypted ? (
                            <EyeOff className="w-3.5 h-3.5" />
                          ) : (
                            <Eye className="w-3.5 h-3.5" />
                          )}
                          {decrypted ? 'Hide' : 'Decrypt'}
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDeleteItem(item)}
                          title="Delete vault item"
                          className="p-1.5 rounded-lg text-red-500 hover:bg-red-500/10"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </div>

                    {decrypted && (
                      <div className="mt-3 pt-3 border-t border-slate-200 dark:border-slate-800">
                        {item.item_type === 'text' ? (
                          <pre className="p-3 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-xs font-mono whitespace-pre-wrap break-words">
                            {decrypted.plaintext}
                          </pre>
                        ) : item.item_type === 'image' ? (
                          (() => {
                            const safeImageUrl = getSafeVaultDataUrl(decrypted.plaintext, 'image');
                            return safeImageUrl ? (
                              <div className="space-y-2">
                                <img
                                  src={safeImageUrl}
                                  alt={item.label}
                                  className="max-h-64 rounded-lg border border-slate-200 dark:border-slate-800"
                                />
                                <a
                                  href={safeImageUrl}
                                  download={decrypted.fileName || `${item.label}.png`}
                                  className="inline-flex items-center gap-1.5 text-xs text-cyan-600 dark:text-cyan-400 hover:underline"
                                >
                                  <Download className="w-3.5 h-3.5" />
                                  Download Decrypted Image
                                </a>
                              </div>
                            ) : (
                              <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-700 dark:text-red-300">
                                Blocked unsafe or unsupported image data URI format for security protection.
                              </div>
                            );
                          })()
                        ) : (
                          (() => {
                            const safeDocUrl = getSafeVaultDataUrl(decrypted.plaintext, 'document');
                            return safeDocUrl ? (
                              <a
                                href={safeDocUrl}
                                download={decrypted.fileName || item.label}
                                className="inline-flex items-center gap-2 px-3 py-2 rounded-lg bg-emerald-600 text-white text-xs font-semibold"
                              >
                                <Download className="w-3.5 h-3.5" />
                                Download Decrypted File ({decrypted.fileName || item.label})
                              </a>
                            ) : (
                              <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-700 dark:text-red-300">
                                Blocked unsafe or unsupported document data URI format for security protection.
                              </div>
                            );
                          })()
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
