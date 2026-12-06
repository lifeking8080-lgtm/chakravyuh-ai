import { useMemo, useState } from 'react';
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
  Folder,
  FolderPlus,
  Copy,
  Check,
  Search,
  Pencil,
  Landmark,
  IdCard,
  ShieldAlert,
  Fingerprint,
  X,
} from 'lucide-react';
import { supabase } from '@/lib/supabase';
import {
  VAULT_PBKDF2_ITERATIONS,
  VAULT_VERIFIER_PLAINTEXT,
  generateSaltBase64,
  deriveVaultKey,
  encryptVaultData,
  decryptVaultData,
  verifyAppLockPin,
  createEncryptedFilePackage,
  decryptEncryptedFilePackage,
  type EncryptedFilePackage,
} from '@/lib/crypto';
import { verifyServerPasskeyAssertion } from '@/lib/webauthn';
import { logSecurityEvent } from '@/lib/securityEngine';
import type {
  UserProfile,
  VaultFolderRecord,
  VaultItemCategory,
  VaultItemRecord,
  VaultItemType,
} from '@/lib/types';

interface DataVaultProps {
  profile: UserProfile;
  items: VaultItemRecord[];
  folders: VaultFolderRecord[];
  passkeyCount: number;
  onRefreshVault: () => Promise<void>;
  onProfileUpdated: (updated: UserProfile) => void;
}

interface StructuredVaultEnvelope {
  v: 2;
  category: VaultItemCategory;
  description?: string;
  fields?: Record<string, string>;
  value: string;
}

interface DecryptedEntryState {
  category: VaultItemCategory;
  description: string;
  fields: Record<string, string>;
  value: string;
  mimeType: string | null;
  fileName: string | null;
}

type PendingSensitiveAction =
  | { type: 'reveal'; item: VaultItemRecord }
  | { type: 'copy'; item: VaultItemRecord; fieldKey?: string }
  | { type: 'decrypt_file'; item: VaultItemRecord };

const MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024;

const ALLOWED_DOCUMENT_EXTS = new Set([
  'pdf',
  'ppt',
  'pptx',
  'doc',
  'docx',
  'jpg',
  'jpeg',
  'png',
  'webp',
  'txt',
  'csv',
  'json',
]);

const SAFE_IMAGE_DATA_URL_RE =
  /^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i;
const SAFE_DOCUMENT_DATA_URL_RE =
  /^data:(application\/(pdf|msword|vnd\.openxmlformats-officedocument\.wordprocessingml\.document|vnd\.ms-powerpoint|vnd\.openxmlformats-officedocument\.presentationml\.presentation|json|octet-stream)|text\/(plain|csv));base64,[A-Za-z0-9+/=]+$/i;

const CATEGORY_META: Record<
  VaultItemCategory,
  { label: string; badge: string; icon: typeof KeyRound; isFile?: boolean }
> = {
  bank_account: { label: 'Banking & Accounts', badge: 'BANK', icon: Landmark },
  digital_id: { label: 'Digital IDs', badge: 'ID', icon: IdCard },
  secret_credential: { label: 'Passwords, Keys & Tokens', badge: 'SECRET', icon: KeyRound },
  confidential_note: { label: 'Confidential Note', badge: 'NOTE', icon: FileText },
  uploaded_file: { label: 'Document / Media File', badge: 'FILE', icon: File, isFile: true },
};

function inferCategory(item: VaultItemRecord): VaultItemCategory {
  if (item.category && item.category in CATEGORY_META) {
    return item.category;
  }
  if (item.item_type === 'image' || item.item_type === 'document') {
    return 'uploaded_file';
  }
  return 'confidential_note';
}

function getSafeVaultDataUrl(raw: string, itemType: VaultItemType, mimeType?: string | null): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (itemType === 'image' || mimeType?.startsWith('image/')) {
    if (SAFE_IMAGE_DATA_URL_RE.test(trimmed)) return trimmed;
  }
  if (SAFE_DOCUMENT_DATA_URL_RE.test(trimmed)) return trimmed;
  return null;
}

function triggerJsonDownload(obj: unknown, fileName: string) {
  const blob = new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function maskSecretValue(val: string): string {
  if (!val) return '••••••••';
  if (val.length <= 4) return '••••';
  return `••••••••••••${val.slice(-2)}`;
}

export function DataVault({
  profile,
  items,
  folders,
  passkeyCount,
  onRefreshVault,
  onProfileUpdated,
}: DataVaultProps) {
  const [vaultKey, setVaultKey] = useState<CryptoKey | null>(null);
  const [passphrase, setPassphrase] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [unlocking, setUnlocking] = useState(false);
  const [authError, setAuthError] = useState('');

  // Re-authentication gate (60s window after explicit owner verification)
  const [reauthValidUntil, setReauthValidUntil] = useState<number>(0);
  const [pendingAction, setPendingAction] = useState<PendingSensitiveAction | null>(null);
  const [reauthMethod, setReauthMethod] = useState<'vault_passphrase' | 'pin' | 'password' | 'passkey'>(
    'vault_passphrase'
  );
  const [reauthInput, setReauthInput] = useState('');
  const [reauthBusy, setReauthBusy] = useState(false);
  const [reauthError, setReauthError] = useState('');

  // Folder & filter state
  const [selectedFolderId, setSelectedFolderId] = useState<string>('all'); // 'all' | 'unfiled' | folderUuid
  const [categoryFilter, setCategoryFilter] = useState<'all' | VaultItemCategory>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [newFolderName, setNewFolderName] = useState('');
  const [renamingFolderId, setRenamingFolderId] = useState<string | null>(null);
  const [renameFolderInput, setRenameFolderInput] = useState('');
  const [folderBusy, setFolderBusy] = useState(false);

  // Create / Edit item form state
  const [editingItemId, setEditingItemId] = useState<string | null>(null);
  const [category, setCategory] = useState<VaultItemCategory>('secret_credential');
  const [targetFolderId, setTargetFolderId] = useState<string>('');
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');

  // Category-specific structured fields
  const [bankName, setBankName] = useState('');
  const [accountHolder, setAccountHolder] = useState('');
  const [accountNumber, setAccountNumber] = useState('');
  const [routingCode, setRoutingCode] = useState('');

  const [idDocType, setIdDocType] = useState('National ID / Passport');
  const [idNumber, setIdNumber] = useState('');
  const [idIssuer, setIdIssuer] = useState('');
  const [idExpiry, setIdExpiry] = useState('');

  const [credUsername, setCredUsername] = useState('');
  const [credSecret, setCredSecret] = useState('');
  const [credServiceUrl, setCredServiceUrl] = useState('');

  const [secretNote, setSecretNote] = useState('');
  const [selectedFile, setSelectedFile] = useState<{
    name: string;
    mime: string;
    size: number;
    dataUrl: string;
  } | null>(null);

  const [saving, setSaving] = useState(false);
  const [vaultMessage, setVaultMessage] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  // Decrypted display map (secret entries only populated after re-auth)
  const [decryptedMap, setDecryptedMap] = useState<Record<string, DecryptedEntryState>>({});
  const [decryptingId, setDecryptingId] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Authorized owner local `.chakravyuh.enc.json` file decryptor tool
  const [showFileDecryptor, setShowFileDecryptor] = useState(false);
  const [uploadedEncJson, setUploadedEncJson] = useState<string>('');
  const [uploadedEncName, setUploadedEncName] = useState<string>('');
  const [decryptorPassphrase, setDecryptorPassphrase] = useState('');
  const [decryptorBusy, setDecryptorBusy] = useState(false);
  const [decryptorError, setDecryptorError] = useState('');
  const [decryptedExternalFile, setDecryptedExternalFile] = useState<{
    pkg: EncryptedFilePackage;
    dataUrl: string;
  } | null>(null);

  const isVaultInitialized = Boolean(
    profile.vault_kdf_salt && profile.vault_verifier_ciphertext && profile.vault_verifier_iv
  );

  const resetForm = () => {
    setEditingItemId(null);
    setTitle('');
    setDescription('');
    setBankName('');
    setAccountHolder('');
    setAccountNumber('');
    setRoutingCode('');
    setIdDocType('National ID / Passport');
    setIdNumber('');
    setIdIssuer('');
    setIdExpiry('');
    setCredUsername('');
    setCredSecret('');
    setCredServiceUrl('');
    setSecretNote('');
    setSelectedFile(null);
  };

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
      setReauthValidUntil(Date.now() + 60_000);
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
    setReauthValidUntil(0);
    setVaultMessage(null);
    resetForm();
  };

  // Folder CRUD
  const handleCreateFolder = async (e: React.FormEvent) => {
    e.preventDefault();
    const clean = newFolderName.trim();
    if (!clean || folderBusy) return;
    setFolderBusy(true);
    setVaultMessage(null);
    try {
      const { data, error } = await supabase
        .from('vault_folders')
        .insert({ user_id: profile.id, name: clean.slice(0, 60) })
        .select('*')
        .single();
      if (error) {
        setVaultMessage({
          type: 'err',
          text: /vault_folders|does not exist|schema cache/i.test(error.message)
            ? 'Run migration 006_vault_folders_and_monitoring.sql in Supabase to enable custom folders.'
            : error.message,
        });
        return;
      }
      setNewFolderName('');
      if (data?.id) setSelectedFolderId(data.id);
      await logSecurityEvent({
        userId: profile.id,
        layer: 'vault',
        eventType: 'VAULT_FOLDER_CREATED',
        status: 'success',
        severity: 'low',
        actor: profile.username,
        details: `Created private Vault folder "${clean.slice(0, 60)}".`,
      });
      await onRefreshVault();
    } finally {
      setFolderBusy(false);
    }
  };

  const handleRenameFolder = async (folderId: string) => {
    const clean = renameFolderInput.trim();
    if (!clean || folderBusy) return;
    setFolderBusy(true);
    try {
      const { error } = await supabase
        .from('vault_folders')
        .update({ name: clean.slice(0, 60) })
        .eq('id', folderId)
        .eq('user_id', profile.id);
      if (error) {
        setVaultMessage({ type: 'err', text: error.message });
        return;
      }
      setRenamingFolderId(null);
      setRenameFolderInput('');
      await logSecurityEvent({
        userId: profile.id,
        layer: 'vault',
        eventType: 'VAULT_FOLDER_RENAMED',
        status: 'success',
        severity: 'low',
        actor: profile.username,
        details: `Renamed Vault folder to "${clean.slice(0, 60)}".`,
      });
      await onRefreshVault();
    } finally {
      setFolderBusy(false);
    }
  };

  const handleDeleteFolder = async (folder: VaultFolderRecord) => {
    if (folderBusy) return;
    setFolderBusy(true);
    try {
      // Unfile items first cleanly
      await supabase
        .from('vault_items')
        .update({ folder_id: null })
        .eq('folder_id', folder.id)
        .eq('user_id', profile.id);

      const { error } = await supabase
        .from('vault_folders')
        .delete()
        .eq('id', folder.id)
        .eq('user_id', profile.id);
      if (error) {
        setVaultMessage({ type: 'err', text: error.message });
        return;
      }
      if (selectedFolderId === folder.id) setSelectedFolderId('all');
      if (targetFolderId === folder.id) setTargetFolderId('');
      await logSecurityEvent({
        userId: profile.id,
        layer: 'vault',
        eventType: 'VAULT_FOLDER_DELETED',
        status: 'warning',
        severity: 'low',
        actor: profile.username,
        details: `Deleted Vault folder "${folder.name}" (items moved to Unfiled).`,
      });
      await onRefreshVault();
    } finally {
      setFolderBusy(false);
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    setVaultMessage(null);
    const file = e.target.files?.[0];
    if (!file) {
      setSelectedFile(null);
      return;
    }

    const ext = file.name.split('.').pop()?.toLowerCase() || '';
    if (!ALLOWED_DOCUMENT_EXTS.has(ext)) {
      setVaultMessage({
        type: 'err',
        text: 'Unsupported file type. Allowed: PDF, PPT/PPTX, DOC/DOCX, JPG, PNG, WebP, TXT, CSV, JSON.',
      });
      e.target.value = '';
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

    const fallbackMime =
      ext === 'pptx'
        ? 'application/vnd.openxmlformats-officedocument.presentationml.presentation'
        : ext === 'ppt'
        ? 'application/vnd.ms-powerpoint'
        : ext === 'docx'
        ? 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
        : ext === 'doc'
        ? 'application/msword'
        : ext === 'pdf'
        ? 'application/pdf'
        : 'application/octet-stream';

    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setSelectedFile({
          name: file.name,
          mime: file.type || fallbackMime,
          size: file.size,
          dataUrl: reader.result,
        });
        if (!title.trim()) {
          setTitle(file.name);
        }
      }
    };
    reader.readAsDataURL(file);
  };

  const decryptItemRaw = async (item: VaultItemRecord): Promise<DecryptedEntryState> => {
    if (!vaultKey) throw new Error('Vault key not unlocked.');
    const aadContext =
      item.aad_version === 2
        ? `${profile.id}:v2:${item.salt}`
        : `${profile.id}:${item.item_type}:${item.label}`;
    const plaintext = await decryptVaultData(item.ciphertext, item.iv, vaultKey, aadContext);

    if (item.aad_version === 2) {
      try {
        const parsed = JSON.parse(plaintext) as StructuredVaultEnvelope;
        if (parsed && parsed.v === 2) {
          return {
            category: parsed.category || inferCategory(item),
            description: parsed.description || '',
            fields: parsed.fields || {},
            value: parsed.value || '',
            mimeType: item.mime_type,
            fileName: item.file_name,
          };
        }
      } catch {
        // Fallback to raw
      }
    }

    return {
      category: inferCategory(item),
      description: '',
      fields: {},
      value: plaintext,
      mimeType: item.mime_type,
      fileName: item.file_name,
    };
  };

  const handleEncryptAndStore = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!vaultKey) return;
    setVaultMessage(null);

    const cleanTitle = title.trim();
    if (!cleanTitle) {
      setVaultMessage({ type: 'err', text: 'Provide a title for this vault record.' });
      return;
    }

    let dbItemType: VaultItemType = 'text';
    let fileName: string | null = null;
    let mimeType: string | null = 'text/plain';
    let sizeBytes = 0;
    let envelope: StructuredVaultEnvelope;

    if (category === 'bank_account') {
      if (!bankName.trim() || !accountNumber.trim()) {
        setVaultMessage({ type: 'err', text: 'Bank name and account number are required.' });
        return;
      }
      envelope = {
        v: 2,
        category,
        description: description.trim(),
        fields: {
          bankName: bankName.trim(),
          accountHolder: accountHolder.trim(),
          accountNumber: accountNumber.trim(),
          routingCode: routingCode.trim(),
        },
        value: accountNumber.trim(),
      };
      sizeBytes = new TextEncoder().encode(JSON.stringify(envelope)).length;
    } else if (category === 'digital_id') {
      if (!idNumber.trim()) {
        setVaultMessage({ type: 'err', text: 'Document / ID number is required.' });
        return;
      }
      envelope = {
        v: 2,
        category,
        description: description.trim(),
        fields: {
          idType: idDocType.trim(),
          idNumber: idNumber.trim(),
          issuer: idIssuer.trim(),
          expiry: idExpiry.trim(),
        },
        value: idNumber.trim(),
      };
      sizeBytes = new TextEncoder().encode(JSON.stringify(envelope)).length;
    } else if (category === 'secret_credential') {
      if (!credSecret.trim()) {
        setVaultMessage({ type: 'err', text: 'Enter the password, PIN, API key, or token.' });
        return;
      }
      envelope = {
        v: 2,
        category,
        description: description.trim(),
        fields: {
          usernameOrKey: credUsername.trim(),
          secretValue: credSecret,
          serviceUrl: credServiceUrl.trim(),
        },
        value: credSecret,
      };
      sizeBytes = new TextEncoder().encode(JSON.stringify(envelope)).length;
    } else if (category === 'confidential_note') {
      if (!secretNote.trim()) {
        setVaultMessage({ type: 'err', text: 'Enter confidential details to encrypt.' });
        return;
      }
      envelope = {
        v: 2,
        category,
        description: description.trim(),
        fields: {},
        value: secretNote,
      };
      sizeBytes = new TextEncoder().encode(JSON.stringify(envelope)).length;
    } else {
      // uploaded_file
      const existingDec = editingItemId ? decryptedMap[editingItemId] : undefined;
      if (!selectedFile && !existingDec?.value) {
        setVaultMessage({ type: 'err', text: 'Select a supported document or image file (max 2 MB).' });
        return;
      }
      const dataUrl = selectedFile ? selectedFile.dataUrl : existingDec!.value;
      mimeType = selectedFile ? selectedFile.mime : existingDec?.mimeType || 'application/octet-stream';
      fileName = selectedFile ? selectedFile.name : existingDec?.fileName || cleanTitle;
      sizeBytes = selectedFile ? selectedFile.size : dataUrl.length;
      dbItemType = mimeType.startsWith('image/') ? 'image' : 'document';
      envelope = {
        v: 2,
        category: 'uploaded_file',
        description: description.trim(),
        fields: { originalName: fileName },
        value: dataUrl,
      };
    }

    setSaving(true);
    try {
      const itemSalt = generateSaltBase64(16);
      const aadContext = `${profile.id}:v2:${itemSalt}`;
      const { ciphertext, iv, integrityHash } = await encryptVaultData(
        JSON.stringify(envelope),
        vaultKey,
        aadContext
      );

      const folderVal =
        targetFolderId && targetFolderId !== 'unfiled' && targetFolderId !== 'all'
          ? targetFolderId
          : null;

      const baseRow = {
        user_id: profile.id,
        label: cleanTitle.slice(0, 120),
        item_type: dbItemType,
        ciphertext,
        iv,
        salt: itemSalt,
        algorithm: 'AES-256-GCM',
        kdf_iterations: profile.vault_kdf_iterations || VAULT_PBKDF2_ITERATIONS,
        integrity_hash: integrityHash,
        file_name: fileName,
        mime_type: mimeType,
        size_bytes: sizeBytes,
      };

      const fullRow = {
        ...baseRow,
        folder_id: folderVal,
        category,
        aad_version: 2,
      };

      if (editingItemId) {
        let updateRes = await supabase
          .from('vault_items')
          .update(fullRow)
          .eq('id', editingItemId)
          .eq('user_id', profile.id);

        if (updateRes.error && /column|folder_id|category|aad_version/i.test(updateRes.error.message)) {
          // Graceful fallback if migration 006 columns not yet applied (requires v1 AAD)
          const v1Aad = `${profile.id}:${dbItemType}:${cleanTitle.slice(0, 120)}`;
          const v1Enc = await encryptVaultData(JSON.stringify(envelope), vaultKey, v1Aad);
          updateRes = await supabase
            .from('vault_items')
            .update({
              ...baseRow,
              ciphertext: v1Enc.ciphertext,
              iv: v1Enc.iv,
              salt: profile.vault_kdf_salt || 'user-profile-salt',
              integrity_hash: v1Enc.integrityHash,
            })
            .eq('id', editingItemId)
            .eq('user_id', profile.id);
        }

        if (updateRes.error) {
          setVaultMessage({ type: 'err', text: updateRes.error.message });
          return;
        }

        await logSecurityEvent({
          userId: profile.id,
          layer: 'vault',
          eventType: 'VAULT_ITEM_UPDATED',
          status: 'success',
          severity: 'low',
          actor: profile.username,
          details: `Updated and re-encrypted "${cleanTitle}" (${category}) with AES-256-GCM.`,
        });

        setDecryptedMap((prev) => {
          const next = { ...prev };
          delete next[editingItemId];
          return next;
        });
        resetForm();
        setVaultMessage({ type: 'ok', text: `Updated & re-encrypted "${cleanTitle}" cleanly.` });
        await onRefreshVault();
        return;
      }

      let insertRes = await supabase.from('vault_items').insert(fullRow);
      if (insertRes.error && /column|folder_id|category|aad_version/i.test(insertRes.error.message)) {
        const v1Aad = `${profile.id}:${dbItemType}:${cleanTitle.slice(0, 120)}`;
        const v1Enc = await encryptVaultData(JSON.stringify(envelope), vaultKey, v1Aad);
        insertRes = await supabase.from('vault_items').insert({
          ...baseRow,
          ciphertext: v1Enc.ciphertext,
          iv: v1Enc.iv,
          salt: profile.vault_kdf_salt || 'user-profile-salt',
          integrity_hash: v1Enc.integrityHash,
        });
      }

      if (insertRes.error) {
        setVaultMessage({ type: 'err', text: insertRes.error.message });
        return;
      }

      await logSecurityEvent({
        userId: profile.id,
        layer: 'encryption',
        eventType: 'VAULT_ITEM_ENCRYPTED',
        status: 'success',
        severity: 'low',
        actor: profile.username,
        details: `Encrypted "${cleanTitle}" (${category}) client-side with AES-256-GCM.`,
      });

      resetForm();
      setVaultMessage({
        type: 'ok',
        text: `Encrypted "${cleanTitle}" in browser memory and saved to your private Vault.`,
      });
      await onRefreshVault();
    } finally {
      setSaving(false);
    }
  };

  const executeSensitiveAction = async (action: PendingSensitiveAction) => {
    const item = action.item;
    if (action.type === 'reveal') {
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
        const dec = await decryptItemRaw(item);
        setDecryptedMap((prev) => ({ ...prev, [item.id]: dec }));
        await logSecurityEvent({
          userId: profile.id,
          layer: 'vault',
          eventType: 'VAULT_SECRET_REVEALED',
          status: 'success',
          severity: 'low',
          actor: profile.username,
          details: `Authorized owner revealed secret record "${item.label}".`,
        });
      } catch {
        setVaultMessage({
          type: 'err',
          text: `Decryption failed for "${item.label}" — integrity mismatch or incorrect key.`,
        });
      } finally {
        setDecryptingId(null);
      }
      return;
    }

    if (action.type === 'copy') {
      setDecryptingId(item.id);
      try {
        const dec = decryptedMap[item.id] || (await decryptItemRaw(item));
        const valToCopy =
          action.fieldKey && dec.fields[action.fieldKey]
            ? dec.fields[action.fieldKey]
            : dec.value || JSON.stringify(dec.fields);
        await navigator.clipboard.writeText(valToCopy);
        const keyToken = `${item.id}:${action.fieldKey || 'main'}`;
        setCopiedKey(keyToken);
        setTimeout(() => setCopiedKey(null), 2500);
        await logSecurityEvent({
          userId: profile.id,
          layer: 'vault',
          eventType: 'VAULT_SECRET_COPIED',
          status: 'success',
          severity: 'low',
          actor: profile.username,
          details: `Authorized owner copied secret field from "${item.label}" to clipboard.`,
        });
      } catch {
        setVaultMessage({ type: 'err', text: 'Unable to decrypt or copy secret value.' });
      } finally {
        setDecryptingId(null);
      }
      return;
    }

    if (action.type === 'decrypt_file') {
      setDecryptingId(item.id);
      try {
        const dec = await decryptItemRaw(item);
        setDecryptedMap((prev) => ({ ...prev, [item.id]: dec }));
        await logSecurityEvent({
          userId: profile.id,
          layer: 'vault',
          eventType: 'VAULT_FILE_DECRYPTED',
          status: 'success',
          severity: 'low',
          actor: profile.username,
          details: `Authorized owner decrypted file "${item.file_name || item.label}" locally.`,
        });
      } catch {
        setVaultMessage({ type: 'err', text: `Failed to decrypt "${item.label}".` });
      } finally {
        setDecryptingId(null);
      }
    }
  };

  const requestSensitiveAction = (action: PendingSensitiveAction) => {
    // Allow hiding already-decrypted view without re-auth
    if (action.type === 'reveal' && decryptedMap[action.item.id]) {
      void executeSensitiveAction(action);
      return;
    }
    if (action.type === 'decrypt_file' && decryptedMap[action.item.id]) {
      setDecryptedMap((prev) => {
        const next = { ...prev };
        delete next[action.item.id];
        return next;
      });
      return;
    }

    if (Date.now() < reauthValidUntil) {
      void executeSensitiveAction(action);
      return;
    }

    setReauthError('');
    setReauthInput('');
    setReauthMethod(
      profile.app_lock_enabled && profile.app_lock_pin_hash
        ? 'pin'
        : passkeyCount > 0
        ? 'passkey'
        : 'vault_passphrase'
    );
    setPendingAction(action);
  };

  const handleConfirmReauth = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pendingAction) return;
    setReauthError('');
    setReauthBusy(true);
    try {
      if (reauthMethod === 'vault_passphrase') {
        if (!profile.vault_kdf_salt || !profile.vault_verifier_ciphertext || !profile.vault_verifier_iv) {
          setReauthError('Vault verifier missing.');
          return;
        }
        const key = await deriveVaultKey(
          reauthInput,
          profile.vault_kdf_salt,
          profile.vault_kdf_iterations || VAULT_PBKDF2_ITERATIONS
        );
        const check = await decryptVaultData(
          profile.vault_verifier_ciphertext,
          profile.vault_verifier_iv,
          key,
          `${profile.id}:verifier`
        );
        if (check !== VAULT_VERIFIER_PLAINTEXT) {
          setReauthError('Incorrect Vault Passphrase.');
          return;
        }
      } else if (reauthMethod === 'pin') {
        if (!profile.app_lock_pin_hash || !profile.app_lock_salt) {
          setReauthError('App-Lock PIN is not configured.');
          return;
        }
        const valid = await verifyAppLockPin(
          reauthInput,
          profile.app_lock_pin_hash,
          profile.app_lock_salt
        );
        if (!valid) {
          setReauthError('Incorrect App-Lock PIN.');
          return;
        }
      } else if (reauthMethod === 'password') {
        const { error } = await supabase.auth.signInWithPassword({
          email: profile.email,
          password: reauthInput,
        });
        if (error) {
          setReauthError('Account password verification failed.');
          return;
        }
      } else if (reauthMethod === 'passkey') {
        await verifyServerPasskeyAssertion({ adminOnly: false });
      }

      const actionToRun = pendingAction;
      setReauthValidUntil(Date.now() + 60_000);
      setPendingAction(null);
      setReauthInput('');
      await executeSensitiveAction(actionToRun);
    } catch (err) {
      setReauthError(err instanceof Error ? err.message : 'Re-authentication failed.');
    } finally {
      setReauthBusy(false);
    }
  };

  const handleEncryptedFileDownload = async (item: VaultItemRecord) => {
    const pkg = createEncryptedFilePackage({
      ownerId: profile.id,
      itemId: item.id,
      label: item.label,
      itemType: item.item_type,
      fileName: item.file_name || item.label,
      mimeType: item.mime_type || 'application/octet-stream',
      sizeBytes: item.size_bytes || 0,
      kdfIterations: item.kdf_iterations || VAULT_PBKDF2_ITERATIONS,
      kdfSalt: profile.vault_kdf_salt || item.salt,
      itemSalt: item.salt,
      aadVersion: item.aad_version || 1,
      iv: item.iv,
      ciphertext: item.ciphertext,
      integrityHash: item.integrity_hash,
    });

    const baseName = (item.file_name || item.label).replace(/[^a-zA-Z0-9._-]/g, '_');
    triggerJsonDownload(pkg, `${baseName}.chakravyuh.enc.json`);
    setVaultMessage({
      type: 'ok',
      text: `Downloaded encrypted package "${baseName}.chakravyuh.enc.json". The file remains AES-256-GCM encrypted at rest.`,
    });

    await logSecurityEvent({
      userId: profile.id,
      layer: 'vault',
      eventType: 'VAULT_ENCRYPTED_FILE_DOWNLOADED',
      status: 'success',
      severity: 'low',
      actor: profile.username,
      details: `Downloaded encrypted AES-256-GCM package for "${item.file_name || item.label}".`,
    });
  };

  const handleStartEdit = async (item: VaultItemRecord) => {
    if (!vaultKey) return;
    try {
      const dec = decryptedMap[item.id] || (await decryptItemRaw(item));
      setEditingItemId(item.id);
      setCategory(dec.category);
      setTargetFolderId(item.folder_id || '');
      setTitle(item.label);
      setDescription(dec.description || '');
      if (dec.category === 'bank_account') {
        setBankName(dec.fields.bankName || '');
        setAccountHolder(dec.fields.accountHolder || '');
        setAccountNumber(dec.fields.accountNumber || dec.value || '');
        setRoutingCode(dec.fields.routingCode || '');
      } else if (dec.category === 'digital_id') {
        setIdDocType(dec.fields.idType || 'National ID / Passport');
        setIdNumber(dec.fields.idNumber || dec.value || '');
        setIdIssuer(dec.fields.issuer || '');
        setIdExpiry(dec.fields.expiry || '');
      } else if (dec.category === 'secret_credential') {
        setCredUsername(dec.fields.usernameOrKey || '');
        setCredSecret(dec.fields.secretValue || dec.value || '');
        setCredServiceUrl(dec.fields.serviceUrl || '');
      } else if (dec.category === 'confidential_note') {
        setSecretNote(dec.value || '');
      } else {
        setDecryptedMap((prev) => ({ ...prev, [item.id]: dec }));
        setSelectedFile(null);
      }
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } catch {
      setVaultMessage({ type: 'err', text: 'Unlock & decrypt failed while loading record for editing.' });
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
    if (editingItemId === item.id) resetForm();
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

  const handleRunExternalFileDecrypt = async (e: React.FormEvent) => {
    e.preventDefault();
    setDecryptorError('');
    setDecryptedExternalFile(null);
    if (!uploadedEncJson || !decryptorPassphrase) return;

    setDecryptorBusy(true);
    try {
      const { pkg, plaintextPayload } = await decryptEncryptedFilePackage(
        uploadedEncJson,
        decryptorPassphrase,
        profile.id
      );

      let extractedDataUrl = plaintextPayload;
      try {
        const envelope = JSON.parse(plaintextPayload) as StructuredVaultEnvelope;
        if (envelope && envelope.v === 2 && envelope.value) {
          extractedDataUrl = envelope.value;
        }
      } catch {
        // v1 raw dataUrl
      }

      const safeUrl = getSafeVaultDataUrl(
        extractedDataUrl,
        pkg.itemType === 'image' ? 'image' : 'document',
        pkg.mimeType
      );
      if (!safeUrl) {
        setDecryptorError('Decrypted payload is not a supported safe document or image URI.');
        return;
      }

      setDecryptedExternalFile({ pkg, dataUrl: safeUrl });
      setDecryptorPassphrase('');
      await logSecurityEvent({
        userId: profile.id,
        layer: 'vault',
        eventType: 'VAULT_FILE_DECRYPTED',
        status: 'success',
        severity: 'low',
        actor: profile.username,
        details: `Decrypted offline .chakravyuh.enc.json file "${pkg.fileName}" as authorized owner.`,
      });
    } catch (err) {
      setDecryptorError(err instanceof Error ? err.message : 'Failed to decrypt encrypted package.');
    } finally {
      setDecryptorBusy(false);
    }
  };

  const filteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return items.filter((item) => {
      if (selectedFolderId === 'unfiled' && item.folder_id) return false;
      if (selectedFolderId !== 'all' && selectedFolderId !== 'unfiled' && item.folder_id !== selectedFolderId) {
        return false;
      }
      const cat = inferCategory(item);
      if (categoryFilter !== 'all' && cat !== categoryFilter) return false;
      if (!q) return true;

      const dec = decryptedMap[item.id];
      const hay = [
        item.label,
        item.file_name || '',
        CATEGORY_META[cat].label,
        dec?.description || '',
      ]
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }, [items, selectedFolderId, categoryFilter, searchQuery, decryptedMap]);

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
                {isVaultInitialized ? 'Unlock My Digital Vault' : 'Initialize My Digital Vault'}
              </h2>
              <p className="text-xs text-slate-500">
                PBKDF2-HMAC-SHA256 (310,000 iterations) &bull; AES-256-GCM
              </p>
            </div>
          </div>

          <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed mb-5">
            {isVaultInitialized
              ? 'Enter your Vault Passphrase to derive your 256-bit key in browser memory. Stored secrets, bank details, IDs, and documents are strictly isolated by Supabase RLS—administrators cannot read your Vault.'
              : 'Create a dedicated Vault Passphrase to derive your AES-256-GCM key locally. Because Chakravyuh AI is zero-knowledge, only you can decrypt your Vault records.'}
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
      {/* Re-Authentication Modal */}
      {pendingAction && (
        <div className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-md rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 shadow-2xl space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <div className="p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/30">
                  <ShieldAlert className="w-5 h-5 text-amber-600 dark:text-amber-400" />
                </div>
                <div>
                  <h3 className="font-bold text-sm">Owner Re-Authentication Required</h3>
                  <p className="text-[11px] text-slate-500">
                    Verify your identity before revealing/copying secrets or decrypting files for &ldquo;{pendingAction.item.label}&rdquo;.
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setPendingAction(null)}
                className="p-1 rounded-lg text-slate-400 hover:text-slate-600"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="flex flex-wrap gap-1.5">
              {profile.app_lock_enabled && profile.app_lock_pin_hash && (
                <button
                  type="button"
                  onClick={() => {
                    setReauthMethod('pin');
                    setReauthInput('');
                    setReauthError('');
                  }}
                  className={`px-2.5 py-1.5 rounded-lg text-xs font-medium border ${
                    reauthMethod === 'pin'
                      ? 'bg-purple-600 text-white border-purple-600'
                      : 'border-slate-200 dark:border-slate-700 text-slate-500'
                  }`}
                >
                  App-Lock PIN
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  setReauthMethod('vault_passphrase');
                  setReauthInput('');
                  setReauthError('');
                }}
                className={`px-2.5 py-1.5 rounded-lg text-xs font-medium border ${
                  reauthMethod === 'vault_passphrase'
                    ? 'bg-purple-600 text-white border-purple-600'
                    : 'border-slate-200 dark:border-slate-700 text-slate-500'
                }`}
              >
                Vault Passphrase
              </button>
              <button
                type="button"
                onClick={() => {
                  setReauthMethod('password');
                  setReauthInput('');
                  setReauthError('');
                }}
                className={`px-2.5 py-1.5 rounded-lg text-xs font-medium border ${
                  reauthMethod === 'password'
                    ? 'bg-purple-600 text-white border-purple-600'
                    : 'border-slate-200 dark:border-slate-700 text-slate-500'
                }`}
              >
                Account Password
              </button>
              {passkeyCount > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    setReauthMethod('passkey');
                    setReauthInput('');
                    setReauthError('');
                  }}
                  className={`px-2.5 py-1.5 rounded-lg text-xs font-medium border inline-flex items-center gap-1 ${
                    reauthMethod === 'passkey'
                      ? 'bg-purple-600 text-white border-purple-600'
                      : 'border-slate-200 dark:border-slate-700 text-slate-500'
                  }`}
                >
                  <Fingerprint className="w-3.5 h-3.5" />
                  Passkey
                </button>
              )}
            </div>

            {reauthError && (
              <div className="p-2.5 rounded-xl bg-red-500/10 border border-red-500/30 text-xs text-red-600 dark:text-red-300">
                {reauthError}
              </div>
            )}

            <form onSubmit={handleConfirmReauth} className="space-y-3">
              {reauthMethod !== 'passkey' && (
                <input
                  type="password"
                  required
                  autoFocus
                  value={reauthInput}
                  onChange={(e) => setReauthInput(e.target.value)}
                  placeholder={
                    reauthMethod === 'pin'
                      ? 'Enter App-Lock PIN'
                      : reauthMethod === 'password'
                      ? 'Enter Account Password'
                      : 'Enter Vault Passphrase'
                  }
                  className="w-full px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm focus:outline-none focus:border-purple-500"
                />
              )}

              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setPendingAction(null)}
                  className="px-3.5 py-2 rounded-xl border border-slate-200 dark:border-slate-700 text-xs font-medium"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={reauthBusy}
                  className="px-4 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
                >
                  {reauthBusy ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <ShieldCheck className="w-3.5 h-3.5" />}
                  {reauthMethod === 'passkey' ? 'Verify Biometric Passkey' : 'Verify & Authorize (60s)'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Header Banner */}
      <div className="flex flex-wrap items-center justify-between gap-4 p-4 rounded-2xl bg-purple-500/10 border border-purple-500/25">
        <div className="flex items-center gap-3">
          <ShieldCheck className="w-6 h-6 text-purple-600 dark:text-purple-400 shrink-0" />
          <div>
            <div className="text-sm font-bold text-purple-950 dark:text-purple-100">
              My Digital Vault — Private Owner Session Active
            </div>
            <div className="text-xs text-purple-800/80 dark:text-purple-300/80">
              AES-256-GCM encrypted before upload &bull; Strict RLS isolation (0% Admin access) &bull; Secrets masked &amp; gated by re-authentication
            </div>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowFileDecryptor((v) => !v)}
            className="px-3 py-2 rounded-xl border border-purple-500/35 bg-white/80 dark:bg-slate-900/80 text-purple-700 dark:text-purple-300 text-xs font-semibold inline-flex items-center gap-1.5"
          >
            <Unlock className="w-3.5 h-3.5" />
            Decrypt `.enc.json` File
          </button>
          <button
            type="button"
            onClick={handleLockVault}
            className="px-3.5 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
          >
            <Lock className="w-3.5 h-3.5" />
            Lock Vault
          </button>
        </div>
      </div>

      {/* Authorized Owner Encrypted File Decryptor Panel */}
      {showFileDecryptor && (
        <div className="rounded-2xl bg-white dark:bg-slate-900 border border-purple-500/35 p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="font-bold text-base flex items-center gap-2">
                <Unlock className="w-4 h-4 text-purple-500" />
                Authorized Owner Encrypted File Decryption
              </h3>
              <p className="text-xs text-slate-500">
                Upload a downloaded `.chakravyuh.enc.json` file belonging to @{profile.username}. Only the verified owner passphrase can decrypt it locally.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setShowFileDecryptor(false)}
              className="text-xs text-slate-400 hover:text-slate-600"
            >
              Close
            </button>
          </div>

          {decryptorError && (
            <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-xs text-red-600 dark:text-red-300">
              {decryptorError}
            </div>
          )}

          <form onSubmit={handleRunExternalFileDecrypt} className="grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
            <div>
              <label className="block text-xs font-medium mb-1">Encrypted Package (.chakravyuh.enc.json)</label>
              <label className="flex items-center gap-2 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs cursor-pointer truncate">
                <Upload className="w-4 h-4 text-purple-500 shrink-0" />
                <span className="truncate">{uploadedEncName || 'Choose .enc.json file...'}</span>
                <input
                  type="file"
                  accept=".json,application/json"
                  className="hidden"
                  onChange={async (ev) => {
                    const f = ev.target.files?.[0];
                    if (!f) return;
                    setUploadedEncName(f.name);
                    setUploadedEncJson(await f.text());
                    setDecryptedExternalFile(null);
                    setDecryptorError('');
                  }}
                />
              </label>
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Confirm Vault Passphrase</label>
              <input
                type="password"
                required
                value={decryptorPassphrase}
                onChange={(e) => setDecryptorPassphrase(e.target.value)}
                placeholder="Owner Vault Passphrase"
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
              />
            </div>
            <button
              type="submit"
              disabled={decryptorBusy || !uploadedEncJson}
              className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center justify-center gap-1.5"
            >
              {decryptorBusy ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <ShieldCheck className="w-3.5 h-3.5" />}
              Verify Owner &amp; Decrypt File
            </button>
          </form>

          {decryptedExternalFile && (
            <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-xs space-y-2">
              <div className="font-semibold text-emerald-700 dark:text-emerald-300">
                Decryption Successful: {decryptedExternalFile.pkg.fileName} (
                {(decryptedExternalFile.pkg.sizeBytes / 1024).toFixed(1)} KB)
              </div>
              <a
                href={decryptedExternalFile.dataUrl}
                download={decryptedExternalFile.pkg.fileName}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-emerald-600 text-white font-semibold"
              >
                <Download className="w-3.5 h-3.5" />
                Save Decrypted Original File ({decryptedExternalFile.pkg.fileName})
              </a>
            </div>
          )}
        </div>
      )}

      {/* Custom Folder Bar */}
      <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-xs font-bold">
            <Folder className="w-4 h-4 text-purple-500" />
            Folders &amp; Organization
          </div>
          <form onSubmit={handleCreateFolder} className="flex items-center gap-2">
            <input
              type="text"
              value={newFolderName}
              onChange={(e) => setNewFolderName(e.target.value)}
              placeholder="New folder name..."
              className="px-3 py-1.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs focus:outline-none focus:border-purple-500"
            />
            <button
              type="submit"
              disabled={folderBusy || !newFolderName.trim()}
              className="px-3 py-1.5 rounded-xl bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1"
            >
              <FolderPlus className="w-3.5 h-3.5" />
              Create Folder
            </button>
          </form>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => setSelectedFolderId('all')}
            className={`px-3 py-1.5 rounded-xl text-xs font-medium border ${
              selectedFolderId === 'all'
                ? 'bg-purple-600 text-white border-purple-600'
                : 'bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300'
            }`}
          >
            All Items ({items.length})
          </button>
          <button
            type="button"
            onClick={() => setSelectedFolderId('unfiled')}
            className={`px-3 py-1.5 rounded-xl text-xs font-medium border ${
              selectedFolderId === 'unfiled'
                ? 'bg-purple-600 text-white border-purple-600'
                : 'bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300'
            }`}
          >
            Unfiled ({items.filter((i) => !i.folder_id).length})
          </button>
          {folders.map((folder) => {
            const count = items.filter((i) => i.folder_id === folder.id).length;
            if (renamingFolderId === folder.id) {
              return (
                <div key={folder.id} className="inline-flex items-center gap-1 px-2 py-1 rounded-xl border border-purple-500 bg-purple-500/5">
                  <input
                    type="text"
                    value={renameFolderInput}
                    onChange={(e) => setRenameFolderInput(e.target.value)}
                    className="w-28 bg-transparent text-xs focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => handleRenameFolder(folder.id)}
                    className="text-xs font-semibold text-emerald-600"
                  >
                    Save
                  </button>
                  <button
                    type="button"
                    onClick={() => setRenamingFolderId(null)}
                    className="text-xs text-slate-400"
                  >
                    Cancel
                  </button>
                </div>
              );
            }
            return (
              <div
                key={folder.id}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium border ${
                  selectedFolderId === folder.id
                    ? 'bg-purple-600 text-white border-purple-600'
                    : 'bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300'
                }`}
              >
                <button type="button" onClick={() => setSelectedFolderId(folder.id)}>
                  {folder.name} ({count})
                </button>
                <button
                  type="button"
                  title="Rename folder"
                  onClick={() => {
                    setRenamingFolderId(folder.id);
                    setRenameFolderInput(folder.name);
                  }}
                  className="opacity-70 hover:opacity-100"
                >
                  <Pencil className="w-3 h-3" />
                </button>
                <button
                  type="button"
                  title="Delete folder (items move to Unfiled)"
                  onClick={() => handleDeleteFolder(folder)}
                  className="opacity-70 hover:text-red-400"
                >
                  <Trash2 className="w-3 h-3" />
                </button>
              </div>
            );
          })}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left: Add / Edit Vault Record */}
        <div className="lg:col-span-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
          <div className="flex items-center justify-between mb-4">
            <h3 className="font-bold text-base flex items-center gap-2">
              <Plus className="w-4 h-4 text-purple-500" />
              {editingItemId ? 'Edit & Re-Encrypt Record' : 'Encrypt & Store New Record'}
            </h3>
            {editingItemId && (
              <button
                type="button"
                onClick={resetForm}
                className="text-xs text-slate-500 hover:text-red-500"
              >
                Cancel Edit
              </button>
            )}
          </div>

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

          <form onSubmit={handleEncryptAndStore} className="space-y-3.5">
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-1.5">
              {(Object.keys(CATEGORY_META) as VaultItemCategory[]).map((catKey) => {
                const meta = CATEGORY_META[catKey];
                const Icon = meta.icon;
                return (
                  <button
                    key={catKey}
                    type="button"
                    onClick={() => {
                      setCategory(catKey);
                      setSelectedFile(null);
                    }}
                    className={`py-2 px-2 rounded-xl border text-[11px] font-medium flex items-center justify-center gap-1 text-center ${
                      category === catKey
                        ? 'bg-purple-500/10 border-purple-500 text-purple-700 dark:text-purple-300'
                        : 'border-slate-200 dark:border-slate-800 text-slate-500'
                    }`}
                  >
                    <Icon className="w-3.5 h-3.5 shrink-0" />
                    <span className="truncate">{meta.badge}</span>
                  </button>
                );
              })}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium mb-1">Title *</label>
                <input
                  type="text"
                  required
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="e.g. Primary Checking, Passport, AWS Key"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs focus:outline-none focus:border-purple-500"
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">Folder</label>
                <select
                  value={targetFolderId}
                  onChange={(e) => setTargetFolderId(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
                >
                  <option value="">Unfiled</option>
                  {folders.map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.name}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium mb-1">Optional Description (Encrypted)</label>
              <input
                type="text"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Context or notes (stored encrypted with AES-256-GCM)"
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs focus:outline-none focus:border-purple-500"
              />
            </div>

            {category === 'bank_account' && (
              <div className="space-y-2.5">
                <input
                  type="text"
                  required
                  value={bankName}
                  onChange={(e) => setBankName(e.target.value)}
                  placeholder="Bank / Institution Name *"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
                />
                <input
                  type="text"
                  value={accountHolder}
                  onChange={(e) => setAccountHolder(e.target.value)}
                  placeholder="Account Holder Name"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
                />
                <input
                  type="password"
                  required
                  value={accountNumber}
                  onChange={(e) => setAccountNumber(e.target.value)}
                  placeholder="Account Number / IBAN *"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                />
                <input
                  type="text"
                  value={routingCode}
                  onChange={(e) => setRoutingCode(e.target.value)}
                  placeholder="IFSC / Routing / SWIFT Code"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                />
              </div>
            )}

            {category === 'digital_id' && (
              <div className="space-y-2.5">
                <input
                  type="text"
                  value={idDocType}
                  onChange={(e) => setIdDocType(e.target.value)}
                  placeholder="ID Type (Passport, National ID, License)"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
                />
                <input
                  type="password"
                  required
                  value={idNumber}
                  onChange={(e) => setIdNumber(e.target.value)}
                  placeholder="ID Number / Identifier *"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                />
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="text"
                    value={idIssuer}
                    onChange={(e) => setIdIssuer(e.target.value)}
                    placeholder="Issuing Country/Org"
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
                  />
                  <input
                    type="text"
                    value={idExpiry}
                    onChange={(e) => setIdExpiry(e.target.value)}
                    placeholder="Expiry (YYYY-MM-DD)"
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
                  />
                </div>
              </div>
            )}

            {category === 'secret_credential' && (
              <div className="space-y-2.5">
                <input
                  type="text"
                  value={credUsername}
                  onChange={(e) => setCredUsername(e.target.value)}
                  placeholder="Username / Email / Env Key Name"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                />
                <input
                  type="password"
                  required
                  value={credSecret}
                  onChange={(e) => setCredSecret(e.target.value)}
                  placeholder="Password / PIN / API Key / Secret Token *"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                />
                <input
                  type="text"
                  value={credServiceUrl}
                  onChange={(e) => setCredServiceUrl(e.target.value)}
                  placeholder="Service / Environment / URL (optional)"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
                />
              </div>
            )}

            {category === 'confidential_note' && (
              <div>
                <label className="block text-xs font-medium mb-1">Confidential Value / Notes *</label>
                <textarea
                  rows={4}
                  required
                  value={secretNote}
                  onChange={(e) => setSecretNote(e.target.value)}
                  placeholder="Enter private notes, recovery codes, or personal confidential data..."
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs font-mono focus:outline-none focus:border-purple-500"
                />
              </div>
            )}

            {category === 'uploaded_file' && (
              <div>
                <label className="block text-xs font-medium mb-1">
                  Supported Files: PDF, PPT/PPTX, DOC/DOCX, JPG, PNG, WebP, TXT, CSV, JSON (Max 2 MB)
                </label>
                <label className="flex flex-col items-center justify-center p-5 rounded-xl border-2 border-dashed border-slate-300 dark:border-slate-700 hover:border-purple-500 cursor-pointer bg-slate-50 dark:bg-slate-950">
                  <Upload className="w-6 h-6 text-slate-400 mb-2" />
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300 text-center">
                    {selectedFile ? selectedFile.name : editingItemId ? 'Choose new file (optional to keep existing)' : 'Click to choose file from device'}
                  </span>
                  {selectedFile && (
                    <span className="text-[11px] text-slate-500 mt-1">
                      {(selectedFile.size / 1024).toFixed(1)} KB &bull; {selectedFile.mime}
                    </span>
                  )}
                  <input
                    type="file"
                    accept=".pdf,.ppt,.pptx,.doc,.docx,.jpg,.jpeg,.png,.webp,.txt,.csv,.json,image/*"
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
              {editingItemId ? 'Re-Encrypt & Save Changes' : 'Encrypt with AES-256-GCM & Store'}
            </button>
          </form>
        </div>

        {/* Right: Saved Vault Items */}
        <div className="lg:col-span-7 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="font-bold text-base">Encrypted Vault Records ({filteredItems.length})</h3>
            <span className="text-xs text-slate-500">Secrets: Copy only &bull; Files: Encrypted download</span>
          </div>

          <div className="flex flex-col sm:flex-row gap-2">
            <div className="relative flex-1">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search by title, filename, category..."
                className="w-full pl-8 pr-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs focus:outline-none focus:border-purple-500"
              />
            </div>
            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value as 'all' | VaultItemCategory)}
              className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs"
            >
              <option value="all">All Categories</option>
              {(Object.keys(CATEGORY_META) as VaultItemCategory[]).map((k) => (
                <option key={k} value={k}>
                  {CATEGORY_META[k].label}
                </option>
              ))}
            </select>
          </div>

          {filteredItems.length === 0 ? (
            <div className="p-8 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-center text-xs text-slate-500">
              No vault items match the current folder or search filter.
            </div>
          ) : (
            <div className="space-y-3 max-h-[680px] overflow-y-auto pr-1">
              {filteredItems.map((item) => {
                const cat = inferCategory(item);
                const meta = CATEGORY_META[cat];
                const isFileRecord = Boolean(meta.isFile);
                const dec = decryptedMap[item.id];
                const folderName = folders.find((f) => f.id === item.folder_id)?.name;

                return (
                  <div
                    key={item.id}
                    className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-semibold text-sm">{item.label}</span>
                          <span className="px-2 py-0.5 rounded text-[10px] font-semibold uppercase bg-purple-500/10 text-purple-600 dark:text-purple-400">
                            {meta.badge}
                          </span>
                          {folderName && (
                            <span className="px-2 py-0.5 rounded text-[10px] bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-300">
                              {folderName}
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] text-slate-500 mt-1">
                          {item.algorithm} &bull; {new Date(item.created_at).toLocaleString()}
                          {item.file_name ? ` • ${item.file_name}` : ''}
                          {item.size_bytes ? ` • ${(item.size_bytes / 1024).toFixed(1)} KB` : ''}
                        </div>
                        {!dec && !isFileRecord && (
                          <div className="text-[11px] font-mono text-slate-400 mt-1">
                            Secret masked: {maskSecretValue(item.integrity_hash)} (Re-auth required to reveal/copy)
                          </div>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                        {!isFileRecord ? (
                          <>
                            <button
                              type="button"
                              onClick={() => requestSensitiveAction({ type: 'copy', item })}
                              disabled={decryptingId === item.id}
                              className="px-2.5 py-1.5 rounded-lg bg-emerald-600/10 hover:bg-emerald-600/20 text-emerald-700 dark:text-emerald-300 text-xs font-medium inline-flex items-center gap-1"
                            >
                              {copiedKey === `${item.id}:main` ? (
                                <Check className="w-3.5 h-3.5" />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )}
                              {copiedKey === `${item.id}:main` ? 'Copied' : 'Copy'}
                            </button>
                            <button
                              type="button"
                              onClick={() => requestSensitiveAction({ type: 'reveal', item })}
                              disabled={decryptingId === item.id}
                              className="px-2.5 py-1.5 rounded-lg bg-cyan-600/10 hover:bg-cyan-600/20 text-cyan-700 dark:text-cyan-300 text-xs font-medium inline-flex items-center gap-1"
                            >
                              {decryptingId === item.id ? (
                                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                              ) : dec ? (
                                <EyeOff className="w-3.5 h-3.5" />
                              ) : (
                                <Eye className="w-3.5 h-3.5" />
                              )}
                              {dec ? 'Hide' : 'Reveal'}
                            </button>
                          </>
                        ) : (
                          <>
                            <button
                              type="button"
                              onClick={() => void handleEncryptedFileDownload(item)}
                              className="px-2.5 py-1.5 rounded-lg bg-purple-600/15 hover:bg-purple-600/25 text-purple-700 dark:text-purple-300 text-xs font-medium inline-flex items-center gap-1"
                            >
                              <Download className="w-3.5 h-3.5" />
                              Encrypted Download
                            </button>
                            <button
                              type="button"
                              onClick={() => requestSensitiveAction({ type: 'decrypt_file', item })}
                              disabled={decryptingId === item.id}
                              className="px-2.5 py-1.5 rounded-lg bg-cyan-600/10 hover:bg-cyan-600/20 text-cyan-700 dark:text-cyan-300 text-xs font-medium inline-flex items-center gap-1"
                            >
                              {decryptingId === item.id ? (
                                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                              ) : dec ? (
                                <EyeOff className="w-3.5 h-3.5" />
                              ) : (
                                <Unlock className="w-3.5 h-3.5" />
                              )}
                              {dec ? 'Close' : 'Owner Decrypt'}
                            </button>
                          </>
                        )}

                        <button
                          type="button"
                          onClick={() => void handleStartEdit(item)}
                          title="Edit / Move Folder"
                          className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-200 dark:hover:bg-slate-800"
                        >
                          <Pencil className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDeleteItem(item)}
                          title="Delete vault item"
                          className="p-1.5 rounded-lg text-red-500 hover:bg-red-500/10"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>

                    {dec && (
                      <div className="mt-3 pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2 text-xs">
                        {dec.description && (
                          <div className="text-slate-600 dark:text-slate-300">
                            <span className="font-semibold">Description:</span> {dec.description}
                          </div>
                        )}

                        {!isFileRecord ? (
                          Object.keys(dec.fields).length > 0 ? (
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                              {Object.entries(dec.fields)
                                .filter(([, val]) => Boolean(val))
                                .map(([k, val]) => (
                                  <div
                                    key={k}
                                    className="p-2.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2"
                                  >
                                    <div className="min-w-0">
                                      <div className="text-[10px] uppercase text-slate-400">{k}</div>
                                      <div className="font-mono text-xs break-all">{val}</div>
                                    </div>
                                    <button
                                      type="button"
                                      onClick={() => requestSensitiveAction({ type: 'copy', item, fieldKey: k })}
                                      title={`Copy ${k}`}
                                      className="p-1.5 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-500 shrink-0"
                                    >
                                      {copiedKey === `${item.id}:${k}` ? (
                                        <Check className="w-3.5 h-3.5 text-emerald-500" />
                                      ) : (
                                        <Copy className="w-3.5 h-3.5" />
                                      )}
                                    </button>
                                  </div>
                                ))}
                            </div>
                          ) : (
                            <pre className="p-3 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-xs font-mono whitespace-pre-wrap break-words">
                              {dec.value}
                            </pre>
                          )
                        ) : (
                          (() => {
                            const safeUrl = getSafeVaultDataUrl(dec.value, item.item_type, dec.mimeType);
                            if (!safeUrl) {
                              return (
                                <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-700 dark:text-red-300">
                                  Blocked unsafe or unsupported file data URI format.
                                </div>
                              );
                            }
                            if (dec.mimeType?.startsWith('image/') || item.item_type === 'image') {
                              return (
                                <div className="space-y-2">
                                  <img
                                    src={safeUrl}
                                    alt={item.label}
                                    className="max-h-64 rounded-lg border border-slate-200 dark:border-slate-800"
                                  />
                                  <a
                                    href={safeUrl}
                                    download={dec.fileName || `${item.label}.png`}
                                    className="inline-flex items-center gap-1.5 text-xs text-cyan-600 dark:text-cyan-400 hover:underline"
                                  >
                                    <Download className="w-3.5 h-3.5" />
                                    Save Decrypted Copy (Owner Authorized)
                                  </a>
                                </div>
                              );
                            }
                            return (
                              <a
                                href={safeUrl}
                                download={dec.fileName || item.label}
                                className="inline-flex items-center gap-2 px-3 py-2 rounded-lg bg-emerald-600 text-white text-xs font-semibold"
                              >
                                <Download className="w-3.5 h-3.5" />
                                Save Decrypted File ({dec.fileName || item.label})
                              </a>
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
