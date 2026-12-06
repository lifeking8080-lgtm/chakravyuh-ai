export const VAULT_PBKDF2_ITERATIONS = 310_000;
export const VAULT_VERIFIER_PLAINTEXT = 'CHAKRAVYUH_VAULT_KEY_VERIFIED_V2';

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

function base64ToBytes(base64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function generateSaltBase64(byteLength = 16): string {
  const salt = new Uint8Array(byteLength);
  crypto.getRandomValues(salt);
  return bytesToBase64(salt);
}

export async function deriveVaultKey(
  passphrase: string,
  saltBase64: string,
  iterations = VAULT_PBKDF2_ITERATIONS
): Promise<CryptoKey> {
  const encoder = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    'raw',
    encoder.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: base64ToBytes(saltBase64),
      iterations,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function encryptVaultData(
  plaintext: string,
  key: CryptoKey,
  aadContext: string
): Promise<{ ciphertext: string; iv: string; integrityHash: string }> {
  const encoder = new TextEncoder();
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);

  const encryptedBuffer = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: encoder.encode(aadContext),
      tagLength: 128,
    },
    key,
    encoder.encode(plaintext)
  );

  const cipherBytes = new Uint8Array(encryptedBuffer);
  const ciphertext = bytesToBase64(cipherBytes);
  const ivB64 = bytesToBase64(iv);

  const digestBuffer = await crypto.subtle.digest(
    'SHA-256',
    encoder.encode(`${ivB64}.${ciphertext}.${aadContext}`)
  );
  const integrityHash = bytesToBase64(new Uint8Array(digestBuffer));

  return { ciphertext, iv: ivB64, integrityHash };
}

export async function decryptVaultData(
  ciphertextBase64: string,
  ivBase64: string,
  key: CryptoKey,
  aadContext: string
): Promise<string> {
  const encoder = new TextEncoder();
  const decryptedBuffer = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: base64ToBytes(ivBase64),
      additionalData: encoder.encode(aadContext),
      tagLength: 128,
    },
    key,
    base64ToBytes(ciphertextBase64)
  );
  return new TextDecoder().decode(decryptedBuffer);
}

export interface EncryptedFilePackage {
  format: 'CHAKRAVYUH_ENCRYPTED_FILE_V1';
  ownerId: string;
  itemId?: string;
  label: string;
  itemType: string;
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  algorithm: 'AES-256-GCM';
  kdf: 'PBKDF2-SHA256';
  kdfIterations: number;
  kdfSalt: string;
  itemSalt: string;
  aadVersion: number;
  iv: string;
  ciphertext: string;
  integrityHash: string;
  exportedAt: string;
}

export function createEncryptedFilePackage(params: {
  ownerId: string;
  itemId?: string;
  label: string;
  itemType: string;
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  kdfIterations: number;
  kdfSalt: string;
  itemSalt: string;
  aadVersion: number;
  iv: string;
  ciphertext: string;
  integrityHash: string;
}): EncryptedFilePackage {
  return {
    format: 'CHAKRAVYUH_ENCRYPTED_FILE_V1',
    ownerId: params.ownerId,
    itemId: params.itemId,
    label: params.label,
    itemType: params.itemType,
    fileName: params.fileName,
    mimeType: params.mimeType,
    sizeBytes: params.sizeBytes,
    algorithm: 'AES-256-GCM',
    kdf: 'PBKDF2-SHA256',
    kdfIterations: params.kdfIterations,
    kdfSalt: params.kdfSalt,
    itemSalt: params.itemSalt,
    aadVersion: params.aadVersion,
    iv: params.iv,
    ciphertext: params.ciphertext,
    integrityHash: params.integrityHash,
    exportedAt: new Date().toISOString(),
  };
}

export async function decryptEncryptedFilePackage(
  rawJsonText: string,
  vaultPassphrase: string,
  authenticatedOwnerId: string
): Promise<{
  pkg: EncryptedFilePackage;
  plaintextPayload: string;
}> {
  let parsed: EncryptedFilePackage;
  try {
    parsed = JSON.parse(rawJsonText) as EncryptedFilePackage;
  } catch {
    throw new Error('Invalid encrypted package file format (expected JSON envelope).');
  }

  if (parsed.format !== 'CHAKRAVYUH_ENCRYPTED_FILE_V1' || !parsed.ciphertext || !parsed.iv || !parsed.kdfSalt) {
    throw new Error('Unrecognized or corrupted Chakravyuh encrypted file package.');
  }

  if (parsed.ownerId !== authenticatedOwnerId) {
    throw new Error(
      'Authorization Denied: This encrypted file belongs to a different owner account and cannot be decrypted here.'
    );
  }

  const key = await deriveVaultKey(
    vaultPassphrase,
    parsed.kdfSalt,
    parsed.kdfIterations || VAULT_PBKDF2_ITERATIONS
  );

  const aad =
    parsed.aadVersion === 2
      ? `${parsed.ownerId}:v2:${parsed.itemSalt}`
      : `${parsed.ownerId}:${parsed.itemType}:${parsed.label}`;

  const plaintextPayload = await decryptVaultData(parsed.ciphertext, parsed.iv, key, aad);
  return { pkg: parsed, plaintextPayload };
}

export async function hashAppLockPin(
  pin: string,
  existingSaltBase64?: string
): Promise<{ hash: string; salt: string }> {
  const salt = existingSaltBase64 || generateSaltBase64(16);
  const encoder = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    'raw',
    encoder.encode(pin),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: base64ToBytes(salt),
      iterations: 200_000,
      hash: 'SHA-256',
    },
    baseKey,
    256
  );
  return { hash: bytesToBase64(new Uint8Array(bits)), salt };
}

export async function verifyAppLockPin(
  candidatePin: string,
  storedHash: string,
  storedSalt: string
): Promise<boolean> {
  const { hash } = await hashAppLockPin(candidatePin, storedSalt);
  if (hash.length !== storedHash.length) return false;
  let diff = 0;
  for (let i = 0; i < hash.length; i++) {
    diff |= hash.charCodeAt(i) ^ storedHash.charCodeAt(i);
  }
  return diff === 0;
}
