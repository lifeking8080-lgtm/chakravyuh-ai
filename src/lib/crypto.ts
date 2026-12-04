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
