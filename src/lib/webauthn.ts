export async function isPlatformAuthenticatorAvailable(): Promise<boolean> {
  if (
    typeof window === 'undefined' ||
    !window.PublicKeyCredential ||
    typeof PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable !== 'function'
  ) {
    return false;
  }
  try {
    return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
  } catch {
    return false;
  }
}

function randomChallenge(len = 32): Uint8Array {
  const buf = new Uint8Array(len);
  crypto.getRandomValues(buf);
  return buf;
}

function bufferToBase64Url(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let str = '';
  for (let i = 0; i < bytes.length; i++) str += String.fromCharCode(bytes[i]);
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlToBuffer(b64url: string): ArrayBuffer {
  const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64.padEnd(b64.length + ((4 - (b64.length % 4)) % 4), '=');
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}

export function detectDeviceLabel(): string {
  const ua = navigator.userAgent;
  if (/iPhone|iPad/.test(ua)) return 'Apple iOS / iPadOS Passkey';
  if (/Mac OS X/.test(ua)) return 'macOS Touch ID / Platform Passkey';
  if (/Windows/.test(ua)) return 'Windows Hello Platform Authenticator';
  if (/Android/.test(ua)) return 'Android Biometric Passkey';
  if (/Linux/.test(ua)) return 'Linux Platform Authenticator';
  return 'Browser Platform Authenticator';
}

export async function createDevicePasskey(userId: string, username: string) {
  const supported = await isPlatformAuthenticatorAvailable();
  if (!supported) {
    throw new Error('This device or browser does not expose a platform biometric authenticator.');
  }

  const credential = (await navigator.credentials.create({
    publicKey: {
      challenge: randomChallenge(),
      rp: { name: 'Chakravyuh AI Cyber Defense', id: window.location.hostname },
      user: {
        id: new TextEncoder().encode(userId),
        name: username,
        displayName: username,
      },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -257 },
      ],
      authenticatorSelection: {
        authenticatorAttachment: 'platform',
        userVerification: 'required',
        residentKey: 'preferred',
      },
      timeout: 60_000,
      attestation: 'none',
    },
  })) as PublicKeyCredential | null;

  if (!credential) {
    throw new Error('Passkey registration was cancelled.');
  }

  const response = credential.response as AuthenticatorAttestationResponse;
  const spki = response.getPublicKey?.();

  return {
    credentialId: credential.id,
    publicKeySpki: spki ? bufferToBase64Url(spki) : 'platform-attested',
    transports: response.getTransports ? response.getTransports() : ['internal'],
    deviceLabel: detectDeviceLabel(),
  };
}

export async function verifyDevicePasskey(credentialIds: string[]): Promise<string> {
  if (!credentialIds.length) {
    throw new Error('No enrolled passkeys found for this account.');
  }

  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: randomChallenge(),
      rpId: window.location.hostname,
      allowCredentials: credentialIds.map((id) => ({
        type: 'public-key',
        id: base64UrlToBuffer(id),
      })),
      userVerification: 'required',
      timeout: 60_000,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) {
    throw new Error('Biometric verification was cancelled or failed.');
  }

  return assertion.id;
}
