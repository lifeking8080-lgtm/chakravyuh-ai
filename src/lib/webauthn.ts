import { apiRequest } from './supabase';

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

function bufferToBase64Url(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let str = '';
  for (let i = 0; i < bytes.length; i++) str += String.fromCharCode(bytes[i]);
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlToUint8Array(b64url: string): Uint8Array<ArrayBuffer> {
  const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64.padEnd(b64.length + ((4 - (b64.length % 4)) % 4), '=');
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

export function detectDeviceLabel(): string {
  const ua = navigator.userAgent;
  if (/iPhone|iPad/.test(ua)) return 'Apple Face ID / Touch ID Passkey';
  if (/Mac OS X/.test(ua)) return 'macOS Touch ID Passkey';
  if (/Windows/.test(ua)) return 'Windows Hello Biometric Passkey';
  if (/Android/.test(ua)) return 'Android Biometric Passkey';
  if (/Linux/.test(ua)) return 'Linux Platform Authenticator';
  return 'Browser Platform Passkey';
}

export async function registerServerVerifiedPasskey(
  customLabel?: string,
  stepUpToken?: string
): Promise<{
  credentialId: string;
  deviceLabel: string;
}> {
  const supported = await isPlatformAuthenticatorAvailable();
  if (!supported) {
    throw new Error('This device or browser does not expose a platform biometric authenticator (Windows Hello / Face ID / Touch ID).');
  }

  const optionsRes = await apiRequest<{
    challengeId: string;
    challenge: string;
    rp: { name: string; id: string };
    user: { id: string; name: string; displayName: string };
  }>('/api/webauthn/register/options', {
    method: 'POST',
    body: JSON.stringify({ stepUpToken }),
  });

  if (!optionsRes.ok || !optionsRes.data) {
    throw new Error(optionsRes.error || 'Unable to start server-side WebAuthn registration.');
  }

  const { challengeId, challenge, rp, user } = optionsRes.data;

  const credential = (await navigator.credentials.create({
    publicKey: {
      challenge: base64UrlToUint8Array(challenge),
      rp,
      user: {
        id: new TextEncoder().encode(user.id),
        name: user.name,
        displayName: user.displayName,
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
    throw new Error('Biometric passkey enrollment was cancelled.');
  }

  const response = credential.response as AuthenticatorAttestationResponse;
  const spkiBuffer = response.getPublicKey?.();
  const authDataBuffer = response.getAuthenticatorData?.();

  if (!spkiBuffer || !authDataBuffer) {
    throw new Error('Your browser does not support WebAuthn SPKI/authenticatorData export required for server verification.');
  }

  const deviceLabel = (customLabel || detectDeviceLabel()).trim();
  const verifyRes = await apiRequest<{ ok: boolean; credentialId: string; deviceLabel: string }>(
    '/api/webauthn/register/verify',
    {
      method: 'POST',
      body: JSON.stringify({
        challengeId,
        credentialId: credential.id,
        clientDataJSON: bufferToBase64Url(response.clientDataJSON),
        authenticatorData: bufferToBase64Url(authDataBuffer),
        publicKeySpki: bufferToBase64Url(spkiBuffer),
        deviceLabel,
        transports: response.getTransports ? response.getTransports() : ['internal'],
        stepUpToken,
      }),
    }
  );

  if (!verifyRes.ok || !verifyRes.data) {
    throw new Error(verifyRes.error || 'Server failed to verify WebAuthn credential.');
  }

  return {
    credentialId: verifyRes.data.credentialId,
    deviceLabel: verifyRes.data.deviceLabel,
  };
}

export async function verifyServerPasskeyAssertion(options: { adminOnly?: boolean } = {}): Promise<{
  verified: boolean;
  deviceLabel: string;
  stepUpToken?: string;
}> {
  const optionsRes = await apiRequest<{
    challengeId: string;
    challenge: string;
    rpId: string;
    allowCredentials: Array<{ id: string; transports?: string[] }>;
  }>('/api/webauthn/auth/options', {
    method: 'POST',
    body: JSON.stringify({ adminOnly: Boolean(options.adminOnly) }),
  });

  if (!optionsRes.ok || !optionsRes.data) {
    throw new Error(optionsRes.error || 'Unable to request server WebAuthn challenge.');
  }

  const { challengeId, challenge, rpId, allowCredentials } = optionsRes.data;

  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: base64UrlToUint8Array(challenge),
      rpId,
      allowCredentials: allowCredentials.map((c) => ({
        type: 'public-key',
        id: base64UrlToUint8Array(c.id),
      })),
      userVerification: 'required',
      timeout: 60_000,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) {
    throw new Error('Biometric verification was cancelled or failed.');
  }

  const response = assertion.response as AuthenticatorAssertionResponse;
  const verifyRes = await apiRequest<{
    ok: boolean;
    verified: boolean;
    deviceLabel: string;
    stepUpToken?: string;
  }>('/api/webauthn/auth/verify', {
    method: 'POST',
    body: JSON.stringify({
      challengeId,
      credentialId: assertion.id,
      clientDataJSON: bufferToBase64Url(response.clientDataJSON),
      authenticatorData: bufferToBase64Url(response.authenticatorData),
      signature: bufferToBase64Url(response.signature),
      adminOnly: Boolean(options.adminOnly),
    }),
  });

  if (!verifyRes.ok || !verifyRes.data?.verified) {
    throw new Error(verifyRes.error || 'Cryptographic biometric verification failed.');
  }

  return {
    verified: true,
    deviceLabel: verifyRes.data.deviceLabel,
    stepUpToken: verifyRes.data.stepUpToken,
  };
}
