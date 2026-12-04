import crypto from 'node:crypto';
import { getSupabaseAdmin } from '../lib/supabaseAdmin.js';

interface StoredChallenge {
  id: string;
  userId: string;
  challenge: string;
  flowType: 'registration' | 'authentication';
  rpId: string;
  expiresAt: number;
  used: boolean;
}

const memoryChallenges = new Map<string, StoredChallenge>();

function cleanupExpiredChallenges() {
  const now = Date.now();
  for (const [key, entry] of memoryChallenges.entries()) {
    if (entry.expiresAt < now || entry.used) {
      memoryChallenges.delete(key);
    }
  }
}

export function base64UrlToBuffer(b64url: string): Buffer {
  const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64.padEnd(b64.length + ((4 - (b64.length % 4)) % 4), '=');
  return Buffer.from(padded, 'base64');
}

export function bufferToBase64Url(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function resolveRpId(
  hostHeader: string | undefined,
  originHeader?: string | undefined,
  forwardedHostHeader?: string | undefined
): string {
  if (originHeader) {
    try {
      const originHostname = new URL(originHeader).hostname.trim().toLowerCase();
      if (originHostname) return originHostname;
    } catch {
      // Fall through to host headers
    }
  }
  const rawHost = forwardedHostHeader || hostHeader;
  if (!rawHost) return 'localhost';
  const firstHost = rawHost.split(',')[0].trim();
  const hostname = firstHost.replace(/:\d+$/, '').trim().toLowerCase();
  return hostname || 'localhost';
}

export async function createWebAuthnChallenge(params: {
  userId: string;
  flowType: 'registration' | 'authentication';
  rpId: string;
}): Promise<{ challengeId: string; challenge: string; rpId: string }> {
  cleanupExpiredChallenges();
  const challenge = bufferToBase64Url(crypto.randomBytes(32));
  const challengeId = crypto.randomUUID();
  const expiresAt = Date.now() + 2 * 60_000;

  memoryChallenges.set(challengeId, {
    id: challengeId,
    userId: params.userId,
    challenge,
    flowType: params.flowType,
    rpId: params.rpId,
    expiresAt,
    used: false,
  });

  const admin = getSupabaseAdmin();
  if (admin) {
    try {
      await admin.from('webauthn_challenges').insert({
        id: challengeId,
        user_id: params.userId,
        challenge,
        flow_type: params.flowType,
        rp_id: params.rpId,
        expires_at: new Date(expiresAt).toISOString(),
        used: false,
      });
    } catch {
      // Migration 005 may not be applied yet; in-memory challenge remains active.
    }
  }

  return { challengeId, challenge, rpId: params.rpId };
}

async function consumeChallenge(params: {
  challengeId: string;
  userId: string;
  flowType: 'registration' | 'authentication';
}): Promise<StoredChallenge | null> {
  const mem = memoryChallenges.get(params.challengeId);
  if (mem) {
    if (mem.used || mem.expiresAt < Date.now() || mem.userId !== params.userId || mem.flowType !== params.flowType) {
      return null;
    }
    mem.used = true;
    memoryChallenges.delete(params.challengeId);
    const admin = getSupabaseAdmin();
    if (admin) {
      try {
        await admin.from('webauthn_challenges').update({ used: true }).eq('id', params.challengeId);
      } catch {
        // Ignore if table not migrated yet
      }
    }
    return mem;
  }

  const admin = getSupabaseAdmin();
  if (!admin) return null;

  try {
    const { data } = await admin
      .from('webauthn_challenges')
      .select('*')
      .eq('id', params.challengeId)
      .eq('user_id', params.userId)
      .eq('flow_type', params.flowType)
      .eq('used', false)
      .single();

    if (!data) return null;
    const expiresAt = new Date(data.expires_at).getTime();
    if (expiresAt < Date.now()) return null;

    await admin.from('webauthn_challenges').update({ used: true }).eq('id', params.challengeId);

    return {
      id: data.id,
      userId: data.user_id,
      challenge: data.challenge,
      flowType: data.flow_type,
      rpId: data.rp_id,
      expiresAt,
      used: true,
    };
  } catch {
    return null;
  }
}

function parseClientDataJson(clientDataB64Url: string): {
  type: string;
  challenge: string;
  origin: string;
  rawBuffer: Buffer;
} {
  const rawBuffer = base64UrlToBuffer(clientDataB64Url);
  const parsed = JSON.parse(rawBuffer.toString('utf-8')) as {
    type?: string;
    challenge?: string;
    origin?: string;
  };
  if (!parsed.type || !parsed.challenge || !parsed.origin) {
    throw new Error('Malformed WebAuthn clientDataJSON.');
  }
  return {
    type: parsed.type,
    challenge: parsed.challenge,
    origin: parsed.origin,
    rawBuffer,
  };
}

function parseAuthenticatorData(authDataB64Url: string): {
  rawBuffer: Buffer;
  rpIdHash: Buffer;
  flags: number;
  userPresent: boolean;
  userVerified: boolean;
  signCount: number;
} {
  const rawBuffer = base64UrlToBuffer(authDataB64Url);
  if (rawBuffer.length < 37) {
    throw new Error('Invalid WebAuthn authenticatorData length.');
  }
  const rpIdHash = rawBuffer.subarray(0, 32);
  const flags = rawBuffer[32];
  const signCount = rawBuffer.readUInt32BE(33);
  return {
    rawBuffer,
    rpIdHash,
    flags,
    userPresent: (flags & 0x01) !== 0,
    userVerified: (flags & 0x04) !== 0,
    signCount,
  };
}

function validateOriginAgainstRpId(origin: string, rpId: string): boolean {
  try {
    const url = new URL(origin);
    const originHost = url.hostname.toLowerCase();
    return originHost === rpId || originHost.endsWith(`.${rpId}`);
  } catch {
    return false;
  }
}

export async function verifyWebAuthnRegistration(params: {
  userId: string;
  challengeId: string;
  credentialId: string;
  clientDataJSON: string;
  authenticatorData: string;
  publicKeySpki: string;
}): Promise<{ signCount: number; rpId: string }> {
  const stored = await consumeChallenge({
    challengeId: params.challengeId,
    userId: params.userId,
    flowType: 'registration',
  });
  if (!stored) {
    throw new Error('WebAuthn registration challenge expired, invalid, or already used.');
  }

  const clientData = parseClientDataJson(params.clientDataJSON);
  if (clientData.type !== 'webauthn.create') {
    throw new Error('Unexpected WebAuthn clientData type for registration.');
  }
  if (clientData.challenge !== stored.challenge) {
    throw new Error('WebAuthn challenge mismatch.');
  }
  if (!validateOriginAgainstRpId(clientData.origin, stored.rpId)) {
    throw new Error('WebAuthn origin does not match relying party ID.');
  }

  const authData = parseAuthenticatorData(params.authenticatorData);
  const expectedRpHash = crypto.createHash('sha256').update(stored.rpId).digest();
  if (!crypto.timingSafeEqual(authData.rpIdHash, expectedRpHash)) {
    throw new Error('WebAuthn rpIdHash verification failed.');
  }
  if (!authData.userPresent || !authData.userVerified) {
    throw new Error('Biometric user verification (UV/UP) was not confirmed by the authenticator.');
  }

  // Validate SPKI public key format via Node.js crypto
  const spkiDer = base64UrlToBuffer(params.publicKeySpki);
  crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });

  return { signCount: authData.signCount, rpId: stored.rpId };
}

export async function verifyWebAuthnAssertion(params: {
  userId: string;
  challengeId: string;
  credentialId: string;
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
  storedPublicKeySpki: string;
  storedSignCount: number;
}): Promise<{ newSignCount: number }> {
  const stored = await consumeChallenge({
    challengeId: params.challengeId,
    userId: params.userId,
    flowType: 'authentication',
  });
  if (!stored) {
    throw new Error('WebAuthn authentication challenge expired, invalid, or already used.');
  }

  const clientData = parseClientDataJson(params.clientDataJSON);
  if (clientData.type !== 'webauthn.get') {
    throw new Error('Unexpected WebAuthn clientData type for authentication.');
  }
  if (clientData.challenge !== stored.challenge) {
    throw new Error('WebAuthn challenge mismatch.');
  }
  if (!validateOriginAgainstRpId(clientData.origin, stored.rpId)) {
    throw new Error('WebAuthn origin mismatch.');
  }

  const authData = parseAuthenticatorData(params.authenticatorData);
  const expectedRpHash = crypto.createHash('sha256').update(stored.rpId).digest();
  if (!crypto.timingSafeEqual(authData.rpIdHash, expectedRpHash)) {
    throw new Error('WebAuthn rpIdHash verification failed.');
  }
  if (!authData.userPresent || !authData.userVerified) {
    throw new Error('Biometric user verification (UV/UP) was not confirmed.');
  }

  if (params.storedSignCount > 0 && authData.signCount > 0 && authData.signCount <= params.storedSignCount) {
    throw new Error('WebAuthn signature counter rollback detected (possible cloned authenticator).');
  }

  const spkiDer = base64UrlToBuffer(params.storedPublicKeySpki);
  const keyObj = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });

  const clientDataHash = crypto.createHash('sha256').update(clientData.rawBuffer).digest();
  const signedPayload = Buffer.concat([authData.rawBuffer, clientDataHash]);
  const signatureBuf = base64UrlToBuffer(params.signature);

  const verified = crypto.verify('sha256', signedPayload, keyObj, signatureBuf);
  if (!verified) {
    throw new Error('Cryptographic WebAuthn assertion signature verification failed.');
  }

  return { newSignCount: authData.signCount };
}
