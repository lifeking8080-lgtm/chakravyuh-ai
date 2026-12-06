import crypto from 'node:crypto';

export function pbkdf2HashSha256Base64(secret: string, saltBase64: string, iterations = 200_000): string {
  const saltBytes = Buffer.from(saltBase64, 'base64');
  const derived = crypto.pbkdf2Sync(Buffer.from(secret, 'utf8'), saltBytes, iterations, 32, 'sha256');
  return derived.toString('base64');
}

export function constantTimeEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function verifyHashedRecoveryCode(
  candidateCode: string,
  storedHashJoined: string,
  storedSaltBase64: string
): { valid: boolean; matchedIndex: number; updatedHashJoined: string | null } {
  const cleaned = candidateCode.trim().toUpperCase();
  if (!cleaned || !storedHashJoined || !storedSaltBase64) {
    return { valid: false, matchedIndex: -1, updatedHashJoined: null };
  }

  const candidateHash = pbkdf2HashSha256Base64(cleaned, storedSaltBase64, 200_000);
  const parts = storedHashJoined.split(':');
  for (let i = 0; i < parts.length; i += 1) {
    const expected = parts[i];
    if (!expected || expected === 'USED') continue;
    if (constantTimeEquals(candidateHash, expected)) {
      const nextParts = [...parts];
      nextParts[i] = 'USED';
      return {
        valid: true,
        matchedIndex: i,
        updatedHashJoined: nextParts.join(':'),
      };
    }
  }
  return { valid: false, matchedIndex: -1, updatedHashJoined: null };
}

interface StepUpGrant {
  userId: string;
  method: 'pin' | 'recovery_code' | 'passkey';
  expiresAt: number;
}

const stepUpGrants = new Map<string, StepUpGrant>();

export function issueStepUpGrant(userId: string, method: StepUpGrant['method'], ttlMs = 10 * 60_000): string {
  const now = Date.now();
  if (stepUpGrants.size > 500) {
    for (const [k, v] of stepUpGrants.entries()) {
      if (v.expiresAt <= now) stepUpGrants.delete(k);
    }
  }
  const token = crypto.randomBytes(24).toString('base64url');
  stepUpGrants.set(token, { userId, method, expiresAt: now + ttlMs });
  return token;
}

export function verifyStepUpGrant(token: string | undefined, userId: string): boolean {
  if (!token) return false;
  const grant = stepUpGrants.get(token);
  if (!grant) return false;
  if (grant.expiresAt <= Date.now()) {
    stepUpGrants.delete(token);
    return false;
  }
  return grant.userId === userId;
}

export function consumeStepUpGrant(token: string | undefined, userId: string): boolean {
  if (!verifyStepUpGrant(token, userId)) return false;
  if (token) stepUpGrants.delete(token);
  return true;
}
