import { createHmac } from 'node:crypto';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/**
 * Decode an RFC 4648 Base32 secret (case-insensitive, spaces/hyphens ignored).
 */
export function decodeBase32(secret: string): Buffer {
  const normalized = secret.toUpperCase().replace(/[\s=-]+/g, '');
  if (!normalized) {
    throw new Error('TOTP secret must not be empty');
  }

  let bits = 0;
  let value = 0;
  const bytes: number[] = [];

  for (const ch of normalized) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error(`Invalid Base32 character in TOTP secret: ${ch}`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

/**
 * Generate a standard RFC 6238 6-digit TOTP code (HMAC-SHA1, 30-second window).
 */
export function generateTotpCode(
  base32Secret: string,
  timestampMs: number = Date.now(),
  periodSeconds = 30,
  digits = 6,
): string {
  const key = decodeBase32(base32Secret);
  const counter = Math.floor(timestampMs / 1000 / periodSeconds);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  counterBuf.writeUInt32BE(counter >>> 0, 4);

  const digest = createHmac('sha1', key).update(counterBuf).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);

  const otp = binary % 10 ** digits;
  return String(otp).padStart(digits, '0');
}

/**
 * Verify a 6-digit TOTP code against a Base32 secret with +/- windowSteps skew tolerance.
 */
export function verifyTotpCode(
  base32Secret: string,
  code: string,
  timestampMs: number = Date.now(),
  windowSteps = 1,
): boolean {
  const cleaned = code.trim();
  if (!/^\d{6}$/.test(cleaned)) {
    return false;
  }
  for (let delta = -windowSteps; delta <= windowSteps; delta += 1) {
    const candidate = generateTotpCode(base32Secret, timestampMs + delta * 30_000);
    if (candidate === cleaned) {
      return true;
    }
  }
  return false;
}
