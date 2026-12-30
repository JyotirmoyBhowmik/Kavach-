/**
 * Security & offline cache primitives for Kavach Mobile:
 * - Zero plaintext secrets: tokens stored strictly via OS Keychain / Keystore (SecureStore).
 * - Rotating refresh tokens with automatic revocation on logout/tamper.
 * - Optional TLS certificate pinning for managed enterprise deployments.
 * - Offline read cache with explicit staleness labels (fresh / aging / stale).
 */

export interface StoredSessionTokens {
  accessToken: string;
  refreshToken: string;
  deviceSessionId: string;
  expiresAtIso: string;
}

export interface CertificatePinConfig {
  enabled: boolean;
  hostname: string;
  sha256Pins: string[];
}

export interface CachedEntry<T> {
  key: string;
  data: T;
  fetchedAtIso: string;
}

export type CacheFreshness = 'fresh' | 'aging' | 'stale';

export function classifyCacheStaleness(
  fetchedAtIso: string,
  nowMs: number = Date.now(),
): { freshness: CacheFreshness; label: string } {
  const fetchedMs = Date.parse(fetchedAtIso);
  if (!Number.isFinite(fetchedMs)) {
    return { freshness: 'stale', label: 'Offline cache — unknown age' };
  }
  const ageMin = Math.max(0, Math.floor((nowMs - fetchedMs) / 60000));
  if (ageMin <= 15) {
    return { freshness: 'fresh', label: `Updated ${String(ageMin)}m ago` };
  }
  if (ageMin <= 120) {
    return { freshness: 'aging', label: `Cached ${String(ageMin)}m ago` };
  }
  const ageHrs = Math.floor(ageMin / 60);
  return { freshness: 'stale', label: `Stale — cached ${String(ageHrs)}h ago` };
}

export function validateCertPinConfig(cfg: CertificatePinConfig): boolean {
  if (!cfg.enabled) return true;
  if (!cfg.hostname.trim() || cfg.sha256Pins.length === 0) return false;
  return cfg.sha256Pins.every((pin) => pin.startsWith('sha256/') && pin.length > 15);
}

export interface MobileApiConfig {
  apiBaseUrl: string;
  certPinning?: CertificatePinConfig;
}

export function buildMobileHeaders(accessToken: string | null): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'Content-Type': 'application/json',
    'X-Kavach-Client': 'mobile',
  };
  if (accessToken) {
    headers.Authorization = `Bearer ${accessToken}`;
  }
  return headers;
}
