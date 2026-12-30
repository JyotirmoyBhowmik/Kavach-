import { describe, expect, it } from 'vitest';
import {
  buildMobileHeaders,
  classifyCacheStaleness,
  validateCertPinConfig,
} from './securityAndCache';

describe('securityAndCache', () => {
  it('classifies offline cache staleness accurately', () => {
    const now = Date.parse('2026-12-31T12:00:00Z');
    expect(classifyCacheStaleness('2026-12-31T11:55:00Z', now).freshness).toBe('fresh');
    expect(classifyCacheStaleness('2026-12-31T11:00:00Z', now).freshness).toBe('aging');
    expect(classifyCacheStaleness('2026-12-31T08:00:00Z', now).freshness).toBe('stale');
    expect(classifyCacheStaleness('not-a-date', now).freshness).toBe('stale');
  });

  it('validates TLS certificate pinning config', () => {
    expect(validateCertPinConfig({ enabled: false, hostname: '', sha256Pins: [] })).toBe(true);
    expect(
      validateCertPinConfig({
        enabled: true,
        hostname: 'api.kavach.example',
        sha256Pins: ['sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='],
      }),
    ).toBe(true);
    expect(
      validateCertPinConfig({
        enabled: true,
        hostname: 'api.kavach.example',
        sha256Pins: ['invalid-pin'],
      }),
    ).toBe(false);
  });

  it('adds Bearer token header only when authenticated', () => {
    expect(buildMobileHeaders(null).Authorization).toBeUndefined();
    expect(buildMobileHeaders('tok_123').Authorization).toBe('Bearer tok_123');
  });
});
