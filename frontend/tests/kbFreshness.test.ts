import { describe, expect, it } from 'vitest';

import {
  dbGuardBadgeClass,
  dbGuardBarClass,
  dbGuardStatusLabel,
  formatLagHours,
  formatStorageBytes,
  freshnessStatusClass,
  freshnessStatusLabel,
} from '../src/lib/kbFreshnessDomain';

describe('kbFreshnessDomain', () => {
  it('formats storage sizes across B, KB, MB, and GB boundaries', () => {
    expect(formatStorageBytes(0)).toBe('0 B');
    expect(formatStorageBytes(512)).toBe('512 B');
    expect(formatStorageBytes(2048)).toBe('2.0 KB');
    expect(formatStorageBytes(70 * 1024 * 1024)).toBe('70.0 MB');
    expect(formatStorageBytes(1024 * 1024 * 1024)).toBe('1.00 GB');
    expect(formatStorageBytes(-10)).toBe('0 B');
  });

  it('formats feed lag hours clearly for minutes, hours, days, and never synced', () => {
    expect(formatLagHours(null)).toBe('Never');
    expect(formatLagHours(undefined)).toBe('Never');
    expect(formatLagHours(0.25)).toBe('15m ago');
    expect(formatLagHours(0)).toBe('1m ago');
    expect(formatLagHours(6.5)).toBe('6.5h ago');
    expect(formatLagHours(72)).toBe('3.0d ago');
  });

  it('maps database guard status to accessible labels and Tailwind classes', () => {
    expect(dbGuardStatusLabel('ok')).toBe('Healthy');
    expect(dbGuardStatusLabel('warning')).toBe('Warning (>=70%)');
    expect(dbGuardStatusLabel('blocked')).toBe('Ingestion blocked');

    expect(dbGuardBarClass('ok')).toContain('emerald');
    expect(dbGuardBarClass('warning')).toContain('amber');
    expect(dbGuardBarClass('blocked')).toContain('rose');

    expect(dbGuardBadgeClass('ok')).toContain('emerald');
    expect(dbGuardBadgeClass('warning')).toContain('amber');
    expect(dbGuardBadgeClass('blocked')).toContain('rose');
  });

  it('maps feed freshness status to labels and badge classes', () => {
    expect(freshnessStatusLabel('fresh')).toBe('Fresh');
    expect(freshnessStatusLabel('stale')).toBe('Stale');
    expect(freshnessStatusLabel('failing')).toBe('Failing');
    expect(freshnessStatusLabel('never_synced')).toBe('Never synced');

    expect(freshnessStatusClass('fresh')).toContain('emerald');
    expect(freshnessStatusClass('stale')).toContain('amber');
    expect(freshnessStatusClass('failing')).toContain('rose');
    expect(freshnessStatusClass('never_synced')).toContain('slate');
  });
});
