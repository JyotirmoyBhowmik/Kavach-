import type { KbDbGuardStatus, KbFeedFreshnessStatus } from '../types/kb';

export function formatStorageBytes(bytes: number): string {
  const safe = Math.max(0, Number.isFinite(bytes) ? bytes : 0);
  if (safe < 1024) return `${String(Math.round(safe))} B`;
  if (safe < 1024 * 1024) return `${(safe / 1024).toFixed(1)} KB`;
  if (safe < 1024 * 1024 * 1024) return `${(safe / (1024 * 1024)).toFixed(1)} MB`;
  return `${(safe / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatLagHours(lagHours: number | null | undefined): string {
  if (lagHours === null || lagHours === undefined || !Number.isFinite(lagHours)) {
    return 'Never';
  }
  if (lagHours < 1) {
    const mins = Math.max(1, Math.round(lagHours * 60));
    return `${String(mins)}m ago`;
  }
  if (lagHours < 48) {
    return `${lagHours.toFixed(1)}h ago`;
  }
  return `${(lagHours / 24).toFixed(1)}d ago`;
}

export function dbGuardStatusLabel(status: KbDbGuardStatus): string {
  if (status === 'blocked') return 'Ingestion blocked';
  if (status === 'warning') return 'Warning (>=70%)';
  return 'Healthy';
}

export function dbGuardBarClass(status: KbDbGuardStatus): string {
  if (status === 'blocked') return 'bg-rose-600';
  if (status === 'warning') return 'bg-amber-500';
  return 'bg-emerald-600';
}

export function dbGuardBadgeClass(status: KbDbGuardStatus): string {
  if (status === 'blocked') return 'border-rose-300 bg-rose-50 text-rose-900';
  if (status === 'warning') return 'border-amber-300 bg-amber-50 text-amber-900';
  return 'border-emerald-200 bg-emerald-50 text-emerald-900';
}

export function freshnessStatusLabel(status: KbFeedFreshnessStatus): string {
  switch (status) {
    case 'fresh':
      return 'Fresh';
    case 'stale':
      return 'Stale';
    case 'failing':
      return 'Failing';
    case 'never_synced':
      return 'Never synced';
  }
}

export function freshnessStatusClass(status: KbFeedFreshnessStatus): string {
  switch (status) {
    case 'fresh':
      return 'border-emerald-200 bg-emerald-50 text-emerald-800';
    case 'stale':
      return 'border-amber-300 bg-amber-50 text-amber-900';
    case 'failing':
      return 'border-rose-300 bg-rose-50 text-rose-900';
    case 'never_synced':
      return 'border-slate-300 bg-slate-100 text-slate-700';
  }
}
