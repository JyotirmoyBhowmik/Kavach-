import type { AccuracyFeedbackStatus } from '../types/findings';

export function formatAccuracyPercent(value: number | null | undefined): string {
  if (typeof value !== 'number' || !Number.isFinite(value)) return '—';
  return `${(value * 100).toFixed(2)}%`;
}

export function formatFeedbackStatusLabel(status: AccuracyFeedbackStatus): string {
  if (status === 'confirmed_error') return 'Confirmed error';
  if (status === 'rejected') return 'Rejected';
  return 'Pending review';
}

export function validateFalsePositiveReason(reason: string): string | null {
  const trimmed = reason.trim();
  if (trimmed.length < 5) {
    return 'Please explain why this finding is a false positive (at least 5 characters).';
  }
  if (trimmed.length > 4000) {
    return 'Reason must be 4000 characters or fewer.';
  }
  return null;
}

export function confidenceBadgeClasses(confidence: 'high' | 'medium' | 'low' | null): string {
  if (confidence === 'high') {
    return 'border-emerald-300 bg-emerald-50 text-emerald-800';
  }
  if (confidence === 'medium') {
    return 'border-amber-300 bg-amber-50 text-amber-800';
  }
  if (confidence === 'low') {
    return 'border-red-300 bg-red-50 text-red-800';
  }
  return 'border-slate-200 bg-slate-50 text-slate-600';
}
