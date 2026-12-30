import { describe, expect, it } from 'vitest';
import {
  confidenceBadgeClasses,
  formatAccuracyPercent,
  formatFeedbackStatusLabel,
  validateFalsePositiveReason,
} from './accuracyDomain';

describe('accuracyDomain', () => {
  it('formats percentages safely', () => {
    expect(formatAccuracyPercent(0.9523)).toBe('95.23%');
    expect(formatAccuracyPercent(null)).toBe('—');
    expect(formatAccuracyPercent(undefined)).toBe('—');
  });

  it('formats feedback status labels', () => {
    expect(formatFeedbackStatusLabel('pending_review')).toBe('Pending review');
    expect(formatFeedbackStatusLabel('confirmed_error')).toBe('Confirmed error');
    expect(formatFeedbackStatusLabel('rejected')).toBe('Rejected');
  });

  it('validates false positive reason length', () => {
    expect(validateFalsePositiveReason('no')).toContain('at least 5');
    expect(validateFalsePositiveReason('Backported fix verified in vendor changelog.')).toBeNull();
  });

  it('returns distinct confidence badge styles', () => {
    expect(confidenceBadgeClasses('high')).toContain('emerald');
    expect(confidenceBadgeClasses('medium')).toContain('amber');
    expect(confidenceBadgeClasses('low')).toContain('red');
    expect(confidenceBadgeClasses(null)).toContain('slate');
  });
});
