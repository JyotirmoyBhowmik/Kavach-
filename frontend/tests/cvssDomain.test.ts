import { describe, expect, it } from 'vitest';
import {
  CVSS_PENDING_LABEL,
  CVSS_REJECTED_LABEL,
  formatCvssDisplay,
  formatCvssSourceLabel,
  formatDistroSeveritySource,
  parseCvssVectorBreakdown,
} from '../src/lib/cvssDomain';
import { computeRiskScoreClient } from '../src/lib/riskScoringDomain';

describe('cvssDomain', () => {
  it('formats pending, rejected, and scored CVSS values without inventing zero', () => {
    expect(formatCvssDisplay(null, 'pending')).toBe(CVSS_PENDING_LABEL);
    expect(formatCvssDisplay(undefined)).toBe(CVSS_PENDING_LABEL);
    expect(formatCvssDisplay(null, 'rejected')).toBe(CVSS_REJECTED_LABEL);
    expect(formatCvssDisplay(5.5, 'scored')).toBe('5.5');
  });

  it('labels CVSS and distro severity sources transparently', () => {
    expect(formatCvssSourceLabel('nvd')).toBe('NVD');
    expect(formatCvssSourceLabel('cna:vulncheck')).toBe('CNA (vulncheck)');
    expect(formatCvssSourceLabel('vendor:redhat')).toBe('Vendor (redhat)');
    expect(formatDistroSeveritySource('debian_urgency')).toBe('Debian urgency');
    expect(formatDistroSeveritySource('ubuntu_priority')).toBe('Ubuntu priority');
  });

  it('parses CVSS v3.1 and v4.0 vectors into human-readable breakdowns', () => {
    const v31 = parseCvssVectorBreakdown('CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H');
    expect(v31?.version).toBe('3.1');
    expect(v31?.metrics.find((m) => m.metric === 'AV')?.value).toBe('Local');
    expect(v31?.metrics.find((m) => m.metric === 'UI')?.value).toBe('Required');
    expect(v31?.metrics.find((m) => m.metric === 'A')?.value).toBe('High');

    const v40 = parseCvssVectorBreakdown(
      'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
    );
    expect(v40?.version).toBe('4.0');
    expect(v40?.metrics.find((m) => m.metric === 'AT')?.value).toBe('None');
    expect(v40?.metrics.find((m) => m.metric === 'VC')?.value).toBe('High');
  });

  it('excludes missing CVSS explicitly from client risk score breakdown', () => {
    const breakdown = computeRiskScoreClient({
      cvss_score: null,
      epss_score: 0.5,
      epss_percentile: 0.9,
      is_kev: true,
      kev_due_date: null,
      vendor_scores: [],
      asset_criticality: 5,
      internet_exposed: true,
    });
    const cvss = breakdown.factors.find((f) => f.factor === 'cvss');
    expect(cvss?.excluded).toBe(true);
    expect(cvss?.raw_value).toBe(CVSS_PENDING_LABEL);
    expect(cvss?.effective_weight_pct).toBe(0);
    expect(cvss?.contribution).toBe(0);

    const activeSum = breakdown.factors
      .filter((f) => !f.excluded)
      .reduce((acc, f) => acc + f.effective_weight_pct, 0);
    expect(activeSum).toBeCloseTo(100, 0);
  });
});
