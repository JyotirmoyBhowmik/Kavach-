import type { CvssMetricBreakdownItem } from '../types/vulnerabilities';

export const CVSS_PENDING_LABEL = 'CVSS pending';
export const CVSS_REJECTED_LABEL = 'Rejected';

const V3_LABELS: Record<string, string> = {
  AV: 'Attack Vector',
  AC: 'Attack Complexity',
  PR: 'Privileges Required',
  UI: 'User Interaction',
  S: 'Scope',
  C: 'Confidentiality Impact',
  I: 'Integrity Impact',
  A: 'Availability Impact',
};

const V3_VALUES: Record<string, Record<string, string>> = {
  AV: { N: 'Network', A: 'Adjacent', L: 'Local', P: 'Physical' },
  AC: { L: 'Low', H: 'High' },
  PR: { N: 'None', L: 'Low', H: 'High' },
  UI: { N: 'None', R: 'Required' },
  S: { U: 'Unchanged', C: 'Changed' },
  C: { H: 'High', L: 'Low', N: 'None' },
  I: { H: 'High', L: 'Low', N: 'None' },
  A: { H: 'High', L: 'Low', N: 'None' },
};

const V4_LABELS: Record<string, string> = {
  AV: 'Attack Vector',
  AC: 'Attack Complexity',
  AT: 'Attack Requirements',
  PR: 'Privileges Required',
  UI: 'User Interaction',
  VC: 'Vulnerable Confidentiality',
  VI: 'Vulnerable Integrity',
  VA: 'Vulnerable Availability',
  SC: 'Subsequent Confidentiality',
  SI: 'Subsequent Integrity',
  SA: 'Subsequent Availability',
};

const V4_VALUES: Record<string, Record<string, string>> = {
  AV: { N: 'Network', A: 'Adjacent', L: 'Local', P: 'Physical' },
  AC: { L: 'Low', H: 'High' },
  AT: { N: 'None', P: 'Present' },
  PR: { N: 'None', L: 'Low', H: 'High' },
  UI: { N: 'None', P: 'Passive', A: 'Active' },
  VC: { H: 'High', L: 'Low', N: 'None' },
  VI: { H: 'High', L: 'Low', N: 'None' },
  VA: { H: 'High', L: 'Low', N: 'None' },
  SC: { H: 'High', L: 'Low', N: 'None' },
  SI: { H: 'High', L: 'Low', N: 'None' },
  SA: { H: 'High', L: 'Low', N: 'None' },
};

export function formatCvssDisplay(
  score: number | null | undefined,
  status?: string | null,
): string {
  const normalizedStatus = (status ?? '').trim().toLowerCase();
  if (normalizedStatus === 'rejected') return CVSS_REJECTED_LABEL;
  if (score === null || score === undefined || !Number.isFinite(score)) {
    return CVSS_PENDING_LABEL;
  }
  return score.toFixed(1);
}

export function formatCvssSourceLabel(source: string | null | undefined): string {
  const raw = (source ?? '').trim().toLowerCase();
  if (!raw) return 'Source unknown';
  if (raw === 'nvd' || raw === 'nvd@nist.gov') return 'NVD';
  if (raw.startsWith('cna:')) return `CNA (${raw.slice(4)})`;
  if (raw.startsWith('vendor:')) return `Vendor (${raw.slice(7)})`;
  if (raw === 'osv' || raw === 'ghsa') return raw.toUpperCase();
  return raw;
}

export function formatDistroSeveritySource(source: string | null | undefined): string {
  const raw = (source ?? '').trim().toLowerCase();
  if (raw === 'debian_urgency') return 'Debian urgency';
  if (raw === 'ubuntu_priority') return 'Ubuntu priority';
  if (raw === 'redhat_severity') return 'Red Hat severity';
  if (raw === 'rocky_severity') return 'Rocky severity';
  if (raw === 'msrc_severity') return 'MSRC severity';
  return raw ? raw.replace(/_/g, ' ') : 'Distro severity';
}

export function parseCvssVectorBreakdown(
  vector: string | null | undefined,
): { version: string; metrics: CvssMetricBreakdownItem[] } | null {
  if (!vector) return null;
  const cleaned = vector.trim();
  const parts = cleaned.split('/');
  if (parts.length < 2 || !parts[0]?.startsWith('CVSS:')) return null;
  const version = parts[0].slice(5).trim();
  if (version !== '3.0' && version !== '3.1' && version !== '4.0') return null;

  const map = new Map<string, string>();
  for (const token of parts.slice(1)) {
    const idx = token.indexOf(':');
    if (idx <= 0) return null;
    const key = token.slice(0, idx).trim().toUpperCase();
    const code = token
      .slice(idx + 1)
      .trim()
      .toUpperCase();
    if (!key || !code) return null;
    map.set(key, code);
  }

  const labels = version === '4.0' ? V4_LABELS : V3_LABELS;
  const values = version === '4.0' ? V4_VALUES : V3_VALUES;
  const metrics: CvssMetricBreakdownItem[] = [];
  for (const [key, label] of Object.entries(labels)) {
    const code = map.get(key);
    if (!code) continue;
    metrics.push({
      metric: key,
      label,
      code,
      value: values[key]?.[code] ?? code,
    });
  }
  return { version, metrics };
}
