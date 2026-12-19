import type {
  AssetEnvironment,
  AssetType,
  Role,
  ScanErrorEntry,
  ScannerType,
  ScanRecord,
  ScanStatus,
  Severity,
  UserSummary,
} from '../types/api';

export const MAX_SCAN_UPLOAD_BYTES = 10 * 1024 * 1024; // 10 MiB

export interface ScannerOptionSpec {
  value: ScannerType;
  label: string;
  extensions: readonly string[];
  accept: string;
  description: string;
}

export const SCANNER_OPTIONS: readonly ScannerOptionSpec[] = [
  {
    value: 'csv',
    label: 'Generic CSV',
    extensions: ['.csv'],
    accept: '.csv,text/csv',
    description: 'Tabular vulnerability export with asset, CVE/ID, severity, and remediation.',
  },
  {
    value: 'nessus',
    label: 'Nessus (.nessus XML)',
    extensions: ['.nessus', '.xml'],
    accept: '.nessus,.xml,text/xml,application/xml',
    description: 'Tenable Nessus v2 XML parsed safely with DTD and entity blocking.',
  },
  {
    value: 'trivy',
    label: 'Trivy JSON',
    extensions: ['.json'],
    accept: '.json,application/json',
    description: 'Container image & filesystem vulnerability and misconfiguration JSON.',
  },
  {
    value: 'nuclei',
    label: 'Nuclei JSON / JSONL',
    extensions: ['.json', '.jsonl', '.ndjson'],
    accept: '.json,.jsonl,.ndjson,application/json',
    description: 'ProjectDiscovery Nuclei JSON array or line-delimited JSONL templates.',
  },
  {
    value: 'sarif',
    label: 'SARIF 2.1.0',
    extensions: ['.sarif', '.json'],
    accept: '.sarif,.json,application/sarif+json,application/json',
    description: 'Static analysis reports from Semgrep, CodeQL, Bandit, or Gitleaks.',
  },
  {
    value: 'nmap',
    label: 'Nmap XML (-oX)',
    extensions: ['.xml'],
    accept: '.xml,text/xml,application/xml',
    description: 'Nmap service/version discovery XML parsed safely with DTD and entity blocking.',
  },
];

export const SCAN_STATUS_LABELS: Record<ScanStatus, string> = {
  queued: 'Queued',
  processing: 'Processing',
  completed: 'Completed',
  completed_with_errors: 'Completed with Errors',
  failed: 'Failed',
};

export interface ParsedScanAsset {
  name: string;
  assetType: AssetType;
  hostname: string | null;
  ip: string | null;
  environment: AssetEnvironment | null;
  tags: Record<string, string>;
}

export interface ParsedScanFinding {
  recordIndex: number;
  asset: ParsedScanAsset;
  vulnerabilityExternalId: string;
  title: string;
  severity: Severity;
  port: number | null;
  protocol: string | null;
  location: string | null;
  evidence: string | null;
}

export interface ParsedScanOutput {
  fatalError: string | null;
  scannedAssets: ParsedScanAsset[];
  findings: ParsedScanFinding[];
  errors: ScanErrorEntry[];
}

export function asScalarString(raw: unknown): string {
  if (typeof raw === 'string') return raw;
  if (typeof raw === 'number' || typeof raw === 'boolean') return String(raw);
  return '';
}

export function canUploadScans(role: Role): boolean {
  return role === 'admin' || role === 'analyst';
}

export function canUploadScanForTeam(user: UserSummary, ownerTeamId: string): boolean {
  if (user.role === 'admin') return true;
  if (user.role === 'analyst') return user.team_ids.includes(ownerTeamId);
  return false;
}

export function filterVisibleScans(
  user: UserSummary,
  allScans: readonly ScanRecord[],
): ScanRecord[] {
  if (user.role === 'executive') return [];
  const sameOrg = allScans.filter((scan) => scan.organization_id === user.organization_id);
  if (user.role === 'admin' || user.role === 'auditor') return sameOrg;
  const allowedTeams = new Set(user.team_ids);
  return sameOrg.filter((scan) => allowedTeams.has(scan.owner_team_id));
}

export function normalizeSeverity(raw: unknown): Severity {
  if (typeof raw === 'number') {
    if (raw >= 4) return 'critical';
    if (raw >= 3) return 'high';
    if (raw >= 2) return 'medium';
    if (raw >= 1) return 'low';
    return 'info';
  }
  const s = asScalarString(raw).trim().toLowerCase();
  if (s === 'critical' || s === 'crit' || s === '4') return 'critical';
  if (s === 'high' || s === 'error' || s === '3') return 'high';
  if (s === 'medium' || s === 'med' || s === 'moderate' || s === 'warning' || s === '2') {
    return 'medium';
  }
  if (s === 'low' || s === 'note' || s === '1') return 'low';
  return 'info';
}

export function severityFromCvss(score: number | null): Severity | null {
  if (score === null || Number.isNaN(score)) return null;
  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  if (score > 0.0) return 'low';
  return 'info';
}

export function sanitizeDisplayFilename(filename: string): string {
  const base = filename.split(/[/\\]/).pop() ?? 'scan-upload.dat';
  const cleaned = base.replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^[._]+|[._]+$/g, '');
  return (cleaned || 'scan-upload.dat').slice(0, 200);
}

export function parsePort(raw: unknown): number | null {
  if (raw === null || raw === undefined || raw === '') return null;
  const n = Number(raw);
  if (!Number.isInteger(n) || n <= 0 || n > 65535) return null;
  return n;
}

export function validateScanFileInput(params: {
  filename: string;
  content: string;
  scanner: ScannerType;
  sizeBytes?: number;
}): string | null {
  const byteSize = params.sizeBytes ?? new TextEncoder().encode(params.content).byteLength;
  if (byteSize === 0 || !params.content.trim()) {
    return 'Scan file is empty. Upload a file or paste valid scanner output.';
  }
  if (byteSize > MAX_SCAN_UPLOAD_BYTES) {
    return 'Scan file exceeds the maximum 10 MiB upload size limit.';
  }

  const safeName = sanitizeDisplayFilename(params.filename);
  const dotIdx = safeName.lastIndexOf('.');
  const ext = dotIdx >= 0 ? safeName.slice(dotIdx).toLowerCase() : '';
  const spec = SCANNER_OPTIONS.find((item) => item.value === params.scanner);
  if (!spec || !spec.extensions.includes(ext)) {
    return `Extension "${ext || '(none)'}" is not valid for ${params.scanner} scans. Allowed: ${spec?.extensions.join(', ') ?? ''}.`;
  }

  if (params.content.includes('\u0000')) {
    return 'Binary null bytes are not permitted in scan uploads.';
  }

  const trimmed = params.content.trimStart();
  if (params.scanner === 'nessus' || params.scanner === 'nmap') {
    if (!trimmed.startsWith('<')) {
      return `${params.scanner === 'nmap' ? 'Nmap' : 'Nessus'} scan files must contain XML starting with "<".`;
    }
    if (/<!\s*(DOCTYPE|ENTITY)\b/i.test(params.content)) {
      return 'XML DTD and ENTITY declarations are strictly prohibited (XXE protection).';
    }
  } else if (
    params.scanner === 'trivy' ||
    params.scanner === 'nuclei' ||
    params.scanner === 'sarif'
  ) {
    if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) {
      return `${params.scanner.toUpperCase()} scan files must contain JSON or JSONL content.`;
    }
  }

  return null;
}
