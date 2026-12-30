import type {
  AssessmentConfigCheckItem,
  AssessmentDiffItem,
  AssessmentFindingItem,
  AssessmentReportType,
  AssessmentScopeType,
  Role,
} from '../types/api';

export interface AssessmentFindingsFilter {
  search: string;
  severity: string;
  status: string;
  assetId: string;
  confidence: string;
  kevOnly: boolean;
}

export interface AssessmentConfigFilter {
  search: string;
  status: string;
  assetId: string;
}

export type DiffFilterChangeType = 'all' | 'new' | 'fixed' | 'unchanged';

export function filterAssessmentFindings(
  items: readonly AssessmentFindingItem[],
  filter: AssessmentFindingsFilter,
): AssessmentFindingItem[] {
  const q = filter.search.trim().toLowerCase();
  return items.filter((item) => {
    if (filter.severity !== 'all' && item.severity.toLowerCase() !== filter.severity) {
      return false;
    }
    if (filter.status === 'open_only' && !item.is_open) {
      return false;
    }
    if (
      filter.status !== 'all' &&
      filter.status !== 'open_only' &&
      item.status.toLowerCase() !== filter.status
    ) {
      return false;
    }
    if (filter.assetId !== 'all' && item.asset_id !== filter.assetId) {
      return false;
    }
    if (
      filter.confidence !== 'all' &&
      (item.match_confidence ?? 'unclassified').toLowerCase() !== filter.confidence
    ) {
      return false;
    }
    if (filter.kevOnly && !item.is_kev) {
      return false;
    }
    if (q) {
      const hay = [
        item.cve_id ?? '',
        item.external_id,
        item.title,
        item.asset_name,
        item.evidence.package_name ?? '',
        item.evidence.advisory_id ?? '',
        item.remediation.command ?? '',
      ]
        .join(' ')
        .toLowerCase();
      if (!hay.includes(q)) {
        return false;
      }
    }
    return true;
  });
}

export function filterAssessmentConfigChecks(
  items: readonly AssessmentConfigCheckItem[],
  filter: AssessmentConfigFilter,
): AssessmentConfigCheckItem[] {
  const q = filter.search.trim().toLowerCase();
  return items.filter((item) => {
    if (filter.status !== 'all' && item.status.toLowerCase() !== filter.status) {
      return false;
    }
    if (filter.assetId !== 'all' && item.asset_id !== filter.assetId) {
      return false;
    }
    if (q) {
      const hay =
        `${item.check_id} ${item.benchmark} ${item.title} ${item.asset_name} ${item.observed_summary ?? ''}`.toLowerCase();
      if (!hay.includes(q)) {
        return false;
      }
    }
    return true;
  });
}

export function filterDiffItems(
  items: readonly AssessmentDiffItem[],
  options: { changeType: DiffFilterChangeType; search: string },
): AssessmentDiffItem[] {
  const q = options.search.trim().toLowerCase();
  return items.filter((item) => {
    if (options.changeType !== 'all' && item.change_type !== options.changeType) {
      return false;
    }
    if (q) {
      const hay =
        `${item.cve_id ?? ''} ${item.canonical_vuln_key} ${item.title} ${item.asset_name}`.toLowerCase();
      if (!hay.includes(q)) {
        return false;
      }
    }
    return true;
  });
}

export function canCreateAssessmentForRole(role: Role | (string & {})): boolean {
  return (
    role === 'admin' || role === 'tenant_admin' || role === 'platform_admin' || role === 'analyst'
  );
}

export function getAllowedReportTypesForRole(role: Role | (string & {})): AssessmentReportType[] {
  if (role === 'executive') {
    return ['executive_summary'];
  }
  return ['executive_summary', 'technical_asset', 'compliance_config'];
}

export function validateCreateAssessmentInput(input: {
  title: string;
  scopeType: AssessmentScopeType;
  scopeId: string;
  assetIds: readonly string[];
}): string | null {
  if (input.title.trim().length < 2) {
    return 'Assessment title must be at least 2 characters long.';
  }
  if ((input.scopeType === 'domain' || input.scopeType === 'group') && !input.scopeId) {
    return `Select a target ${input.scopeType} before capturing the assessment.`;
  }
  if (input.scopeType === 'assets' && input.assetIds.length === 0) {
    return 'Select at least one asset for an asset-scoped assessment.';
  }
  return null;
}

export function formatBytesCompact(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${String(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function truncateDigest(sha256: string | null | undefined, length = 14): string {
  if (!sha256) return 'n/a';
  return sha256.length > length ? `${sha256.slice(0, length)}…` : sha256;
}
