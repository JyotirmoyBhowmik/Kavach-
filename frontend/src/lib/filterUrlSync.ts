import type { AssetEnvironment, AssetType, FindingStatus, Severity } from '../types/api';

const VALID_FINDING_STATUSES: ReadonlySet<string> = new Set<FindingStatus>([
  'open',
  'assigned',
  'in_progress',
  'fixed',
  'verified',
  'reopened',
  'possibly_fixed',
  'stale',
  'risk_accepted',
  'accepted_risk',
  'false_positive',
]);

const VALID_SEVERITIES: ReadonlySet<string> = new Set<Severity>([
  'critical',
  'high',
  'medium',
  'low',
  'info',
]);

const VALID_ASSET_TYPES: ReadonlySet<string> = new Set<AssetType>([
  'host',
  'application',
  'container',
  'cloud_resource',
]);

const VALID_ASSET_ENVS: ReadonlySet<string> = new Set<AssetEnvironment>(['prod', 'staging', 'dev']);

export interface FindingUrlFilters {
  search: string;
  status: FindingStatus | '';
  severity: Severity | '';
  kevOnly: boolean;
  overdueOnly: boolean;
  unassignedOnly: boolean;
}

export interface AssetUrlFilters {
  search: string;
  type: AssetType | 'all';
  env: AssetEnvironment | 'all';
  crit: number | 'all';
  exposure: 'all' | 'exposed' | 'internal';
  team: string;
}

function setOrDelete(params: URLSearchParams, key: string, value: string | null): void {
  if (value && value.length > 0) {
    params.set(key, value);
  } else {
    params.delete(key);
  }
}

export function readFindingFiltersFromSearch(search: string): FindingUrlFilters {
  const params = new URLSearchParams(search);
  const rawStatus = params.get('f_status') ?? '';
  const rawSeverity = params.get('f_sev') ?? '';
  return {
    search: params.get('f_q') ?? '',
    status: VALID_FINDING_STATUSES.has(rawStatus) ? (rawStatus as FindingStatus) : '',
    severity: VALID_SEVERITIES.has(rawSeverity) ? (rawSeverity as Severity) : '',
    kevOnly: params.get('f_kev') === '1',
    overdueOnly: params.get('f_overdue') === '1',
    unassignedOnly: params.get('f_unassigned') === '1',
  };
}

export function writeFindingFiltersToSearch(
  currentSearch: string,
  filters: FindingUrlFilters,
): string {
  const params = new URLSearchParams(currentSearch);
  setOrDelete(params, 'f_q', filters.search.trim() || null);
  setOrDelete(params, 'f_status', filters.status || null);
  setOrDelete(params, 'f_sev', filters.severity || null);
  setOrDelete(params, 'f_kev', filters.kevOnly ? '1' : null);
  setOrDelete(params, 'f_overdue', filters.overdueOnly ? '1' : null);
  setOrDelete(params, 'f_unassigned', filters.unassignedOnly ? '1' : null);
  const qs = params.toString();
  return qs ? `?${qs}` : '';
}

export function readAssetFiltersFromSearch(search: string): AssetUrlFilters {
  const params = new URLSearchParams(search);
  const rawType = params.get('a_type') ?? 'all';
  const rawEnv = params.get('a_env') ?? 'all';
  const rawCrit = params.get('a_crit') ?? 'all';
  const parsedCrit = Number(rawCrit);
  const crit: number | 'all' =
    rawCrit !== 'all' &&
    rawCrit !== '' &&
    Number.isInteger(parsedCrit) &&
    parsedCrit >= 1 &&
    parsedCrit <= 5
      ? parsedCrit
      : 'all';
  const rawExposure = params.get('a_exp') ?? 'all';
  const exposure: 'all' | 'exposed' | 'internal' =
    rawExposure === 'exposed' || rawExposure === 'internal' ? rawExposure : 'all';

  return {
    search: params.get('a_q') ?? '',
    type: VALID_ASSET_TYPES.has(rawType) ? (rawType as AssetType) : 'all',
    env: VALID_ASSET_ENVS.has(rawEnv) ? (rawEnv as AssetEnvironment) : 'all',
    crit,
    exposure,
    team: params.get('a_team') ?? 'all',
  };
}

export function writeAssetFiltersToSearch(currentSearch: string, filters: AssetUrlFilters): string {
  const params = new URLSearchParams(currentSearch);
  setOrDelete(params, 'a_q', filters.search.trim() || null);
  setOrDelete(params, 'a_type', filters.type !== 'all' ? filters.type : null);
  setOrDelete(params, 'a_env', filters.env !== 'all' ? filters.env : null);
  setOrDelete(params, 'a_crit', filters.crit !== 'all' ? String(filters.crit) : null);
  setOrDelete(params, 'a_exp', filters.exposure !== 'all' ? filters.exposure : null);
  setOrDelete(params, 'a_team', filters.team !== 'all' ? filters.team : null);
  const qs = params.toString();
  return qs ? `?${qs}` : '';
}

export function syncUrlQuerySilently(nextSearch: string): void {
  try {
    const nextUrl = `${window.location.pathname}${nextSearch}${window.location.hash}`;
    window.history.replaceState(null, '', nextUrl);
  } catch {
    // Ignore history API restrictions in non-browser or sandboxed environments.
  }
}

export function getShareableFilterUrl(nextSearch: string): string {
  return `${window.location.origin}${window.location.pathname}${nextSearch}${window.location.hash}`;
}
