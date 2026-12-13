import type {
  AssetEnvironment,
  AssetFormValues,
  AssetRecord,
  AssetSortField,
  AssetType,
  CsvImportRowError,
  Role,
  SortDirection,
  TeamRecord,
  UserSummary,
} from '../types/api';

export const ASSET_TYPES: readonly { value: AssetType; label: string }[] = [
  { value: 'host', label: 'Host' },
  { value: 'application', label: 'Application' },
  { value: 'container', label: 'Container' },
  { value: 'cloud_resource', label: 'Cloud Resource' },
];

export const ASSET_ENVIRONMENTS: readonly { value: AssetEnvironment; label: string }[] = [
  { value: 'prod', label: 'Production' },
  { value: 'staging', label: 'Staging' },
  { value: 'dev', label: 'Development' },
];

export const CRITICALITY_LABELS: Record<number, string> = {
  1: '1 · Minimal',
  2: '2 · Low',
  3: '3 · Moderate',
  4: '4 · High',
  5: '5 · Mission Critical',
};

const VALID_TYPES = new Set<string>(['host', 'application', 'container', 'cloud_resource']);
const VALID_ENVS = new Set<string>(['prod', 'staging', 'dev']);
const HOSTNAME_RE =
  /^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$/;
const IPV4_RE =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IPV6_RE =
  /^(([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|::1|::)$/;
const TAG_KEY_RE = /^[a-zA-Z0-9_.:/-]{1,64}$/;

export function canMutateAssets(role: Role): boolean {
  return role === 'admin' || role === 'analyst';
}

export function canMutateAssetForTeam(user: UserSummary, ownerTeamId: string): boolean {
  if (user.role === 'admin') return true;
  if (user.role === 'analyst') return user.team_ids.includes(ownerTeamId);
  return false;
}

export function filterVisibleAssets(
  user: UserSummary,
  allAssets: readonly AssetRecord[],
): AssetRecord[] {
  if (user.role === 'executive') return [];
  const activeInOrg = allAssets.filter(
    (asset) => asset.organization_id === user.organization_id && !asset.deleted_at,
  );
  if (user.role === 'admin' || user.role === 'auditor') {
    return activeInOrg;
  }
  const allowedTeams = new Set(user.team_ids);
  return activeInOrg.filter((asset) => allowedTeams.has(asset.owner_team_id));
}

export interface AssetQueryParams {
  search: string;
  type: AssetType | 'all';
  environment: AssetEnvironment | 'all';
  criticality: number | 'all';
  internetExposed: 'all' | 'exposed' | 'internal';
  ownerTeamId: string | 'all';
  sortBy: AssetSortField;
  sortDir: SortDirection;
  page: number;
  pageSize: number;
}

export interface AssetQueryResult {
  items: AssetRecord[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
}

export function queryAssets(
  visibleAssets: readonly AssetRecord[],
  params: AssetQueryParams,
): AssetQueryResult {
  const q = params.search.trim().toLowerCase();

  const filtered = visibleAssets.filter((asset) => {
    if (params.type !== 'all' && asset.type !== params.type) return false;
    if (params.environment !== 'all' && asset.environment !== params.environment) return false;
    if (params.criticality !== 'all' && asset.criticality !== params.criticality) return false;
    if (params.internetExposed === 'exposed' && !asset.internet_exposed) return false;
    if (params.internetExposed === 'internal' && asset.internet_exposed) return false;
    if (params.ownerTeamId !== 'all' && asset.owner_team_id !== params.ownerTeamId) return false;

    if (q) {
      const tagHit = Object.entries(asset.tags).some(
        ([k, v]) => k.toLowerCase().includes(q) || v.toLowerCase().includes(q),
      );
      const matches =
        asset.name.toLowerCase().includes(q) ||
        (asset.hostname ?? '').toLowerCase().includes(q) ||
        (asset.ip ?? '').toLowerCase().includes(q) ||
        tagHit;
      if (!matches) return false;
    }
    return true;
  });

  const sorted = [...filtered].sort((a, b) => {
    const dir = params.sortDir === 'asc' ? 1 : -1;
    const av = a[params.sortBy];
    const bv = b[params.sortBy];
    if (typeof av === 'number' && typeof bv === 'number') {
      return (av - bv) * dir;
    }
    if (typeof av === 'boolean' && typeof bv === 'boolean') {
      return (Number(av) - Number(bv)) * dir;
    }
    return String(av).localeCompare(String(bv)) * dir;
  });

  const total = sorted.length;
  const totalPages = Math.max(1, Math.ceil(total / params.pageSize));
  const safePage = Math.min(Math.max(1, params.page), totalPages);
  const start = (safePage - 1) * params.pageSize;

  return {
    items: sorted.slice(start, start + params.pageSize),
    total,
    page: safePage,
    pageSize: params.pageSize,
    totalPages,
  };
}

export function isValidIpAddress(ip: string): boolean {
  const cleaned = ip.trim();
  return IPV4_RE.test(cleaned) || IPV6_RE.test(cleaned);
}

export function isValidHostname(hostname: string): boolean {
  return HOSTNAME_RE.test(hostname.trim());
}

export function parseTagsText(raw: string): { tags: Record<string, string>; error: string | null } {
  const trimmed = raw.trim();
  if (!trimmed) return { tags: {}, error: null };

  if (trimmed.startsWith('{')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return { tags: {}, error: 'JSON tags must be a key/value object.' };
      }
      const tags: Record<string, string> = {};
      for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
        const key = k.trim();
        if (!TAG_KEY_RE.test(key)) {
          return { tags: {}, error: `Invalid tag key "${key}".` };
        }
        tags[key] = String(v).trim();
      }
      return { tags, error: null };
    } catch {
      return { tags: {}, error: 'Invalid JSON syntax in tags field.' };
    }
  }

  const tags: Record<string, string> = {};
  const entries = trimmed.split(/[\n;]+/);
  for (const rawEntry of entries) {
    const entry = rawEntry.trim();
    if (!entry) continue;
    const eqIndex = entry.indexOf('=');
    if (eqIndex <= 0) {
      return {
        tags: {},
        error: `Tag "${entry}" must use key=value format (separated by semicolons or new lines).`,
      };
    }
    const key = entry.slice(0, eqIndex).trim();
    const val = entry.slice(eqIndex + 1).trim();
    if (!TAG_KEY_RE.test(key)) {
      return {
        tags: {},
        error: `Tag key "${key}" contains unsupported characters.`,
      };
    }
    if (val.length > 128) {
      return {
        tags: {},
        error: `Tag value for "${key}" exceeds 128 characters.`,
      };
    }
    tags[key] = val;
  }

  if (Object.keys(tags).length > 30) {
    return { tags: {}, error: 'An asset can have at most 30 tags.' };
  }
  return { tags, error: null };
}

export function formatTagsText(tags: Record<string, string>): string {
  return Object.entries(tags)
    .map(([k, v]) => `${k}=${v}`)
    .join('; ');
}

export type AssetFormErrors = Partial<Record<keyof AssetFormValues, string>>;

export function validateAssetForm(
  values: AssetFormValues,
  existingAssets: readonly AssetRecord[],
  editingAssetId: string | null = null,
): AssetFormErrors {
  const errors: AssetFormErrors = {};

  const trimmedName = values.name.trim();
  if (trimmedName.length < 2) {
    errors.name = 'Asset name must be at least 2 characters.';
  } else if (trimmedName.length > 160) {
    errors.name = 'Asset name must be 160 characters or fewer.';
  } else {
    const dup = existingAssets.find(
      (a) =>
        !a.deleted_at &&
        a.id !== editingAssetId &&
        a.name.toLowerCase() === trimmedName.toLowerCase(),
    );
    if (dup) {
      errors.name = `An active asset named "${trimmedName}" already exists.`;
    }
  }

  if (!VALID_TYPES.has(values.type)) {
    errors.type = 'Select a valid asset type.';
  }
  if (!VALID_ENVS.has(values.environment)) {
    errors.environment = 'Select a valid environment.';
  }
  if (!Number.isInteger(values.criticality) || values.criticality < 1 || values.criticality > 5) {
    errors.criticality = 'Criticality must be an integer between 1 and 5.';
  }
  if (values.hostname.trim() && !isValidHostname(values.hostname)) {
    errors.hostname = 'Enter a valid RFC-1123 hostname (e.g., api-01.example.internal).';
  }
  if (values.ip.trim() && !isValidIpAddress(values.ip)) {
    errors.ip = 'Enter a valid IPv4 or IPv6 address.';
  }
  if (!values.owner_team_id) {
    errors.owner_team_id = 'Assign an owner team.';
  }

  return errors;
}

/** RFC-4180 aware CSV line tokenizer preserving quoted commas and escaped quotes. */
export function parseCsvMatrix(csvText: string): string[][] {
  const normalized = csvText.replace(/^\uFEFF/, '');
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = '';
  let inQuotes = false;

  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized[i]!;
    const next = normalized[i + 1];

    if (inQuotes) {
      if (ch === '"' && next === '"') {
        cell += '"';
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        cell += ch;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(cell);
      cell = '';
    } else if (ch === '\r' && next === '\n') {
      row.push(cell);
      rows.push(row);
      row = [];
      cell = '';
      i += 1;
    } else if (ch === '\n' || ch === '\r') {
      row.push(cell);
      rows.push(row);
      row = [];
      cell = '';
    } else {
      cell += ch;
    }
  }

  if (cell.length > 0 || row.length > 0) {
    row.push(cell);
    rows.push(row);
  }

  return rows;
}

export interface ValidatedCsvAssetRow {
  rowNumber: number;
  values: AssetFormValues;
}

export interface CsvPreviewReport {
  headerError: string | null;
  totalRows: number;
  validRows: ValidatedCsvAssetRow[];
  errors: CsvImportRowError[];
}

function parseBooleanCell(raw: string): { value: boolean; error: string | null } {
  const cleaned = raw.trim().toLowerCase();
  if (cleaned === '' || cleaned === 'false' || cleaned === '0' || cleaned === 'no') {
    return { value: false, error: null };
  }
  if (cleaned === 'true' || cleaned === '1' || cleaned === 'yes') {
    return { value: true, error: null };
  }
  return { value: false, error: 'internet_exposed must be true/false (or yes/no, 1/0).' };
}

export function parseAndValidateAssetCsv(
  csvText: string,
  caller: UserSummary,
  orgTeams: readonly TeamRecord[],
  existingAssets: readonly AssetRecord[],
): CsvPreviewReport {
  if (!csvText.trim()) {
    return {
      headerError: 'CSV content is empty. Upload a file or paste CSV rows first.',
      totalRows: 0,
      validRows: [],
      errors: [],
    };
  }

  const matrix = parseCsvMatrix(csvText);
  const rawHeaders = matrix[0] ?? [];
  const headers = rawHeaders.map((h) => h.trim().toLowerCase());
  const headerSet = new Set(headers.filter(Boolean));

  const missingBase = ['name', 'type', 'environment'].filter((req) => !headerSet.has(req));
  if (missingBase.length > 0) {
    return {
      headerError: `Missing required header column(s): ${missingBase.join(', ')}.`,
      totalRows: 0,
      validRows: [],
      errors: [],
    };
  }
  if (!headerSet.has('owner_team_id') && !headerSet.has('owner_team_slug')) {
    return {
      headerError: 'CSV must include either owner_team_id or owner_team_slug.',
      totalRows: 0,
      validRows: [],
      errors: [],
    };
  }

  const teamById = new Map(orgTeams.map((t) => [t.id, t]));
  const teamBySlug = new Map(orgTeams.map((t) => [t.slug.toLowerCase(), t]));
  const seenNames = new Set<string>();
  const validRows: ValidatedCsvAssetRow[] = [];
  const errors: CsvImportRowError[] = [];
  let totalRows = 0;

  for (let i = 1; i < matrix.length; i += 1) {
    const cells = matrix[i] ?? [];
    if (cells.every((c) => !c.trim())) continue;
    totalRows += 1;
    const rowNumber = i + 1;

    const record: Record<string, string> = {};
    headers.forEach((h, idx) => {
      if (h) record[h] = (cells[idx] ?? '').trim();
    });

    const rawName = record['name'] || null;

    // Resolve team
    let resolvedTeamId = '';
    if (record['owner_team_id']) {
      const match = teamById.get(record['owner_team_id']);
      if (!match) {
        errors.push({
          row_number: rowNumber,
          field: 'owner_team_id',
          message: 'Team ID not found in your organization.',
          raw_name: rawName,
        });
        continue;
      }
      resolvedTeamId = match.id;
    } else if (record['owner_team_slug']) {
      const match = teamBySlug.get(record['owner_team_slug'].toLowerCase());
      if (!match) {
        errors.push({
          row_number: rowNumber,
          field: 'owner_team_slug',
          message: `Team slug "${record['owner_team_slug']}" not found in your organization.`,
          raw_name: rawName,
        });
        continue;
      }
      resolvedTeamId = match.id;
    } else {
      errors.push({
        row_number: rowNumber,
        field: 'owner_team_id',
        message: 'Either owner_team_id or owner_team_slug is required.',
        raw_name: rawName,
      });
      continue;
    }

    if (!canMutateAssetForTeam(caller, resolvedTeamId)) {
      errors.push({
        row_number: rowNumber,
        field: 'owner_team_id',
        message: 'You are not authorized to import assets into this team.',
        raw_name: rawName,
      });
      continue;
    }

    const critStr = record['criticality'] ?? '';
    const criticality = critStr === '' ? 3 : Number(critStr);
    if (!Number.isInteger(criticality) || criticality < 1 || criticality > 5) {
      errors.push({
        row_number: rowNumber,
        field: 'criticality',
        message: 'Criticality must be an integer between 1 and 5.',
        raw_name: rawName,
      });
      continue;
    }

    const boolParsed = parseBooleanCell(record['internet_exposed'] ?? '');
    if (boolParsed.error) {
      errors.push({
        row_number: rowNumber,
        field: 'internet_exposed',
        message: boolParsed.error,
        raw_name: rawName,
      });
      continue;
    }

    const tagsParsed = parseTagsText(record['tags'] ?? '');
    if (tagsParsed.error) {
      errors.push({
        row_number: rowNumber,
        field: 'tags',
        message: tagsParsed.error,
        raw_name: rawName,
      });
      continue;
    }

    const rawType = (record['type'] ?? '').toLowerCase();
    const rawEnv = (record['environment'] ?? '').toLowerCase();

    const candidate: AssetFormValues = {
      name: record['name'] ?? '',
      type: rawType as AssetType,
      hostname: record['hostname'] ?? '',
      ip: record['ip'] ?? '',
      environment: rawEnv as AssetEnvironment,
      criticality,
      internet_exposed: boolParsed.value,
      owner_team_id: resolvedTeamId,
      tags: tagsParsed.tags,
    };

    const formErrors = validateAssetForm(candidate, existingAssets, null);
    const firstErrEntry = Object.entries(formErrors)[0];
    if (firstErrEntry) {
      errors.push({
        row_number: rowNumber,
        field: firstErrEntry[0],
        message: firstErrEntry[1] ?? 'Invalid value.',
        raw_name: rawName,
      });
      continue;
    }

    const lowered = candidate.name.trim().toLowerCase();
    if (seenNames.has(lowered)) {
      errors.push({
        row_number: rowNumber,
        field: 'name',
        message: `Duplicate asset name "${candidate.name}" inside CSV batch.`,
        raw_name: candidate.name,
      });
      continue;
    }

    seenNames.add(lowered);
    validRows.push({ rowNumber, values: candidate });
  }

  return {
    headerError: null,
    totalRows,
    validRows,
    errors,
  };
}

export const CSV_TEMPLATE_CONTENT = [
  'name,type,hostname,ip,environment,criticality,internet_exposed,owner_team_slug,tags',
  'edge-waf-02,host,waf-02.example.internal,203.0.113.52,prod,5,true,platform-security,tier=edge;region=ap-south-1',
  'billing-worker-01,container,billing-worker.internal,10.24.6.18,staging,3,false,platform-security,service=billing',
].join('\n');

export const SAMPLE_MIXED_CSV = [
  'name,type,hostname,ip,environment,criticality,internet_exposed,owner_team_slug,tags',
  'edge-waf-02,host,waf-02.example.internal,203.0.113.52,prod,5,true,platform-security,tier=edge;region=ap-south-1',
  'eks-vault-sidecar,container,vault-sidecar.internal,10.24.4.88,prod,4,false,cloud-infrastructure,"{""cluster"":""prod-eks"",""compliance"":""soc2""}"',
  'bad-ip-server,host,broken.internal,999.10.20.1,prod,3,false,platform-security,tier=app',
  'bad-crit-service,application,svc.example.internal,10.24.9.12,staging,7,true,platform-security,owner=sec',
].join('\n');
