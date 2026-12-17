import type {
  AssetEnvironment,
  AssetFormValues,
  AssetRecord,
  AssetType,
  CsvImportRowError,
  TeamRecord,
  UserSummary,
} from '../types/api';
import { canMutateAssetForTeam, parseTagsText, validateAssetForm } from './assetValidation';

/** RFC-4180 aware CSV line tokenizer preserving quoted commas and escaped quotes. */
export function parseCsvMatrix(csvText: string): string[][] {
  const normalized = csvText.replace(/^\uFEFF/, '');
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = '';
  let inQuotes = false;

  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized.charAt(i);
    const next = normalized.charAt(i + 1);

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

    const rawName = record.name || null;

    let resolvedTeamId = '';
    if (record.owner_team_id) {
      const match = teamById.get(record.owner_team_id);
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
    } else if (record.owner_team_slug) {
      const match = teamBySlug.get(record.owner_team_slug.toLowerCase());
      if (!match) {
        errors.push({
          row_number: rowNumber,
          field: 'owner_team_slug',
          message: `Team slug "${record.owner_team_slug}" not found in your organization.`,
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

    const critStr = record.criticality ?? '';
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

    const boolParsed = parseBooleanCell(record.internet_exposed ?? '');
    if (boolParsed.error) {
      errors.push({
        row_number: rowNumber,
        field: 'internet_exposed',
        message: boolParsed.error,
        raw_name: rawName,
      });
      continue;
    }

    const tagsParsed = parseTagsText(record.tags ?? '');
    if (tagsParsed.error) {
      errors.push({
        row_number: rowNumber,
        field: 'tags',
        message: tagsParsed.error,
        raw_name: rawName,
      });
      continue;
    }

    const rawType = (record.type ?? '').toLowerCase();
    const rawEnv = (record.environment ?? '').toLowerCase();

    const candidate: AssetFormValues = {
      name: record.name ?? '',
      type: rawType as AssetType,
      hostname: record.hostname ?? '',
      ip: record.ip ?? '',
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
        message: firstErrEntry[1],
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
