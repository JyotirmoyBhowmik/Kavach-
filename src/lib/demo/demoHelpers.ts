import type {
  AssetEnvironment,
  AssetType,
  GenericMappingPreviewFinding,
  GenericMappingPreviewResponse,
  Severity,
} from '../../types/api';
import {
  validateGenericConnectorConfigClient,
  validateSafeJsonPathClient,
} from '../connectorDomain';

function safeStringifyScalar(val: unknown): string {
  if (val === null || val === undefined) return '';
  if (typeof val === 'string') return val;
  if (typeof val === 'number' || typeof val === 'boolean') return String(val);
  return '';
}

function evalSafeJsonPathDemo(doc: unknown, expression: string): unknown[] {
  const err = validateSafeJsonPathClient(expression);
  if (err) {
    throw new Error(err);
  }
  const expr = expression.trim();
  let current: unknown[] = [doc];
  let pos = 1;
  while (pos < expr.length) {
    const ch = expr.charAt(pos);
    if (ch === '.') {
      pos += 1;
      const start = pos;
      while (pos < expr.length && /[A-Za-z0-9_-]/.test(expr.charAt(pos))) pos += 1;
      const key = expr.slice(start, pos);
      const next: unknown[] = [];
      for (const node of current) {
        if (
          node &&
          typeof node === 'object' &&
          !Array.isArray(node) &&
          Object.prototype.hasOwnProperty.call(node, key)
        ) {
          next.push((node as Record<string, unknown>)[key]);
        }
      }
      current = next;
    } else if (ch === '[') {
      pos += 1;
      if (expr.charAt(pos) === '*') {
        const next: unknown[] = [];
        for (const node of current) {
          if (Array.isArray(node)) {
            const items: unknown[] = node;
            next.push(...items);
          }
        }
        current = next;
        pos += 2;
      } else if (expr.charAt(pos) === "'" || expr.charAt(pos) === '"') {
        const quote = expr.charAt(pos);
        pos += 1;
        const start = pos;
        while (pos < expr.length && expr.charAt(pos) !== quote) pos += 1;
        const key = expr.slice(start, pos);
        pos += 2;
        const next: unknown[] = [];
        for (const node of current) {
          if (
            node &&
            typeof node === 'object' &&
            !Array.isArray(node) &&
            Object.prototype.hasOwnProperty.call(node, key)
          ) {
            next.push((node as Record<string, unknown>)[key]);
          }
        }
        current = next;
      } else {
        const start = pos;
        while (pos < expr.length && /\d/.test(expr.charAt(pos))) pos += 1;
        const idx = Number.parseInt(expr.slice(start, pos), 10);
        pos += 1;
        const next: unknown[] = [];
        for (const node of current) {
          if (Array.isArray(node) && idx >= 0 && idx < node.length) {
            next.push(node[idx]);
          }
        }
        current = next;
      }
    }
  }
  return current;
}

/** Dev-only demo fallback preview mirroring POST /api/v1/connectors/generic/preview. */
export function runLocalDemoGenericPreview(input: {
  mapping: Record<string, unknown>;
  sample_payload: unknown;
  payload_format: 'json' | 'csv';
  csv_delimiter?: string;
}): GenericMappingPreviewResponse {
  const err = validateGenericConnectorConfigClient({
    mode: 'webhook',
    mapping: input.mapping,
  });
  if (err) {
    throw new Error(err);
  }
  const rawRecordsPath = safeStringifyScalar(input.mapping.records_path).trim();
  const recordsPath = rawRecordsPath || '$';
  const fm = (input.mapping.field_mapping ?? {}) as Record<string, string>;
  const rows: Record<string, unknown>[] = [];
  if (input.payload_format === 'csv') {
    const text = safeStringifyScalar(input.sample_payload);
    const delim = input.csv_delimiter || ',';
    const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
    const headerLine = lines[0];
    if (lines.length >= 2 && headerLine !== undefined) {
      const headers = headerLine.split(delim).map((h) => h.trim());
      for (const line of lines.slice(1)) {
        const cols = line.split(delim);
        const rec: Record<string, unknown> = {};
        headers.forEach((h, i) => {
          rec[h] = (cols[i] ?? '').trim();
        });
        rows.push(rec);
      }
    }
  } else {
    const parsed =
      typeof input.sample_payload === 'string'
        ? (JSON.parse(input.sample_payload) as unknown)
        : input.sample_payload;
    const matches = evalSafeJsonPathDemo(parsed, recordsPath);
    for (const item of matches) {
      if (Array.isArray(item)) {
        for (const sub of item) {
          if (sub && typeof sub === 'object' && !Array.isArray(sub)) {
            rows.push(sub as Record<string, unknown>);
          }
        }
      } else if (item && typeof item === 'object') {
        rows.push(item as Record<string, unknown>);
      }
    }
  }

  const pickStr = (row: Record<string, unknown>, field: string): string | null => {
    const expr = fm[field];
    if (!expr) return null;
    const vals = evalSafeJsonPathDemo(row, expr);
    const first = vals.find((v) => safeStringifyScalar(v).trim() !== '');
    return first === undefined ? null : safeStringifyScalar(first).trim();
  };

  const findings: GenericMappingPreviewFinding[] = [];
  const errors: string[] = [];
  const rawEnvStr = safeStringifyScalar(input.mapping.default_environment);
  const defaultEnv: AssetEnvironment =
    rawEnvStr === 'staging' || rawEnvStr === 'dev' ? rawEnvStr : 'prod';
  const rawTypeStr = safeStringifyScalar(input.mapping.default_asset_type);
  const defaultAssetType: AssetType =
    rawTypeStr === 'application' || rawTypeStr === 'container' || rawTypeStr === 'cloud_resource'
      ? rawTypeStr
      : 'host';

  rows.slice(0, 25).forEach((row, idx) => {
    const fid = pickStr(row, 'source_finding_id');
    const title = pickStr(row, 'title');
    const hostname = pickStr(row, 'hostname');
    const fqdn = pickStr(row, 'fqdn');
    const ip = pickStr(row, 'ip_address');
    const assetName = pickStr(row, 'asset_name') ?? hostname ?? fqdn ?? ip;
    if (!fid || !title || !assetName) {
      errors.push(
        `Record #${String(idx + 1)}: missing source_finding_id, title, or asset identifier.`,
      );
      return;
    }
    const rawSev = (pickStr(row, 'severity') ?? 'medium').toLowerCase();
    const severity: Severity = (
      ['critical', 'high', 'medium', 'low', 'info'].includes(rawSev) ? rawSev : 'medium'
    ) as Severity;
    const rawState = (pickStr(row, 'status') ?? 'open').toLowerCase();
    const state = ['closed', 'fixed', 'resolved', 'remediated'].includes(rawState)
      ? 'fixed'
      : rawState === 'reopened'
        ? 'reopened'
        : ['expired', 'stale'].includes(rawState)
          ? 'stale'
          : 'open';
    const cvssRaw = pickStr(row, 'cvss_score');
    const cvssNum = cvssRaw !== null && !Number.isNaN(Number(cvssRaw)) ? Number(cvssRaw) : null;
    const identifiers: { kind: string; value: string }[] = [];
    if (hostname) identifiers.push({ kind: 'hostname', value: hostname.toLowerCase() });
    if (fqdn) identifiers.push({ kind: 'fqdn', value: fqdn.toLowerCase() });
    if (ip) identifiers.push({ kind: 'ip', value: ip });
    findings.push({
      source: 'generic',
      source_finding_id: fid,
      title,
      severity,
      state,
      cve_id: pickStr(row, 'cve_id')?.toUpperCase() ?? null,
      cvss_score: cvssNum,
      asset_name: assetName,
      hostname,
      ip,
      fqdn,
      asset_type: defaultAssetType,
      environment: defaultEnv,
      identifiers,
      remediation: pickStr(row, 'remediation'),
    });
  });

  return {
    total_extracted: rows.length,
    preview_count: findings.length,
    failed_count: errors.length,
    findings,
    errors,
    payload_sha256: 'demo-preview-sha256-000000000000000000000000000000000000000000000',
  };
}
