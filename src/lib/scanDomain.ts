import { isValidHostname, isValidIpAddress, parseCsvMatrix } from './assetDomain';
import type {
  AssetEnvironment,
  AssetRecord,
  AssetType,
  FindingStatus,
  IngestedFindingSummary,
  Role,
  ScanErrorEntry,
  ScannerType,
  ScanRecord,
  ScanStatus,
  ScanType,
  Severity,
  UserSummary,
} from '../types/api';

export const MAX_SCAN_UPLOAD_BYTES = 10 * 1024 * 1024; // 10 MiB

export const SCANNER_OPTIONS: readonly {
  value: ScannerType;
  label: string;
  extensions: readonly string[];
  accept: string;
  description: string;
}[] = [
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
];

export const SCAN_STATUS_LABELS: Record<ScanStatus, string> = {
  queued: 'Queued',
  processing: 'Processing',
  completed: 'Completed',
  completed_with_errors: 'Completed with Errors',
  failed: 'Failed',
};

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
  const s = String(raw ?? '')
    .trim()
    .toLowerCase();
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

export function validateScanFileInput(params: {
  filename: string;
  content: string;
  scanner: ScannerType;
  sizeBytes?: number;
}): string | null {
  const byteSize = params.sizeBytes ?? new TextEncoder().encode(params.content).byteLength;
  if (byteSize === 0 || !params.content.trim()) {
    return 'Scan file is empty. Upload a file or load a sample scan.';
  }
  if (byteSize > MAX_SCAN_UPLOAD_BYTES) {
    return 'Scan file exceeds the maximum 10 MiB upload size limit.';
  }

  const safeName = sanitizeDisplayFilename(params.filename);
  const dotIdx = safeName.lastIndexOf('.');
  const ext = dotIdx >= 0 ? safeName.slice(dotIdx).toLowerCase() : '';
  const spec = SCANNER_OPTIONS.find((item) => item.value === params.scanner);
  if (!spec || !spec.extensions.includes(ext)) {
    return `Extension "${ext || '(none)'}" is not valid for ${params.scanner} scans. Allowed: ${spec?.extensions.join(', ')}.`;
  }

  if (params.content.includes('\u0000')) {
    return 'Binary null bytes are not permitted in scan uploads.';
  }

  const trimmed = params.content.trimStart();
  if (params.scanner === 'nessus') {
    if (!trimmed.startsWith('<')) {
      return 'Nessus scan files must contain XML starting with "<".';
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

function parsePort(raw: unknown): number | null {
  if (raw === null || raw === undefined || raw === '') return null;
  const n = Number(raw);
  if (!Number.isInteger(n) || n <= 0 || n > 65535) return null;
  return n;
}

export function parseGenericCsvScan(content: string): ParsedScanOutput {
  const matrix = parseCsvMatrix(content);
  const headers = (matrix[0] ?? []).map((h) => h.trim().toLowerCase());
  const headerSet = new Set(headers.filter(Boolean));
  const hasAsset = ['asset_name', 'asset', 'hostname', 'ip'].some((c) => headerSet.has(c));
  const hasVuln = ['vulnerability_id', 'cve', 'cve_id', 'plugin_id', 'rule_id'].some((c) =>
    headerSet.has(c),
  );
  if (!hasAsset || !hasVuln || !headerSet.has('title')) {
    return {
      fatalError:
        'Generic CSV requires an asset column (asset_name/hostname/ip), a vulnerability_id/cve column, and a title column.',
      scannedAssets: [],
      findings: [],
      errors: [],
    };
  }

  const findings: ParsedScanFinding[] = [];
  const errors: ScanErrorEntry[] = [];
  const assetMap = new Map<string, ParsedScanAsset>();

  for (let i = 1; i < matrix.length; i += 1) {
    const cells = matrix[i] ?? [];
    if (cells.every((c) => !c.trim())) continue;
    const rowNum = i + 1;
    const row: Record<string, string> = {};
    headers.forEach((h, idx) => {
      if (h) row[h] = (cells[idx] ?? '').trim();
    });

    const assetName = row['asset_name'] || row['asset'] || row['hostname'] || row['ip'] || '';
    const vulnId =
      row['vulnerability_id'] || row['cve'] || row['cve_id'] || row['plugin_id'] || row['rule_id'] || '';
    const title = row['title'] || '';

    if (!assetName) {
      errors.push({ record_index: rowNum, message: 'Missing asset identifier.', context: null });
      continue;
    }
    if (!vulnId) {
      errors.push({
        record_index: rowNum,
        message: 'Missing vulnerability_id / cve.',
        context: assetName,
      });
      continue;
    }
    if (!title) {
      errors.push({ record_index: rowNum, message: 'Missing vulnerability title.', context: vulnId });
      continue;
    }

    const rawIp = row['ip'] ?? '';
    if (rawIp && !isValidIpAddress(rawIp)) {
      errors.push({
        record_index: rowNum,
        message: `Invalid IP address "${rawIp}".`,
        context: assetName,
      });
      continue;
    }

    const rawHost = row['hostname'] ?? '';
    const hostname = rawHost && isValidHostname(rawHost) ? rawHost.toLowerCase() : null;
    const validType = (['host', 'application', 'container', 'cloud_resource'] as const).find(
      (t) => t === (row['asset_type'] ?? '').toLowerCase(),
    );
    const validEnv = (['prod', 'staging', 'dev'] as const).find(
      (e) => e === (row['environment'] ?? '').toLowerCase(),
    );

    const asset: ParsedScanAsset = {
      name: assetName.slice(0, 160),
      assetType: validType ?? 'host',
      hostname,
      ip: rawIp || null,
      environment: validEnv ?? null,
      tags: { source_scanner: 'csv' },
    };
    assetMap.set(asset.name.toLowerCase(), asset);

    findings.push({
      recordIndex: rowNum,
      asset,
      vulnerabilityExternalId: vulnId.slice(0, 160),
      title: title.slice(0, 300),
      severity: normalizeSeverity(row['severity']),
      port: parsePort(row['port']),
      protocol: row['protocol'] || null,
      location: row['location'] || null,
      evidence: row['evidence'] || null,
    });
  }

  return {
    fatalError: null,
    scannedAssets: Array.from(assetMap.values()),
    findings,
    errors,
  };
}

function extractXmlTag(block: string, tagName: string): string | null {
  const re = new RegExp(`<${tagName}\\b[^>]*>([\\s\\S]*?)<\\/${tagName}>`, 'i');
  const match = re.exec(block);
  return match?.[1]?.trim() || null;
}

function extractXmlAttr(openTag: string, attrName: string): string | null {
  const re = new RegExp(`${attrName}\\s*=\\s*"([^"]*)"`, 'i');
  const match = re.exec(openTag);
  return match?.[1]?.trim() || null;
}

export function parseNessusXmlScan(content: string): ParsedScanOutput {
  if (/<!\s*(DOCTYPE|ENTITY)\b/i.test(content)) {
    return {
      fatalError: 'XML DTD and ENTITY declarations are strictly forbidden.',
      scannedAssets: [],
      findings: [],
      errors: [],
    };
  }
  if (!/<NessusClientData_v2\b/i.test(content)) {
    return {
      fatalError: 'XML root element must be <NessusClientData_v2>.',
      scannedAssets: [],
      findings: [],
      errors: [],
    };
  }

  const hostRe = /<ReportHost\b([^>]*)>([\s\S]*?)<\/ReportHost>/gi;
  const scannedAssets: ParsedScanAsset[] = [];
  const findings: ParsedScanFinding[] = [];
  const errors: ScanErrorEntry[] = [];
  let recordIdx = 0;

  let hostMatch: RegExpExecArray | null = hostRe.exec(content);
  while (hostMatch !== null) {
    const hostAttrs = hostMatch[1] ?? '';
    const hostBody = hostMatch[2] ?? '';
    const hostAttrName = extractXmlAttr(hostAttrs, 'name') ?? '';

    const props: Record<string, string> = {};
    const propRe = /<tag\s+name="([^"]+)">([\s\S]*?)<\/tag>/gi;
    let propMatch: RegExpExecArray | null = propRe.exec(hostBody);
    while (propMatch !== null) {
      props[(propMatch[1] ?? '').trim().toLowerCase()] = (propMatch[2] ?? '').trim();
      propMatch = propRe.exec(hostBody);
    }

    const candidateIp = props['host-ip'] || hostAttrName;
    const ip = candidateIp && isValidIpAddress(candidateIp) ? candidateIp : null;
    const candidateFqdn = props['host-fqdn'] || props['hostname'] || hostAttrName;
    const hostname =
      candidateFqdn && isValidHostname(candidateFqdn) ? candidateFqdn.toLowerCase() : null;
    const assetName = (hostname || hostAttrName || ip || '').trim();

    if (!assetName) {
      errors.push({
        record_index: recordIdx + 1,
        message: 'ReportHost missing name, FQDN, and host-ip.',
        context: null,
      });
      hostMatch = hostRe.exec(content);
      continue;
    }

    const asset: ParsedScanAsset = {
      name: assetName.slice(0, 160),
      assetType: 'host',
      hostname,
      ip,
      environment: null,
      tags: props['operating-system']
        ? { source_scanner: 'nessus', os: props['operating-system'].slice(0, 80) }
        : { source_scanner: 'nessus' },
    };
    scannedAssets.push(asset);

    const itemRe = /<ReportItem\b([^>]*)(?:\/>|>([\s\S]*?)<\/ReportItem>)/gi;
    let itemMatch: RegExpExecArray | null = itemRe.exec(hostBody);
    while (itemMatch !== null) {
      recordIdx += 1;
      const itemAttrs = itemMatch[1] ?? '';
      const itemBody = itemMatch[2] ?? '';
      const pluginId = extractXmlAttr(itemAttrs, 'pluginID');
      const pluginName = extractXmlAttr(itemAttrs, 'pluginName');

      if (!pluginId || !pluginName) {
        errors.push({
          record_index: recordIdx,
          message: 'ReportItem missing pluginID or pluginName.',
          context: assetName,
        });
        itemMatch = itemRe.exec(hostBody);
        continue;
      }

      const cve = extractXmlTag(itemBody, 'cve');
      const riskFactor = extractXmlTag(itemBody, 'risk_factor');
      const sevAttr = extractXmlAttr(itemAttrs, 'severity');
      const port = parsePort(extractXmlAttr(itemAttrs, 'port'));
      const protocol = extractXmlAttr(itemAttrs, 'protocol')?.toLowerCase() ?? null;
      const svcName = extractXmlAttr(itemAttrs, 'svc_name');

      findings.push({
        recordIndex: recordIdx,
        asset,
        vulnerabilityExternalId: (cve ? cve.toUpperCase() : `NESSUS-${pluginId}`).slice(0, 160),
        title: pluginName.slice(0, 300),
        severity: normalizeSeverity(riskFactor ?? sevAttr),
        port,
        protocol,
        location: svcName && port && protocol ? `${svcName}:${port}/${protocol}` : svcName,
        evidence: extractXmlTag(itemBody, 'plugin_output'),
      });
      itemMatch = itemRe.exec(hostBody);
    }

    hostMatch = hostRe.exec(content);
  }

  if (scannedAssets.length === 0) {
    return {
      fatalError: 'Nessus XML does not contain any <ReportHost> elements.',
      scannedAssets: [],
      findings: [],
      errors,
    };
  }

  return { fatalError: null, scannedAssets, findings, errors };
}

export function parseTrivyJsonScan(content: string): ParsedScanOutput {
  let payload: unknown;
  try {
    payload = JSON.parse(content);
  } catch {
    return {
      fatalError: 'Invalid JSON syntax in Trivy scan file.',
      scannedAssets: [],
      findings: [],
      errors: [],
    };
  }

  if (
    !payload ||
    typeof payload !== 'object' ||
    !Array.isArray((payload as { Results?: unknown }).Results)
  ) {
    return {
      fatalError: 'Trivy JSON must be an object containing a "Results" array.',
      scannedAssets: [],
      findings: [],
      errors: [],
    };
  }

  const obj = payload as { ArtifactName?: unknown; ArtifactType?: unknown; Results: unknown[] };
  const artifactName = String(obj.ArtifactName ?? '').trim();
  if (!artifactName) {
    return {
      fatalError: 'Trivy JSON is missing required "ArtifactName".',
      scannedAssets: [],
      findings: [],
      errors: [],
    };
  }

  const rawType = String(obj.ArtifactType ?? 'container_image').toLowerCase();
  const assetType: AssetType =
    rawType === 'filesystem' || rawType === 'repository'
      ? 'application'
      : rawType === 'kubernetes' || rawType === 'aws'
        ? 'cloud_resource'
        : 'container';

  const asset: ParsedScanAsset = {
    name: artifactName.slice(0, 160),
    assetType,
    hostname: null,
    ip: null,
    environment: null,
    tags: { source_scanner: 'trivy', artifact_type: rawType.slice(0, 64) },
  };

  const findings: ParsedScanFinding[] = [];
  const errors: ScanErrorEntry[] = [];
  let recordIdx = 0;

  for (const res of obj.Results) {
    if (!res || typeof res !== 'object') {
      recordIdx += 1;
      errors.push({ record_index: recordIdx, message: 'Non-object Trivy result entry.', context: null });
      continue;
    }
    const resObj = res as {
      Target?: unknown;
      Vulnerabilities?: unknown;
      Misconfigurations?: unknown;
    };
    const target = String(resObj.Target ?? artifactName);

    if (Array.isArray(resObj.Vulnerabilities)) {
      for (const v of resObj.Vulnerabilities) {
        recordIdx += 1;
        if (!v || typeof v !== 'object') continue;
        const vuln = v as Record<string, unknown>;
        const vulnId = String(vuln['VulnerabilityID'] ?? '').trim();
        if (!vulnId) {
          errors.push({
            record_index: recordIdx,
            message: 'Trivy vulnerability missing VulnerabilityID.',
            context: target,
          });
          continue;
        }
        const pkg = String(vuln['PkgName'] ?? '').trim();
        const installed = String(vuln['InstalledVersion'] ?? '').trim();
        const fixed = String(vuln['FixedVersion'] ?? '').trim();

        findings.push({
          recordIndex: recordIdx,
          asset,
          vulnerabilityExternalId: vulnId.slice(0, 160),
          title: String(vuln['Title'] ?? `${vulnId} in ${pkg || target}`).slice(0, 300),
          severity: normalizeSeverity(vuln['Severity']),
          port: null,
          protocol: null,
          location: (pkg ? `${target} (${pkg}@${installed})` : target).slice(0, 512),
          evidence: `Installed: ${installed || 'unknown'}; Fixed: ${fixed || 'none'}`,
        });
      }
    }

    if (Array.isArray(resObj.Misconfigurations)) {
      for (const m of resObj.Misconfigurations) {
        recordIdx += 1;
        if (!m || typeof m !== 'object') continue;
        const mc = m as Record<string, unknown>;
        const mcId = String(mc['ID'] ?? '').trim();
        if (!mcId || String(mc['Status'] ?? 'FAIL').toUpperCase() === 'PASS') continue;
        findings.push({
          recordIndex: recordIdx,
          asset,
          vulnerabilityExternalId: mcId.slice(0, 160),
          title: String(mc['Title'] ?? mcId).slice(0, 300),
          severity: normalizeSeverity(mc['Severity']),
          port: null,
          protocol: null,
          location: target.slice(0, 512),
          evidence: String(mc['Message'] ?? '').trim() || null,
        });
      }
    }
  }

  return { fatalError: null, scannedAssets: [asset], findings, errors };
}

export function parseNucleiScan(content: string): ParsedScanOutput {
  const trimmed = content.trim();
  const rawItems: Array<{ idx: number; entry?: unknown; rawLine?: string }> = [];

  if (trimmed.startsWith('[')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (!Array.isArray(parsed)) {
        return { fatalError: 'Invalid Nuclei JSON array.', scannedAssets: [], findings: [], errors: [] };
      }
      parsed.forEach((item, idx) => rawItems.push({ idx: idx + 1, entry: item }));
    } catch {
      return { fatalError: 'Malformed Nuclei JSON array.', scannedAssets: [], findings: [], errors: [] };
    }
  } else {
    trimmed.split(/\r?\n/).forEach((line, idx) => {
      const cleaned = line.trim();
      if (cleaned) rawItems.push({ idx: idx + 1, rawLine: cleaned });
    });
  }

  if (rawItems.length === 0) {
    return { fatalError: 'Nuclei file contains no records.', scannedAssets: [], findings: [], errors: [] };
  }

  const assetMap = new Map<string, ParsedScanAsset>();
  const findings: ParsedScanFinding[] = [];
  const errors: ScanErrorEntry[] = [];
  let validJsonCount = 0;

  for (const item of rawItems) {
    let parsedEntry = item.entry;
    if (item.rawLine !== undefined) {
      try {
        parsedEntry = JSON.parse(item.rawLine);
      } catch {
        errors.push({ record_index: item.idx, message: 'Malformed JSONL line.', context: null });
        continue;
      }
    }
    if (!parsedEntry || typeof parsedEntry !== 'object' || Array.isArray(parsedEntry)) {
      errors.push({ record_index: item.idx, message: 'Nuclei record must be a JSON object.', context: null });
      continue;
    }

    validJsonCount += 1;
    const rec = parsedEntry as Record<string, unknown>;
    const templateId = String(rec['template-id'] ?? rec['templateID'] ?? '').trim();
    const hostRaw = String(rec['host'] ?? rec['matched-at'] ?? '').trim();
    const info =
      rec['info'] && typeof rec['info'] === 'object'
        ? (rec['info'] as Record<string, unknown>)
        : {};

    if (!templateId || !hostRaw) {
      errors.push({
        record_index: item.idx,
        message: 'Nuclei record missing required template-id or host.',
        context: templateId || hostRaw || null,
      });
      continue;
    }

    let hostname: string | null = null;
    let port: number | null = null;
    let protocol: string | null = null;
    try {
      const url = new URL(hostRaw.includes('://') ? hostRaw : `https://${hostRaw}`);
      hostname = isValidHostname(url.hostname) ? url.hostname.toLowerCase() : null;
      port = parsePort(url.port);
      protocol = url.protocol.replace(':', '') || null;
    } catch {
      hostname = isValidHostname(hostRaw) ? hostRaw.toLowerCase() : null;
    }

    const rawIp = String(rec['ip'] ?? '').trim();
    const ip = rawIp && isValidIpAddress(rawIp) ? rawIp : null;
    const assetName = hostname || ip || hostRaw;

    const asset: ParsedScanAsset = {
      name: assetName.slice(0, 160),
      assetType: hostRaw.includes('://') ? 'application' : 'host',
      hostname,
      ip,
      environment: null,
      tags: { source_scanner: 'nuclei' },
    };
    assetMap.set(asset.name.toLowerCase(), asset);

    const classification =
      info['classification'] && typeof info['classification'] === 'object'
        ? (info['classification'] as Record<string, unknown>)
        : {};
    const cveRaw = classification['cve-id'];
    const externalId =
      Array.isArray(cveRaw) && cveRaw.length > 0
        ? String(cveRaw[0]).toUpperCase()
        : typeof cveRaw === 'string' && cveRaw.trim()
          ? cveRaw.trim().toUpperCase()
          : `NUCLEI-${templateId}`;

    findings.push({
      recordIndex: item.idx,
      asset,
      vulnerabilityExternalId: externalId.slice(0, 160),
      title: String(info['name'] ?? templateId).slice(0, 300),
      severity: normalizeSeverity(info['severity']),
      port,
      protocol,
      location: String(rec['matched-at'] ?? hostRaw).slice(0, 512),
      evidence: String(rec['matcher-name'] ?? '').trim() || null,
    });
  }

  if (validJsonCount === 0) {
    return {
      fatalError: 'No valid JSON objects found in Nuclei scan file.',
      scannedAssets: [],
      findings: [],
      errors,
    };
  }

  return {
    fatalError: null,
    scannedAssets: Array.from(assetMap.values()),
    findings,
    errors,
  };
}

export function parseSarifScan(content: string): ParsedScanOutput {
  let payload: unknown;
  try {
    payload = JSON.parse(content);
  } catch {
    return { fatalError: 'Invalid JSON syntax in SARIF file.', scannedAssets: [], findings: [], errors: [] };
  }

  if (
    !payload ||
    typeof payload !== 'object' ||
    !Array.isArray((payload as { runs?: unknown }).runs) ||
    (payload as { runs: unknown[] }).runs.length === 0
  ) {
    return {
      fatalError: 'SARIF report must contain a non-empty "runs" array.',
      scannedAssets: [],
      findings: [],
      errors: [],
    };
  }

  const assetMap = new Map<string, ParsedScanAsset>();
  const findings: ParsedScanFinding[] = [];
  const errors: ScanErrorEntry[] = [];
  let recordIdx = 0;

  for (const run of (payload as { runs: unknown[] }).runs) {
    if (!run || typeof run !== 'object') continue;
    const runObj = run as Record<string, unknown>;
    const tool = (runObj['tool'] as Record<string, unknown> | undefined) ?? {};
    const driver = (tool['driver'] as Record<string, unknown> | undefined) ?? {};
    const toolName = String(driver['name'] ?? 'sast-tool').trim();

    const rulesById = new Map<string, Record<string, unknown>>();
    if (Array.isArray(driver['rules'])) {
      for (const r of driver['rules']) {
        if (r && typeof r === 'object' && (r as Record<string, unknown>)['id']) {
          rulesById.set(String((r as Record<string, unknown>)['id']), r as Record<string, unknown>);
        }
      }
    }

    let repoName = '';
    const vcp = runObj['versionControlProvenance'];
    if (Array.isArray(vcp) && vcp[0] && typeof vcp[0] === 'object') {
      const uri = String((vcp[0] as Record<string, unknown>)['repositoryUri'] ?? '')
        .trim()
        .replace(/\/+$/, '');
      if (uri) {
        repoName = (uri.split('/').pop() ?? '').replace(/\.git$/, '');
      }
    }
    if (!repoName) repoName = `${toolName.toLowerCase()}-repository`;

    const asset: ParsedScanAsset = {
      name: repoName.slice(0, 160),
      assetType: 'application',
      hostname: null,
      ip: null,
      environment: null,
      tags: { source_scanner: 'sarif', tool: toolName.slice(0, 64) },
    };
    assetMap.set(asset.name.toLowerCase(), asset);

    const results = runObj['results'];
    if (!Array.isArray(results)) continue;

    for (const item of results) {
      recordIdx += 1;
      if (!item || typeof item !== 'object') continue;
      const itemObj = item as Record<string, unknown>;
      const ruleId = String(itemObj['ruleId'] ?? '').trim();
      if (!ruleId) {
        errors.push({
          record_index: recordIdx,
          message: 'SARIF result missing required ruleId.',
          context: repoName,
        });
        continue;
      }

      const rule = rulesById.get(ruleId) ?? {};
      const ruleProps = (rule['properties'] as Record<string, unknown> | undefined) ?? {};
      const itemProps = (itemObj['properties'] as Record<string, unknown> | undefined) ?? {};
      const rawScore = itemProps['security-severity'] ?? ruleProps['security-severity'];
      const parsedScore = rawScore !== undefined ? Number(rawScore) : null;
      const severity =
        severityFromCvss(parsedScore !== null && !Number.isNaN(parsedScore) ? parsedScore : null) ??
        normalizeSeverity(itemObj['level']);

      const shortDesc = rule['shortDescription'] as { text?: string } | undefined;
      const msg = itemObj['message'] as { text?: string } | undefined;
      const title = shortDesc?.text || String(rule['name'] ?? '') || msg?.text || ruleId;

      let location: string | null = null;
      const locations = itemObj['locations'];
      if (Array.isArray(locations) && locations[0] && typeof locations[0] === 'object') {
        const phys = (locations[0] as Record<string, unknown>)['physicalLocation'] as
          | Record<string, unknown>
          | undefined;
        const uri = (phys?.['artifactLocation'] as { uri?: string } | undefined)?.uri;
        const line = (phys?.['region'] as { startLine?: number } | undefined)?.startLine;
        if (uri) location = line ? `${uri}:${line}` : uri;
      }

      findings.push({
        recordIndex: recordIdx,
        asset,
        vulnerabilityExternalId: `SARIF-${ruleId}`.slice(0, 160),
        title: String(title).slice(0, 300),
        severity,
        port: null,
        protocol: null,
        location: location ? location.slice(0, 512) : null,
        evidence: msg?.text ?? null,
      });
    }
  }

  return {
    fatalError: null,
    scannedAssets: Array.from(assetMap.values()),
    findings,
    errors,
  };
}

export function parseScanContent(scanner: ScannerType, content: string): ParsedScanOutput {
  switch (scanner) {
    case 'csv':
      return parseGenericCsvScan(content);
    case 'nessus':
      return parseNessusXmlScan(content);
    case 'trivy':
      return parseTrivyJsonScan(content);
    case 'nuclei':
      return parseNucleiScan(content);
    case 'sarif':
      return parseSarifScan(content);
  }
}

export interface PreviewIngestionInput {
  scanId: string;
  organizationId: string;
  ownerTeamId: string;
  uploadedByUserId: string;
  scanner: ScannerType;
  scanType: ScanType;
  defaultEnvironment: AssetEnvironment;
  filename: string;
  content: string;
  existingAssets: readonly AssetRecord[];
  existingFindings: readonly IngestedFindingSummary[];
  nowIso?: string;
}

export interface PreviewIngestionOutput {
  scan: ScanRecord;
  createdAssets: AssetRecord[];
  nextFindings: IngestedFindingSummary[];
}

function deterministicHex(input: string): string {
  let h1 = 0xdeadbeef ^ input.length;
  let h2 = 0x41c6ce57 ^ input.length;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  const partA = (h1 >>> 0).toString(16).padStart(8, '0');
  const partB = (h2 >>> 0).toString(16).padStart(8, '0');
  return `${partA}${partB}${partA}${partB}${partA}${partB}${partA}${partB}`;
}

export function ingestParsedScan(input: PreviewIngestionInput): PreviewIngestionOutput {
  const now = input.nowIso ?? new Date().toISOString();
  const safeName = sanitizeDisplayFilename(input.filename);
  const sizeBytes = new TextEncoder().encode(input.content).byteLength;
  const sha256 = deterministicHex(`${safeName}:${input.content}`);
  const parsed = parseScanContent(input.scanner, input.content);

  if (parsed.fatalError) {
    const failedScan: ScanRecord = {
      id: input.scanId,
      organization_id: input.organizationId,
      owner_team_id: input.ownerTeamId,
      uploaded_by_user_id: input.uploadedByUserId,
      scanner: input.scanner,
      scan_type: input.scanType,
      default_environment: input.defaultEnvironment,
      status: 'failed',
      original_filename: safeName,
      file_sha256: sha256,
      file_size_bytes: sizeBytes,
      total_records: 0,
      new_count: 0,
      updated_count: 0,
      reopened_count: 0,
      possibly_fixed_count: 0,
      failed_count: 1,
      assets_created_count: 0,
      error_log: [{ record_index: 0, message: parsed.fatalError, context: input.scanner }],
      celery_task_id: `celery-${input.scanId.slice(0, 8)}`,
      started_at: now,
      completed_at: now,
      created_at: now,
      updated_at: now,
    };
    return { scan: failedScan, createdAssets: [], nextFindings: [...input.existingFindings] };
  }

  const activeAssets = input.existingAssets.filter(
    (a) => a.organization_id === input.organizationId && !a.deleted_at,
  );
  const createdAssets: AssetRecord[] = [];
  const scannedAssetIds = new Set<string>();

  const matchOrCreateAsset = (ref: ParsedScanAsset): AssetRecord => {
    const allPool = [...activeAssets, ...createdAssets];
    const match = allPool.find(
      (a) =>
        a.name.toLowerCase() === ref.name.toLowerCase() ||
        (ref.hostname && a.hostname && a.hostname.toLowerCase() === ref.hostname.toLowerCase()) ||
        (ref.ip && a.ip && a.ip === ref.ip),
    );
    if (match) {
      scannedAssetIds.add(match.id);
      return match;
    }
    const created: AssetRecord = {
      id: `ast-scan-${input.scanId.slice(0, 6)}-${createdAssets.length + 1}`,
      organization_id: input.organizationId,
      owner_team_id: input.ownerTeamId,
      name: ref.name,
      type: ref.assetType,
      hostname: ref.hostname,
      ip: ref.ip,
      environment: ref.environment ?? input.defaultEnvironment,
      criticality: 3,
      internet_exposed: false,
      tags: { ...ref.tags },
      created_at: now,
      updated_at: now,
      deleted_at: null,
    };
    createdAssets.push(created);
    scannedAssetIds.add(created.id);
    return created;
  };

  for (const ref of parsed.scannedAssets) {
    matchOrCreateAsset(ref);
  }

  const nextFindings = input.existingFindings.map((f) => ({ ...f }));
  const seenFindingIds = new Set<string>();
  const seenDedupKeys = new Set<string>();

  let newCount = 0;
  let updatedCount = 0;
  let reopenedCount = 0;

  for (const rec of parsed.findings) {
    const asset = matchOrCreateAsset(rec.asset);
    const dedupKey = `${asset.id}|${rec.vulnerabilityExternalId}|${input.scanner}`;
    if (seenDedupKeys.has(dedupKey)) continue;
    seenDedupKeys.add(dedupKey);

    const existing = nextFindings.find(
      (f) =>
        f.organization_id === input.organizationId &&
        f.asset_id === asset.id &&
        f.vulnerability_external_id === rec.vulnerabilityExternalId &&
        f.scanner === input.scanner,
    );

    if (!existing) {
      const created: IngestedFindingSummary = {
        id: `fnd-${input.scanId.slice(0, 6)}-${nextFindings.length + 1}`,
        organization_id: input.organizationId,
        asset_id: asset.id,
        asset_name: asset.name,
        vulnerability_external_id: rec.vulnerabilityExternalId,
        title: rec.title,
        scanner: input.scanner,
        status: 'open',
        severity: rec.severity,
        port: rec.port,
        protocol: rec.protocol,
        location: rec.location,
        evidence: rec.evidence,
        first_seen_at: now,
        last_seen_at: now,
        last_scan_id: input.scanId,
        reopened_count: 0,
      };
      nextFindings.unshift(created);
      seenFindingIds.add(created.id);
      newCount += 1;
    } else {
      existing.last_seen_at = now;
      existing.last_scan_id = input.scanId;
      existing.severity = rec.severity;
      if (rec.port !== null) existing.port = rec.port;
      if (rec.protocol !== null) existing.protocol = rec.protocol;
      if (rec.location !== null) existing.location = rec.location;
      if (rec.evidence !== null) existing.evidence = rec.evidence;

      if (existing.status === 'fixed') {
        existing.status = 'reopened';
        existing.reopened_count += 1;
        reopenedCount += 1;
      } else {
        if (existing.status === 'possibly_fixed') {
          existing.status = 'open';
        }
        updatedCount += 1;
      }
      seenFindingIds.add(existing.id);
    }
  }

  let possiblyFixedCount = 0;
  if (input.scanType === 'full' && scannedAssetIds.size > 0) {
    const activeStatuses = new Set<FindingStatus>(['open', 'reopened', 'in_progress']);
    for (const finding of nextFindings) {
      if (
        finding.organization_id === input.organizationId &&
        scannedAssetIds.has(finding.asset_id) &&
        finding.scanner === input.scanner &&
        activeStatuses.has(finding.status) &&
        !seenFindingIds.has(finding.id)
      ) {
        finding.status = 'possibly_fixed';
        finding.last_scan_id = input.scanId;
        possiblyFixedCount += 1;
      }
    }
  }

  const failedCount = parsed.errors.length;
  const finalStatus: ScanStatus =
    failedCount === 0
      ? 'completed'
      : newCount + updatedCount + reopenedCount > 0
        ? 'completed_with_errors'
        : 'failed';

  const scan: ScanRecord = {
    id: input.scanId,
    organization_id: input.organizationId,
    owner_team_id: input.ownerTeamId,
    uploaded_by_user_id: input.uploadedByUserId,
    scanner: input.scanner,
    scan_type: input.scanType,
    default_environment: input.defaultEnvironment,
    status: finalStatus,
    original_filename: safeName,
    file_sha256: sha256,
    file_size_bytes: sizeBytes,
    total_records: parsed.findings.length + parsed.errors.length,
    new_count: newCount,
    updated_count: updatedCount,
    reopened_count: reopenedCount,
    possibly_fixed_count: possiblyFixedCount,
    failed_count: failedCount,
    assets_created_count: createdAssets.length,
    error_log: parsed.errors,
    celery_task_id: `celery-${input.scanId.slice(0, 8)}`,
    started_at: now,
    completed_at: now,
    created_at: now,
    updated_at: now,
  };

  return { scan, createdAssets, nextFindings };
}

export const SCAN_SAMPLE_FIXTURES: Record<ScannerType, { filename: string; content: string }> = {
  csv: {
    filename: 'perimeter-findings.csv',
    content: [
      'asset_name,hostname,ip,asset_type,environment,vulnerability_id,title,severity,cvss_score,port,protocol,location,remediation,evidence',
      'edge-api-gateway-01,gw-01.example.internal,203.0.113.10,host,prod,CVE-2024-21626,runc container breakout via leaked file descriptor,critical,8.6,443,tcp,/usr/bin/runc,Upgrade runc to 1.1.12+,runc 1.1.9 detected',
      'edge-api-gateway-01,gw-01.example.internal,203.0.113.10,host,prod,CVE-2024-6387,OpenSSH regreSSHion signal handler race condition,high,8.1,22,tcp,sshd,Upgrade OpenSSH to 9.8p1+,SSH-2.0-OpenSSH_9.3p1',
      'bad-ip-row,broken.internal,999.999.1.1,host,staging,CVE-2024-0001,Invalid IP row captured in error log,medium,5.3,80,tcp,/,Fix IP,n/a',
    ].join('\n'),
  },
  nessus: {
    filename: 'weekly-perimeter.nessus',
    content: `<?xml version="1.0" encoding="UTF-8"?>
<NessusClientData_v2>
  <Report name="Weekly Perimeter Scan">
    <ReportHost name="gw-01.example.internal">
      <HostProperties>
        <tag name="host-ip">203.0.113.10</tag>
        <tag name="host-fqdn">gw-01.example.internal</tag>
        <tag name="operating-system">Ubuntu Linux 22.04</tag>
      </HostProperties>
      <ReportItem port="443" svc_name="https" protocol="tcp" severity="3" pluginID="195060" pluginName="TLS 1.0 / 1.1 Deprecated Protocol Enabled">
        <risk_factor>High</risk_factor>
        <cve>CVE-2023-4863</cve>
        <plugin_output>Accepted TLSv1.1 cipher ECDHE-RSA-AES128-SHA</plugin_output>
      </ReportItem>
      <ReportItem port="443" svc_name="https" protocol="tcp" severity="2" pluginID="142960" pluginName="HSTS Missing From HTTPS Server">
        <risk_factor>Medium</risk_factor>
        <plugin_output>Strict-Transport-Security header not returned</plugin_output>
      </ReportItem>
    </ReportHost>
    <ReportHost name="10.24.80.15">
      <HostProperties>
        <tag name="host-ip">10.24.80.15</tag>
        <tag name="host-fqdn">bastion-02.example.internal</tag>
      </HostProperties>
      <ReportItem port="22" svc_name="ssh" protocol="tcp" severity="3" pluginID="199201" pluginName="OpenSSH Pre-Auth Race Condition">
        <risk_factor>High</risk_factor>
        <cve>CVE-2024-6387</cve>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>`,
  },
  trivy: {
    filename: 'trivy-ledger-image.json',
    content: JSON.stringify(
      {
        SchemaVersion: 2,
        ArtifactName: 'ghcr.io/example/ledger-reconciler:2.4.1',
        ArtifactType: 'container_image',
        Results: [
          {
            Target: 'ghcr.io/example/ledger-reconciler:2.4.1 (alpine 3.19.1)',
            Vulnerabilities: [
              {
                VulnerabilityID: 'CVE-2024-4741',
                PkgName: 'openssl',
                InstalledVersion: '3.1.4-r5',
                FixedVersion: '3.1.6-r0',
                Title: 'openssl: Use after free with SSL_free_buffers',
                Severity: 'HIGH',
              },
              {
                VulnerabilityID: 'CVE-2024-3094',
                PkgName: 'xz-libs',
                InstalledVersion: '5.6.0-r0',
                FixedVersion: '5.6.2-r0',
                Title: 'xz: malicious backdoor in liblzma',
                Severity: 'CRITICAL',
              },
            ],
            Misconfigurations: [
              {
                ID: 'DS002',
                Title: "Image user should not be 'root'",
                Message: 'Specify a non-root USER instruction in Dockerfile.',
                Severity: 'HIGH',
                Status: 'FAIL',
              },
            ],
          },
        ],
      },
      null,
      2,
    ),
  },
  nuclei: {
    filename: 'nuclei-edge.jsonl',
    content: [
      '{"template-id":"http-missing-security-headers","info":{"name":"Missing Content-Security-Policy Header","severity":"low"},"host":"https://id.example.internal","matched-at":"https://id.example.internal/login","ip":"203.0.113.14","matcher-name":"content-security-policy"}',
      '{"template-id":"cve-2024-27198","info":{"name":"JetBrains TeamCity Authentication Bypass","severity":"critical","classification":{"cve-id":["CVE-2024-27198"]}},"host":"https://ci.example.internal:8443","matched-at":"https://ci.example.internal:8443/hax","ip":"203.0.113.42"}',
      '{malformed-jsonl-line',
    ].join('\n'),
  },
  sarif: {
    filename: 'semgrep-settlement.sarif',
    content: JSON.stringify(
      {
        version: '2.1.0',
        runs: [
          {
            tool: {
              driver: {
                name: 'Semgrep',
                rules: [
                  {
                    id: 'python.sqlalchemy.security.raw-sql-format',
                    shortDescription: { text: 'Potential SQL Injection via formatted SQL query' },
                    properties: { 'security-severity': '8.8' },
                  },
                  {
                    id: 'python.lang.security.audit.weak-hash',
                    shortDescription: { text: 'Use of weak MD5 hash function' },
                    properties: { 'security-severity': '5.3' },
                  },
                ],
              },
            },
            versionControlProvenance: [
              { repositoryUri: 'https://github.com/acme/card-settlement-api.git' },
            ],
            results: [
              {
                ruleId: 'python.sqlalchemy.security.raw-sql-format',
                level: 'error',
                message: { text: 'Formatted SQL query detected in ledger lookup endpoint.' },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: 'app/repositories/ledger.py' },
                      region: { startLine: 74 },
                    },
                  },
                ],
              },
              {
                ruleId: 'python.lang.security.audit.weak-hash',
                level: 'warning',
                message: { text: 'MD5 digest used for cache key generation.' },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: 'app/services/cache.py' },
                      region: { startLine: 29 },
                    },
                  },
                ],
              },
            ],
          },
        ],
      },
      null,
      2,
    ),
  },
};

export const MALFORMED_XXE_SAMPLE = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<NessusClientData_v2><Report><ReportHost name="&xxe;"/></Report></NessusClientData_v2>`;
