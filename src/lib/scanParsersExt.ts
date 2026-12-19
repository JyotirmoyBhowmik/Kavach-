import { isValidHostname, isValidIpAddress } from './assetDomain';
import type { ScanErrorEntry, ScannerType } from '../types/api';
import {
  asScalarString,
  normalizeSeverity,
  parsePort,
  severityFromCvss,
  type ParsedScanAsset,
  type ParsedScanFinding,
  type ParsedScanOutput,
} from './scanValidation';
import {
  parseGenericCsvScan,
  parseNessusXmlScan,
  parseNmapXmlScan,
  parseTrivyJsonScan,
} from './scanParsers';

export function parseNucleiScan(content: string): ParsedScanOutput {
  const trimmed = content.trim();
  const rawItems: Array<{ idx: number; entry?: unknown; rawLine?: string }> = [];

  if (trimmed.startsWith('[')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (!Array.isArray(parsed)) {
        return {
          fatalError: 'Invalid Nuclei JSON array.',
          scannedAssets: [],
          findings: [],
          errors: [],
        };
      }
      parsed.forEach((item, idx) => rawItems.push({ idx: idx + 1, entry: item }));
    } catch {
      return {
        fatalError: 'Malformed Nuclei JSON array.',
        scannedAssets: [],
        findings: [],
        errors: [],
      };
    }
  } else {
    trimmed.split(/\r?\n/).forEach((line, idx) => {
      const cleaned = line.trim();
      if (cleaned) rawItems.push({ idx: idx + 1, rawLine: cleaned });
    });
  }

  if (rawItems.length === 0) {
    return {
      fatalError: 'Nuclei file contains no records.',
      scannedAssets: [],
      findings: [],
      errors: [],
    };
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
      errors.push({
        record_index: item.idx,
        message: 'Nuclei record must be a JSON object.',
        context: null,
      });
      continue;
    }

    validJsonCount += 1;
    const rec = parsedEntry as Record<string, unknown>;
    const templateId = (
      asScalarString(rec['template-id']) || asScalarString(rec.templateID)
    ).trim();
    const hostRaw = (asScalarString(rec.host) || asScalarString(rec['matched-at'])).trim();
    const info =
      rec.info && typeof rec.info === 'object' ? (rec.info as Record<string, unknown>) : {};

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

    const rawIp = asScalarString(rec.ip).trim();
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
      info.classification && typeof info.classification === 'object'
        ? (info.classification as Record<string, unknown>)
        : {};
    const cveRaw = classification['cve-id'];
    const firstCve = Array.isArray(cveRaw) && cveRaw.length > 0 ? asScalarString(cveRaw[0]) : '';
    const externalId = firstCve.trim()
      ? firstCve.trim().toUpperCase()
      : typeof cveRaw === 'string' && cveRaw.trim()
        ? cveRaw.trim().toUpperCase()
        : `NUCLEI-${templateId}`;

    findings.push({
      recordIndex: item.idx,
      asset,
      vulnerabilityExternalId: externalId.slice(0, 160),
      title: (asScalarString(info.name) || templateId).slice(0, 300),
      severity: normalizeSeverity(info.severity),
      port,
      protocol,
      location: (asScalarString(rec['matched-at']) || hostRaw).slice(0, 512),
      evidence: asScalarString(rec['matcher-name']).trim() || null,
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
    return {
      fatalError: 'Invalid JSON syntax in SARIF file.',
      scannedAssets: [],
      findings: [],
      errors: [],
    };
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
    const tool = (runObj.tool as Record<string, unknown> | undefined) ?? {};
    const driver = (tool.driver as Record<string, unknown> | undefined) ?? {};
    const toolName = (asScalarString(driver.name) || 'sast-tool').trim();

    const rulesById = new Map<string, Record<string, unknown>>();
    if (Array.isArray(driver.rules)) {
      for (const r of driver.rules) {
        if (r && typeof r === 'object') {
          const rid = asScalarString((r as Record<string, unknown>).id);
          if (rid) {
            rulesById.set(rid, r as Record<string, unknown>);
          }
        }
      }
    }

    let repoName = '';
    const vcp = runObj.versionControlProvenance;
    if (Array.isArray(vcp) && vcp[0] && typeof vcp[0] === 'object') {
      const uri = asScalarString((vcp[0] as Record<string, unknown>).repositoryUri)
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

    const results = runObj.results;
    if (!Array.isArray(results)) continue;

    for (const item of results) {
      recordIdx += 1;
      if (!item || typeof item !== 'object') continue;
      const itemObj = item as Record<string, unknown>;
      const ruleId = asScalarString(itemObj.ruleId).trim();
      if (!ruleId) {
        errors.push({
          record_index: recordIdx,
          message: 'SARIF result missing required ruleId.',
          context: repoName,
        });
        continue;
      }

      const rule = rulesById.get(ruleId) ?? {};
      const ruleProps = (rule.properties as Record<string, unknown> | undefined) ?? {};
      const itemProps = (itemObj.properties as Record<string, unknown> | undefined) ?? {};
      const rawScore = itemProps['security-severity'] ?? ruleProps['security-severity'];
      const parsedScore = rawScore !== undefined ? Number(rawScore) : null;
      const severity =
        severityFromCvss(parsedScore !== null && !Number.isNaN(parsedScore) ? parsedScore : null) ??
        normalizeSeverity(itemObj.level);

      const shortDesc = rule.shortDescription as { text?: string } | undefined;
      const msg = itemObj.message as { text?: string } | undefined;
      const title = shortDesc?.text || asScalarString(rule.name) || msg?.text || ruleId;

      let location: string | null = null;
      const locations = itemObj.locations;
      if (Array.isArray(locations) && locations[0] && typeof locations[0] === 'object') {
        const phys = (locations[0] as Record<string, unknown>).physicalLocation as
          | Record<string, unknown>
          | undefined;
        const uri = (phys?.artifactLocation as { uri?: string } | undefined)?.uri;
        const line = (phys?.region as { startLine?: number } | undefined)?.startLine;
        if (uri) location = line ? `${uri}:${String(line)}` : uri;
      }

      findings.push({
        recordIndex: recordIdx,
        asset,
        vulnerabilityExternalId: `SARIF-${ruleId}`.slice(0, 160),
        title: title.slice(0, 300),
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
    case 'nmap':
      return parseNmapXmlScan(content);
    case 'trivy':
      return parseTrivyJsonScan(content);
    case 'nuclei':
      return parseNucleiScan(content);
    case 'sarif':
      return parseSarifScan(content);
  }
}
