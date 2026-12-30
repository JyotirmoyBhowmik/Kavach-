import { isValidHostname, isValidIpAddress, parseCsvMatrix } from './assetDomain';
import type { AssetType, ScanErrorEntry } from '../types/api';
import {
  asScalarString,
  normalizeSeverity,
  parsePort,
  type ParsedScanAsset,
  type ParsedScanFinding,
  type ParsedScanOutput,
} from './scanValidation';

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

    const assetName = row.asset_name || row.asset || row.hostname || row.ip || '';
    const vulnId =
      row.vulnerability_id || row.cve || row.cve_id || row.plugin_id || row.rule_id || '';
    const title = row.title || '';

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
      errors.push({
        record_index: rowNum,
        message: 'Missing vulnerability title.',
        context: vulnId,
      });
      continue;
    }

    const rawIp = row.ip ?? '';
    if (rawIp && !isValidIpAddress(rawIp)) {
      errors.push({
        record_index: rowNum,
        message: `Invalid IP address "${rawIp}".`,
        context: assetName,
      });
      continue;
    }

    const rawHost = row.hostname ?? '';
    const hostname = rawHost && isValidHostname(rawHost) ? rawHost.toLowerCase() : null;
    const validType = (['host', 'application', 'container', 'cloud_resource'] as const).find(
      (t) => t === (row.asset_type ?? '').toLowerCase(),
    );
    const validEnv = (['prod', 'staging', 'dev'] as const).find(
      (e) => e === (row.environment ?? '').toLowerCase(),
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
      severity: normalizeSeverity(row.severity),
      port: parsePort(row.port),
      protocol: row.protocol || null,
      location: row.location || null,
      evidence: row.evidence || null,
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
    const candidateFqdn = props['host-fqdn'] || props.hostname || hostAttrName;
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
        location: svcName && port && protocol ? `${svcName}:${String(port)}/${protocol}` : svcName,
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
  const artifactName = asScalarString(obj.ArtifactName).trim();
  if (!artifactName) {
    return {
      fatalError: 'Trivy JSON is missing required "ArtifactName".',
      scannedAssets: [],
      findings: [],
      errors: [],
    };
  }

  const rawType = (asScalarString(obj.ArtifactType) || 'container_image').toLowerCase();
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
      errors.push({
        record_index: recordIdx,
        message: 'Non-object Trivy result entry.',
        context: null,
      });
      continue;
    }
    const resObj = res as {
      Target?: unknown;
      Vulnerabilities?: unknown;
      Misconfigurations?: unknown;
    };
    const target = asScalarString(resObj.Target) || artifactName;

    if (Array.isArray(resObj.Vulnerabilities)) {
      for (const v of resObj.Vulnerabilities) {
        recordIdx += 1;
        if (!v || typeof v !== 'object') continue;
        const vuln = v as Record<string, unknown>;
        const vulnId = asScalarString(vuln.VulnerabilityID).trim();
        if (!vulnId) {
          errors.push({
            record_index: recordIdx,
            message: 'Trivy vulnerability missing VulnerabilityID.',
            context: target,
          });
          continue;
        }
        const pkg = asScalarString(vuln.PkgName).trim();
        const installed = asScalarString(vuln.InstalledVersion).trim();
        const fixed = asScalarString(vuln.FixedVersion).trim();
        const rawTitle = asScalarString(vuln.Title);

        findings.push({
          recordIndex: recordIdx,
          asset,
          vulnerabilityExternalId: vulnId.slice(0, 160),
          title: (rawTitle || `${vulnId} in ${pkg || target}`).slice(0, 300),
          severity: normalizeSeverity(vuln.Severity),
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
        const mcId = asScalarString(mc.ID).trim();
        if (!mcId || (asScalarString(mc.Status) || 'FAIL').toUpperCase() === 'PASS') continue;
        const mcTitle = asScalarString(mc.Title);
        findings.push({
          recordIndex: recordIdx,
          asset,
          vulnerabilityExternalId: mcId.slice(0, 160),
          title: (mcTitle || mcId).slice(0, 300),
          severity: normalizeSeverity(mc.Severity),
          port: null,
          protocol: null,
          location: target.slice(0, 512),
          evidence: asScalarString(mc.Message).trim() || null,
        });
      }
    }
  }

  return { fatalError: null, scannedAssets: [asset], findings, errors };
}

export function parseNmapXmlScan(content: string): ParsedScanOutput {
  if (/<!\s*(DOCTYPE|ENTITY)\b/i.test(content)) {
    return {
      fatalError: 'XML DTD and ENTITY declarations are strictly forbidden.',
      scannedAssets: [],
      findings: [],
      errors: [],
    };
  }
  if (!/<nmaprun\b/i.test(content)) {
    return {
      fatalError: 'Nmap XML root element must be <nmaprun>.',
      scannedAssets: [],
      findings: [],
      errors: [],
    };
  }

  const hostRe = /<host\b[^>]*>([\s\S]*?)<\/host>/gi;
  const scannedAssets: ParsedScanAsset[] = [];
  const findings: ParsedScanFinding[] = [];
  const errors: ScanErrorEntry[] = [];
  let recordIdx = 0;

  let hostMatch: RegExpExecArray | null = hostRe.exec(content);
  while (hostMatch !== null) {
    const hostBody = hostMatch[1] ?? '';
    const stateMatch = /<status\b[^>]*state="([^"]*)"/i.exec(hostBody);
    const state = (stateMatch?.[1] ?? 'up').trim().toLowerCase();
    if (state !== 'up') {
      hostMatch = hostRe.exec(content);
      continue;
    }

    const ipv4Match = /<address\b[^>]*addr="([^"]+)"[^>]*addrtype="(?:ipv4|ipv6)"/i.exec(hostBody);
    const ipRaw = ipv4Match?.[1]?.trim() ?? '';
    const ip = ipRaw && isValidIpAddress(ipRaw) ? ipRaw : null;

    const hnMatch = /<hostname\b[^>]*name="([^"]+)"/i.exec(hostBody);
    const hnRaw = hnMatch?.[1]?.trim() ?? '';
    const hostname = hnRaw && isValidHostname(hnRaw) ? hnRaw.toLowerCase() : null;
    const assetName = (hostname || ip || '').trim();
    if (!assetName) {
      hostMatch = hostRe.exec(content);
      continue;
    }

    const asset: ParsedScanAsset = {
      name: assetName.slice(0, 160),
      assetType: 'host',
      hostname,
      ip,
      environment: null,
      tags: { source_scanner: 'nmap' },
    };
    scannedAssets.push(asset);

    const portRe = /<port\b([^>]*)(?:\/>|>([\s\S]*?)<\/port>)/gi;
    let portMatch: RegExpExecArray | null = portRe.exec(hostBody);
    while (portMatch !== null) {
      const portAttrs = portMatch[1] ?? '';
      const portBody = portMatch[2] ?? '';
      const pStateMatch = /<state\b[^>]*state="([^"]+)"/i.exec(portBody);
      if ((pStateMatch?.[1] ?? '').trim().toLowerCase() !== 'open') {
        portMatch = portRe.exec(hostBody);
        continue;
      }

      recordIdx += 1;
      const port = parsePort(extractXmlAttr(portAttrs, 'portid'));
      const protocol = extractXmlAttr(portAttrs, 'protocol')?.toLowerCase() ?? 'tcp';
      const svcMatch = /<service\b([^>]*)/i.exec(portBody);
      const svcAttrs = svcMatch?.[1] ?? '';
      const svcName = extractXmlAttr(svcAttrs, 'name') ?? 'unknown';
      const product = extractXmlAttr(svcAttrs, 'product');
      const version = extractXmlAttr(svcAttrs, 'version');
      const banner = [product, version].filter(Boolean).join(' ');

      const cveRe = /\b(CVE-\d{4}-\d{4,8})\b/gi;
      const foundCves = new Set<string>();
      let cveExec = cveRe.exec(portBody);
      while (cveExec !== null) {
        if (cveExec[1]) foundCves.add(cveExec[1].toUpperCase());
        cveExec = cveRe.exec(portBody);
      }

      if (foundCves.size > 0) {
        for (const cve of foundCves) {
          findings.push({
            recordIndex: recordIdx,
            asset,
            vulnerabilityExternalId: cve,
            title: `${cve} detected on ${svcName} (${String(port ?? 0)}/${protocol})`,
            severity: 'high',
            port,
            protocol,
            location: port ? `${svcName}:${String(port)}/${protocol}` : svcName,
            evidence: banner || svcName,
          });
        }
      } else {
        findings.push({
          recordIndex: recordIdx,
          asset,
          vulnerabilityExternalId: `NMAP-OPEN-PORT-${String(port ?? 0)}-${protocol.toUpperCase()}`,
          title: `Exposed ${svcName} service on port ${String(port ?? 0)}/${protocol}`,
          severity: ['telnet', 'ftp', 'rlogin', 'vnc'].includes(svcName.toLowerCase())
            ? 'medium'
            : 'info',
          port,
          protocol,
          location: port ? `${svcName}:${String(port)}/${protocol}` : svcName,
          evidence: banner || svcName,
        });
      }
      portMatch = portRe.exec(hostBody);
    }

    hostMatch = hostRe.exec(content);
  }

  return { fatalError: null, scannedAssets, findings, errors };
}
