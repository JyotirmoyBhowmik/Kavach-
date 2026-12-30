import type {
  AgentlessEngine,
  EngineLicenseEntry,
  FindingListItem,
  ScanControlStatus,
  ScanJobRecord,
  ScanScopeRecord,
  ScanWindowConfig,
} from '../types/api';

export const ALWAYS_FORBIDDEN_CIDR_DEFAULTS: readonly string[] = [
  '0.0.0.0/8',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '224.0.0.0/4',
  '240.0.0.0/4',
  '::1/128',
  'fe80::/10',
  'ff00::/8',
];

export const ENGINE_LICENSE_CATALOG: readonly EngineLicenseEntry[] = [
  {
    engine: 'Nmap',
    role: 'Host discovery, port/service & version detection (-sT -sV)',
    license: 'NPSL (Nmap Public Source License)',
    deploymentModel:
      'Customer-installed CLI inside private collector; never bundled in proprietary server images',
    defaultSafetyMode: 'TCP connect + service banner detection only; no exploit NSE categories',
    complianceNotes:
      'Avoids NPSL OEM distribution triggers; collector parses -oX XML via defusedxml',
  },
  {
    engine: 'Nuclei',
    role: 'Template-based service & CVE verification (-jsonl)',
    license: 'MIT License (Code & Official Templates)',
    deploymentModel:
      'Executed inside customer collector container with strict rate & concurrency caps',
    defaultSafetyMode:
      'Non-intrusive default (-exclude-tags intrusive,dos,fuzz,bruteforce,exploit,rce)',
    complianceNotes:
      'Intrusive templates disabled globally by default; requires explicit scope opt-in',
  },
  {
    engine: 'Trivy',
    role: 'Container image & filesystem vulnerability/misconfiguration scanning',
    license: 'Apache License 2.0',
    deploymentModel:
      'Executed inside collector for approved registry images and mounted paths (--format json)',
    defaultSafetyMode: 'Read-only SBOM & advisory inspection (--scanners vuln,misconfig)',
    complianceNotes: 'Permissive commercial license; results deduplicate onto canonical findings',
  },
  {
    engine: 'Greenbone / OpenVAS (Optional)',
    role: 'Future deep network compliance & NVT assessment',
    license: 'GNU GPL v2.0-or-later',
    deploymentModel: 'Strict isolated external process / separate customer container (planned)',
    defaultSafetyMode: 'Disabled until isolated gvm-cli / OSPd container bridge is deployed',
    complianceNotes: 'Strong copyleft kept cleanly isolated across container/CLI process boundary',
  },
];

export function parseCsvTargetList(raw: string): string[] {
  return raw
    .split(/[\n,;]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function parseIpv4Octets(ip: string): number[] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => Number(p));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return nums;
}

export function isReservedOrForbiddenCidr(rawCidr: string): boolean {
  const cleaned = rawCidr.trim().toLowerCase();
  if (!cleaned) return false;
  if (
    cleaned === 'localhost' ||
    cleaned.startsWith('::1') ||
    cleaned.startsWith('fe80:') ||
    cleaned.startsWith('ff00:')
  ) {
    return true;
  }
  const [ipPart] = cleaned.split('/');
  if (!ipPart) return false;
  const octets = parseIpv4Octets(ipPart);
  if (!octets) return false;
  const [a = 0, b = 0] = octets;
  if (a === 0 || a === 127) return true; // 0.0.0.0/8, 127.0.0.0/8
  if (a === 169 && b === 254) return true; // Link-local / Cloud metadata IMDS
  if (a >= 224) return true; // Multicast + Reserved 224.0.0.0/4 - 240.0.0.0/4
  return false;
}

export function isLikelyPublicIpv4Cidr(rawCidr: string): boolean {
  const cleaned = rawCidr.trim();
  if (!cleaned || isReservedOrForbiddenCidr(cleaned)) return false;
  const [ipPart] = cleaned.split('/');
  if (!ipPart || ipPart.includes(':')) return false;
  const octets = parseIpv4Octets(ipPart);
  if (!octets) return false;
  const [a = 0, b = 0] = octets;
  if (a === 10) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT RFC 6598 treated carefully
  return true;
}

export interface ScopeCreateDraftInput {
  name: string;
  ownerGroupId: string;
  cidrsText: string;
  hostnamesText: string;
  containerImagesText: string;
  filesystemPathsText: string;
  allowlistCidrsText: string;
  denylistCidrsText: string;
  allowPublicTargets: boolean;
  publicOwnershipAttestation: string;
  allowedEngines: AgentlessEngine[];
  allowIntrusiveNuclei: boolean;
  maxRateLimitRps: number;
  maxConcurrency: number;
  alwaysOpen: boolean;
  startUtcHhmm: string;
  endUtcHhmm: string;
}

export function validateScopeCreateDraft(draft: ScopeCreateDraftInput): string | null {
  if (draft.name.trim().length < 2) {
    return 'Enter a scope name of at least 2 characters.';
  }
  if (!draft.ownerGroupId.trim()) {
    return 'Select an owner group for this scan scope.';
  }
  const cidrs = parseCsvTargetList(draft.cidrsText);
  const hosts = parseCsvTargetList(draft.hostnamesText);
  const images = parseCsvTargetList(draft.containerImagesText);
  const paths = parseCsvTargetList(draft.filesystemPathsText);

  if (cidrs.length + hosts.length + images.length + paths.length === 0) {
    return 'Specify at least one CIDR, hostname, container image, or filesystem path.';
  }
  if (draft.allowedEngines.length === 0) {
    return 'Select at least one permitted scanning engine (Nmap, Nuclei, or Trivy).';
  }
  for (const cidr of cidrs) {
    if (isReservedOrForbiddenCidr(cidr)) {
      return `Target "${cidr}" falls in an unconditionally blocked range (loopback, IMDS 169.254.0.0/16, multicast, or reserved).`;
    }
    const prefixRaw = cidr.split('/')[1];
    if (prefixRaw !== undefined) {
      const prefixNum = Number(prefixRaw);
      if (
        !cidr.includes(':') &&
        (!Number.isInteger(prefixNum) || prefixNum < 16 || prefixNum > 32)
      ) {
        return `IPv4 CIDR "${cidr}" must use a prefix between /16 and /32.`;
      }
      if (
        cidr.includes(':') &&
        (!Number.isInteger(prefixNum) || prefixNum < 64 || prefixNum > 128)
      ) {
        return `IPv6 CIDR "${cidr}" must use a prefix between /64 and /128.`;
      }
    }
    if (isLikelyPublicIpv4Cidr(cidr) && !draft.allowPublicTargets) {
      return `Public IP range "${cidr}" is blocked unless "Allow attested public targets" is checked with an allowlist.`;
    }
  }
  if (draft.allowPublicTargets && draft.publicOwnershipAttestation.trim().length < 10) {
    return 'Attested public IP scanning requires a clear written ownership attestation.';
  }
  if (
    !Number.isFinite(draft.maxRateLimitRps) ||
    draft.maxRateLimitRps < 1 ||
    draft.maxRateLimitRps > 1000
  ) {
    return 'Max rate limit must be between 1 and 1,000 requests/second.';
  }
  if (
    !Number.isFinite(draft.maxConcurrency) ||
    draft.maxConcurrency < 1 ||
    draft.maxConcurrency > 100
  ) {
    return 'Max concurrency must be between 1 and 100 workers.';
  }
  if (!draft.alwaysOpen) {
    const hhmmRe = /^(?:[01]\d|2[0-3]):[0-5]\d$/;
    if (!hhmmRe.test(draft.startUtcHhmm.trim()) || !hhmmRe.test(draft.endUtcHhmm.trim())) {
      return 'Scan window times must follow 24-hour UTC HH:MM format (e.g. 02:00 to 06:00).';
    }
  }
  return null;
}

export function validateApproveStatement(statement: string): string | null {
  if (statement.trim().length < 12) {
    return 'Approval requires a recorded Statement of Authorization (at least 12 characters).';
  }
  return null;
}

export interface JobTriggerDraftInput {
  scopeId: string;
  collectorId: string;
  engine: AgentlessEngine;
  targetsText: string;
  allowIntrusive: boolean;
  rateLimitRps: number;
  concurrency: number;
}

export function validateJobTriggerDraft(
  draft: JobTriggerDraftInput,
  scope: ScanScopeRecord | undefined,
  controls: ScanControlStatus | null,
): string | null {
  if (controls?.effective_kill_switch) {
    return 'Agentless scanning kill switch is currently active. Clear the kill switch before dispatching jobs.';
  }
  if (!scope) {
    return 'Select a scan scope.';
  }
  if (scope.status !== 'approved') {
    return `Scope "${scope.name}" must be approved by a tenant_admin before dispatching jobs.`;
  }
  if (!draft.collectorId) {
    return 'Select an active private-network collector.';
  }
  if (!scope.allowed_engines.includes(draft.engine)) {
    return `Engine "${draft.engine}" is not authorized on scope "${scope.name}".`;
  }
  if (draft.engine === 'nuclei' && draft.allowIntrusive && !scope.allow_intrusive_nuclei) {
    return 'Intrusive Nuclei categories are disabled on this scope. Only non-intrusive templates may run.';
  }
  if (draft.engine !== 'nuclei' && draft.allowIntrusive) {
    return `Intrusive template mode applies only to Nuclei.`;
  }
  const items = parseCsvTargetList(draft.targetsText);
  if (items.length === 0) {
    return 'Enter at least one target within the approved scope.';
  }
  if (draft.engine !== 'trivy') {
    for (const item of items) {
      if (isReservedOrForbiddenCidr(item)) {
        return `Target "${item}" is in an unconditionally blocked range (loopback/IMDS/reserved).`;
      }
      if (scope.denylist_cidrs.includes(item) || controls?.default_denylist_cidrs.includes(item)) {
        return `Target "${item}" is explicitly deny-listed.`;
      }
    }
  }
  return null;
}

export function formatScanWindowSummary(windowCfg: ScanWindowConfig | undefined): string {
  if (!windowCfg || windowCfg.always_open) {
    return '24/7 UTC (always open)';
  }
  return `${windowCfg.start_utc_hhmm}–${windowCfg.end_utc_hhmm} UTC`;
}

export interface MultiSourceCorroborationItem {
  findingId: string;
  assetName: string;
  vulnerabilityId: string;
  title: string;
  severity: string;
  primarySource: string;
  sources: string[];
  hasAgentAndAgentless: boolean;
}

export function extractMultiSourceFindings(
  findings: readonly FindingListItem[],
): MultiSourceCorroborationItem[] {
  const results: MultiSourceCorroborationItem[] = [];
  for (const item of findings) {
    const rawSources =
      Array.isArray(item.seen_sources) && item.seen_sources.length > 0
        ? item.seen_sources
        : [item.scanner];
    const unique = Array.from(new Set(rawSources.map((s) => s.trim()).filter(Boolean)));
    const hasAgent = unique.some((s) => s === 'kavach_matcher' || s === 'collector');
    const hasAgentless = unique.some((s) => s === 'nmap' || s === 'nuclei' || s === 'trivy');
    if (unique.length >= 2 || (hasAgent && hasAgentless)) {
      results.push({
        findingId: item.id,
        assetName: item.asset_name,
        vulnerabilityId: item.cve_id ?? item.external_id,
        title: item.title,
        severity: item.severity,
        primarySource: item.scanner,
        sources: unique,
        hasAgentAndAgentless: hasAgent && hasAgentless,
      });
    }
  }
  return results;
}

export function summarizeScopeCounts(scopes: readonly ScanScopeRecord[]) {
  let approved = 0;
  let pending = 0;
  let revoked = 0;
  for (const s of scopes) {
    if (s.status === 'approved') approved += 1;
    else if (s.status === 'pending_approval') pending += 1;
    else revoked += 1;
  }
  return { total: scopes.length, approved, pending, revoked };
}

export function summarizeJobCounts(jobs: readonly ScanJobRecord[]) {
  let completed = 0;
  let active = 0;
  let blocked = 0;
  for (const j of jobs) {
    if (j.status === 'completed') completed += 1;
    else if (j.status === 'queued' || j.status === 'dispatched' || j.status === 'running')
      active += 1;
    else blocked += 1;
  }
  return { total: jobs.length, completed, active, blocked };
}
