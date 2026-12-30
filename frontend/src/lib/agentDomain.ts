import type {
  AgentDownloadAssetId,
  AgentInstallCommands,
  AgentSummary,
  AssetPackageRecord,
  EnrollmentTokenFormValues,
} from '../types/agents';
import { getConfiguredApiBaseUrl } from './apiOrigin';

export const DEFAULT_AGENT_API_ORIGIN = 'https://api.kavach.jyotirmoyb.com';
export const AGENT_DOWNLOAD_METADATA_PATH = '/api/v1/agent/downloads';

export const AGENT_DOWNLOAD_ASSET_PATHS: Record<AgentDownloadAssetId, string> = {
  'windows-msi': '/api/v1/agent/downloads/windows-msi',
  'linux-deb': '/api/v1/agent/downloads/linux-deb',
  'linux-rpm': '/api/v1/agent/downloads/linux-rpm',
  'linux-tar-amd64': '/api/v1/agent/downloads/linux-tar-amd64',
  'linux-tar-arm64': '/api/v1/agent/downloads/linux-tar-arm64',
  checksums: '/api/v1/agent/downloads/checksums',
  'install-ps1': '/api/v1/agent/downloads/install-ps1',
  'install-sh': '/api/v1/agent/downloads/install-sh',
};

const CIDR_V4_OR_V6_RE = /^([0-9a-fA-F:.]+)\/(\d{1,3})$/;
const SAFE_TOKEN_RE = /^[A-Za-z0-9_-]{12,256}$/;

export function validateEnrollmentTokenForm(values: EnrollmentTokenFormValues): string | null {
  if (!values.owner_group_id.trim()) {
    return 'Select an owner group to scope the enrollment token.';
  }
  const label = values.label.trim();
  if (label.length < 2 || label.length > 120) {
    return 'Token label must be between 2 and 120 characters.';
  }
  if (
    !Number.isInteger(values.expires_in_minutes) ||
    values.expires_in_minutes < 5 ||
    values.expires_in_minutes > 1440
  ) {
    return 'Expiry must be between 5 and 1440 minutes.';
  }
  if (!Number.isInteger(values.max_uses) || values.max_uses < 1 || values.max_uses > 100) {
    return 'Max uses must be between 1 and 100.';
  }
  const cidr = values.allowed_cidr.trim();
  if (cidr) {
    const match = CIDR_V4_OR_V6_RE.exec(cidr);
    if (!match) {
      return 'Allowed CIDR must use valid CIDR notation (for example, 10.20.0.0/16).';
    }
    const prefix = Number(match[2]);
    const isIpv6 = (match[1] ?? '').includes(':');
    if ((isIpv6 && prefix > 128) || (!isIpv6 && prefix > 32)) {
      return 'Allowed CIDR prefix length is out of range.';
    }
  }
  return null;
}

export function resolveAgentApiOrigin(explicitOrigin?: string | null): string {
  const configured = getConfiguredApiBaseUrl();
  const candidate = (explicitOrigin ?? '').trim() || configured || DEFAULT_AGENT_API_ORIGIN;
  return sanitizeInstallOrigin(candidate);
}

export function sanitizeInstallOrigin(serverOrigin: string): string {
  const trimmed = serverOrigin.trim().replace(/\/+$/, '');
  if (!trimmed) {
    return DEFAULT_AGENT_API_ORIGIN;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.origin;
    }
  } catch {
    // Fall back to canonical API origin below.
  }
  return DEFAULT_AGENT_API_ORIGIN;
}

export function buildAgentDownloadUrl(serverOrigin: string, asset: AgentDownloadAssetId): string {
  const origin = sanitizeInstallOrigin(serverOrigin);
  return `${origin}${AGENT_DOWNLOAD_ASSET_PATHS[asset]}`;
}

export function buildAgentInstallCommands(
  serverOrigin: string,
  enrollmentToken: string,
): AgentInstallCommands {
  const origin = sanitizeInstallOrigin(serverOrigin);
  const token = SAFE_TOKEN_RE.test(enrollmentToken.trim())
    ? enrollmentToken.trim()
    : '<ENROLLMENT_TOKEN>';

  const installShUrl = buildAgentDownloadUrl(origin, 'install-sh');
  const msiUrl = buildAgentDownloadUrl(origin, 'windows-msi');
  const curlTlsFlags = origin.startsWith('https://') ? "--proto '=https' --tlsv1.2 " : '';

  const linux = [
    `curl -fsSL ${curlTlsFlags}"${installShUrl}" | sudo sh -s -- \\`,
    `  --server-url "${origin}" \\`,
    `  --enrollment-token "${token}"`,
  ].join('\n');

  const windows = [
    `$ErrorActionPreference = 'Stop'`,
    `$msi = Join-Path $env:TEMP 'kavach-agent.msi'`,
    `Invoke-WebRequest -UseBasicParsing -Uri '${msiUrl}' -OutFile $msi`,
    `Start-Process msiexec.exe -Wait -ArgumentList '/i', ('"' + $msi + '"'), '/qn', 'SERVER_URL=${origin}', 'ENROLLMENT_TOKEN=${token}'`,
  ].join('\n');

  return { linux, windows };
}

export function buildWindowsScriptInstallCommand(
  serverOrigin: string,
  enrollmentToken: string,
  allowUnsignedForDev = false,
): string {
  const origin = sanitizeInstallOrigin(serverOrigin);
  const token = SAFE_TOKEN_RE.test(enrollmentToken.trim())
    ? enrollmentToken.trim()
    : '<ENROLLMENT_TOKEN>';
  const psUrl = buildAgentDownloadUrl(origin, 'install-ps1');
  const unsignedFlag = allowUnsignedForDev ? ' -AllowUnsignedForDev' : '';
  return [
    `Invoke-WebRequest -UseBasicParsing -Uri "${psUrl}" -OutFile "$env:TEMP\\kavach-install.ps1"`,
    `& "$env:TEMP\\kavach-install.ps1" -ServerUrl "${origin}" -EnrollmentToken "${token}"${unsignedFlag}`,
  ].join('\n');
}

export function summarizeAgentCounts(agents: readonly AgentSummary[]): {
  total: number;
  active: number;
  offline: number;
  revokedOrInactive: number;
} {
  let active = 0;
  let offline = 0;
  let revokedOrInactive = 0;

  for (const agent of agents) {
    if (
      agent.status === 'revoked' ||
      agent.status === 'decommissioned' ||
      agent.status === 'superseded'
    ) {
      revokedOrInactive += 1;
    } else if (agent.status === 'offline' || agent.is_offline) {
      offline += 1;
    } else {
      active += 1;
    }
  }
  return { total: agents.length, active, offline, revokedOrInactive };
}

export function formatAgentLastSeen(
  isoTimestamp: string | null | undefined,
  nowMs = Date.now(),
): string {
  if (!isoTimestamp) return 'Never checked in';
  const parsed = Date.parse(isoTimestamp);
  if (Number.isNaN(parsed)) return isoTimestamp;
  const diffSec = Math.max(0, Math.floor((nowMs - parsed) / 1000));
  if (diffSec < 60) return `${String(diffSec)}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${String(diffMin)}m ago`;
  const diffHours = Math.floor(diffMin / 60);
  if (diffHours < 24) return `${String(diffHours)}h ago`;
  return `${String(Math.floor(diffHours / 24))}d ago`;
}

export function filterAssetPackages(
  packages: readonly AssetPackageRecord[],
  search: string,
  ecosystem: string,
): AssetPackageRecord[] {
  const eco = ecosystem.trim().toLowerCase();
  const term = search.trim().toLowerCase();
  return packages.filter((pkg) => {
    if (eco && eco !== 'all' && pkg.ecosystem.toLowerCase() !== eco) {
      return false;
    }
    if (!term) return true;
    return (
      pkg.name.toLowerCase().includes(term) ||
      pkg.version.toLowerCase().includes(term) ||
      pkg.source.toLowerCase().includes(term)
    );
  });
}
