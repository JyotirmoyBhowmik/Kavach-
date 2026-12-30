import { Check, CheckCircle2, Copy, Download } from 'lucide-react';
import { buildAgentDownloadUrl } from '../lib/agentDomain';
import type {
  AgentDownloadAssetId,
  AgentInstallPlatform,
  AgentReleaseMetadata,
} from '../types/agents';

export interface PackageArtifactCard {
  id: AgentDownloadAssetId;
  label: string;
  fileHint: string;
  description: string;
}

const WINDOWS_ARTIFACTS: readonly PackageArtifactCard[] = [
  {
    id: 'windows-msi',
    label: 'Windows Installer (.msi)',
    fileHint: 'amd64 · WiX v4 service installer',
    description: 'Registers KavachAgent Windows service with quiet GPO/Intune parameters.',
  },
  {
    id: 'install-ps1',
    label: 'PowerShell Verifiable Script',
    fileHint: 'install.ps1 · SHA-256 + Authenticode',
    description: 'Downloads MSI and checksums.txt, verifies hash and signature before installing.',
  },
];

const LINUX_ARTIFACTS: readonly PackageArtifactCard[] = [
  {
    id: 'linux-deb',
    label: 'Debian / Ubuntu (.deb)',
    fileHint: 'amd64 · systemd package',
    description: 'Installs read-only binary and systemd unit on Debian 11/12 & Ubuntu 22.04+.',
  },
  {
    id: 'linux-rpm',
    label: 'RHEL / Rocky (.rpm)',
    fileHint: 'amd64 · systemd package',
    description: 'RPM package for Enterprise Linux 9, Rocky Linux, Fedora, and AlmaLinux.',
  },
  {
    id: 'linux-tar-amd64',
    label: 'Linux Tarball (amd64)',
    fileHint: '.tar.gz · static binary',
    description: 'Self-contained static Go binary, systemd unit, and sample agent.conf.',
  },
  {
    id: 'linux-tar-arm64',
    label: 'Linux Tarball (arm64)',
    fileHint: '.tar.gz · static binary',
    description: 'Static ARM64 build for AWS Graviton and ARM64 Linux hosts.',
  },
  {
    id: 'install-sh',
    label: 'POSIX Shell Installer',
    fileHint: 'install.sh · SHA-256 + Cosign',
    description: 'Auto-detects deb/rpm/tarball, verifies checksums.txt before installing.',
  },
];

export function AgentDownloadPackagesCard({
  origin,
  platform,
  metadata,
  copiedId,
  onCopy,
}: {
  origin: string;
  platform: AgentInstallPlatform;
  metadata: AgentReleaseMetadata | null;
  copiedId: string | null;
  onCopy: (text: string, id: string) => void;
}) {
  const checksumsUrl = buildAgentDownloadUrl(origin, 'checksums');
  const assetAvailable = (assetId: AgentDownloadAssetId): boolean => {
    if (!metadata) return true;
    if (!metadata.release_available) return false;
    return metadata.assets.find((item) => item.asset === assetId)?.available ?? false;
  };

  const cosignText = metadata?.has_cosign_bundles
    ? 'Cosign keyless OIDC signature bundles (*.sigstore.json) are attached to this release.'
    : 'Cosign bundles (*.sigstore.json) appear automatically once a CI release tag is published with OIDC signing.';

  const shaVerifySnippet =
    platform === 'windows'
      ? [
          `Invoke-WebRequest -UseBasicParsing -Uri "${checksumsUrl}" -OutFile checksums.txt`,
          `(Get-FileHash .\\kavach-agent.msi -Algorithm SHA256).Hash.ToLowerInvariant()`,
          `Get-AuthenticodeSignature .\\kavach-agent.msi`,
        ].join('\n')
      : [
          `curl -fsSL "${checksumsUrl}" -o checksums.txt`,
          `sha256sum -c checksums.txt --ignore-missing`,
          `cosign verify-blob --bundle checksums.txt.sigstore.json \\`,
          `  --certificate-identity-regexp "^https://github.com/JyotirmoyBhowmik/Kavach-/.github/workflows/agent-release.yml@.*$" \\`,
          `  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \\`,
          `  checksums.txt`,
        ].join('\n');

  const renderGroup = (title: string, items: readonly PackageArtifactCard[]) => (
    <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-3">
      <h3 className="text-sm font-semibold text-slate-900">{title}</h3>
      <div className="space-y-2.5">
        {items.map((item) => (
          <div
            key={item.id}
            className="flex items-start justify-between gap-3 rounded-md border border-slate-200 p-3"
          >
            <div className="min-w-0">
              <p className="text-sm font-medium text-slate-900">{item.label}</p>
              <p className="font-mono text-[11px] text-slate-500">{item.fileHint}</p>
              <p className="mt-1 text-xs text-slate-600">{item.description}</p>
            </div>
            <a
              href={buildAgentDownloadUrl(origin, item.id)}
              target="_blank"
              rel="noopener noreferrer"
              className={`inline-flex min-h-8 shrink-0 items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium ${
                assetAvailable(item.id)
                  ? 'border-slate-300 bg-white text-slate-800 hover:bg-slate-50'
                  : 'border-slate-200 bg-slate-50 text-slate-500'
              }`}
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Download</span>
            </a>
          </div>
        ))}
      </div>
    </div>
  );

  return (
    <>
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {renderGroup('Windows Packages', WINDOWS_ARTIFACTS)}
        {renderGroup('Linux Packages & Archives', LINUX_ARTIFACTS)}
      </div>

      <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 text-emerald-700" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-900">
              SHA-256 &amp; Cosign Signature Verification
            </h3>
          </div>
          <a
            href={checksumsUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="font-mono text-xs text-slate-700 underline hover:text-slate-900"
          >
            {checksumsUrl}
          </a>
        </div>
        <p className="text-xs text-slate-600">{cosignText}</p>
        <div className="overflow-hidden rounded-md border border-slate-200 bg-slate-950 text-slate-100">
          <div className="flex items-center justify-between border-b border-slate-800 px-3.5 py-2">
            <span className="font-mono text-[11px] text-slate-400">
              {platform === 'windows'
                ? 'Verify MSI SHA-256 and Authenticode signature'
                : 'Verify checksums.txt SHA-256 and Cosign Sigstore bundle'}
            </span>
            <button
              type="button"
              onClick={() => {
                onCopy(shaVerifySnippet, 'verify-snippet');
              }}
              className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-100 hover:bg-slate-700"
            >
              {copiedId === 'verify-snippet' ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Copy</span>
                </>
              )}
            </button>
          </div>
          <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed">
            {shaVerifySnippet}
          </pre>
        </div>
      </div>
    </>
  );
}
