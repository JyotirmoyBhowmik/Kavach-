import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  ExternalLink,
  KeyRound,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { getAgentReleaseMetadataApi } from '../api/agentsApi';
import {
  buildAgentDownloadUrl,
  buildAgentInstallCommands,
  buildWindowsScriptInstallCommand,
  sanitizeInstallOrigin,
} from '../lib/agentDomain';
import type { AgentInstallPlatform, AgentReleaseMetadata } from '../types/agents';
import { AgentDownloadPackagesCard } from './AgentDownloadPackagesCard';

interface AgentDownloadPanelProps {
  apiOrigin: string;
  isDemoMode: boolean;
  isAdmin: boolean;
  enrollmentToken: string;
  onEnrollmentTokenChange: (token: string) => void;
  onOpenCreateTokenModal: () => void;
}

export function AgentDownloadPanel({
  apiOrigin,
  isDemoMode,
  isAdmin,
  enrollmentToken,
  onEnrollmentTokenChange,
  onOpenCreateTokenModal,
}: AgentDownloadPanelProps) {
  const origin = sanitizeInstallOrigin(apiOrigin);
  const [metadata, setMetadata] = useState<AgentReleaseMetadata | null>(null);
  const [loadingMeta, setLoadingMeta] = useState<boolean>(!isDemoMode);
  const [metaError, setMetaError] = useState<string | null>(null);
  const [platform, setPlatform] = useState<AgentInstallPlatform>('linux');
  const [allowUnsignedForDev, setAllowUnsignedForDev] = useState<boolean>(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    if (isDemoMode) {
      setLoadingMeta(false);
      setMetaError(null);
      return;
    }
    let cancelled = false;
    setLoadingMeta(true);
    setMetaError(null);
    void getAgentReleaseMetadataApi(origin)
      .then((res) => {
        if (!cancelled) setMetadata(res);
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setMetaError(
            err instanceof Error ? err.message : 'Unable to reach agent release metadata endpoint.',
          );
        }
      })
      .finally(() => {
        if (!cancelled) setLoadingMeta(false);
      });
    return () => {
      cancelled = true;
    };
  }, [isDemoMode, origin]);

  const handleCopy = (text: string, id: string) => {
    if (typeof navigator.clipboard.writeText !== 'function') return;
    void navigator.clipboard
      .writeText(text)
      .then(() => {
        setCopiedId(id);
        window.setTimeout(() => {
          setCopiedId((prev) => (prev === id ? null : prev));
        }, 2000);
      })
      .catch(() => {
        // Clipboard unavailable in restricted context
      });
  };

  const installCommands = buildAgentInstallCommands(origin, enrollmentToken);
  const windowsScriptCommand = buildWindowsScriptInstallCommand(
    origin,
    enrollmentToken,
    allowUnsignedForDev,
  );
  const checksumsUrl = buildAgentDownloadUrl(origin, 'checksums');

  return (
    <div className="space-y-6">
      <div className="rounded-lg border border-slate-200 bg-white p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2.5">
              <h2 className="text-lg font-semibold text-slate-900">Download Kavach Agent</h2>
              {loadingMeta ? (
                <span className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-xs text-slate-600">
                  Checking latest release...
                </span>
              ) : metadata?.release_available && metadata.version ? (
                <span className="rounded border border-emerald-200 bg-emerald-50 px-2 py-0.5 font-mono text-xs font-semibold text-emerald-800">
                  v{metadata.version} ({metadata.tag_name})
                </span>
              ) : (
                <span className="rounded border border-amber-200 bg-amber-50 px-2 py-0.5 font-mono text-xs font-medium text-amber-900">
                  {isDemoMode ? 'Preview / Live API builds' : 'No agent-v* release tagged yet'}
                </span>
              )}
            </div>
            <p className="text-sm text-slate-600">
              Agents enroll and report telemetry directly to the API origin{' '}
              <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs font-semibold text-slate-900">
                {origin}
              </code>
              . Binary downloads redirect directly to GitHub Release assets via{' '}
              <code className="font-mono text-xs text-slate-700">/api/v1/agent/downloads/*</code>.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <a
              href={checksumsUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
            >
              <ShieldCheck className="h-4 w-4 text-slate-600" aria-hidden="true" />
              <span>checksums.txt</span>
              <ExternalLink className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
            </a>
            {metadata?.release_url && (
              <a
                href={metadata.release_url}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
              >
                <span>GitHub Release</span>
                <ExternalLink className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
              </a>
            )}
          </div>
        </div>

        {metaError && (
          <div
            role="status"
            className="mt-4 rounded-md border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-900"
          >
            Release status check failed ({metaError}). Direct download links below target{' '}
            <code className="font-mono">{origin}/api/v1/agent/downloads/*</code>.
          </div>
        )}

        {!loadingMeta && metadata && !metadata.release_available && (
          <div
            role="status"
            className="mt-4 flex items-start gap-2.5 rounded-md border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-950"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
            <div>
              <p className="font-semibold">
                No agent release has been published in {metadata.repo} yet.
              </p>
              <p className="mt-0.5 text-amber-900">
                Push an <code className="font-mono">agent-v*</code> tag (for example{' '}
                <code className="font-mono">
                  git tag agent-v1.0.0 &amp;&amp; git push origin agent-v1.0.0
                </code>
                ) to trigger the GitHub Actions build so redirect links resolve to downloadable
                assets.
              </p>
            </div>
          </div>
        )}
      </div>

      <div className="rounded-lg border border-slate-200 bg-white p-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">One-Time Enrollment Token</h3>
            <p className="mt-0.5 text-xs text-slate-600">
              Generate or paste a single-use token to inject it directly into the install commands
              below.
            </p>
          </div>
          {isAdmin && (
            <button
              type="button"
              onClick={onOpenCreateTokenModal}
              className="inline-flex min-h-9 shrink-0 items-center gap-1.5 rounded-md bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
            >
              <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Create Enrollment Token</span>
            </button>
          )}
        </div>

        <div className="mt-3 flex flex-col gap-2 sm:flex-row sm:items-center">
          <label htmlFor="agent-download-inline-token" className="sr-only">
            One-time enrollment token
          </label>
          <input
            id="agent-download-inline-token"
            type="text"
            value={enrollmentToken}
            onChange={(e) => {
              onEnrollmentTokenChange(e.target.value);
            }}
            placeholder="Paste enrollment token (kvt_... or kve_...) or create one above"
            className="w-full flex-1 rounded-md border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-900 focus:bg-white focus:outline-none"
          />
          <button
            type="button"
            disabled={!enrollmentToken.trim()}
            onClick={() => {
              handleCopy(enrollmentToken.trim(), 'inline-token');
            }}
            className="inline-flex min-h-9 shrink-0 items-center justify-center gap-1.5 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {copiedId === 'inline-token' ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-700" aria-hidden="true" />
                <span>Token Copied</span>
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Copy Token</span>
              </>
            )}
          </button>
        </div>
      </div>

      <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-slate-700" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-900">Install &amp; Enroll Command</h3>
          </div>
          <div role="tablist" aria-label="Download install command OS" className="flex gap-1.5">
            {(
              [
                { id: 'linux', label: 'Linux (systemd)' },
                { id: 'windows', label: 'Windows (MSI / PowerShell)' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={platform === tab.id}
                onClick={() => {
                  setPlatform(tab.id);
                }}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                  platform === tab.id
                    ? 'bg-slate-900 text-white'
                    : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-hidden rounded-md border border-slate-200 bg-slate-950 text-slate-100">
          <div className="flex items-center justify-between border-b border-slate-800 px-3.5 py-2">
            <span className="font-mono text-[11px] text-slate-400">
              {platform === 'windows'
                ? 'Windows MSI silent install (PowerShell Administrator)'
                : 'Linux root / sudo shell (Debian, Ubuntu, Rocky, Alpine)'}
            </span>
            <button
              type="button"
              onClick={() => {
                handleCopy(installCommands[platform], `cmd-${platform}`);
              }}
              className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-100 hover:bg-slate-700"
            >
              {copiedId === `cmd-${platform}` ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Copy Command</span>
                </>
              )}
            </button>
          </div>
          <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed">
            {installCommands[platform]}
          </pre>
        </div>

        {platform === 'windows' && (
          <div className="space-y-2 rounded-md border border-slate-200 bg-slate-50 p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs font-medium text-slate-800">
                Verifiable <code className="font-mono">install.ps1</code> (verifies SHA-256 +
                Authenticode before <code className="font-mono">msiexec</code>)
              </p>
              <label className="inline-flex items-center gap-1.5 text-xs text-slate-700">
                <input
                  type="checkbox"
                  checked={allowUnsignedForDev}
                  onChange={(e) => {
                    setAllowUnsignedForDev(e.target.checked);
                  }}
                  className="h-3.5 w-3.5 rounded border-slate-300"
                />
                <span>Include -AllowUnsignedForDev (lab only)</span>
              </label>
            </div>
            <div className="flex items-start justify-between gap-2 rounded border border-slate-200 bg-white p-3">
              <pre className="min-w-0 flex-1 overflow-x-auto font-mono text-xs text-slate-800">
                {windowsScriptCommand}
              </pre>
              <button
                type="button"
                onClick={() => {
                  handleCopy(windowsScriptCommand, 'cmd-win-ps1');
                }}
                className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                {copiedId === 'cmd-win-ps1' ? (
                  <Check className="h-3.5 w-3.5 text-emerald-700" aria-hidden="true" />
                ) : (
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                <span>{copiedId === 'cmd-win-ps1' ? 'Copied' : 'Copy'}</span>
              </button>
            </div>
            <p className="text-[11px] text-amber-800">
              Note: Unsigned development MSIs trigger a Windows SmartScreen prompt interactively and
              are rejected by <code className="font-mono">install.ps1</code> unless{' '}
              <code className="font-mono">-AllowUnsignedForDev</code> is passed (isolated lab use
              only).
            </p>
          </div>
        )}
      </div>

      <AgentDownloadPackagesCard
        origin={origin}
        platform={platform}
        metadata={metadata}
        copiedId={copiedId}
        onCopy={handleCopy}
      />
    </div>
  );
}
