import { useState } from 'react';
import { Check, Copy, Eye, KeyRound, Pencil, RefreshCw, Terminal, X } from 'lucide-react';
import { buildAgentInstallCommands } from '../lib/agentDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type {
  AgentInstallPlatform,
  EnrollmentToken,
  EnrollmentTokenUpdateInput,
  TeamRecord,
} from '../types/api';

const PLATFORM_TABS: readonly { id: AgentInstallPlatform; label: string }[] = [
  { id: 'linux', label: 'Linux (systemd)' },
  { id: 'windows', label: 'Windows (PowerShell)' },
];

const CIDR_V4_OR_V6_RE = /^([0-9a-fA-F:.]+)\/(\d{1,3})$/;

function formatTokenDate(iso: string | null | undefined): string {
  if (!iso) return '—';
  return new Date(iso).toLocaleString('en-US', {
    month: 'short',
    day: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function EnrollmentTokenDetailModal({
  token,
  serverOrigin,
  teamName,
  isAdmin,
  onEdit,
  onReplace,
  onClose,
}: {
  token: EnrollmentToken;
  serverOrigin: string;
  teamName: string;
  isAdmin: boolean;
  onEdit: () => void;
  onReplace: () => void;
  onClose: () => void;
}) {
  const [platform, setPlatform] = useState<AgentInstallPlatform>('windows');
  const [pastedToken, setPastedToken] = useState('');
  const [copied, setCopied] = useState(false);

  const installCommands = buildAgentInstallCommands(serverOrigin, pastedToken);
  const canEdit = isAdmin && !token.revoked_at;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(installCommands[platform]);
      setCopied(true);
      window.setTimeout(() => {
        setCopied(false);
      }, 2000);
    } catch {
      // Clipboard unavailable in restricted browser context
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="enrollment-token-detail-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
    >
      <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-lg border border-slate-200 bg-white shadow-xl">
        <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4">
          <div className="flex items-center gap-2.5">
            <Eye className="h-5 w-5 text-slate-700" aria-hidden="true" />
            <h2 id="enrollment-token-detail-title" className="text-lg font-semibold text-slate-900">
              Enrollment Token: {token.label}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close token details"
            className="inline-flex h-9 w-9 items-center justify-center rounded-md text-slate-500 hover:bg-slate-100 hover:text-slate-900"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className="space-y-5 p-6">
          <dl className="grid grid-cols-2 gap-4 rounded-md border border-slate-200 bg-slate-50 p-4 text-sm sm:grid-cols-3">
            <div>
              <dt className="text-xs font-medium text-slate-500">State</dt>
              <dd className="mt-1 font-medium text-slate-900">
                {token.is_active ? 'Active' : token.revoked_at ? 'Revoked' : 'Consumed / Expired'}
              </dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-500">Owner Group</dt>
              <dd className="mt-1 text-slate-900">{teamName}</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-500">Uses Remaining</dt>
              <dd className="mt-1 font-mono text-xs tabular-nums text-slate-900">
                {String(token.uses_remaining)} / {String(token.max_uses)}
              </dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-500">CIDR Scope</dt>
              <dd className="mt-1 font-mono text-xs text-slate-900">
                {token.allowed_cidr ?? 'Any IP'}
              </dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-500">Expires</dt>
              <dd className="mt-1 text-xs tabular-nums text-slate-900">
                {formatTokenDate(token.expires_at)}
              </dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-500">Created</dt>
              <dd className="mt-1 text-xs tabular-nums text-slate-900">
                {formatTokenDate(token.created_at)}
              </dd>
            </div>
          </dl>

          <div className="rounded-md border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-950">
            <strong>Secret token is copy-once.</strong> For security, only its SHA-256 hash is
            stored on the server, so the raw secret cannot be retrieved after creation. Paste your
            saved token below to build a ready-to-run command locally in your browser, or create a
            replacement token.
          </div>

          <div className="space-y-3">
            <div>
              <label
                htmlFor="reopen-paste-token"
                className="block text-xs font-medium text-slate-700"
              >
                Paste saved enrollment token (optional, stays in browser only)
              </label>
              <input
                id="reopen-paste-token"
                type="password"
                value={pastedToken}
                onChange={(e) => {
                  setPastedToken(e.target.value);
                }}
                placeholder="kva_enroll_..."
                className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-sm font-semibold text-slate-900">
                <Terminal className="h-4 w-4 text-slate-600" aria-hidden="true" />
                <span>Agent Install Command</span>
              </span>
              <div
                role="tablist"
                aria-label="Operating system install command"
                className="flex gap-1"
              >
                {PLATFORM_TABS.map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={platform === tab.id}
                    onClick={() => {
                      setPlatform(tab.id);
                    }}
                    className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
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
                  {platform === 'windows' ? 'PowerShell (Administrator)' : 'Shell (root / sudo)'}
                </span>
                <button
                  type="button"
                  onClick={() => {
                    void handleCopy();
                  }}
                  className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-100 hover:bg-slate-700"
                >
                  {copied ? (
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
                {installCommands[platform]}
              </pre>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-end gap-2.5 border-t border-slate-200 pt-4">
            {isAdmin && (
              <button
                type="button"
                onClick={onReplace}
                className="inline-flex min-h-10 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
              >
                <RefreshCw className="h-4 w-4" aria-hidden="true" />
                <span>Create Replacement Token</span>
              </button>
            )}
            {canEdit && (
              <button
                type="button"
                onClick={onEdit}
                className="inline-flex min-h-10 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50"
              >
                <Pencil className="h-4 w-4" aria-hidden="true" />
                <span>Edit Token</span>
              </button>
            )}
            <button
              type="button"
              onClick={onClose}
              className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
            >
              Close
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

export function EnrollmentTokenEditModal({
  token,
  teams,
  onSave,
  onClose,
}: {
  token: EnrollmentToken;
  teams: readonly TeamRecord[];
  onSave: (tokenId: string, payload: EnrollmentTokenUpdateInput) => Promise<void>;
  onClose: () => void;
}) {
  const usedCount = Math.max(0, token.max_uses - token.uses_remaining);
  const [label, setLabel] = useState(token.label);
  const [ownerGroupId, setOwnerGroupId] = useState(token.owner_group_id);
  const [maxUses, setMaxUses] = useState(token.max_uses);
  const [allowedCidr, setAllowedCidr] = useState(token.allowed_cidr ?? '');
  const [extendExpiry, setExtendExpiry] = useState(false);
  const [expiresInMinutes, setExpiresInMinutes] = useState(60);
  const [saving, setSaving] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    const cleanedLabel = label.trim();
    if (cleanedLabel.length < 2 || cleanedLabel.length > 120) {
      setErrorMessage('Token label must be between 2 and 120 characters.');
      return;
    }
    if (!ownerGroupId.trim()) {
      setErrorMessage('Select an owner group to scope the enrollment token.');
      return;
    }
    const minUses = Math.max(1, usedCount);
    if (!Number.isInteger(maxUses) || maxUses < minUses || maxUses > 100) {
      setErrorMessage(`Max uses must be between ${String(minUses)} and 100.`);
      return;
    }
    const cleanedCidr = allowedCidr.trim();
    if (cleanedCidr) {
      const match = CIDR_V4_OR_V6_RE.exec(cleanedCidr);
      if (!match) {
        setErrorMessage('Allowed CIDR must use valid CIDR notation (for example, 10.20.0.0/16).');
        return;
      }
      const prefix = Number(match[2]);
      const isIpv6 = (match[1] ?? '').includes(':');
      if ((isIpv6 && prefix > 128) || (!isIpv6 && prefix > 32)) {
        setErrorMessage('Allowed CIDR prefix length is out of range.');
        return;
      }
    }
    if (
      extendExpiry &&
      (!Number.isInteger(expiresInMinutes) || expiresInMinutes < 5 || expiresInMinutes > 1440)
    ) {
      setErrorMessage('New expiry must be between 5 and 1440 minutes from now.');
      return;
    }

    setSaving(true);
    setErrorMessage(null);
    try {
      await onSave(token.id, {
        label: cleanedLabel,
        owner_group_id: ownerGroupId,
        max_uses: maxUses,
        allowed_cidr: cleanedCidr || null,
        ...(extendExpiry ? { expires_in_minutes: expiresInMinutes } : {}),
      });
      onClose();
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="enrollment-token-edit-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
    >
      <div className="w-full max-w-lg rounded-lg border border-slate-200 bg-white shadow-xl">
        <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4">
          <div className="flex items-center gap-2.5">
            <KeyRound className="h-5 w-5 text-slate-700" aria-hidden="true" />
            <h2 id="enrollment-token-edit-title" className="text-lg font-semibold text-slate-900">
              Edit Enrollment Token
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close edit token modal"
            className="inline-flex h-9 w-9 items-center justify-center rounded-md text-slate-500 hover:bg-slate-100 hover:text-slate-900"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <form noValidate onSubmit={(e) => void handleSubmit(e)} className="space-y-4 p-6">
          {errorMessage && (
            <div
              role="alert"
              className="rounded-md border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-sm text-rose-800"
            >
              {errorMessage}
            </div>
          )}

          <div>
            <label htmlFor="edit-token-label" className="block text-sm font-medium text-slate-700">
              Token Label
            </label>
            <input
              id="edit-token-label"
              type="text"
              value={label}
              onChange={(e) => {
                setLabel(e.target.value);
              }}
              className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="edit-token-group" className="block text-sm font-medium text-slate-700">
              Owner Group
            </label>
            <select
              id="edit-token-group"
              value={ownerGroupId}
              onChange={(e) => {
                setOwnerGroupId(e.target.value);
              }}
              className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
            >
              {teams.length === 0 ? (
                <option value={ownerGroupId}>Current group</option>
              ) : (
                teams.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name} ({t.slug})
                  </option>
                ))
              )}
            </select>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="edit-token-uses" className="block text-sm font-medium text-slate-700">
                Max Enrollments ({String(Math.max(1, usedCount))}–100)
              </label>
              <input
                id="edit-token-uses"
                type="number"
                min={Math.max(1, usedCount)}
                max={100}
                value={maxUses}
                onChange={(e) => {
                  setMaxUses(Number(e.target.value) || Math.max(1, usedCount));
                }}
                className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-sm tabular-nums text-slate-900 focus:border-slate-900 focus:outline-none"
              />
              <p className="mt-1 text-xs text-slate-500">
                Already used: {String(usedCount)}. Remaining updates automatically.
              </p>
            </div>

            <div>
              <label htmlFor="edit-token-cidr" className="block text-sm font-medium text-slate-700">
                Allowed Source CIDR
              </label>
              <input
                id="edit-token-cidr"
                type="text"
                value={allowedCidr}
                onChange={(e) => {
                  setAllowedCidr(e.target.value);
                }}
                placeholder="Blank = Any IP"
                className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>
          </div>

          <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 space-y-2.5">
            <label className="flex items-center gap-2 text-sm font-medium text-slate-800">
              <input
                type="checkbox"
                checked={extendExpiry}
                onChange={(e) => {
                  setExtendExpiry(e.target.checked);
                }}
                className="h-4 w-4 rounded border-slate-300 text-slate-900"
              />
              <span>Reset / extend expiry from now</span>
            </label>
            <p className="text-xs text-slate-500">
              Current expiry: {formatTokenDate(token.expires_at)}
            </p>
            {extendExpiry && (
              <div>
                <label
                  htmlFor="edit-token-expiry"
                  className="block text-xs font-medium text-slate-700"
                >
                  Minutes from now (5–1440)
                </label>
                <input
                  id="edit-token-expiry"
                  type="number"
                  min={5}
                  max={1440}
                  value={expiresInMinutes}
                  onChange={(e) => {
                    setExpiresInMinutes(Number(e.target.value) || 60);
                  }}
                  className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm tabular-nums text-slate-900 focus:border-slate-900 focus:outline-none"
                />
              </div>
            )}
          </div>

          <div className="flex items-center justify-end gap-3 border-t border-slate-200 pt-4">
            <button
              type="button"
              disabled={saving}
              onClick={onClose}
              className="inline-flex min-h-10 items-center rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-60"
            >
              {saving ? 'Saving...' : 'Save Changes'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
