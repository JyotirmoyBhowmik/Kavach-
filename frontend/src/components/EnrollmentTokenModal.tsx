import { useState } from 'react';
import { Check, Copy, KeyRound, Terminal, X } from 'lucide-react';
import { buildAgentInstallCommands, validateEnrollmentTokenForm } from '../lib/agentDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type {
  AgentInstallPlatform,
  EnrollmentTokenCreateRequest,
  EnrollmentTokenCreateResponse,
  EnrollmentTokenFormValues,
  TeamRecord,
} from '../types/api';

interface EnrollmentTokenModalProps {
  teams: readonly TeamRecord[];
  serverOrigin: string;
  initialOwnerGroupId?: string;
  initialLabel?: string;
  onCreateToken: (payload: EnrollmentTokenCreateRequest) => Promise<EnrollmentTokenCreateResponse>;
  onTokenCreated?: (enrollmentToken: string) => void;
  onClose: () => void;
}

const PLATFORM_TABS: readonly { id: AgentInstallPlatform; label: string }[] = [
  { id: 'linux', label: 'Linux (systemd)' },
  { id: 'windows', label: 'Windows (PowerShell)' },
];

export function EnrollmentTokenModal({
  teams,
  serverOrigin,
  initialOwnerGroupId,
  initialLabel,
  onCreateToken,
  onTokenCreated,
  onClose,
}: EnrollmentTokenModalProps) {
  const [values, setValues] = useState<EnrollmentTokenFormValues>(() => ({
    owner_group_id: initialOwnerGroupId || teams[0]?.id || '',
    label: initialLabel ?? '',
    expires_in_minutes: 15,
    max_uses: 1,
    allowed_cidr: '',
  }));
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [created, setCreated] = useState<EnrollmentTokenCreateResponse | null>(null);
  const [platform, setPlatform] = useState<AgentInstallPlatform>('linux');
  const [copiedKey, setCopiedKey] = useState<'token' | 'command' | null>(null);

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    const validationErr = validateEnrollmentTokenForm(values);
    if (validationErr) {
      setErrorMessage(validationErr);
      return;
    }
    setSubmitting(true);
    setErrorMessage(null);
    try {
      const result = await onCreateToken({
        owner_group_id: values.owner_group_id,
        label: values.label.trim(),
        expires_in_minutes: values.expires_in_minutes,
        max_uses: values.max_uses,
        allowed_cidr: values.allowed_cidr.trim() || null,
      });
      setCreated(result);
      onTokenCreated?.(result.enrollment_token);
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  const handleCopy = async (text: string, which: 'token' | 'command') => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(which);
      window.setTimeout(() => {
        setCopiedKey(null);
      }, 2000);
    } catch {
      // Clipboard unavailable in restricted browser context
    }
  };

  const installCommands = created
    ? buildAgentInstallCommands(serverOrigin, created.enrollment_token)
    : null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="enrollment-token-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
    >
      <div className="w-full max-w-2xl rounded-lg border border-slate-200 bg-white shadow-xl">
        <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4">
          <div className="flex items-center gap-2.5">
            <KeyRound className="h-5 w-5 text-slate-700" aria-hidden="true" />
            <h2 id="enrollment-token-modal-title" className="text-lg font-semibold text-slate-900">
              {created
                ? 'Copy-Once Enrollment Token & Install Command'
                : 'Create Agent Enrollment Token'}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close enrollment token modal"
            className="inline-flex h-9 w-9 items-center justify-center rounded-md text-slate-500 hover:bg-slate-100 hover:text-slate-900"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {created && installCommands ? (
          <div className="space-y-5 p-6">
            <div
              role="status"
              className="rounded-md border border-amber-200 bg-amber-50 p-4 text-sm text-amber-950"
            >
              <p className="font-semibold">
                Save this enrollment token now — it will not be shown again.
              </p>
              <p className="mt-1 text-xs text-amber-900">
                Only its SHA-256 hash is persisted on the server. Expires{' '}
                {new Date(created.token.expires_at).toLocaleString('en-US', {
                  month: 'short',
                  day: '2-digit',
                  hour: '2-digit',
                  minute: '2-digit',
                })}{' '}
                · {String(created.token.max_uses)} max use(s).
              </p>
              <div className="mt-3 flex items-center gap-2">
                <code className="flex-1 overflow-x-auto rounded border border-amber-300 bg-white px-3 py-2 font-mono text-xs text-slate-900">
                  {created.enrollment_token}
                </code>
                <button
                  type="button"
                  onClick={() => void handleCopy(created.enrollment_token, 'token')}
                  className="inline-flex min-h-9 shrink-0 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
                >
                  {copiedKey === 'token' ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-700" aria-hidden="true" />
                      <span>Copied</span>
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

            <div className="space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-sm font-semibold text-slate-900">
                  <Terminal className="h-4 w-4 text-slate-600" aria-hidden="true" />
                  <span>Ready-Made Agent Install Command</span>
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
                    onClick={() => void handleCopy(installCommands[platform], 'command')}
                    className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-100 hover:bg-slate-700"
                  >
                    {copiedKey === 'command' ? (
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

            <div className="flex justify-end border-t border-slate-200 pt-4">
              <button
                type="button"
                onClick={onClose}
                className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
              >
                Done
              </button>
            </div>
          </div>
        ) : (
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
              <label
                htmlFor="agent-token-label"
                className="block text-sm font-medium text-slate-700"
              >
                Token Label
              </label>
              <input
                id="agent-token-label"
                type="text"
                required
                value={values.label}
                onChange={(e) => {
                  setValues((prev) => ({ ...prev, label: e.target.value }));
                }}
                placeholder="e.g. prod-ubuntu-fleet-rollout"
                className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="agent-token-group"
                className="block text-sm font-medium text-slate-700"
              >
                Owner Group
              </label>
              <select
                id="agent-token-group"
                value={values.owner_group_id}
                onChange={(e) => {
                  setValues((prev) => ({ ...prev, owner_group_id: e.target.value }));
                }}
                className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
              >
                {teams.length === 0 ? (
                  <option value="">No groups available</option>
                ) : (
                  teams.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name} ({t.slug})
                    </option>
                  ))
                )}
              </select>
              <p
                className={`mt-1 text-xs ${teams.length === 0 ? 'text-amber-700' : 'text-slate-500'}`}
              >
                {teams.length === 0
                  ? 'No groups loaded. Create a group (team) under Users & Teams first, or verify the backend teams endpoint is reachable.'
                  : 'Assigns enrolled agents and their discovered assets to this group (team) from Users & Teams for RBAC and scheduling.'}
              </p>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="agent-token-expiry"
                  className="block text-sm font-medium text-slate-700"
                >
                  Expiry (Minutes, 5–1440)
                </label>
                <input
                  id="agent-token-expiry"
                  type="number"
                  min={5}
                  max={1440}
                  value={values.expires_in_minutes}
                  onChange={(e) => {
                    setValues((prev) => ({
                      ...prev,
                      expires_in_minutes: Number(e.target.value) || 15,
                    }));
                  }}
                  className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 tabular-nums focus:border-slate-900 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="agent-token-uses"
                  className="block text-sm font-medium text-slate-700"
                >
                  Max Enrollments (1–100)
                </label>
                <input
                  id="agent-token-uses"
                  type="number"
                  min={1}
                  max={100}
                  value={values.max_uses}
                  onChange={(e) => {
                    setValues((prev) => ({
                      ...prev,
                      max_uses: Number(e.target.value) || 1,
                    }));
                  }}
                  className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 tabular-nums focus:border-slate-900 focus:outline-none"
                />
              </div>
            </div>

            <div>
              <label
                htmlFor="agent-token-cidr"
                className="block text-sm font-medium text-slate-700"
              >
                Allowed Source CIDR (Optional)
              </label>
              <input
                id="agent-token-cidr"
                type="text"
                value={values.allowed_cidr}
                onChange={(e) => {
                  setValues((prev) => ({ ...prev, allowed_cidr: e.target.value }));
                }}
                placeholder="e.g. 10.20.0.0/16"
                className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>

            <div className="flex items-center justify-end gap-3 border-t border-slate-200 pt-4">
              <button
                type="button"
                disabled={submitting}
                onClick={onClose}
                className="inline-flex min-h-10 items-center rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="inline-flex min-h-10 items-center gap-2 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-60"
              >
                <KeyRound className="h-4 w-4" aria-hidden="true" />
                <span>{submitting ? 'Generating...' : 'Generate Token'}</span>
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
