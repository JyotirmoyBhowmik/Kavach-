import { useEffect, useState, type FormEvent } from 'react';
import { AlertTriangle, ShieldAlert, ShieldCheck, X } from 'lucide-react';
import {
  parseCsvTargetList,
  validateApproveStatement,
  validateJobTriggerDraft,
  validateScopeCreateDraft,
} from '../lib/agentlessDomain';
import type {
  AgentlessEngine,
  CollectorRecord,
  ScanControlStatus,
  ScanJobTriggerPayload,
  ScanScheduleCreatePayload,
  ScanScopeApprovePayload,
  ScanScopeCreatePayload,
  ScanScopeRecord,
  TeamRecord,
} from '../types/api';

const ALL_ENGINES: readonly { id: AgentlessEngine; label: string; note: string }[] = [
  { id: 'nmap', label: 'Nmap', note: 'Discovery & service banners (-sT -sV)' },
  { id: 'nuclei', label: 'Nuclei', note: 'Non-intrusive CVE templates by default' },
  { id: 'trivy', label: 'Trivy', note: 'Container image & filesystem scans' },
];

export function CreateScopeModal({
  teams,
  onClose,
  onSubmit,
}: {
  teams: readonly TeamRecord[];
  onClose: () => void;
  onSubmit: (payload: ScanScopeCreatePayload) => Promise<void>;
}) {
  const [name, setName] = useState('');
  const [ownerGroupId, setOwnerGroupId] = useState(teams[0]?.id ?? '');
  const [description, setDescription] = useState('');
  const [cidrsText, setCidrsText] = useState('10.30.0.0/24');
  const [hostnamesText, setHostnamesText] = useState('');
  const [containerImagesText, setContainerImagesText] = useState('');
  const [filesystemPathsText, setFilesystemPathsText] = useState('');
  const [allowlistCidrsText, setAllowlistCidrsText] = useState('');
  const [denylistCidrsText, setDenylistCidrsText] = useState('');
  const [allowPublicTargets, setAllowPublicTargets] = useState(false);
  const [publicAttestation, setPublicAttestation] = useState('');
  const [allowedEngines, setAllowedEngines] = useState<AgentlessEngine[]>(['nmap', 'nuclei']);
  const [allowIntrusiveNuclei, setAllowIntrusiveNuclei] = useState(false);
  const [maxRps, setMaxRps] = useState(25);
  const [maxConcurrency, setMaxConcurrency] = useState(5);
  const [alwaysOpen, setAlwaysOpen] = useState(true);
  const [startUtc, setStartUtc] = useState('01:00');
  const [endUtc, setEndUtc] = useState('05:00');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const toggleEngine = (engine: AgentlessEngine) => {
    setAllowedEngines((prev) =>
      prev.includes(engine) ? prev.filter((e) => e !== engine) : [...prev, engine],
    );
  };

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const err = validateScopeCreateDraft({
      name,
      ownerGroupId,
      cidrsText,
      hostnamesText,
      containerImagesText,
      filesystemPathsText,
      allowlistCidrsText,
      denylistCidrsText,
      allowPublicTargets,
      publicOwnershipAttestation: publicAttestation,
      allowedEngines,
      allowIntrusiveNuclei,
      maxRateLimitRps: maxRps,
      maxConcurrency,
      alwaysOpen,
      startUtcHhmm: startUtc,
      endUtcHhmm: endUtc,
    });
    if (err) {
      setErrorMsg(err);
      return;
    }

    setSubmitting(true);
    setErrorMsg(null);
    try {
      await onSubmit({
        name: name.trim(),
        owner_group_id: ownerGroupId,
        description: description.trim() || null,
        cidrs: parseCsvTargetList(cidrsText),
        hostnames: parseCsvTargetList(hostnamesText),
        container_images: parseCsvTargetList(containerImagesText),
        filesystem_paths: parseCsvTargetList(filesystemPathsText),
        allowlist_cidrs: parseCsvTargetList(allowlistCidrsText),
        denylist_cidrs: parseCsvTargetList(denylistCidrsText),
        allowlist_hostnames: [],
        denylist_hostnames: [],
        allow_public_targets: allowPublicTargets,
        public_ownership_attestation: allowPublicTargets ? publicAttestation.trim() : null,
        allowed_engines: allowedEngines,
        allow_intrusive_nuclei: allowIntrusiveNuclei,
        max_rate_limit_rps: maxRps,
        max_concurrency: maxConcurrency,
        scan_window: {
          always_open: alwaysOpen,
          allowed_days: [0, 1, 2, 3, 4, 5, 6],
          start_utc_hhmm: startUtc.trim(),
          end_utc_hhmm: endUtc.trim(),
        },
      });
      onClose();
    } catch (caught) {
      setErrorMsg(caught instanceof Error ? caught.message : 'Failed to submit scan scope.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="create-scope-title"
    >
      <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-lg border border-slate-200 bg-white p-6">
        <div className="flex items-start justify-between gap-4 border-b border-slate-200 pb-4">
          <div>
            <h2 id="create-scope-title" className="text-lg font-bold text-slate-900">
              Propose Agentless Scan Scope
            </h2>
            <p className="mt-1 text-xs text-slate-600">
              New scopes start as pending until a tenant administrator approves them with a signed
              statement of authorization.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close propose scope dialog"
            className="inline-flex h-9 w-9 items-center justify-center rounded-md text-slate-500 hover:bg-slate-100 hover:text-slate-900"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <form onSubmit={(ev) => void handleSubmit(ev)} className="mt-5 space-y-4">
          {errorMsg && (
            <div
              role="alert"
              className="rounded-md border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-800"
            >
              {errorMsg}
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="scope-name" className="block text-xs font-medium text-slate-700">
                Scope Name
              </label>
              <input
                id="scope-name"
                type="text"
                required
                value={name}
                onChange={(e) => {
                  setName(e.target.value);
                }}
                placeholder="e.g. Staging App VPC Subnet"
                className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="scope-group" className="block text-xs font-medium text-slate-700">
                Owner Group
              </label>
              <select
                id="scope-group"
                value={ownerGroupId}
                onChange={(e) => {
                  setOwnerGroupId(e.target.value);
                }}
                className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
              >
                {teams.map((team) => (
                  <option key={team.id} value={team.id}>
                    {team.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div>
            <label htmlFor="scope-desc" className="block text-xs font-medium text-slate-700">
              Scope Justification / Notes
            </label>
            <input
              id="scope-desc"
              type="text"
              value={description}
              onChange={(e) => {
                setDescription(e.target.value);
              }}
              placeholder="Business unit, network segment, and purpose"
              className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="scope-cidrs" className="block text-xs font-medium text-slate-700">
                Target CIDRs (comma or newline separated)
              </label>
              <textarea
                id="scope-cidrs"
                rows={2}
                value={cidrsText}
                onChange={(e) => {
                  setCidrsText(e.target.value);
                }}
                placeholder="10.20.0.0/24"
                className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="scope-hosts" className="block text-xs font-medium text-slate-700">
                Target Hostnames / Patterns
              </label>
              <textarea
                id="scope-hosts"
                rows={2}
                value={hostnamesText}
                onChange={(e) => {
                  setHostnamesText(e.target.value);
                }}
                placeholder="app-prod-01.internal"
                className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="scope-images" className="block text-xs font-medium text-slate-700">
                Container Images (for Trivy)
              </label>
              <input
                id="scope-images"
                type="text"
                value={containerImagesText}
                onChange={(e) => {
                  setContainerImagesText(e.target.value);
                }}
                placeholder="ghcr.io/org/service"
                className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="scope-paths" className="block text-xs font-medium text-slate-700">
                Filesystem Paths (for Trivy)
              </label>
              <input
                id="scope-paths"
                type="text"
                value={filesystemPathsText}
                onChange={(e) => {
                  setFilesystemPathsText(e.target.value);
                }}
                placeholder="/opt/app/releases"
                className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="scope-denylist" className="block text-xs font-medium text-slate-700">
                Scope Deny-list CIDRs
              </label>
              <input
                id="scope-denylist"
                type="text"
                value={denylistCidrsText}
                onChange={(e) => {
                  setDenylistCidrsText(e.target.value);
                }}
                placeholder="10.30.0.250/32"
                className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="scope-allowlist" className="block text-xs font-medium text-slate-700">
                Explicit Public Allowlist CIDRs
              </label>
              <input
                id="scope-allowlist"
                type="text"
                disabled={!allowPublicTargets}
                value={allowlistCidrsText}
                onChange={(e) => {
                  setAllowlistCidrsText(e.target.value);
                }}
                placeholder="Required only if public targets enabled"
                className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 disabled:bg-slate-50"
              />
            </div>
          </div>

          <div className="space-y-2 border-t border-slate-200 pt-3">
            <span className="block text-xs font-semibold text-slate-800">
              Permitted Open-Source Engines
            </span>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              {ALL_ENGINES.map((engine) => {
                const checked = allowedEngines.includes(engine.id);
                const checkboxId = `agentless-engine-${engine.id}`;
                return (
                  <div
                    key={engine.id}
                    className={`flex items-start gap-2.5 rounded-md border p-2.5 text-xs ${
                      checked
                        ? 'border-slate-900 bg-slate-50 text-slate-900'
                        : 'border-slate-200 bg-white text-slate-600'
                    }`}
                  >
                    <input
                      id={checkboxId}
                      type="checkbox"
                      checked={checked}
                      onChange={() => {
                        toggleEngine(engine.id);
                      }}
                      className="mt-0.5"
                    />
                    <label htmlFor={checkboxId} className="cursor-pointer">
                      <span className="block font-semibold text-slate-900">{engine.label}</span>
                      <span className="block text-slate-600">{engine.note}</span>
                    </label>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
            <div>
              <label htmlFor="scope-rps" className="block text-xs font-medium text-slate-700">
                Max Rate (RPS)
              </label>
              <input
                id="scope-rps"
                type="number"
                min={1}
                max={1000}
                value={maxRps}
                onChange={(e) => {
                  setMaxRps(Number(e.target.value) || 1);
                }}
                className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 font-mono text-sm tabular-nums"
              />
            </div>

            <div>
              <label htmlFor="scope-conc" className="block text-xs font-medium text-slate-700">
                Max Concurrency
              </label>
              <input
                id="scope-conc"
                type="number"
                min={1}
                max={100}
                value={maxConcurrency}
                onChange={(e) => {
                  setMaxConcurrency(Number(e.target.value) || 1);
                }}
                className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 font-mono text-sm tabular-nums"
              />
            </div>

            <div>
              <label htmlFor="scope-win-start" className="block text-xs font-medium text-slate-700">
                Window Start UTC
              </label>
              <input
                id="scope-win-start"
                type="text"
                disabled={alwaysOpen}
                value={startUtc}
                onChange={(e) => {
                  setStartUtc(e.target.value);
                }}
                className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 font-mono text-sm tabular-nums disabled:bg-slate-50"
              />
            </div>

            <div>
              <label htmlFor="scope-win-end" className="block text-xs font-medium text-slate-700">
                Window End UTC
              </label>
              <input
                id="scope-win-end"
                type="text"
                disabled={alwaysOpen}
                value={endUtc}
                onChange={(e) => {
                  setEndUtc(e.target.value);
                }}
                className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 font-mono text-sm tabular-nums disabled:bg-slate-50"
              />
            </div>
          </div>

          <div className="space-y-2 text-xs text-slate-700">
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={alwaysOpen}
                onChange={(e) => {
                  setAlwaysOpen(e.target.checked);
                }}
              />
              <span>Scan window open 24/7 UTC (uncheck to restrict to UTC maintenance hours)</span>
            </label>

            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={allowIntrusiveNuclei}
                onChange={(e) => {
                  setAllowIntrusiveNuclei(e.target.checked);
                }}
              />
              <span>
                Allow opt-in intrusive Nuclei templates (disabled by default; requires tenant_admin
                approval)
              </span>
            </label>

            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={allowPublicTargets}
                onChange={(e) => {
                  setAllowPublicTargets(e.target.checked);
                }}
              />
              <span>
                Allow attested public IP targets (never scans unowned public internet ranges)
              </span>
            </label>

            {allowPublicTargets && (
              <div>
                <label htmlFor="public-attestation" className="block font-medium text-slate-800">
                  Public IP Ownership Attestation (Required)
                </label>
                <input
                  id="public-attestation"
                  type="text"
                  value={publicAttestation}
                  onChange={(e) => {
                    setPublicAttestation(e.target.value);
                  }}
                  placeholder="ASN / cloud EIP allocation ownership statement"
                  className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 text-xs text-slate-900"
                />
              </div>
            )}
          </div>

          <div className="flex items-center justify-end gap-3 border-t border-slate-200 pt-4">
            <button
              type="button"
              onClick={onClose}
              className="inline-flex min-h-10 items-center rounded-md border border-slate-300 bg-white px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {submitting ? 'Submitting...' : 'Submit Scope for Approval'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function ApproveScopeModal({
  scope,
  onClose,
  onApprove,
}: {
  scope: ScanScopeRecord;
  onClose: () => void;
  onApprove: (scopeId: string, payload: ScanScopeApprovePayload) => Promise<void>;
}) {
  const [statement, setStatement] = useState(
    `Authorized by Tenant Security Governance for ${scope.name} (${scope.cidrs.concat(scope.hostnames, scope.container_images).join(', ')}) under strict non-intrusive safeguards.`,
  );
  const [allowIntrusive, setAllowIntrusive] = useState(scope.allow_intrusive_nuclei);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const err = validateApproveStatement(statement);
    if (err) {
      setErrorMsg(err);
      return;
    }
    setSubmitting(true);
    setErrorMsg(null);
    try {
      await onApprove(scope.id, {
        authorization_statement: statement.trim(),
        allow_intrusive_nuclei: allowIntrusive,
      });
      onClose();
    } catch (caught) {
      setErrorMsg(caught instanceof Error ? caught.message : 'Approval failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="approve-scope-title"
    >
      <div className="w-full max-w-lg rounded-lg border border-slate-200 bg-white p-6">
        <div className="flex items-start justify-between gap-4 border-b border-slate-200 pb-4">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-5 w-5 text-emerald-700" aria-hidden="true" />
            <h2 id="approve-scope-title" className="text-base font-bold text-slate-900">
              Approve Scan Scope & Record Authorization
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close approve scope dialog"
            className="inline-flex h-9 w-9 items-center justify-center rounded-md text-slate-500 hover:bg-slate-100"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <form onSubmit={(ev) => void handleSubmit(ev)} className="mt-4 space-y-4">
          {errorMsg && (
            <div
              role="alert"
              className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800"
            >
              {errorMsg}
            </div>
          )}

          <div className="rounded-md border border-slate-200 bg-slate-50 p-3 text-xs text-slate-700">
            <p className="font-semibold text-slate-900">{scope.name}</p>
            <p className="mt-1 font-mono">
              Targets:{' '}
              {scope.cidrs
                .concat(scope.hostnames, scope.container_images, scope.filesystem_paths)
                .join(', ')}
            </p>
            <p className="mt-1">
              Engines: {scope.allowed_engines.join(', ')} · Max {scope.max_rate_limit_rps} RPS /{' '}
              {scope.max_concurrency} workers
            </p>
          </div>

          <div>
            <label htmlFor="auth-statement" className="block text-xs font-medium text-slate-700">
              Statement of Authorization (Logged Immutably)
            </label>
            <textarea
              id="auth-statement"
              rows={3}
              required
              value={statement}
              onChange={(e) => {
                setStatement(e.target.value);
              }}
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
            />
          </div>

          {scope.allowed_engines.includes('nuclei') && (
            <label className="flex items-start gap-2 text-xs text-slate-700">
              <input
                type="checkbox"
                checked={allowIntrusive}
                onChange={(e) => {
                  setAllowIntrusive(e.target.checked);
                }}
                className="mt-0.5"
              />
              <span>
                Permit opt-in intrusive Nuclei template categories on individual scans (keep
                unchecked to enforce non-intrusive templates strictly).
              </span>
            </label>
          )}

          <div className="flex items-center justify-end gap-3 border-t border-slate-200 pt-4">
            <button
              type="button"
              onClick={onClose}
              className="inline-flex min-h-10 items-center rounded-md border border-slate-300 bg-white px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex min-h-10 items-center rounded-md bg-emerald-700 px-4 py-2 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-50"
            >
              {submitting ? 'Approving...' : 'Authorize & Approve Scope'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function ReasonDialogModal({
  title,
  description,
  confirmLabel,
  danger = true,
  initialReason = '',
  onClose,
  onConfirm,
}: {
  title: string;
  description: string;
  confirmLabel: string;
  danger?: boolean;
  initialReason?: string;
  onClose: () => void;
  onConfirm: (reason: string) => Promise<void>;
}) {
  const [reason, setReason] = useState(initialReason);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (reason.trim().length < 4) {
      setErrorMsg('Enter an audit reason of at least 4 characters.');
      return;
    }
    setSubmitting(true);
    setErrorMsg(null);
    try {
      await onConfirm(reason.trim());
      onClose();
    } catch (caught) {
      setErrorMsg(caught instanceof Error ? caught.message : 'Action failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="reason-dialog-title"
    >
      <div className="w-full max-w-md rounded-lg border border-slate-200 bg-white p-6">
        <div className="flex items-start justify-between gap-4 border-b border-slate-200 pb-3">
          <div className="flex items-center gap-2">
            <ShieldAlert
              className={`h-5 w-5 ${danger ? 'text-rose-700' : 'text-slate-700'}`}
              aria-hidden="true"
            />
            <h2 id="reason-dialog-title" className="text-base font-bold text-slate-900">
              {title}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close reason dialog"
            className="inline-flex h-9 w-9 items-center justify-center rounded-md text-slate-500 hover:bg-slate-100"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>
        <form onSubmit={(ev) => void handleSubmit(ev)} className="mt-4 space-y-4">
          <p className="text-xs text-slate-600">{description}</p>
          {errorMsg && (
            <div
              role="alert"
              className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800"
            >
              {errorMsg}
            </div>
          )}
          <div>
            <label
              htmlFor="audit-reason-input"
              className="block text-xs font-medium text-slate-700"
            >
              Audit Reason
            </label>
            <textarea
              id="audit-reason-input"
              rows={3}
              required
              value={reason}
              onChange={(e) => {
                setReason(e.target.value);
              }}
              placeholder="Document why this action is being taken"
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-xs text-slate-900"
            />
          </div>
          <div className="flex items-center justify-end gap-3 border-t border-slate-200 pt-4">
            <button
              type="button"
              onClick={onClose}
              className="inline-flex min-h-10 items-center rounded-md border border-slate-300 bg-white px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className={`inline-flex min-h-10 items-center rounded-md px-4 py-2 text-xs font-medium text-white disabled:opacity-50 ${
                danger ? 'bg-rose-700 hover:bg-rose-800' : 'bg-slate-900 hover:bg-slate-800'
              }`}
            >
              {submitting ? 'Applying...' : confirmLabel}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function DispatchJobOrScheduleModal({
  mode,
  scopes,
  collectors,
  controls,
  initialScopeId,
  onClose,
  onTriggerJob,
  onCreateSchedule,
}: {
  mode: 'job' | 'schedule';
  scopes: readonly ScanScopeRecord[];
  collectors: readonly CollectorRecord[];
  controls: ScanControlStatus | null;
  initialScopeId?: string | null;
  onClose: () => void;
  onTriggerJob: (payload: ScanJobTriggerPayload) => Promise<void>;
  onCreateSchedule: (payload: ScanScheduleCreatePayload) => Promise<void>;
}) {
  const approvedScopes = scopes.filter((s) => s.status === 'approved');
  const defaultScope =
    approvedScopes.find((s) => s.id === initialScopeId) ?? approvedScopes[0] ?? scopes[0];
  const activeCollectors = collectors.filter((c) => c.status !== 'revoked');

  const [scopeId, setScopeId] = useState(defaultScope?.id ?? '');
  const [collectorId, setCollectorId] = useState(activeCollectors[0]?.id ?? '');
  const [scheduleName, setScheduleName] = useState('');
  const [intervalMinutes, setIntervalMinutes] = useState(1440);

  const selectedScope = scopes.find((s) => s.id === scopeId);
  const [engine, setEngine] = useState<AgentlessEngine>(defaultScope?.allowed_engines[0] ?? 'nmap');
  const [targetsText, setTargetsText] = useState(() => {
    if (!defaultScope) return '';
    if ((defaultScope.allowed_engines[0] ?? 'nmap') === 'trivy') {
      return defaultScope.container_images.concat(defaultScope.filesystem_paths).join(', ');
    }
    return defaultScope.cidrs.concat(defaultScope.hostnames).join(', ');
  });
  const [allowIntrusive, setAllowIntrusive] = useState(false);
  const [rateLimitRps, setRateLimitRps] = useState(defaultScope?.max_rate_limit_rps ?? 20);
  const [concurrency, setConcurrency] = useState(defaultScope?.max_concurrency ?? 5);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!selectedScope) return;
    if (!selectedScope.allowed_engines.includes(engine)) {
      setEngine(selectedScope.allowed_engines[0] ?? 'nmap');
    }
  }, [engine, selectedScope]);

  const handleEngineChange = (nextEngine: AgentlessEngine) => {
    setEngine(nextEngine);
    setAllowIntrusive(false);
    if (!selectedScope) return;
    if (nextEngine === 'trivy') {
      setTargetsText(
        selectedScope.container_images.concat(selectedScope.filesystem_paths).join(', '),
      );
    } else {
      setTargetsText(selectedScope.cidrs.concat(selectedScope.hostnames).join(', '));
    }
  };

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (mode === 'schedule' && scheduleName.trim().length < 2) {
      setErrorMsg('Schedule name must be at least 2 characters.');
      return;
    }
    const err = validateJobTriggerDraft(
      {
        scopeId,
        collectorId,
        engine,
        targetsText,
        allowIntrusive,
        rateLimitRps,
        concurrency,
      },
      selectedScope,
      controls,
    );
    if (err) {
      setErrorMsg(err);
      return;
    }

    const rawItems = parseCsvTargetList(targetsText);
    const targetsPayload =
      engine === 'trivy'
        ? {
            cidrs: [],
            hostnames: [],
            container_images: rawItems.filter((item) => !item.startsWith('/')),
            filesystem_paths: rawItems.filter((item) => item.startsWith('/')),
          }
        : {
            cidrs: rawItems.filter(
              (item) => /\d/.test(item.split('/')[0] ?? '') && item.includes('.'),
            ),
            hostnames: rawItems.filter(
              (item) => !(/\d/.test(item.split('/')[0] ?? '') && item.includes('.')),
            ),
            container_images: [],
            filesystem_paths: [],
          };

    setSubmitting(true);
    setErrorMsg(null);
    try {
      if (mode === 'job') {
        await onTriggerJob({
          scope_id: scopeId,
          collector_id: collectorId,
          engine,
          targets: targetsPayload,
          options: {},
          allow_intrusive: allowIntrusive,
          rate_limit_rps: rateLimitRps,
          concurrency,
        });
      } else {
        await onCreateSchedule({
          name: scheduleName.trim(),
          scope_id: scopeId,
          collector_id: collectorId,
          engine,
          targets: targetsPayload,
          options: {},
          allow_intrusive: allowIntrusive,
          interval_minutes: intervalMinutes,
          rate_limit_rps: rateLimitRps,
          concurrency,
          enabled: true,
        });
      }
      onClose();
    } catch (caught) {
      setErrorMsg(caught instanceof Error ? caught.message : 'Unable to dispatch scan.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="dispatch-dialog-title"
    >
      <div className="w-full max-w-xl rounded-lg border border-slate-200 bg-white p-6">
        <div className="flex items-start justify-between gap-4 border-b border-slate-200 pb-4">
          <div>
            <h2 id="dispatch-dialog-title" className="text-base font-bold text-slate-900">
              {mode === 'job'
                ? 'Sign & Dispatch Agentless Scan Job'
                : 'Create Recurring Scan Schedule'}
            </h2>
            <p className="mt-1 text-xs text-slate-600">
              Control plane signs job envelopes with HMAC-SHA256; collectors independently enforce
              scope bounds and kill switches before execution.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close dispatch dialog"
            className="inline-flex h-9 w-9 items-center justify-center rounded-md text-slate-500 hover:bg-slate-100"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <form onSubmit={(ev) => void handleSubmit(ev)} className="mt-4 space-y-4">
          {errorMsg && (
            <div
              role="alert"
              className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800"
            >
              {errorMsg}
            </div>
          )}

          {mode === 'schedule' && (
            <div>
              <label htmlFor="schedule-name" className="block text-xs font-medium text-slate-700">
                Schedule Name
              </label>
              <input
                id="schedule-name"
                type="text"
                required
                value={scheduleName}
                onChange={(e) => {
                  setScheduleName(e.target.value);
                }}
                placeholder="e.g. Weekly VPC Service Inventory"
                className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
              />
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="dispatch-scope" className="block text-xs font-medium text-slate-700">
                Approved Scan Scope
              </label>
              <select
                id="dispatch-scope"
                value={scopeId}
                onChange={(e) => {
                  setScopeId(e.target.value);
                }}
                className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
              >
                {scopes.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name} ({s.status})
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="dispatch-collector"
                className="block text-xs font-medium text-slate-700"
              >
                Private-Network Collector
              </label>
              <select
                id="dispatch-collector"
                value={collectorId}
                onChange={(e) => {
                  setCollectorId(e.target.value);
                }}
                className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
              >
                {activeCollectors.length === 0 ? (
                  <option value="">No active collectors available</option>
                ) : (
                  activeCollectors.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.name} ({c.status})
                    </option>
                  ))
                )}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div>
              <label htmlFor="dispatch-engine" className="block text-xs font-medium text-slate-700">
                Engine
              </label>
              <select
                id="dispatch-engine"
                value={engine}
                onChange={(e) => {
                  handleEngineChange(e.target.value as AgentlessEngine);
                }}
                className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
              >
                {ALL_ENGINES.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.label}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="dispatch-rps" className="block text-xs font-medium text-slate-700">
                Rate Limit (RPS)
              </label>
              <input
                id="dispatch-rps"
                type="number"
                min={1}
                max={selectedScope?.max_rate_limit_rps ?? 1000}
                value={rateLimitRps}
                onChange={(e) => {
                  setRateLimitRps(Number(e.target.value) || 1);
                }}
                className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 font-mono text-sm tabular-nums"
              />
            </div>

            <div>
              <label htmlFor="dispatch-conc" className="block text-xs font-medium text-slate-700">
                {mode === 'schedule' ? 'Interval (Minutes)' : 'Concurrency'}
              </label>
              {mode === 'schedule' ? (
                <input
                  id="dispatch-conc"
                  type="number"
                  min={15}
                  max={43200}
                  value={intervalMinutes}
                  onChange={(e) => {
                    setIntervalMinutes(Number(e.target.value) || 60);
                  }}
                  className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 font-mono text-sm tabular-nums"
                />
              ) : (
                <input
                  id="dispatch-conc"
                  type="number"
                  min={1}
                  max={selectedScope?.max_concurrency ?? 100}
                  value={concurrency}
                  onChange={(e) => {
                    setConcurrency(Number(e.target.value) || 1);
                  }}
                  className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 font-mono text-sm tabular-nums"
                />
              )}
            </div>
          </div>

          <div>
            <label htmlFor="dispatch-targets" className="block text-xs font-medium text-slate-700">
              {engine === 'trivy'
                ? 'Container Images or Filesystem Paths'
                : 'Target CIDRs or Hostnames'}
            </label>
            <textarea
              id="dispatch-targets"
              rows={2}
              value={targetsText}
              onChange={(e) => {
                setTargetsText(e.target.value);
              }}
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900"
            />
          </div>

          {engine === 'nuclei' && (
            <div className="rounded-md border border-amber-200 bg-amber-50 p-3 text-xs text-amber-950">
              <div className="flex items-start gap-2">
                <AlertTriangle
                  className="mt-0.5 h-4 w-4 shrink-0 text-amber-700"
                  aria-hidden="true"
                />
                <div className="space-y-1.5">
                  <p className="font-semibold">
                    Nuclei runs non-intrusive templates only by default
                  </p>
                  <p>
                    Collector always passes{' '}
                    <code className="font-mono">
                      -exclude-tags intrusive,dos,fuzz,bruteforce,exploit,rce
                    </code>{' '}
                    unless explicitly opted in on an admin-approved scope.
                  </p>
                  <label className="flex items-center gap-2 pt-1">
                    <input
                      type="checkbox"
                      disabled={!selectedScope?.allow_intrusive_nuclei}
                      checked={allowIntrusive}
                      onChange={(e) => {
                        setAllowIntrusive(e.target.checked);
                      }}
                    />
                    <span>
                      Opt-in to intrusive template categories for this scan
                      {!selectedScope?.allow_intrusive_nuclei && ' (disabled by scope policy)'}
                    </span>
                  </label>
                </div>
              </div>
            </div>
          )}

          <div className="flex items-center justify-end gap-3 border-t border-slate-200 pt-4">
            <button
              type="button"
              onClick={onClose}
              className="inline-flex min-h-10 items-center rounded-md border border-slate-300 bg-white px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {submitting
                ? 'Signing...'
                : mode === 'job'
                  ? 'Sign & Queue Scan Job'
                  : 'Create Recurring Schedule'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
