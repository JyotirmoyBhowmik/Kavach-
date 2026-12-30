import { useState, type FormEvent } from 'react';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type { AgentSummary, AgentUpdateInput, TeamRecord } from '../types/api';

export function ManageAgentModal({
  agent,
  teams,
  onClose,
  onSave,
}: {
  agent: AgentSummary;
  teams: readonly TeamRecord[];
  onClose: () => void;
  onSave: (agentId: string, payload: AgentUpdateInput) => Promise<void>;
}) {
  const [hostname, setHostname] = useState(agent.hostname);
  const [ownerGroupId, setOwnerGroupId] = useState(agent.owner_group_id);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    const trimmedHost = hostname.trim();
    if (trimmedHost.length < 2) {
      setError('Hostname must be at least 2 characters.');
      return;
    }
    const payload: AgentUpdateInput = {};
    if (trimmedHost !== agent.hostname) payload.hostname = trimmedHost;
    if (ownerGroupId !== agent.owner_group_id) payload.owner_group_id = ownerGroupId;
    if (!payload.hostname && !payload.owner_group_id) {
      onClose();
      return;
    }
    setSaving(true);
    try {
      await onSave(agent.id, payload);
      onClose();
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="manage-agent-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
    >
      <div className="w-full max-w-md rounded-lg border border-slate-200 bg-white p-6 shadow-xl">
        <h2 id="manage-agent-title" className="text-base font-bold text-slate-900">
          Manage Agent — {agent.hostname}
        </h2>
        <p className="mt-1 text-xs text-slate-600">
          Rename host display label or reassign the agent&rsquo;s owning group.
        </p>
        <form onSubmit={(e) => void handleSubmit(e)} className="mt-4 space-y-3">
          {error && (
            <div
              role="alert"
              className="rounded border border-red-200 bg-red-50 p-2.5 text-xs text-red-800"
            >
              {error}
            </div>
          )}
          <div>
            <label
              htmlFor="agent-rename-input"
              className="block text-xs font-medium text-slate-700"
            >
              Hostname
            </label>
            <input
              id="agent-rename-input"
              type="text"
              required
              value={hostname}
              onChange={(e) => {
                setHostname(e.target.value);
              }}
              className="mt-1 block w-full rounded border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900"
            />
          </div>
          <div>
            <label
              htmlFor="agent-group-select"
              className="block text-xs font-medium text-slate-700"
            >
              Owner Group
            </label>
            <select
              id="agent-group-select"
              value={ownerGroupId}
              onChange={(e) => {
                setOwnerGroupId(e.target.value);
              }}
              className="mt-1 block w-full rounded border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
            >
              {teams.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name} ({t.slug})
                </option>
              ))}
            </select>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              disabled={saving}
              onClick={onClose}
              className="rounded border border-slate-300 px-3.5 py-1.5 text-sm text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="rounded bg-slate-900 px-4 py-1.5 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {saving ? 'Saving…' : 'Save Agent'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function BulkMoveGroupModal({
  selectedCount,
  teams,
  onClose,
  onConfirm,
}: {
  selectedCount: number;
  teams: readonly TeamRecord[];
  onClose: () => void;
  onConfirm: (ownerGroupId: string, reason?: string) => Promise<void>;
}) {
  const [ownerGroupId, setOwnerGroupId] = useState(teams[0]?.id ?? '');
  const [reason, setReason] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!ownerGroupId) {
      setError('Select a target group.');
      return;
    }
    setSaving(true);
    try {
      await onConfirm(ownerGroupId, reason.trim() || undefined);
      onClose();
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="bulk-move-agent-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
    >
      <div className="w-full max-w-md rounded-lg border border-slate-200 bg-white p-6 shadow-xl">
        <h2 id="bulk-move-agent-title" className="text-base font-bold text-slate-900">
          Move {selectedCount} Selected Agent(s)
        </h2>
        <p className="mt-1 text-xs text-slate-600">
          Reassign all selected endpoint agents to a target owner group.
        </p>
        <form onSubmit={(e) => void handleSubmit(e)} className="mt-4 space-y-3">
          {error && (
            <div
              role="alert"
              className="rounded border border-red-200 bg-red-50 p-2.5 text-xs text-red-800"
            >
              {error}
            </div>
          )}
          <div>
            <label
              htmlFor="bulk-move-group-select"
              className="block text-xs font-medium text-slate-700"
            >
              Target Owner Group
            </label>
            <select
              id="bulk-move-group-select"
              required
              value={ownerGroupId}
              onChange={(e) => {
                setOwnerGroupId(e.target.value);
              }}
              className="mt-1 block w-full rounded border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
            >
              {teams.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="bulk-move-reason" className="block text-xs font-medium text-slate-700">
              Audit Note (optional)
            </label>
            <input
              id="bulk-move-reason"
              type="text"
              value={reason}
              onChange={(e) => {
                setReason(e.target.value);
              }}
              placeholder="e.g. Service ownership transfer"
              className="mt-1 block w-full rounded border border-slate-300 px-3 py-2 text-sm text-slate-900"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              disabled={saving}
              onClick={onClose}
              className="rounded border border-slate-300 px-3.5 py-1.5 text-sm text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving || !ownerGroupId}
              className="rounded bg-slate-900 px-4 py-1.5 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {saving ? 'Moving…' : 'Move Agents'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
