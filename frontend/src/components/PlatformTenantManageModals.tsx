import { useEffect, useState, type FormEvent } from 'react';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import { slugifyTenantName } from '../lib/platformDomain';
import type { PlatformTenantCounts, PlatformTenantHealth, TenantUpdateInput } from '../types/api';

function fmt(iso: string | null): string {
  if (!iso) return 'Never';
  return iso.replace('T', ' ').slice(0, 19) + 'Z';
}

export function TenantHealthModal({
  tenant,
  onClose,
  onLoadHealth,
}: {
  tenant: PlatformTenantCounts;
  onClose: () => void;
  onLoadHealth: (tenantId: string) => Promise<PlatformTenantHealth>;
}) {
  const [health, setHealth] = useState<PlatformTenantHealth | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    onLoadHealth(tenant.id)
      .then((res) => {
        if (active) setHealth(res);
      })
      .catch((err: unknown) => {
        if (active) setError(extractApiErrorMessage(err));
      });
    return () => {
      active = false;
    };
  }, [onLoadHealth, tenant.id]);

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="tenant-health-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
    >
      <div className="w-full max-w-2xl rounded-lg border border-slate-200 bg-white p-6 shadow-xl">
        <div className="flex items-start justify-between gap-4 border-b border-slate-200 pb-3">
          <div>
            <h2 id="tenant-health-title" className="text-lg font-bold text-slate-900">
              Tenant Health — {tenant.name}
            </h2>
            <p className="font-mono text-xs text-slate-500">
              {tenant.slug} · Read-only operational snapshot
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border border-slate-300 px-3 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            Close
          </button>
        </div>

        {error ? (
          <div
            role="alert"
            className="mt-4 rounded border border-red-200 bg-red-50 p-3 text-xs text-red-800"
          >
            {error}
          </div>
        ) : !health ? (
          <p className="py-8 text-center text-sm text-slate-500">Evaluating tenant health…</p>
        ) : (
          <div className="mt-4 space-y-4">
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div className="rounded border border-slate-200 p-3">
                <p className="text-xs text-slate-500">Users (Active / Total)</p>
                <p className="mt-1 font-mono text-lg font-bold text-slate-900">
                  {health.active_users} / {health.total_users}
                </p>
                <p className="text-[11px] text-slate-600">MFA: {health.mfa_coverage_percent}%</p>
              </div>
              <div className="rounded border border-slate-200 p-3">
                <p className="text-xs text-slate-500">Assets &amp; Agents</p>
                <p className="mt-1 font-mono text-lg font-bold text-slate-900">
                  {health.total_assets} / {health.active_agents}
                </p>
                <p className="text-[11px] text-slate-600">
                  Offline: {health.offline_agents} · Revoked: {health.revoked_agents}
                </p>
              </div>
              <div className="rounded border border-slate-200 p-3">
                <p className="text-xs text-slate-500">Open Findings</p>
                <p className="mt-1 font-mono text-lg font-bold text-slate-900">
                  {health.open_findings}
                </p>
                <p className="text-[11px] text-slate-600">
                  Crit/High: {health.critical_high_findings} · KEV: {health.kev_findings}
                </p>
              </div>
              <div className="rounded border border-slate-200 p-3">
                <p className="text-xs text-slate-500">Connectors</p>
                <p className="mt-1 font-mono text-lg font-bold text-slate-900">
                  {health.connectors_total}
                </p>
                <p className="text-[11px] text-slate-600">Errors: {health.connectors_error}</p>
              </div>
            </div>

            <dl className="grid grid-cols-1 gap-x-6 gap-y-3 rounded border border-slate-200 bg-slate-50 p-3 text-xs sm:grid-cols-2">
              <div>
                <dt className="text-slate-500">Last Agent Check-In</dt>
                <dd className="font-mono text-slate-900">{fmt(health.last_agent_checkin_at)}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Last Connector Sync</dt>
                <dd className="font-mono text-slate-900">{fmt(health.last_connector_sync_at)}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Last Export (30d Deletion Gate)</dt>
                <dd className="font-mono text-slate-900">
                  {fmt(health.last_export_at)}
                  <span className="block text-[11px] text-slate-600">
                    {health.has_recent_export
                      ? 'Eligible for soft delete'
                      : 'Export required before delete'}
                  </span>
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Evaluated At</dt>
                <dd className="font-mono text-slate-900">{fmt(health.evaluated_at)}</dd>
              </div>
            </dl>
          </div>
        )}
      </div>
    </div>
  );
}

export function EditTenantModal({
  tenant,
  onClose,
  onSave,
}: {
  tenant: PlatformTenantCounts;
  onClose: () => void;
  onSave: (tenantId: string, payload: TenantUpdateInput) => Promise<void>;
}) {
  const [name, setName] = useState(tenant.name);
  const [slug, setSlug] = useState(tenant.slug);
  const [status, setStatus] = useState<'active' | 'suspended'>(
    tenant.status === 'suspended' ? 'suspended' : 'active',
  );
  const [reason, setReason] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (name.trim().length < 2) {
      setError('Tenant name must be at least 2 characters.');
      return;
    }
    setSaving(true);
    try {
      await onSave(tenant.id, {
        name: name.trim(),
        slug: slug.trim() || slugifyTenantName(name),
        status,
        reason: reason.trim() || undefined,
      });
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
      aria-labelledby="edit-tenant-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
    >
      <div className="w-full max-w-md rounded-lg border border-slate-200 bg-white p-6 shadow-xl">
        <h2 id="edit-tenant-title" className="text-lg font-bold text-slate-900">
          Edit Tenant — {tenant.name}
        </h2>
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
            <label htmlFor="edit-tenant-name" className="block text-xs font-medium text-slate-700">
              Tenant Name
            </label>
            <input
              id="edit-tenant-name"
              type="text"
              required
              value={name}
              onChange={(e) => {
                setName(e.target.value);
              }}
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label htmlFor="edit-tenant-slug" className="block text-xs font-medium text-slate-700">
              Slug
            </label>
            <input
              id="edit-tenant-slug"
              type="text"
              required
              value={slug}
              onChange={(e) => {
                setSlug(e.target.value);
              }}
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm"
            />
          </div>
          <div>
            <label
              htmlFor="edit-tenant-status"
              className="block text-xs font-medium text-slate-700"
            >
              Lifecycle Status
            </label>
            <select
              id="edit-tenant-status"
              value={status}
              onChange={(e) => {
                setStatus(e.target.value as 'active' | 'suspended');
              }}
              className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm"
            >
              <option value="active">active</option>
              <option value="suspended">suspended</option>
            </select>
          </div>
          <div>
            <label
              htmlFor="edit-tenant-reason"
              className="block text-xs font-medium text-slate-700"
            >
              Audit Note (optional)
            </label>
            <input
              id="edit-tenant-reason"
              type="text"
              value={reason}
              onChange={(e) => {
                setReason(e.target.value);
              }}
              placeholder="e.g. Customer requested slug standardization"
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-md border border-slate-300 px-4 py-2 text-sm text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {saving ? 'Saving…' : 'Save Changes'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
