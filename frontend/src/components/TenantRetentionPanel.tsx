import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  getRetentionPolicyApi,
  runRetentionPurgeApi,
  updateRetentionPolicyApi,
  type RetentionPolicy,
  type RetentionPurgeResult,
} from '../api/retentionApi';
import { useAuth } from '../context/AuthContext';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import { ConfirmActionModal } from './ConfirmActionModal';

const WINDOW_FIELDS: readonly {
  key: keyof Pick<
    RetentionPolicy,
    | 'audit_logs_days'
    | 'agent_snapshots_days'
    | 'scan_raw_artifacts_days'
    | 'report_exports_days'
    | 'sync_runs_days'
    | 'revoked_sessions_days'
    | 'notifications_days'
  >;
  label: string;
  min: number;
  max: number;
}[] = [
  { key: 'audit_logs_days', label: 'Audit Logs (days)', min: 90, max: 3650 },
  { key: 'agent_snapshots_days', label: 'Agent Snapshots (days)', min: 7, max: 730 },
  { key: 'scan_raw_artifacts_days', label: 'Scan Raw Artifacts (days)', min: 7, max: 730 },
  { key: 'report_exports_days', label: 'Report Exports (days)', min: 1, max: 365 },
  { key: 'sync_runs_days', label: 'Connector Sync Runs (days)', min: 14, max: 730 },
  { key: 'revoked_sessions_days', label: 'Revoked Sessions (days)', min: 7, max: 365 },
  { key: 'notifications_days', label: 'Notifications (days)', min: 7, max: 365 },
];

export function TenantRetentionPanel() {
  const { user, apiClient, authMode } = useAuth();
  const isAdmin = user?.role === 'admin';
  const canView = isAdmin || user?.role === 'auditor';
  const isDemo = authMode === 'demo';

  const [policy, setPolicy] = useState<RetentionPolicy | null>(null);
  const [purgeResult, setPurgeResult] = useState<RetentionPurgeResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [confirmPurgeOpen, setConfirmPurgeOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadPolicy = useCallback(async () => {
    if (!user || (user.role !== 'admin' && user.role !== 'auditor')) return;
    if (isDemo) {
      setPolicy({
        tenant_id: user.organization_id,
        audit_logs_days: 365,
        agent_snapshots_days: 90,
        scan_raw_artifacts_days: 90,
        report_exports_days: 30,
        sync_runs_days: 90,
        revoked_sessions_days: 30,
        notifications_days: 90,
        legal_hold_enabled: false,
        auto_purge_enabled: true,
        pseudonymize_erased_users: true,
        is_default: true,
        last_purge_at: null,
        last_purge_summary: null,
        updated_at: null,
      });
      return;
    }
    setLoading(true);
    setError(null);
    try {
      setPolicy(await getRetentionPolicyApi(apiClient));
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [apiClient, isDemo, user]);

  useEffect(() => {
    void loadPolicy();
  }, [loadPolicy]);

  if (!canView) return null;

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    if (!policy || !isAdmin) return;
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      if (!isDemo) {
        const updated = await updateRetentionPolicyApi(apiClient, {
          audit_logs_days: policy.audit_logs_days,
          agent_snapshots_days: policy.agent_snapshots_days,
          scan_raw_artifacts_days: policy.scan_raw_artifacts_days,
          report_exports_days: policy.report_exports_days,
          sync_runs_days: policy.sync_runs_days,
          revoked_sessions_days: policy.revoked_sessions_days,
          notifications_days: policy.notifications_days,
          legal_hold_enabled: policy.legal_hold_enabled,
          auto_purge_enabled: policy.auto_purge_enabled,
          pseudonymize_erased_users: policy.pseudonymize_erased_users,
        });
        setPolicy(updated);
      }
      setNotice('Retention policy saved.');
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const handlePurge = async (dryRun: boolean) => {
    if (!policy) return;
    setError(null);
    setNotice(null);
    if (isDemo) {
      setPurgeResult({
        tenant_id: policy.tenant_id,
        dry_run: dryRun,
        skipped: policy.legal_hold_enabled,
        skip_reason: policy.legal_hold_enabled ? 'Legal hold active' : null,
        executed_at: new Date().toISOString(),
        categories: [],
        total_eligible: 0,
        total_deleted: 0,
      });
      setNotice(dryRun ? 'Dry-run complete (0 eligible records).' : 'Retention purge complete.');
      return;
    }
    const res = await runRetentionPurgeApi(apiClient, dryRun);
    setPurgeResult(res);
    setNotice(
      res.skipped
        ? `Retention purge skipped: ${res.skip_reason ?? 'Legal hold enabled'}`
        : dryRun
          ? `Dry run evaluated ${String(res.total_eligible)} eligible record(s).`
          : `Purged ${String(res.total_deleted)} expired record(s).`,
    );
    await loadPolicy();
  };

  return (
    <section
      aria-labelledby="retention-heading"
      className="rounded-lg border border-slate-200 bg-white p-6 space-y-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 id="retention-heading" className="text-base font-semibold text-slate-900">
            Data Retention &amp; Purge Policy
          </h2>
          <p className="mt-0.5 text-xs text-slate-600">
            Configure per-tenant retention windows, legal hold protection, and dry-run or live
            purges.
          </p>
        </div>
        {isAdmin && policy && (
          <button
            type="button"
            onClick={() =>
              void handlePurge(true).catch((err: unknown) => {
                setError(extractApiErrorMessage(err));
              })
            }
            className="rounded border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
          >
            Preview Purge (Dry Run)
          </button>
        )}
      </div>

      {error && (
        <div
          role="alert"
          className="rounded border border-red-200 bg-red-50 p-3 text-xs text-red-800"
        >
          {error}
        </div>
      )}
      {notice && (
        <div
          role="status"
          className="rounded border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-900"
        >
          {notice}
        </div>
      )}

      {loading || !policy ? (
        <p className="text-sm text-slate-500">Loading retention policy…</p>
      ) : (
        <form onSubmit={(e) => void handleSave(e)} className="space-y-4">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {WINDOW_FIELDS.map((field) => (
              <div key={field.key}>
                <label
                  htmlFor={`ret-${field.key}`}
                  className="block text-xs font-medium text-slate-700"
                >
                  {field.label}
                </label>
                <input
                  id={`ret-${field.key}`}
                  type="number"
                  min={field.min}
                  max={field.max}
                  disabled={!isAdmin}
                  value={policy[field.key]}
                  onChange={(e) => {
                    setPolicy({ ...policy, [field.key]: Number(e.target.value) || field.min });
                  }}
                  className="mt-1 block w-full rounded border border-slate-300 px-3 py-1.5 font-mono text-sm disabled:bg-slate-100"
                />
              </div>
            ))}
          </div>

          <div className="flex flex-wrap gap-5 pt-1 text-xs text-slate-800">
            <label className="inline-flex items-center gap-2">
              <input
                type="checkbox"
                disabled={!isAdmin}
                checked={policy.legal_hold_enabled}
                onChange={(e) => {
                  setPolicy({ ...policy, legal_hold_enabled: e.target.checked });
                }}
                className="h-4 w-4 rounded border-slate-300"
              />
              <span>Legal hold enabled (blocks all purges)</span>
            </label>
            <label className="inline-flex items-center gap-2">
              <input
                type="checkbox"
                disabled={!isAdmin}
                checked={policy.auto_purge_enabled}
                onChange={(e) => {
                  setPolicy({ ...policy, auto_purge_enabled: e.target.checked });
                }}
                className="h-4 w-4 rounded border-slate-300"
              />
              <span>Scheduled auto-purge</span>
            </label>
            <label className="inline-flex items-center gap-2">
              <input
                type="checkbox"
                disabled={!isAdmin}
                checked={policy.pseudonymize_erased_users}
                onChange={(e) => {
                  setPolicy({ ...policy, pseudonymize_erased_users: e.target.checked });
                }}
                className="h-4 w-4 rounded border-slate-300"
              />
              <span>Pseudonymize erased users in audit history</span>
            </label>
          </div>

          {isAdmin && (
            <div className="flex flex-wrap items-center justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => {
                  setConfirmPurgeOpen(true);
                }}
                className="rounded border border-red-300 bg-white px-3.5 py-2 text-xs font-medium text-red-700 hover:bg-red-50"
              >
                Execute Retention Purge
              </button>
              <button
                type="submit"
                disabled={saving}
                className="rounded bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
              >
                {saving ? 'Saving…' : 'Save Retention Policy'}
              </button>
            </div>
          )}
        </form>
      )}

      {purgeResult && purgeResult.categories.length > 0 && (
        <div className="overflow-x-auto rounded border border-slate-200">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-600">
              <tr>
                <th className="px-3 py-2">Category</th>
                <th className="px-3 py-2 text-right">Window</th>
                <th className="px-3 py-2 text-right">Eligible</th>
                <th className="px-3 py-2 text-right">Deleted</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {purgeResult.categories.map((cat) => (
                <tr key={cat.category}>
                  <td className="px-3 py-2 font-mono text-slate-900">{cat.category}</td>
                  <td className="px-3 py-2 text-right font-mono">{cat.retention_days}d</td>
                  <td className="px-3 py-2 text-right font-mono">{cat.eligible_count}</td>
                  <td className="px-3 py-2 text-right font-mono">{cat.deleted_count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {confirmPurgeOpen && (
        <ConfirmActionModal
          title="Execute tenant retention purge?"
          description="Records older than your configured retention windows will be permanently purged unless legal hold is enabled."
          confirmLabel="Execute Purge"
          variant="danger"
          onCancel={() => {
            setConfirmPurgeOpen(false);
          }}
          onConfirm={async () => {
            await handlePurge(false);
            setConfirmPurgeOpen(false);
          }}
        />
      )}
    </section>
  );
}
