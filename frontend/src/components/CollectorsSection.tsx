import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  HardDrive,
  Lock,
  Plus,
  RefreshCw,
  ShieldOff,
  Sliders,
  Terminal,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { getConfiguredApiBaseUrl } from '../lib/apiClient';
import {
  ALL_COLLECTOR_SCANNERS,
  buildCollectorDockerCommand,
  formatCollectorHeartbeatAge,
  validateCollectorForm,
} from '../lib/collectorDomain';
import type {
  CollectorCreateResponse,
  CollectorFormValues,
  CollectorRecord,
  CollectorStatus,
  ScannerType,
} from '../types/api';

const STATUS_BADGE_STYLES: Record<CollectorStatus, string> = {
  active: 'bg-emerald-50 text-emerald-800 border-emerald-200',
  pending_enrollment: 'bg-amber-50 text-amber-800 border-amber-200',
  offline: 'bg-rose-50 text-rose-800 border-rose-200',
  revoked: 'bg-slate-100 text-slate-600 border-slate-200',
};

const STATUS_LABELS: Record<CollectorStatus, string> = {
  active: 'Active',
  pending_enrollment: 'Pending Enrollment',
  offline: 'Offline',
  revoked: 'Revoked',
};

function makeEmptyForm(defaultGroupId: string): CollectorFormValues {
  return {
    name: '',
    owner_group_id: defaultGroupId,
    rate_limit_per_minute: 60,
    mtls_cert_sha256: '',
    watch_enabled: true,
    watch_poll_interval_seconds: 15,
    allowed_scanners: ['nessus', 'trivy', 'nuclei', 'sarif', 'csv'],
    local_connectors_json: '[]',
  };
}

function collectorToForm(collector: CollectorRecord): CollectorFormValues {
  return {
    name: collector.name,
    owner_group_id: collector.owner_group_id,
    rate_limit_per_minute: collector.rate_limit_per_minute,
    mtls_cert_sha256: collector.mtls_cert_sha256 ?? '',
    watch_enabled: collector.config?.watch_folder?.enabled ?? true,
    watch_poll_interval_seconds: collector.config?.watch_folder?.poll_interval_seconds ?? 15,
    allowed_scanners:
      collector.config?.watch_folder?.allowed_scanners ?? [
        'nessus',
        'trivy',
        'nuclei',
        'sarif',
        'csv',
      ],
    local_connectors_json: JSON.stringify(collector.config?.local_connectors ?? [], null, 2),
  };
}

export function CollectorsSection() {
  const {
    user,
    teams,
    collectors,
    collectorAlerts,
    refreshCollectors,
    createCollector,
    updateCollector,
    revokeCollector,
  } = useAuth();

  const isAdmin = user?.role === 'admin';
  const defaultGroupId = teams[0]?.id ?? '';

  const [isRefreshing, setIsRefreshing] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<'all' | CollectorStatus>('all');

  // Create / Edit modal state
  const [showFormModal, setShowFormModal] = useState(false);
  const [editingCollector, setEditingCollector] = useState<CollectorRecord | null>(null);
  const [formValues, setFormValues] = useState<CollectorFormValues>(() =>
    makeEmptyForm(defaultGroupId),
  );
  const [isSubmitting, setIsSubmitting] = useState(false);

  // One-time enrollment token reveal dialog (shown ONCE after create)
  const [createdEnrollment, setCreatedEnrollment] = useState<CollectorCreateResponse | null>(null);
  const [copiedKey, setCopiedKey] = useState<'token' | 'docker' | null>(null);

  // Revoke confirmation modal
  const [revokeTarget, setRevokeTarget] = useState<CollectorRecord | null>(null);
  const [isRevoking, setIsRevoking] = useState(false);

  useEffect(() => {
    void refreshCollectors().catch(() => undefined);
  }, [refreshCollectors]);

  const filteredCollectors = useMemo(() => {
    if (statusFilter === 'all') return collectors;
    return collectors.filter((item) => item.status === statusFilter);
  }, [collectors, statusFilter]);

  const counts = useMemo(() => {
    let active = 0;
    let offline = 0;
    let pending = 0;
    let revoked = 0;
    for (const item of collectors) {
      if (item.status === 'active' && !item.is_offline) active += 1;
      else if (item.status === 'offline' || item.is_offline) offline += 1;
      else if (item.status === 'pending_enrollment') pending += 1;
      else if (item.status === 'revoked') revoked += 1;
    }
    return { total: collectors.length, active, offline, pending, revoked };
  }, [collectors]);

  const handleRefresh = async () => {
    setIsRefreshing(true);
    setErrorMessage(null);
    try {
      await refreshCollectors();
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Unable to refresh collectors.');
    } finally {
      setIsRefreshing(false);
    }
  };

  const openCreateModal = () => {
    setEditingCollector(null);
    setFormValues(makeEmptyForm(defaultGroupId));
    setErrorMessage(null);
    setShowFormModal(true);
  };

  const openEditModal = (collector: CollectorRecord) => {
    setEditingCollector(collector);
    setFormValues(collectorToForm(collector));
    setErrorMessage(null);
    setShowFormModal(true);
  };

  const toggleScanner = (scanner: ScannerType) => {
    setFormValues((prev) => {
      const exists = prev.allowed_scanners.includes(scanner);
      const next = exists
        ? prev.allowed_scanners.filter((s) => s !== scanner)
        : [...prev.allowed_scanners, scanner];
      return { ...prev, allowed_scanners: next };
    });
  };

  const handleSubmitForm = async (event: React.FormEvent) => {
    event.preventDefault();
    const validationErr = validateCollectorForm(formValues);
    if (validationErr) {
      setErrorMessage(validationErr);
      return;
    }

    setIsSubmitting(true);
    setErrorMessage(null);
    try {
      if (editingCollector) {
        await updateCollector(editingCollector.id, formValues);
        setShowFormModal(false);
      } else {
        const result = await createCollector(formValues);
        setShowFormModal(false);
        setCreatedEnrollment(result);
      }
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Collector request failed.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleConfirmRevoke = async () => {
    if (!revokeTarget) return;
    setIsRevoking(true);
    setErrorMessage(null);
    try {
      await revokeCollector(revokeTarget.id);
      setRevokeTarget(null);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to revoke collector.');
    } finally {
      setIsRevoking(false);
    }
  };

  const handleCopy = async (text: string, which: 'token' | 'docker') => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(which);
      window.setTimeout(() => setCopiedKey(null), 2000);
    } catch {
      // Clipboard API unavailable in restricted iframe contexts
    }
  };

  const serverOrigin = getConfiguredApiBaseUrl() || 'https://api.kavach.example.com';

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Kavach Collectors</h1>
          <p className="mt-1 text-sm text-slate-600">
            Lightweight Docker agents for private networks. Outbound HTTPS only, zero inbound
            ports, signed remote config, and local disk buffering.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => void handleRefresh()}
            disabled={isRefreshing}
            className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw className={`h-4 w-4 ${isRefreshing ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
          {isAdmin && (
            <button
              type="button"
              onClick={openCreateModal}
              className="inline-flex min-h-10 items-center gap-2 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
            >
              <Plus className="h-4 w-4" />
              <span>Register Collector</span>
            </button>
          )}
        </div>
      </div>

      {/* Offline Collector Alert Banner */}
      {collectorAlerts.length > 0 && (
        <div
          role="alert"
          className="rounded-lg border border-rose-200 bg-rose-50 p-4 text-rose-900"
        >
          <div className="flex items-start gap-3">
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-rose-600" aria-hidden="true" />
            <div className="min-w-0 flex-1">
              <h2 className="text-sm font-semibold">
                {collectorAlerts.length === 1
                  ? '1 private-network collector is offline'
                  : `${collectorAlerts.length} private-network collectors are offline`}
              </h2>
              <ul className="mt-2 space-y-1 text-xs text-rose-800">
                {collectorAlerts.map((alert) => (
                  <li key={alert.collector_id} className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold">{alert.name}</span>
                    <span>— {alert.message}</span>
                    {alert.queue_depth > 0 && (
                      <span className="font-mono text-rose-700">
                        (last reported queue: {alert.queue_depth})
                      </span>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}

      {errorMessage && (
        <div
          role="alert"
          className="rounded-md border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800"
        >
          {errorMessage}
        </div>
      )}

      {/* KPI Summary Strip */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
            Total Collectors
          </p>
          <p className="mt-2 text-2xl font-bold tabular-nums text-slate-900">{counts.total}</p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">Online</p>
          <p className="mt-2 text-2xl font-bold tabular-nums text-emerald-700">{counts.active}</p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
            Offline Alerts
          </p>
          <p className="mt-2 text-2xl font-bold tabular-nums text-rose-700">{counts.offline}</p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
            Pending / Revoked
          </p>
          <p className="mt-2 text-2xl font-bold tabular-nums text-slate-700">
            {counts.pending} / {counts.revoked}
          </p>
        </div>
      </div>

      {/* Filter bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5" role="tablist" aria-label="Filter collectors by status">
          {(['all', 'active', 'offline', 'pending_enrollment', 'revoked'] as const).map((status) => (
            <button
              key={status}
              type="button"
              role="tab"
              aria-selected={statusFilter === status}
              onClick={() => setStatusFilter(status)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                statusFilter === status
                  ? 'bg-slate-900 text-white'
                  : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
              }`}
            >
              {status === 'all' ? 'All' : STATUS_LABELS[status]}
            </button>
          ))}
        </div>
        <p className="text-xs text-slate-500">
          Heartbeats expected every 60s · Offline alert after 3m silence
        </p>
      </div>

      {/* Collectors Table */}
      <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
        {filteredCollectors.length === 0 ? (
          <div className="px-6 py-12 text-center">
            <HardDrive className="mx-auto h-8 w-8 text-slate-400" aria-hidden="true" />
            <h3 className="mt-3 text-sm font-semibold text-slate-900">No collectors found</h3>
            <p className="mt-1 text-sm text-slate-600">
              Register a private-network collector to generate a one-time enrollment token for your
              Docker host.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
              <thead className="bg-slate-50 text-xs font-semibold uppercase tracking-wider text-slate-600">
                <tr>
                  <th className="px-4 py-3">Collector</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Version &amp; Host</th>
                  <th className="px-4 py-3">Last Heartbeat</th>
                  <th className="px-4 py-3">Queue / Limit</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filteredCollectors.map((collector) => {
                  const groupName =
                    teams.find((t) => t.id === collector.owner_group_id)?.name ?? 'Group';
                  return (
                    <tr key={collector.id} className="hover:bg-slate-50/70">
                      <td className="px-4 py-3.5 align-top">
                        <div className="font-semibold text-slate-900">{collector.name}</div>
                        <div className="mt-0.5 flex flex-wrap items-center gap-2 text-xs text-slate-500">
                          <span>{groupName}</span>
                          <span>· cfg v{collector.config_version}</span>
                          {collector.mtls_required && (
                            <span className="inline-flex items-center gap-1 font-medium text-indigo-700">
                              <Lock className="h-3 w-3" /> mTLS pinned
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-3.5 align-top">
                        <span
                          className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-medium ${
                            STATUS_BADGE_STYLES[collector.status]
                          }`}
                        >
                          {STATUS_LABELS[collector.status]}
                        </span>
                      </td>
                      <td className="px-4 py-3.5 align-top text-xs text-slate-600">
                        <div className="font-mono text-slate-800">
                          {collector.version ? `v${collector.version}` : 'Not enrolled'}
                        </div>
                        {collector.host_info?.hostname && (
                          <div className="mt-0.5 font-mono text-slate-500">
                            {collector.host_info.hostname}
                            {collector.host_info.arch ? ` (${collector.host_info.arch})` : ''}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3.5 align-top text-xs text-slate-700">
                        <div>{formatCollectorHeartbeatAge(collector.last_heartbeat)}</div>
                        {collector.last_heartbeat && (
                          <div className="mt-0.5 font-mono text-[11px] text-slate-500">
                            {new Date(collector.last_heartbeat).toLocaleString()}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3.5 align-top font-mono text-xs text-slate-700">
                        <div>Queue: {collector.queue_depth}</div>
                        <div className="mt-0.5 text-slate-500">
                          {collector.rate_limit_per_minute} req/min
                        </div>
                      </td>
                      <td className="px-4 py-3.5 align-top text-right">
                        {isAdmin && collector.status !== 'revoked' ? (
                          <div className="inline-flex items-center gap-2">
                            <button
                              type="button"
                              onClick={() => openEditModal(collector)}
                              className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                            >
                              <Sliders className="h-3.5 w-3.5" />
                              <span>Configure</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => setRevokeTarget(collector)}
                              className="inline-flex items-center gap-1 rounded border border-rose-300 bg-white px-2.5 py-1.5 text-xs font-medium text-rose-700 hover:bg-rose-50"
                            >
                              <ShieldOff className="h-3.5 w-3.5" />
                              <span>Revoke</span>
                            </button>
                          </div>
                        ) : (
                          <span className="text-xs text-slate-400">
                            {collector.status === 'revoked' ? 'Revoked' : 'Read-only'}
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Create / Configure Collector Modal */}
      {showFormModal && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
          role="dialog"
          aria-modal="true"
          aria-label={editingCollector ? 'Configure Kavach Collector' : 'Register Kavach Collector'}
        >
          <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-lg bg-white p-6 shadow-xl">
            <div className="flex items-center justify-between border-b border-slate-200 pb-4">
              <div>
                <h2 className="text-lg font-semibold text-slate-900">
                  {editingCollector
                    ? `Configure ${editingCollector.name}`
                    : 'Register Private-Network Collector'}
                </h2>
                <p className="mt-0.5 text-xs text-slate-600">
                  Server signs every configuration update with HMAC-SHA256 before the collector
                  applies it.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowFormModal(false)}
                aria-label="Close collector dialog"
                className="rounded p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-800"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <form onSubmit={(e) => void handleSubmitForm(e)} className="mt-5 space-y-4">
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <label className="block text-xs font-semibold text-slate-700">
                    Collector Name
                  </label>
                  <input
                    type="text"
                    required
                    value={formValues.name}
                    onChange={(e) => setFormValues({ ...formValues, name: e.target.value })}
                    placeholder="e.g. prod-dc-eu-collector-01"
                    className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-700">Owner Group</label>
                  <select
                    required
                    disabled={Boolean(editingCollector)}
                    value={formValues.owner_group_id}
                    onChange={(e) =>
                      setFormValues({ ...formValues, owner_group_id: e.target.value })
                    }
                    className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 disabled:bg-slate-100"
                  >
                    {teams.map((team) => (
                      <option key={team.id} value={team.id}>
                        {team.name}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <label className="block text-xs font-semibold text-slate-700">
                    Per-Collector Rate Limit (req/min)
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={1000}
                    required
                    value={formValues.rate_limit_per_minute}
                    onChange={(e) =>
                      setFormValues({
                        ...formValues,
                        rate_limit_per_minute: Number(e.target.value),
                      })
                    }
                    className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-700">
                    Optional mTLS Cert SHA-256 Pin
                  </label>
                  <input
                    type="text"
                    value={formValues.mtls_cert_sha256}
                    onChange={(e) =>
                      setFormValues({ ...formValues, mtls_cert_sha256: e.target.value })
                    }
                    placeholder="64-char SHA-256 hex (optional)"
                    className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-xs font-mono text-slate-900"
                  />
                </div>
              </div>

              {/* Watch Folder Settings */}
              <div className="rounded-md border border-slate-200 bg-slate-50 p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <label className="flex items-center gap-2 text-xs font-semibold text-slate-800">
                    <input
                      type="checkbox"
                      checked={formValues.watch_enabled}
                      onChange={(e) =>
                        setFormValues({ ...formValues, watch_enabled: e.target.checked })
                      }
                      className="rounded border-slate-300"
                    />
                    <span>Enable Scan Folder Watcher (/watch)</span>
                  </label>
                  <div className="flex items-center gap-2 text-xs text-slate-600">
                    <span>Poll (s):</span>
                    <input
                      type="number"
                      min={5}
                      max={300}
                      value={formValues.watch_poll_interval_seconds}
                      onChange={(e) =>
                        setFormValues({
                          ...formValues,
                          watch_poll_interval_seconds: Number(e.target.value),
                        })
                      }
                      className="w-20 rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs"
                    />
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  {ALL_COLLECTOR_SCANNERS.map((scanner) => {
                    const checked = formValues.allowed_scanners.includes(scanner);
                    return (
                      <button
                        key={scanner}
                        type="button"
                        onClick={() => toggleScanner(scanner)}
                        className={`rounded border px-2.5 py-1 text-xs font-mono uppercase ${
                          checked
                            ? 'border-slate-900 bg-slate-900 text-white'
                            : 'border-slate-300 bg-white text-slate-600'
                        }`}
                      >
                        {scanner}
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Local Connector Jobs JSON */}
              <div>
                <label className="block text-xs font-semibold text-slate-700">
                  Local Private-Network Connector Jobs (JSON array)
                </label>
                <p className="mt-0.5 text-[11px] text-slate-500">
                  Reference private scanner credentials via container env var names
                  (<code>auth_env_var</code>) so secrets never leave your network.
                </p>
                <textarea
                  rows={5}
                  value={formValues.local_connectors_json}
                  onChange={(e) =>
                    setFormValues({ ...formValues, local_connectors_json: e.target.value })
                  }
                  className="mt-1.5 w-full rounded-md border border-slate-300 p-2.5 font-mono text-xs text-slate-900"
                />
              </div>

              <div className="flex justify-end gap-2 border-t border-slate-200 pt-4">
                <button
                  type="button"
                  onClick={() => setShowFormModal(false)}
                  className="rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isSubmitting}
                  className="rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                >
                  {isSubmitting
                    ? 'Saving...'
                    : editingCollector
                      ? 'Save & Sign Config'
                      : 'Create & Mint Token'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* One-Time Enrollment Token Reveal Dialog */}
      {createdEnrollment && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
          role="dialog"
          aria-modal="true"
          aria-label="Collector Enrollment Token"
        >
          <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-lg bg-white p-6 shadow-xl space-y-4">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <div className="flex items-center gap-2">
                <Terminal className="h-5 w-5 text-slate-800" />
                <h2 className="text-lg font-semibold text-slate-900">
                  One-Time Enrollment Token — {createdEnrollment.collector.name}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setCreatedEnrollment(null)}
                aria-label="Close enrollment token dialog"
                className="rounded p-1.5 text-slate-500 hover:bg-slate-100"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="rounded-md border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900">
              {createdEnrollment.notice} Expires{' '}
              <span className="font-mono font-semibold">
                {new Date(createdEnrollment.enrollment_token_expires_at).toLocaleString()}
              </span>
              .
            </div>

            <div>
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-700">Enrollment Token</span>
                <button
                  type="button"
                  onClick={() => void handleCopy(createdEnrollment.enrollment_token, 'token')}
                  className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 hover:text-slate-900"
                >
                  {copiedKey === 'token' ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-600" /> Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" /> Copy Token
                    </>
                  )}
                </button>
              </div>
              <pre className="mt-1.5 overflow-x-auto rounded-md bg-slate-900 p-3 font-mono text-xs text-emerald-300">
                {createdEnrollment.enrollment_token}
              </pre>
            </div>

            <div>
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-700">
                  Docker Run Command (Outbound HTTPS Only · Zero Inbound Ports)
                </span>
                <button
                  type="button"
                  onClick={() =>
                    void handleCopy(
                      buildCollectorDockerCommand({
                        serverUrl: serverOrigin,
                        enrollmentToken: createdEnrollment.enrollment_token,
                        collectorName: createdEnrollment.collector.name,
                        includeMtls: createdEnrollment.collector.mtls_required,
                      }),
                      'docker',
                    )
                  }
                  className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 hover:text-slate-900"
                >
                  {copiedKey === 'docker' ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-600" /> Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" /> Copy Command
                    </>
                  )}
                </button>
              </div>
              <pre className="mt-1.5 overflow-x-auto rounded-md bg-slate-900 p-3 font-mono text-xs text-slate-100">
                {buildCollectorDockerCommand({
                  serverUrl: serverOrigin,
                  enrollmentToken: createdEnrollment.enrollment_token,
                  collectorName: createdEnrollment.collector.name,
                  includeMtls: createdEnrollment.collector.mtls_required,
                })}
              </pre>
            </div>

            <div className="flex justify-end pt-2">
              <button
                type="button"
                onClick={() => setCreatedEnrollment(null)}
                className="rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
              >
                Done
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Revoke Confirmation Modal */}
      {revokeTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
          role="dialog"
          aria-modal="true"
          aria-label="Revoke Collector Confirmation"
        >
          <div className="w-full max-w-md rounded-lg bg-white p-6 shadow-xl space-y-4">
            <h2 className="text-base font-semibold text-slate-900">
              Revoke collector &ldquo;{revokeTarget.name}&rdquo;?
            </h2>
            <p className="text-sm text-slate-600">
              All rotating API keys, signing secrets, and pending enrollment tokens for this
              collector will be invalidated immediately. Subsequent uploads or heartbeats will be
              rejected.
            </p>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setRevokeTarget(null)}
                className="rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={isRevoking}
                onClick={() => void handleConfirmRevoke()}
                className="rounded-md bg-rose-600 px-4 py-2 text-sm font-medium text-white hover:bg-rose-700 disabled:opacity-50"
              >
                {isRevoking ? 'Revoking...' : 'Revoke Collector'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
