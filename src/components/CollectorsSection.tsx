import { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, Plus, RefreshCw } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { getConfiguredApiBaseUrl } from '../api/client';
import { validateCollectorForm } from '../lib/collectorDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type {
  CollectorCreateResponse,
  CollectorFormValues,
  CollectorRecord,
  CollectorStatus,
  ScannerType,
} from '../types/api';
import { CollectorEnrollmentModal, RevokeCollectorModal } from './CollectorEnrollmentModal';
import { CollectorFormModal } from './CollectorFormModal';
import { CollectorsTable } from './CollectorsTable';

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
    watch_enabled: collector.config.watch_folder.enabled,
    watch_poll_interval_seconds: collector.config.watch_folder.poll_interval_seconds,
    allowed_scanners: collector.config.watch_folder.allowed_scanners,
    local_connectors_json: JSON.stringify(collector.config.local_connectors, null, 2),
  };
}

export function CollectorsSection() {
  const {
    user,
    teams,
    collectors,
    collectorAlerts,
    refreshCollectors,
    refreshTeams,
    createCollector,
    updateCollector,
    revokeCollector,
  } = useAuth();

  const isAdmin = user?.role === 'admin';
  const defaultGroupId = teams[0]?.id ?? '';

  const [isRefreshing, setIsRefreshing] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<'all' | CollectorStatus>('all');
  const [showFormModal, setShowFormModal] = useState(false);
  const [editingCollector, setEditingCollector] = useState<CollectorRecord | null>(null);
  const [formValues, setFormValues] = useState<CollectorFormValues>(() =>
    makeEmptyForm(defaultGroupId),
  );
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [createdEnrollment, setCreatedEnrollment] = useState<CollectorCreateResponse | null>(null);
  const [copiedKey, setCopiedKey] = useState<'token' | 'docker' | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<CollectorRecord | null>(null);
  const [isRevoking, setIsRevoking] = useState(false);

  const loadCollectors = useCallback(async () => {
    setIsRefreshing(true);
    setErrorMessage(null);
    try {
      await Promise.all([refreshCollectors(), refreshTeams()]);
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setIsRefreshing(false);
    }
  }, [refreshCollectors, refreshTeams]);

  useEffect(() => {
    void loadCollectors();
  }, [loadCollectors]);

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
      setErrorMessage(extractApiErrorMessage(err));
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
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setIsRevoking(false);
    }
  };

  const handleCopy = async (text: string, which: 'token' | 'docker') => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(which);
      window.setTimeout(() => {
        setCopiedKey(null);
      }, 2000);
    } catch {
      // Clipboard API unavailable in restricted iframe contexts
    }
  };

  const serverOrigin =
    getConfiguredApiBaseUrl() ||
    (typeof window !== 'undefined' && window.location.origin ? window.location.origin : '');

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Kavach Collectors</h1>
          <p className="mt-1 text-sm text-slate-600">
            Lightweight Docker agents for private networks. Outbound HTTPS only, zero inbound ports,
            signed remote config, and local disk buffering.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => void loadCollectors()}
            disabled={isRefreshing}
            className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw className={`h-4 w-4 ${isRefreshing ? 'animate-spin' : ''}`} />
            <span>{isRefreshing ? 'Refreshing…' : 'Refresh'}</span>
          </button>
          {isAdmin && (
            <button
              type="button"
              onClick={() => {
                setEditingCollector(null);
                setFormValues(makeEmptyForm(defaultGroupId));
                setErrorMessage(null);
                setShowFormModal(true);
              }}
              className="inline-flex min-h-10 items-center gap-2 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
            >
              <Plus className="h-4 w-4" />
              <span>Register Collector</span>
            </button>
          )}
        </div>
      </div>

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
                  : `${String(collectorAlerts.length)} private-network collectors are offline`}
              </h2>
              <ul className="mt-2 space-y-1 text-xs text-rose-800">
                {collectorAlerts.map((alert) => (
                  <li key={alert.collector_id} className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold">{alert.name}</span>
                    <span>— {alert.message}</span>
                    {alert.queue_depth > 0 && (
                      <span className="font-mono text-rose-700">(queue: {alert.queue_depth})</span>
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

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          className="flex flex-wrap items-center gap-1.5"
          role="tablist"
          aria-label="Filter collectors by status"
        >
          {(['all', 'active', 'offline', 'pending_enrollment', 'revoked'] as const).map(
            (status) => (
              <button
                key={status}
                type="button"
                role="tab"
                aria-selected={statusFilter === status}
                onClick={() => {
                  setStatusFilter(status);
                }}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                  statusFilter === status
                    ? 'bg-slate-900 text-white'
                    : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                }`}
              >
                {status === 'all' ? 'All' : STATUS_LABELS[status]}
              </button>
            ),
          )}
        </div>
        <p className="text-xs text-slate-500">
          Heartbeats expected every 60s · Offline alert after 3m silence
        </p>
      </div>

      <CollectorsTable
        collectors={filteredCollectors}
        teams={teams}
        isAdmin={isAdmin}
        isRefreshing={isRefreshing}
        onConfigure={(collector) => {
          setEditingCollector(collector);
          setFormValues(collectorToForm(collector));
          setErrorMessage(null);
          setShowFormModal(true);
        }}
        onRevoke={setRevokeTarget}
      />

      {showFormModal && (
        <CollectorFormModal
          editingCollector={editingCollector}
          formValues={formValues}
          teams={teams}
          isSubmitting={isSubmitting}
          onChange={setFormValues}
          onToggleScanner={toggleScanner}
          onSubmit={(e) => void handleSubmitForm(e)}
          onClose={() => {
            setShowFormModal(false);
          }}
        />
      )}

      {createdEnrollment && (
        <CollectorEnrollmentModal
          enrollment={createdEnrollment}
          serverOrigin={serverOrigin}
          copiedKey={copiedKey}
          onCopy={(text, which) => void handleCopy(text, which)}
          onClose={() => {
            setCreatedEnrollment(null);
          }}
        />
      )}

      {revokeTarget && (
        <RevokeCollectorModal
          target={revokeTarget}
          isRevoking={isRevoking}
          onConfirm={() => void handleConfirmRevoke()}
          onClose={() => {
            setRevokeTarget(null);
          }}
        />
      )}
    </div>
  );
}
