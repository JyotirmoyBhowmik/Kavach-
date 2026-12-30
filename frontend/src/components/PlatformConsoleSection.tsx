import { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertCircle, CheckCircle2, Plus, RefreshCw, ShieldAlert } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import {
  filterPlatformTenants,
  isTenantPendingDelete,
  isTenantSuspended,
  type TenantStatusFilter,
} from '../lib/platformDomain';
import type { PlatformTenantCounts } from '../types/api';
import { ConfirmActionModal } from './ConfirmActionModal';
import { CreateTenantModal } from './CreateTenantModal';
import { PlatformConsoleAuditTable } from './PlatformConsoleAuditTable';
import { ActAsTenantModal, TenantLifecycleModal } from './PlatformConsoleModals';
import { PlatformConsoleTenantsTable } from './PlatformConsoleTenantsTable';
import { CreateFirstAdminModal } from './PlatformFirstAdminModal';
import { EditTenantModal, TenantHealthModal } from './PlatformTenantManageModals';

interface PlatformConsoleSectionProps {
  onEnteredActingTenant?: () => void;
}

export function PlatformConsoleSection({ onEnteredActingTenant }: PlatformConsoleSectionProps) {
  const {
    user,
    actingSession,
    platformTenants,
    platformAuditLogs,
    platformAlerts,
    refreshPlatformTenants,
    onboardTenant,
    updateTenant,
    softDeleteTenant,
    restoreTenant,
    fetchTenantHealth,
    createFirstTenantAdmin,
    listTenantInvitesForPlatform,
    resendTenantInviteForPlatform,
    suspendTenant,
    reactivateTenant,
    startActingAsTenant,
    exitActingSession,
    refreshPlatformAuditLogs,
    refreshPlatformAlerts,
    acknowledgeAlert,
  } = useAuth();

  const [activeTab, setActiveTab] = useState<'tenants' | 'audit'>('tenants');
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<TenantStatusFilter>('all');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [actTarget, setActTarget] = useState<PlatformTenantCounts | null>(null);
  const [healthTarget, setHealthTarget] = useState<PlatformTenantCounts | null>(null);
  const [editTarget, setEditTarget] = useState<PlatformTenantCounts | null>(null);
  const [firstAdminTarget, setFirstAdminTarget] = useState<PlatformTenantCounts | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<PlatformTenantCounts | null>(null);
  const [restoreTarget, setRestoreTarget] = useState<PlatformTenantCounts | null>(null);
  const [lifecycleTarget, setLifecycleTarget] = useState<{
    tenant: PlatformTenantCounts;
    mode: 'suspend' | 'reactivate';
  } | null>(null);

  const loadConsoleData = useCallback(async () => {
    if (!user?.is_platform_admin) return;
    setLoading(true);
    setError(null);
    try {
      await Promise.all([
        refreshPlatformTenants(),
        refreshPlatformAlerts(),
        refreshPlatformAuditLogs(),
      ]);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [refreshPlatformAlerts, refreshPlatformAuditLogs, refreshPlatformTenants, user]);

  useEffect(() => {
    void loadConsoleData();
  }, [loadConsoleData]);

  const filteredTenants = useMemo(
    () => filterPlatformTenants(platformTenants, searchQuery, statusFilter),
    [platformTenants, searchQuery, statusFilter],
  );

  const unacknowledgedAlerts = useMemo(
    () => platformAlerts.filter((a) => !a.acknowledged_at),
    [platformAlerts],
  );

  if (!user?.is_platform_admin) {
    return (
      <section
        role="alert"
        className="rounded-lg border border-slate-200 bg-white p-8 text-sm text-slate-700"
      >
        Platform Console is restricted to <span className="font-mono">platform_admin</span>{' '}
        accounts.
      </section>
    );
  }

  const activeCount = platformTenants.filter(
    (t) => !isTenantSuspended(t) && !isTenantPendingDelete(t),
  ).length;
  const suspendedCount = platformTenants.filter((t) => isTenantSuspended(t)).length;

  return (
    <div className="space-y-6">
      <header className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Platform Console</h1>
          <p className="mt-1 text-sm text-slate-600">
            Manage tenant lifecycles, inspect tenant health, and enter scoped{' '}
            <code className="font-mono text-xs text-slate-800">act-as</code> sessions with full dual
            audit attribution.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => void loadConsoleData()}
            disabled={loading}
            className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>{loading ? 'Refreshing…' : 'Refresh'}</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setCreateOpen(true);
            }}
            className="inline-flex min-h-10 items-center gap-2 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 whitespace-nowrap"
          >
            <Plus className="h-4 w-4" aria-hidden="true" />
            <span>Create tenant</span>
          </button>
        </div>
      </header>

      {error && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {notice && (
        <div
          role="status"
          className="flex items-start gap-2.5 rounded-md border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900"
        >
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700" aria-hidden="true" />
          <span>{notice}</span>
        </div>
      )}

      <section
        aria-label="Platform tenant summary"
        className="grid grid-cols-2 divide-x divide-y sm:divide-y-0 sm:grid-cols-4 divide-slate-200 rounded-lg border border-slate-200 bg-white"
      >
        <div className="p-4 sm:p-5">
          <p className="text-xs font-medium text-slate-500">Total tenants</p>
          <p className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-900">
            {platformTenants.length}
          </p>
        </div>
        <div className="p-4 sm:p-5">
          <p className="text-xs font-medium text-slate-500">Active tenants</p>
          <p className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-900">
            {activeCount}
          </p>
        </div>
        <div className="p-4 sm:p-5">
          <p className="text-xs font-medium text-slate-500">Suspended tenants</p>
          <p className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-900">
            {suspendedCount}
          </p>
        </div>
        <div className="p-4 sm:p-5">
          <p className="text-xs font-medium text-slate-500">Unacknowledged alerts</p>
          <p className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-900">
            {unacknowledgedAlerts.length}
          </p>
        </div>
      </section>

      {unacknowledgedAlerts.length > 0 && (
        <section
          aria-labelledby="platform-alerts-heading"
          className="rounded-lg border border-amber-300 bg-amber-50/70 p-4 sm:p-5"
        >
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-amber-800 shrink-0" aria-hidden="true" />
            <h2 id="platform-alerts-heading" className="text-sm font-semibold text-slate-900">
              Platform security alerts ({unacknowledgedAlerts.length})
            </h2>
          </div>
          <ul className="mt-3 divide-y divide-amber-200/80 border-t border-amber-200/80">
            {unacknowledgedAlerts.slice(0, 5).map((alert) => (
              <li
                key={alert.id}
                className="flex flex-col gap-2 py-3 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-x-2 text-xs text-slate-600">
                    <span className="font-semibold text-slate-900">{alert.title}</span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono">{alert.severity}</span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums">
                      {alert.created_at.replace('T', ' ').slice(0, 19)}Z
                    </span>
                  </div>
                  <p className="mt-0.5 text-xs text-slate-700">{alert.detail}</p>
                </div>
                <button
                  type="button"
                  onClick={() => void acknowledgeAlert(alert.id)}
                  className="inline-flex min-h-8 shrink-0 items-center justify-center rounded-md border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap"
                >
                  Acknowledge
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}

      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3">
        <div
          className="inline-flex max-w-full flex-wrap items-center gap-1 rounded-lg bg-slate-100 p-1"
          role="tablist"
        >
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'tenants'}
            onClick={() => {
              setActiveTab('tenants');
            }}
            className={`min-h-9 whitespace-nowrap rounded-md px-3.5 py-1.5 text-sm font-medium transition-colors ${
              activeTab === 'tenants'
                ? 'bg-white text-slate-900 shadow-sm'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Tenants ({platformTenants.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'audit'}
            onClick={() => {
              setActiveTab('audit');
            }}
            className={`min-h-9 whitespace-nowrap rounded-md px-3.5 py-1.5 text-sm font-medium transition-colors ${
              activeTab === 'audit'
                ? 'bg-white text-slate-900 shadow-sm'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Platform audit log ({platformAuditLogs.length})
          </button>
        </div>

        {actingSession && (
          <button
            type="button"
            onClick={() => void exitActingSession()}
            className="text-left text-xs font-medium text-slate-700 underline underline-offset-4 hover:text-slate-900"
          >
            Exit current session ({actingSession.target_tenant_name})
          </button>
        )}
      </div>

      {activeTab === 'tenants' ? (
        <PlatformConsoleTenantsTable
          tenants={filteredTenants}
          homeTenantId={user.organization_id}
          actingSession={actingSession}
          searchQuery={searchQuery}
          statusFilter={statusFilter}
          onSearchChange={setSearchQuery}
          onStatusFilterChange={setStatusFilter}
          onSelectActAs={setActTarget}
          onSelectLifecycle={(tenant, mode) => {
            setLifecycleTarget({ tenant, mode });
          }}
          onSelectHealth={setHealthTarget}
          onSelectEdit={setEditTarget}
          onSelectFirstAdmin={setFirstAdminTarget}
          onSelectSoftDelete={setDeleteTarget}
          onSelectRestore={setRestoreTarget}
        />
      ) : (
        <PlatformConsoleAuditTable logs={platformAuditLogs} />
      )}

      {createOpen && (
        <CreateTenantModal
          onClose={() => {
            setCreateOpen(false);
          }}
          onCreate={onboardTenant}
        />
      )}

      {actTarget && (
        <ActAsTenantModal
          tenant={actTarget}
          onClose={() => {
            setActTarget(null);
          }}
          onStartActing={startActingAsTenant}
          onSuccess={() => {
            setActTarget(null);
            onEnteredActingTenant?.();
          }}
        />
      )}

      {lifecycleTarget && (
        <TenantLifecycleModal
          tenant={lifecycleTarget.tenant}
          mode={lifecycleTarget.mode}
          onClose={() => {
            setLifecycleTarget(null);
          }}
          onConfirm={async (tenantId, mode, reason) => {
            if (mode === 'suspend') {
              await suspendTenant(tenantId, reason);
            } else {
              await reactivateTenant(tenantId, reason || undefined);
            }
            setLifecycleTarget(null);
            await Promise.all([refreshPlatformAlerts(), refreshPlatformAuditLogs()]);
          }}
        />
      )}

      {healthTarget && (
        <TenantHealthModal
          tenant={healthTarget}
          onClose={() => {
            setHealthTarget(null);
          }}
          onLoadHealth={fetchTenantHealth}
        />
      )}

      {editTarget && (
        <EditTenantModal
          tenant={editTarget}
          onClose={() => {
            setEditTarget(null);
          }}
          onSave={async (tenantId, payload) => {
            const updated = await updateTenant(tenantId, payload);
            setNotice(`Updated tenant "${updated.name}".`);
            await Promise.all([refreshPlatformAlerts(), refreshPlatformAuditLogs()]);
          }}
        />
      )}

      {firstAdminTarget && (
        <CreateFirstAdminModal
          tenant={firstAdminTarget}
          onClose={() => {
            setFirstAdminTarget(null);
          }}
          onCreate={async (tenantId, payload) => {
            const created = await createFirstTenantAdmin(tenantId, payload);
            await Promise.all([
              refreshPlatformTenants(),
              refreshPlatformAlerts(),
              refreshPlatformAuditLogs(),
            ]);
            return created;
          }}
          onLoadInvites={listTenantInvitesForPlatform}
          onResendInvite={resendTenantInviteForPlatform}
        />
      )}

      {deleteTarget && (
        <ConfirmActionModal
          title={`Soft delete tenant "${deleteTarget.name}"?`}
          description="Marks the tenant pending_delete with a 30-day grace period before permanent purge. Requires a recent completed export in the last 30 days."
          confirmLabel="Soft Delete Tenant"
          variant="danger"
          requireReason
          confirmPhrase={deleteTarget.slug}
          onCancel={() => {
            setDeleteTarget(null);
          }}
          onConfirm={async (reason) => {
            const res = await softDeleteTenant(
              deleteTarget.id,
              reason ?? 'Scheduled tenant decommission',
            );
            setNotice(
              `Tenant "${deleteTarget.name}" marked pending_delete (purge after ${res.purge_after.slice(0, 10)}).`,
            );
            setDeleteTarget(null);
            await Promise.all([refreshPlatformAlerts(), refreshPlatformAuditLogs()]);
          }}
        />
      )}

      {restoreTarget && (
        <ConfirmActionModal
          title={`Restore tenant "${restoreTarget.name}"?`}
          description="Cancels the pending 30-day deletion grace period and restores active tenant access."
          confirmLabel="Restore Tenant"
          variant="primary"
          onCancel={() => {
            setRestoreTarget(null);
          }}
          onConfirm={async (reason) => {
            const restored = await restoreTenant(restoreTarget.id, reason);
            setNotice(`Tenant "${restored.name}" restored to active status.`);
            setRestoreTarget(null);
            await Promise.all([refreshPlatformAlerts(), refreshPlatformAuditLogs()]);
          }}
        />
      )}
    </div>
  );
}
