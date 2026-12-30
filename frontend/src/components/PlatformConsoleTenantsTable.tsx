import {
  Activity,
  ArrowRight,
  Building2,
  PauseCircle,
  Pencil,
  PlayCircle,
  RotateCcw,
  Search,
  Trash2,
  UserCheck,
} from 'lucide-react';
import {
  isTenantPendingDelete,
  isTenantSuspended,
  type TenantStatusFilter,
} from '../lib/platformDomain';
import type { ActingSessionState, PlatformTenantCounts } from '../types/api';

interface PlatformConsoleTenantsTableProps {
  tenants: PlatformTenantCounts[];
  homeTenantId: string;
  actingSession: ActingSessionState | null;
  searchQuery: string;
  statusFilter: TenantStatusFilter;
  onSearchChange: (val: string) => void;
  onStatusFilterChange: (status: TenantStatusFilter) => void;
  onSelectActAs: (tenant: PlatformTenantCounts) => void;
  onSelectLifecycle: (tenant: PlatformTenantCounts, mode: 'suspend' | 'reactivate') => void;
  onSelectHealth: (tenant: PlatformTenantCounts) => void;
  onSelectEdit: (tenant: PlatformTenantCounts) => void;
  onSelectFirstAdmin: (tenant: PlatformTenantCounts) => void;
  onSelectSoftDelete: (tenant: PlatformTenantCounts) => void;
  onSelectRestore: (tenant: PlatformTenantCounts) => void;
}

const FILTER_LABELS: Record<TenantStatusFilter, string> = {
  all: 'All',
  active: 'Active',
  suspended: 'Suspended',
  pending_delete: 'Pending delete',
};

export function PlatformConsoleTenantsTable({
  tenants,
  homeTenantId,
  actingSession,
  searchQuery,
  statusFilter,
  onSearchChange,
  onStatusFilterChange,
  onSelectActAs,
  onSelectLifecycle,
  onSelectHealth,
  onSelectEdit,
  onSelectFirstAdmin,
  onSelectSoftDelete,
  onSelectRestore,
}: PlatformConsoleTenantsTableProps) {
  return (
    <section aria-labelledby="tenants-table-heading" className="space-y-4">
      <div className="flex flex-col gap-3 rounded-lg border border-slate-200 bg-white p-4 sm:flex-row sm:items-center sm:justify-between">
        <div
          className="flex flex-wrap items-center gap-1.5"
          role="group"
          aria-label="Status filter"
        >
          {(['all', 'active', 'suspended', 'pending_delete'] as const).map((status) => (
            <button
              key={status}
              type="button"
              aria-pressed={statusFilter === status}
              onClick={() => {
                onStatusFilterChange(status);
              }}
              className={`min-h-9 rounded-md border px-3 py-1.5 text-xs font-medium transition-colors ${
                statusFilter === status
                  ? 'border-slate-900 bg-slate-900 text-white'
                  : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
              }`}
            >
              {FILTER_LABELS[status]}
            </button>
          ))}
        </div>

        <div className="relative w-full sm:w-72">
          <label htmlFor="platform-tenant-search" className="sr-only">
            Search tenants
          </label>
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
            aria-hidden="true"
          />
          <input
            id="platform-tenant-search"
            type="search"
            value={searchQuery}
            onChange={(e) => {
              onSearchChange(e.target.value);
            }}
            placeholder="Search by tenant name or slug"
            className="w-full min-h-9 rounded-md border border-slate-300 bg-white pl-9 pr-3 py-1.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-700 focus:outline-none"
          />
        </div>
      </div>

      <div className="rounded-lg border border-slate-200 bg-white">
        <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4">
          <div className="flex items-center gap-2">
            <Building2 className="h-4 w-4 text-slate-600 shrink-0" aria-hidden="true" />
            <h2 id="tenants-table-heading" className="text-base font-semibold text-slate-900">
              Tenant directory ({tenants.length})
            </h2>
          </div>
          <span className="text-xs text-slate-500">Scoped act-as enforces target RLS</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-600">
              <tr>
                <th scope="col" className="px-4 py-3 whitespace-nowrap">
                  Tenant
                </th>
                <th scope="col" className="px-4 py-3 whitespace-nowrap">
                  Status
                </th>
                <th scope="col" className="px-4 py-3 text-right whitespace-nowrap">
                  Users
                </th>
                <th scope="col" className="px-4 py-3 text-right whitespace-nowrap">
                  Assets
                </th>
                <th scope="col" className="px-4 py-3 text-right whitespace-nowrap">
                  Agents
                </th>
                <th scope="col" className="px-4 py-3 text-right whitespace-nowrap">
                  Open findings
                </th>
                <th scope="col" className="px-4 py-3 text-right whitespace-nowrap">
                  Actions
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {tenants.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-sm text-slate-500">
                    No tenants match the current filter.
                  </td>
                </tr>
              ) : (
                tenants.map((item) => {
                  const pendingDelete = isTenantPendingDelete(item);
                  const suspended = isTenantSuspended(item);
                  const isHomeTenant = item.id === homeTenantId;
                  const isCurrentTarget = actingSession?.target_tenant_id === item.id;
                  return (
                    <tr key={item.id} className="hover:bg-slate-50/70 align-middle">
                      <td className="px-4 py-3.5">
                        <div className="font-medium text-slate-900">{item.name}</div>
                        <div className="font-mono text-xs text-slate-500">{item.slug}</div>
                      </td>
                      <td className="px-4 py-3.5">
                        <div
                          className={`text-xs font-semibold ${
                            pendingDelete
                              ? 'text-amber-800'
                              : suspended
                                ? 'text-red-700'
                                : 'text-emerald-800'
                          }`}
                        >
                          {pendingDelete ? 'Pending delete' : suspended ? 'Suspended' : 'Active'}
                        </div>
                        {pendingDelete && item.purge_after && (
                          <div className="mt-0.5 font-mono text-xs text-amber-800">
                            Purge {item.purge_after.slice(0, 10)}
                          </div>
                        )}
                        {suspended && !pendingDelete && item.suspended_reason && (
                          <div className="mt-0.5 text-xs text-slate-500 max-w-xs truncate">
                            {item.suspended_reason}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3.5 text-right font-mono text-xs tabular-nums text-slate-800">
                        {item.user_count}
                      </td>
                      <td className="px-4 py-3.5 text-right font-mono text-xs tabular-nums text-slate-800">
                        {item.asset_count}
                      </td>
                      <td className="px-4 py-3.5 text-right font-mono text-xs tabular-nums text-slate-800">
                        {item.agent_count}
                      </td>
                      <td className="px-4 py-3.5 text-right font-mono text-xs tabular-nums text-slate-800">
                        {item.open_finding_count}
                      </td>
                      <td className="px-4 py-3.5 text-right">
                        <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                          <button
                            type="button"
                            aria-label={`Open as tenant ${item.name}`}
                            disabled={pendingDelete}
                            onClick={() => {
                              onSelectActAs(item);
                            }}
                            className="inline-flex min-h-8 items-center gap-1 rounded-md bg-slate-900 px-2.5 py-1 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-40"
                          >
                            <span>{isCurrentTarget ? 'Active' : 'Open as tenant'}</span>
                            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            aria-label={`Tenant health ${item.name}`}
                            onClick={() => {
                              onSelectHealth(item);
                            }}
                            className="inline-flex min-h-8 items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                          >
                            <Activity className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>Health</span>
                          </button>
                          <button
                            type="button"
                            aria-label={`Edit tenant ${item.name}`}
                            onClick={() => {
                              onSelectEdit(item);
                            }}
                            className="inline-flex min-h-8 items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                          >
                            <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>Edit</span>
                          </button>
                          <button
                            type="button"
                            aria-label={`Admin & invites ${item.name}`}
                            onClick={() => {
                              onSelectFirstAdmin(item);
                            }}
                            className="inline-flex min-h-8 items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                          >
                            <UserCheck className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>Admin</span>
                          </button>
                          {!isHomeTenant && !pendingDelete && (
                            <button
                              type="button"
                              aria-label={
                                suspended ? `Reactivate ${item.name}` : `Suspend ${item.name}`
                              }
                              onClick={() => {
                                onSelectLifecycle(item, suspended ? 'reactivate' : 'suspend');
                              }}
                              className="inline-flex min-h-8 items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                            >
                              {suspended ? (
                                <>
                                  <PlayCircle className="h-3.5 w-3.5" aria-hidden="true" />
                                  <span>Reactivate</span>
                                </>
                              ) : (
                                <>
                                  <PauseCircle className="h-3.5 w-3.5" aria-hidden="true" />
                                  <span>Suspend</span>
                                </>
                              )}
                            </button>
                          )}
                          {!isHomeTenant && !pendingDelete && (
                            <button
                              type="button"
                              aria-label={`Soft delete ${item.name}`}
                              onClick={() => {
                                onSelectSoftDelete(item);
                              }}
                              className="inline-flex min-h-8 items-center gap-1 rounded-md border border-red-200 bg-white px-2 py-1 text-xs font-medium text-red-700 hover:bg-red-50"
                            >
                              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                              <span>Delete</span>
                            </button>
                          )}
                          {!isHomeTenant && pendingDelete && (
                            <button
                              type="button"
                              aria-label={`Restore ${item.name}`}
                              onClick={() => {
                                onSelectRestore(item);
                              }}
                              className="inline-flex min-h-8 items-center gap-1 rounded-md border border-emerald-300 bg-white px-2 py-1 text-xs font-medium text-emerald-800 hover:bg-emerald-50"
                            >
                              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                              <span>Restore</span>
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
