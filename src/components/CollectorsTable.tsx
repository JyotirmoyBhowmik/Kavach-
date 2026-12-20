import { HardDrive, Lock, ShieldOff, Sliders } from 'lucide-react';
import { formatCollectorHeartbeatAge } from '../lib/collectorDomain';
import type { CollectorRecord, CollectorStatus, TeamRecord } from '../types/api';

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

interface CollectorsTableProps {
  collectors: readonly CollectorRecord[];
  teams: readonly TeamRecord[];
  isAdmin: boolean;
  isRefreshing: boolean;
  onConfigure: (collector: CollectorRecord) => void;
  onRevoke: (collector: CollectorRecord) => void;
}

export function CollectorsTable({
  collectors,
  teams,
  isAdmin,
  isRefreshing,
  onConfigure,
  onRevoke,
}: CollectorsTableProps) {
  return (
    <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
      {isRefreshing && collectors.length === 0 ? (
        <div className="px-6 py-12 text-center text-sm text-slate-500">
          Loading private collectors…
        </div>
      ) : collectors.length === 0 ? (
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
                <th className="px-4 py-3 whitespace-nowrap">Collector</th>
                <th className="px-4 py-3 whitespace-nowrap">Status</th>
                <th className="px-4 py-3 whitespace-nowrap">Version &amp; Host</th>
                <th className="px-4 py-3 whitespace-nowrap">Last Heartbeat</th>
                <th className="px-4 py-3 whitespace-nowrap">Queue / Limit</th>
                <th className="px-4 py-3 text-right whitespace-nowrap">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {collectors.map((collector) => {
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
                        className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-medium ${STATUS_BADGE_STYLES[collector.status]}`}
                      >
                        {STATUS_LABELS[collector.status]}
                      </span>
                    </td>
                    <td className="px-4 py-3.5 align-top text-xs text-slate-600">
                      <div className="font-mono text-slate-800">
                        {collector.version ? `v${collector.version}` : 'Not enrolled'}
                      </div>
                      {collector.host_info.hostname && (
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
                            onClick={() => {
                              onConfigure(collector);
                            }}
                            className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                          >
                            <Sliders className="h-3.5 w-3.5" />
                            <span>Configure</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              onRevoke(collector);
                            }}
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
  );
}
