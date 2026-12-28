import type { PlatformAuditLogEntry } from '../types/api';

interface PlatformConsoleAuditTableProps {
  logs: PlatformAuditLogEntry[];
}

export function PlatformConsoleAuditTable({ logs }: PlatformConsoleAuditTableProps) {
  return (
    <section
      aria-labelledby="platform-audit-heading"
      className="rounded-lg border border-slate-200 bg-white"
    >
      <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4">
        <h2 id="platform-audit-heading" className="text-base font-semibold text-slate-900">
          Platform audit log ({logs.length})
        </h2>
        <span className="text-xs text-slate-500">Isolated from tenant admins</span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-600">
            <tr>
              <th scope="col" className="px-4 py-3 whitespace-nowrap">
                Timestamp (UTC)
              </th>
              <th scope="col" className="px-4 py-3 whitespace-nowrap">
                Action
              </th>
              <th scope="col" className="px-4 py-3 whitespace-nowrap">
                Actor
              </th>
              <th scope="col" className="px-4 py-3 whitespace-nowrap">
                Mode
              </th>
              <th scope="col" className="px-4 py-3">
                Reason
              </th>
              <th scope="col" className="px-4 py-3 whitespace-nowrap">
                Outcome
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {logs.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-sm text-slate-500">
                  No platform audit events recorded yet.
                </td>
              </tr>
            ) : (
              logs.map((entry) => (
                <tr key={entry.id} className="hover:bg-slate-50/70 align-top">
                  <td className="px-4 py-3 font-mono text-xs tabular-nums text-slate-600 whitespace-nowrap">
                    {entry.created_at.replace('T', ' ').slice(0, 19)}Z
                  </td>
                  <td className="px-4 py-3 font-mono text-xs font-medium text-slate-900 whitespace-nowrap">
                    {entry.action}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-700 whitespace-nowrap">
                    {entry.actor_email ?? 'system'}
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-700 whitespace-nowrap">
                    {entry.read_only === null
                      ? 'Platform'
                      : entry.read_only
                        ? 'Read-only'
                        : 'Read-write'}
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-700 max-w-sm">
                    {entry.reason ?? '—'}
                  </td>
                  <td className="px-4 py-3 text-xs font-medium text-slate-800 whitespace-nowrap">
                    {entry.outcome}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
