import { useMemo, useState } from 'react';
import { FileClock, Search } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

const ACTION_FILTERS = [
  { id: 'all', label: 'All events' },
  { id: 'auth.login', label: 'Logins & Lockouts' },
  { id: 'auth.mfa', label: 'MFA Events' },
  { id: 'user.role', label: 'Role Changes' },
  { id: 'permission.denied', label: 'Permission Denials' },
] as const;

type ActionFilterId = (typeof ACTION_FILTERS)[number]['id'];

export function AuditLogsSection() {
  const { auditLogs } = useAuth();
  const [filter, setFilter] = useState<ActionFilterId>('all');
  const [query, setQuery] = useState('');

  const filteredLogs = useMemo(() => {
    const q = query.trim().toLowerCase();
    return auditLogs.filter((entry) => {
      if (filter !== 'all' && !entry.action.startsWith(filter)) {
        return false;
      }
      if (!q) return true;
      return (
        entry.action.toLowerCase().includes(q) ||
        (entry.actor_email ?? '').toLowerCase().includes(q) ||
        (entry.request_id ?? '').toLowerCase().includes(q) ||
        JSON.stringify(entry.details).toLowerCase().includes(q)
      );
    });
  }, [auditLogs, filter, query]);

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">Audit Logs</h1>
        <p className="mt-1 text-sm text-slate-600">
          Append-only security trail protected by PostgreSQL{' '}
          <code className="font-mono text-xs text-slate-800">trg_audit_logs_append_only</code>{' '}
          (blocks UPDATE and DELETE).
        </p>
      </header>

      <section
        aria-label="Audit log filters"
        className="rounded-lg border border-slate-200 bg-white p-4 flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between"
      >
        <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Filter by event category">
          {ACTION_FILTERS.map((item) => {
            const active = filter === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-pressed={active}
                onClick={() => setFilter(item.id)}
                className={`min-h-9 rounded-md border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'border-slate-900 bg-slate-900 text-white'
                    : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </div>

        <div className="relative w-full lg:w-72">
          <label htmlFor="audit-search" className="sr-only">
            Search audit events
          </label>
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
            aria-hidden="true"
          />
          <input
            id="audit-search"
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by actor, action, request ID"
            className="w-full min-h-9 rounded-md border border-slate-300 bg-white pl-9 pr-3 py-1.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-700 focus:outline-none"
          />
        </div>
      </section>

      <section
        aria-labelledby="audit-table-heading"
        className="rounded-lg border border-slate-200 bg-white"
      >
        <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4">
          <div className="flex items-center gap-2">
            <FileClock className="h-4 w-4 text-slate-600 shrink-0" aria-hidden="true" />
            <h2 id="audit-table-heading" className="text-base font-semibold text-slate-900">
              Immutable events ({filteredLogs.length})
            </h2>
          </div>
          <span className="text-xs font-mono text-slate-500">Order: newest first</span>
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
                  Outcome
                </th>
                <th scope="col" className="px-4 py-3 whitespace-nowrap">
                  Request ID
                </th>
                <th scope="col" className="px-4 py-3">
                  Details
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {filteredLogs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-sm text-slate-500">
                    No audit events match the active filter.
                  </td>
                </tr>
              ) : (
                filteredLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-50/70 align-top">
                    <td className="px-4 py-3 font-mono text-xs text-slate-600 tabular-nums whitespace-nowrap">
                      {log.created_at.replace('T', ' ').slice(0, 19)}Z
                    </td>
                    <td className="px-4 py-3 font-mono text-xs font-medium text-slate-900 whitespace-nowrap">
                      {log.action}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-700 whitespace-nowrap">
                      {log.actor_email ?? 'anonymous'}
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <span
                        className={`text-xs font-medium ${
                          log.outcome === 'success'
                            ? 'text-emerald-800'
                            : log.outcome === 'denied'
                              ? 'text-red-700'
                              : 'text-amber-800'
                        }`}
                      >
                        {log.outcome}
                      </span>
                    </td>
                    <td
                      className="px-4 py-3 font-mono text-xs text-slate-500 whitespace-nowrap max-w-[140px] truncate"
                      title={log.request_id ?? undefined}
                    >
                      {log.request_id ?? '—'}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-600 break-all max-w-xs">
                      {Object.keys(log.details).length > 0 ? JSON.stringify(log.details) : '—'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
