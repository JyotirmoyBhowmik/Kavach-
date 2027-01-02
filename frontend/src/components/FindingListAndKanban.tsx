import { useEffect, useState } from 'react';
import { confidenceBadgeClasses } from '../lib/accuracyDomain';
import { formatInventoryFreshness, freshnessTextClass } from '../lib/agentOperations';
import {
  allowedTransitionsForRole,
  FINDING_STATUS_LABELS,
  VERIFICATION_METHOD_LABELS,
  VERIFICATION_STATUS_LABELS,
  WORKFLOW_KANBAN_STATUSES,
} from '../lib/findingDomain';
import {
  densityCellClass,
  loadTableDensity,
  saveTableDensity,
  type TableDensity,
} from '../lib/tableDensity';
import type {
  FindingListItem,
  FindingStatus,
  Role,
  Severity,
  TeamRecord,
  UserSummary,
} from '../types/api';

const SEVERITY_TEXT_STYLES: Record<Severity, string> = {
  critical: 'text-red-700 font-semibold',
  high: 'text-orange-700 font-semibold',
  medium: 'text-amber-700 font-medium',
  low: 'text-slate-700',
  info: 'text-slate-500',
};

const SLA_TEXT_STYLES: Record<string, string> = {
  overdue: 'text-red-700 font-semibold',
  approaching: 'text-amber-700 font-semibold',
  ok: 'text-emerald-700',
  closed: 'text-slate-500',
  none: 'text-slate-400',
};

function formatSlaCountdown(item: FindingListItem): string {
  if (item.sla_status === 'closed') return 'Closed';
  if (!item.sla_due || item.hours_remaining === null) return 'No SLA';
  const absHours = Math.abs(item.hours_remaining);
  const label =
    absHours >= 48 ? `${String(Math.round(absHours / 24))}d` : `${String(Math.round(absHours))}h`;
  if (item.is_overdue) return `Overdue by ${label}`;
  if (item.sla_status === 'approaching') return `Due in ${label} (Approaching)`;
  return `Due in ${label}`;
}

interface FindingListViewProps {
  loading: boolean;
  filteredFindings: readonly FindingListItem[];
  selectedIds: Set<string>;
  canAssign: boolean;
  users: readonly UserSummary[];
  teams: readonly TeamRecord[];
  bulkStatus: FindingStatus;
  bulkAssignUserId: string;
  bulkAssignGroupId: string;
  isBulkBusy: boolean;
  onChangeBulkStatus: (val: FindingStatus) => void;
  onChangeBulkAssignUser: (val: string) => void;
  onChangeBulkAssignGroup: (val: string) => void;
  onToggleSelect: (id: string) => void;
  onToggleSelectAll: () => void;
  onBulkTransition: () => Promise<void>;
  onBulkAssign: () => Promise<void>;
  onSelectFinding: (id: string) => void;
}

export function FindingListView({
  loading,
  filteredFindings,
  selectedIds,
  canAssign,
  users,
  teams,
  bulkStatus,
  bulkAssignUserId,
  bulkAssignGroupId,
  isBulkBusy,
  onChangeBulkStatus,
  onChangeBulkAssignUser,
  onChangeBulkAssignGroup,
  onToggleSelect,
  onToggleSelectAll,
  onBulkTransition,
  onBulkAssign,
  onSelectFinding,
}: FindingListViewProps) {
  const [density, setDensity] = useState<TableDensity>(() => loadTableDensity());
  const [focusedIndex, setFocusedIndex] = useState<number>(-1);
  const cellPad = densityCellClass(density);

  useEffect(() => {
    setFocusedIndex((prev) => {
      if (filteredFindings.length === 0) return -1;
      return prev >= filteredFindings.length ? filteredFindings.length - 1 : prev;
    });
  }, [filteredFindings.length]);

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (filteredFindings.length === 0 || event.metaKey || event.ctrlKey || event.altKey) {
        return;
      }
      const target = event.target as HTMLElement | null;
      const isTyping =
        target?.tagName === 'INPUT' ||
        target?.tagName === 'TEXTAREA' ||
        target?.tagName === 'SELECT' ||
        Boolean(target?.isContentEditable);
      if (isTyping) return;

      const key = event.key.toLowerCase();
      if (key === 'j') {
        event.preventDefault();
        setFocusedIndex((prev) => Math.min(filteredFindings.length - 1, prev + 1));
      } else if (key === 'k') {
        event.preventDefault();
        setFocusedIndex((prev) => (prev <= 0 ? 0 : prev - 1));
      } else if (event.key === 'Enter' && focusedIndex >= 0) {
        const active = filteredFindings[focusedIndex];
        if (active) {
          event.preventDefault();
          onSelectFinding(active.id);
        }
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [filteredFindings, focusedIndex, onSelectFinding]);

  const handleDensityChange = (next: TableDensity) => {
    setDensity(next);
    saveTableDensity(next);
  };

  return (
    <section className="overflow-hidden rounded-lg border border-slate-200 bg-white">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-white px-4 py-2 text-xs text-slate-500">
        <span>
          Tip: press <kbd className="rounded border border-slate-300 px-1 font-mono">j</kbd>/
          <kbd className="rounded border border-slate-300 px-1 font-mono">k</kbd> to step rows and{' '}
          <kbd className="rounded border border-slate-300 px-1 font-mono">Enter</kbd> to open
        </span>
        <div
          role="group"
          aria-label="Table density"
          className="inline-flex rounded-md border border-slate-300 bg-slate-50 p-0.5"
        >
          {(['comfortable', 'compact'] as const).map((mode) => (
            <button
              key={mode}
              type="button"
              aria-pressed={density === mode}
              onClick={() => {
                handleDensityChange(mode);
              }}
              className={`rounded px-2 py-0.5 text-[11px] font-medium capitalize ${
                density === mode
                  ? 'bg-slate-900 text-white'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {mode}
            </button>
          ))}
        </div>
      </div>
      {selectedIds.size > 0 && canAssign && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-slate-50 px-4 py-3">
          <span className="font-mono text-xs font-semibold tabular-nums text-slate-900">
            {selectedIds.size} selected
          </span>
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Bulk target status"
              value={bulkStatus}
              onChange={(e) => {
                onChangeBulkStatus(e.target.value as FindingStatus);
              }}
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900"
            >
              {WORKFLOW_KANBAN_STATUSES.map((st) => (
                <option key={st} value={st}>
                  {FINDING_STATUS_LABELS[st]}
                </option>
              ))}
            </select>
            <button
              type="button"
              disabled={isBulkBusy}
              onClick={() => void onBulkTransition()}
              className="inline-flex min-h-9 shrink-0 items-center whitespace-nowrap rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
            >
              Bulk Transition
            </button>
            <span className="mx-1 text-slate-300">|</span>
            <select
              aria-label="Bulk assignee user"
              value={bulkAssignUserId}
              onChange={(e) => {
                onChangeBulkAssignUser(e.target.value);
              }}
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900"
            >
              <option value="">Assignee user...</option>
              {users
                .filter((u) => u.is_active)
                .map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.email}
                  </option>
                ))}
            </select>
            <select
              aria-label="Bulk assignee group"
              value={bulkAssignGroupId}
              onChange={(e) => {
                onChangeBulkAssignGroup(e.target.value);
              }}
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900"
            >
              <option value="">Group...</option>
              {teams.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
            <button
              type="button"
              disabled={isBulkBusy}
              onClick={() => void onBulkAssign()}
              className="inline-flex min-h-9 shrink-0 items-center whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-900 hover:bg-slate-100"
            >
              Bulk Assign
            </button>
          </div>
        </div>
      )}

      {loading && filteredFindings.length === 0 ? (
        <div className="p-8 text-center text-sm text-slate-600">Loading scoped findings…</div>
      ) : filteredFindings.length === 0 ? (
        <div className="p-8 text-center text-sm text-slate-600">
          No findings match the active filter criteria.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
            <thead className="bg-slate-50 text-xs font-semibold text-slate-600">
              <tr>
                <th className="w-10 px-4 py-3">
                  <input
                    type="checkbox"
                    aria-label="Select all visible findings"
                    checked={
                      filteredFindings.length > 0 &&
                      filteredFindings.every((f) => selectedIds.has(f.id))
                    }
                    onChange={onToggleSelectAll}
                  />
                </th>
                <th className="px-4 py-3">Finding &amp; Asset</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Assignee</th>
                <th className="px-4 py-3 text-right">Risk</th>
                <th className="px-4 py-3">SLA</th>
                <th className="px-4 py-3">Sources</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {filteredFindings.map((item, idx) => (
                <tr
                  key={item.id}
                  onMouseEnter={() => {
                    setFocusedIndex(idx);
                  }}
                  className={`transition-colors hover:bg-slate-50 ${
                    idx === focusedIndex ? 'bg-slate-50 ring-2 ring-inset ring-slate-900/20' : ''
                  }`}
                >
                  <td className={`${cellPad} align-top`}>
                    <input
                      type="checkbox"
                      aria-label={`Select ${item.cve_id ?? item.external_id}`}
                      checked={selectedIds.has(item.id)}
                      onChange={() => {
                        onToggleSelect(item.id);
                      }}
                    />
                  </td>
                  <td className={cellPad}>
                    <button
                      type="button"
                      onClick={() => {
                        onSelectFinding(item.id);
                      }}
                      className="group text-left"
                    >
                      <p className="text-xs text-slate-600">
                        <span className="font-mono font-semibold text-slate-900 group-hover:underline">
                          {item.cve_id ?? item.external_id}
                        </span>
                        {' · '}
                        <span className={SEVERITY_TEXT_STYLES[item.severity]}>
                          {item.severity.toUpperCase()}
                        </span>
                        {item.is_kev && (
                          <>
                            {' · '}
                            <span className="font-semibold text-red-700">KEV</span>
                          </>
                        )}
                        {item.match_confidence && (
                          <>
                            {' · '}
                            <span
                              className={`rounded-xs border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${confidenceBadgeClasses(item.match_confidence)}`}
                              title={`Match confidence: ${item.match_confidence}`}
                            >
                              {item.match_confidence} conf
                            </span>
                          </>
                        )}
                        {item.fix_status === 'wont_fix' && (
                          <>
                            {' · '}
                            <span className="font-medium text-amber-800">Won&apos;t fix</span>
                          </>
                        )}
                        {item.fix_status === 'no_fix_available' && (
                          <>
                            {' · '}
                            <span className="font-medium text-slate-600">No fix</span>
                          </>
                        )}
                        {item.pending_exceptions_count > 0 && (
                          <>
                            {' · '}
                            <span className="font-medium text-amber-700">Exception pending</span>
                          </>
                        )}
                        {item.reopened_count > 0 && (
                          <>
                            {' · '}
                            <span className="rounded-xs border border-amber-300 bg-amber-50 px-1.5 py-0.5 font-mono text-[11px] font-medium tabular-nums text-amber-800">
                              Reopened {item.reopened_count}×
                            </span>
                          </>
                        )}
                      </p>
                      <p className="mt-0.5 font-medium text-slate-900 group-hover:underline">
                        {item.title}
                      </p>
                      <p className="mt-0.5 text-xs text-slate-500">
                        {item.asset_name} · {item.asset_environment}
                        {' · '}
                        {(() => {
                          const inv = formatInventoryFreshness(item.last_inventory_at);
                          return (
                            <span
                              className={`font-mono tabular-nums ${freshnessTextClass(inv.level)}`}
                              title={inv.title}
                            >
                              Inv {inv.label}
                            </span>
                          );
                        })()}
                        {item.comments_count > 0
                          ? ` · ${String(item.comments_count)} comments`
                          : ''}
                        {item.attachments_count > 0
                          ? ` · ${String(item.attachments_count)} files`
                          : ''}
                      </p>
                    </button>
                  </td>
                  <td className={`whitespace-nowrap ${cellPad} text-xs font-medium text-slate-900`}>
                    <p>{FINDING_STATUS_LABELS[item.status]}</p>
                    {item.verification_status && item.verification_status !== 'none' && (
                      <p
                        className={`mt-1 inline-block rounded-xs border px-1.5 py-0.5 font-mono text-[11px] ${
                          item.verification_status === 'verified'
                            ? 'border-emerald-300 bg-emerald-50 text-emerald-800'
                            : item.verification_status === 'regressed'
                              ? 'border-red-300 bg-red-50 text-red-800'
                              : 'border-sky-300 bg-sky-50 text-sky-900'
                        }`}
                      >
                        {VERIFICATION_STATUS_LABELS[item.verification_status]}
                        {item.verification_method
                          ? ` · ${VERIFICATION_METHOD_LABELS[item.verification_method]}`
                          : ''}
                      </p>
                    )}
                  </td>
                  <td className={`${cellPad} text-xs text-slate-700`}>
                    <p>{item.assigned_to_email ?? 'Unassigned'}</p>
                    {item.assigned_to_group_name && (
                      <p className="text-slate-500">{item.assigned_to_group_name}</p>
                    )}
                  </td>
                  <td className={`whitespace-nowrap ${cellPad} text-right font-mono font-semibold tabular-nums text-slate-900`}>
                    {item.risk_score.toFixed(1)}
                  </td>
                  <td
                    className={`whitespace-nowrap ${cellPad} font-mono text-xs tabular-nums ${SLA_TEXT_STYLES[item.sla_status] ?? 'text-slate-500'}`}
                  >
                    {formatSlaCountdown(item)}
                  </td>
                  <td className={`${cellPad} text-xs text-slate-600`}>
                    <span>{item.seen_by_label}</span>
                    {item.match_confidence && (
                      <p
                        className={`font-mono ${
                          item.match_confidence === 'low' ? 'text-amber-700' : 'text-slate-500'
                        }`}
                      >
                        {item.match_confidence} confidence
                        {item.vex_suppression_id ? ' · VEX suppressed' : ''}
                      </p>
                    )}
                    {!item.match_confidence && item.vex_suppression_id && (
                      <p className="font-mono text-emerald-700">VEX suppressed</p>
                    )}
                    {item.has_source_conflict && (
                      <p className="font-medium text-amber-700">Source conflict</p>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

interface FindingKanbanBoardProps {
  filteredFindings: readonly FindingListItem[];
  userRole: Role | null;
  onSelectFinding: (id: string) => void;
  onQuickTransition: (findingId: string, nextStatus: FindingStatus) => Promise<void>;
}

export function FindingKanbanBoard({
  filteredFindings,
  userRole,
  onSelectFinding,
  onQuickTransition,
}: FindingKanbanBoardProps) {
  return (
    <div className="overflow-x-auto pb-2">
      <div className="grid min-w-[1280px] grid-cols-8 items-start gap-3">
        {WORKFLOW_KANBAN_STATUSES.map((colStatus) => {
          const colItems = filteredFindings.filter((f) => f.status === colStatus);
          return (
            <section
              key={colStatus}
              className="space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-3"
            >
              <header className="flex items-center justify-between border-b border-slate-200 pb-2">
                <h2 className="text-xs font-semibold text-slate-900">
                  {FINDING_STATUS_LABELS[colStatus]}
                </h2>
                <span className="font-mono text-xs tabular-nums text-slate-500">
                  {colItems.length}
                </span>
              </header>

              {colItems.length === 0 ? (
                <p className="py-4 text-center text-xs text-slate-400">No items</p>
              ) : (
                <div className="space-y-2.5">
                  {colItems.map((item) => {
                    const transitions = userRole
                      ? allowedTransitionsForRole(userRole, item.status)
                      : [];
                    return (
                      <div
                        key={item.id}
                        className="space-y-2 rounded-md border border-slate-200 bg-white p-3"
                      >
                        <button
                          type="button"
                          onClick={() => {
                            onSelectFinding(item.id);
                          }}
                          className="w-full space-y-1 text-left"
                        >
                          <div className="flex items-center justify-between gap-1 text-xs">
                            <span className="truncate font-mono font-semibold text-slate-900">
                              {item.cve_id ?? item.external_id}
                            </span>
                            <span className="font-mono font-semibold tabular-nums text-slate-900">
                              {item.risk_score.toFixed(0)}
                            </span>
                          </div>
                          <p className="line-clamp-2 text-xs font-medium text-slate-800">
                            {item.title}
                          </p>
                          <p className="truncate text-xs text-slate-500">
                            {item.asset_name} ·{' '}
                            <span className={SEVERITY_TEXT_STYLES[item.severity]}>
                              {item.severity}
                            </span>
                            {item.match_confidence ? ` · ${item.match_confidence} conf` : ''}
                          </p>
                          <p
                            className={`font-mono text-xs tabular-nums ${SLA_TEXT_STYLES[item.sla_status] ?? 'text-slate-500'}`}
                          >
                            {formatSlaCountdown(item)}
                          </p>
                          {(() => {
                            const inv = formatInventoryFreshness(item.last_inventory_at);
                            return (
                              <p
                                className={`font-mono text-[11px] tabular-nums ${freshnessTextClass(inv.level)}`}
                                title={inv.title}
                              >
                                Last inv: {inv.label}
                              </p>
                            );
                          })()}
                          {(item.reopened_count > 0 ||
                            (item.verification_status && item.verification_status !== 'none')) && (
                            <div className="flex flex-wrap gap-1 pt-0.5">
                              {item.reopened_count > 0 && (
                                <span className="rounded-xs border border-amber-300 bg-amber-50 px-1 py-0.5 font-mono text-[10px] text-amber-800">
                                  Reopened {item.reopened_count}×
                                </span>
                              )}
                              {item.verification_status && item.verification_status !== 'none' && (
                                <span className="rounded-xs border border-slate-200 bg-slate-50 px-1 py-0.5 font-mono text-[10px] text-slate-700">
                                  {VERIFICATION_STATUS_LABELS[item.verification_status]}
                                </span>
                              )}
                            </div>
                          )}
                        </button>

                        {transitions.length > 0 && (
                          <select
                            aria-label={`Move ${item.cve_id ?? item.external_id} status`}
                            value=""
                            onChange={(e) => {
                              const rawNext = e.target.value;
                              if (!rawNext) return;
                              void onQuickTransition(item.id, rawNext as FindingStatus);
                            }}
                            className="block w-full rounded border border-slate-300 bg-slate-50 px-2 py-1 text-xs text-slate-800"
                          >
                            <option value="">Move status...</option>
                            {transitions.map((next) => (
                              <option key={next} value={next}>
                                → {FINDING_STATUS_LABELS[next]}
                              </option>
                            ))}
                          </select>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </section>
          );
        })}
      </div>
    </div>
  );
}
