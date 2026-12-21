import {
  AlertTriangle,
  Bell,
  Columns3,
  GitCompare,
  ListFilter,
  RefreshCw,
  SlidersHorizontal,
  Wrench,
} from 'lucide-react';
import type { MatchJobStatus } from '../types/api';

export type FindingsWorkspaceTab = 'list' | 'kanban' | 'patch-plan' | 'inbox' | 'settings';

interface FindingSummaryHeaderProps {
  activeTab: FindingsWorkspaceTab;
  loadingList: boolean;
  isAdmin: boolean;
  canRunMatching: boolean;
  isRunningMatch: boolean;
  matchStatus: MatchJobStatus | null;
  unreadNotificationsCount: number;
  findingsCount: number;
  overdueCount: number;
  approachingCount: number;
  approachingThresholdHours: number;
  unassignedTotal: number;
  pendingExceptionsTotal: number;
  overdueOnly?: boolean;
  isSweeping?: boolean;
  onRefresh: () => void;
  onRunMatching: () => void;
  onToggleOverdueFilter?: () => void;
  onRunSweep?: () => void;
  onChangeTab: (tab: FindingsWorkspaceTab) => void;
}

export function FindingSummaryHeader({
  activeTab,
  loadingList,
  isAdmin,
  canRunMatching,
  isRunningMatch,
  matchStatus,
  unreadNotificationsCount,
  findingsCount,
  overdueCount,
  approachingCount,
  approachingThresholdHours,
  unassignedTotal,
  pendingExceptionsTotal,
  overdueOnly = false,
  isSweeping = false,
  onRefresh,
  onRunMatching,
  onToggleOverdueFilter,
  onRunSweep,
  onChangeTab,
}: FindingSummaryHeaderProps) {
  const tabs = [
    ['list', 'List', ListFilter],
    ['kanban', 'Kanban', Columns3],
    ['patch-plan', 'Patch Plan', Wrench],
    [
      'inbox',
      `Inbox${unreadNotificationsCount > 0 ? ` (${String(unreadNotificationsCount)})` : ''}`,
      Bell,
    ],
    ...(isAdmin ? [['settings', 'SLA & Channels', SlidersHorizontal] as const] : []),
  ] as const;

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">Findings &amp; Remediation</h1>
          <p className="mt-1 text-sm text-slate-600">
            Track triage state transitions, SLA deadlines, peer-approved exceptions, and remediation
            evidence.
          </p>
          {matchStatus && (
            <p className="mt-1 font-mono text-xs tabular-nums text-slate-500">
              KB matcher: {matchStatus.status}
              {matchStatus.pending_rematch ? ' · rematch pending' : ''}
              {matchStatus.last_completed_at
                ? ` · last run ${new Date(matchStatus.last_completed_at).toLocaleString()}`
                : ''}
              {matchStatus.findings_suppressed > 0
                ? ` · ${String(matchStatus.findings_suppressed)} VEX suppressed`
                : ''}
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {canRunMatching && (
            <button
              type="button"
              disabled={isRunningMatch}
              onClick={onRunMatching}
              className="inline-flex min-h-9 shrink-0 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
            >
              <GitCompare
                className={`h-3.5 w-3.5 ${isRunningMatch ? 'animate-pulse' : ''}`}
                aria-hidden="true"
              />
              <span>{isRunningMatch ? 'Matching…' : 'Run Matching'}</span>
            </button>
          )}

          <button
            type="button"
            disabled={loadingList}
            onClick={onRefresh}
            className="inline-flex min-h-9 shrink-0 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${loadingList ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>Refresh</span>
          </button>

          <div className="inline-flex max-w-full flex-wrap items-center gap-1 rounded-lg bg-slate-100 p-1">
            {tabs.map(([id, label, Icon]) => (
              <button
                key={id}
                type="button"
                onClick={() => {
                  onChangeTab(id as FindingsWorkspaceTab);
                }}
                className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                  activeTab === id
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{label}</span>
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3">
          <p className="text-xs text-slate-500">Scoped Findings</p>
          <p className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-900">
            {findingsCount}
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3">
          <p className="text-xs text-slate-500">Overdue SLA</p>
          <p className="mt-1 font-mono text-2xl font-bold tabular-nums text-red-700">
            {overdueCount}
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3">
          <p className="text-xs text-slate-500">Approaching SLA ({approachingThresholdHours}h)</p>
          <p className="mt-1 font-mono text-2xl font-bold tabular-nums text-amber-700">
            {approachingCount}
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3">
          <p className="text-xs text-slate-500">Unassigned · Pending Exceptions</p>
          <p className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-900">
            {unassignedTotal} · {pendingExceptionsTotal}
          </p>
        </div>
      </div>

      {(overdueCount > 0 || approachingCount > 0) && (
        <div
          role="alert"
          className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3 ${
            overdueCount > 0
              ? 'border-red-300 bg-red-50 text-red-950'
              : 'border-amber-300 bg-amber-50 text-amber-950'
          }`}
        >
          <div className="flex min-w-0 items-start gap-2.5">
            <AlertTriangle
              className={`mt-0.5 h-4 w-4 shrink-0 ${
                overdueCount > 0 ? 'text-red-700' : 'text-amber-700'
              }`}
              aria-hidden="true"
            />
            <div className="text-xs">
              <p className="font-semibold">
                {overdueCount > 0 ? (
                  <>
                    <span className="font-mono tabular-nums">{overdueCount}</span>{' '}
                    {overdueCount === 1
                      ? 'finding has breached its'
                      : 'findings have breached their'}{' '}
                    severity SLA deadline
                    {approachingCount > 0 && (
                      <>
                        {' '}
                        · <span className="font-mono tabular-nums">{approachingCount}</span>{' '}
                        approaching within {approachingThresholdHours}h
                      </>
                    )}
                  </>
                ) : (
                  <>
                    <span className="font-mono tabular-nums">{approachingCount}</span>{' '}
                    {approachingCount === 1 ? 'finding is' : 'findings are'} approaching SLA deadline
                    within {approachingThresholdHours}h
                  </>
                )}
              </p>
              <p className="mt-0.5 text-slate-700">
                Escalations and expired-exception reopens are logged in the remediation audit trail.
              </p>
            </div>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-2">
            {overdueCount > 0 && onToggleOverdueFilter && (
              <button
                type="button"
                onClick={onToggleOverdueFilter}
                className={`inline-flex min-h-9 shrink-0 items-center whitespace-nowrap rounded-md border px-3 py-1.5 text-xs font-medium ${
                  overdueOnly
                    ? 'border-red-700 bg-red-700 text-white hover:bg-red-800'
                    : 'border-red-300 bg-white text-red-900 hover:bg-red-100'
                }`}
              >
                {overdueOnly ? 'Showing Overdue SLA' : `Filter Overdue (${String(overdueCount)})`}
              </button>
            )}
            {isAdmin && onRunSweep && (
              <button
                type="button"
                disabled={isSweeping}
                onClick={onRunSweep}
                className="inline-flex min-h-9 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${isSweeping ? 'animate-spin' : ''}`}
                  aria-hidden="true"
                />
                <span>Run SLA &amp; Expiry Check</span>
              </button>
            )}
          </div>
        </div>
      )}
    </>
  );
}
