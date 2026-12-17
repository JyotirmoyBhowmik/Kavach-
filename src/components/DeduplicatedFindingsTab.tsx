import { AlertTriangle, ChevronDown, ChevronRight } from 'lucide-react';
import { formatSourceDisplayName } from '../lib/identityDomain';
import type { DeduplicatedFindingRecord, FindingStatus, Severity } from '../types/api';

const SEVERITY_TEXT_STYLES: Record<Severity, string> = {
  critical: 'text-rose-700 font-semibold',
  high: 'text-orange-700 font-semibold',
  medium: 'text-amber-700 font-medium',
  low: 'text-sky-700 font-medium',
  info: 'text-slate-600 font-medium',
};

const STATUS_TEXT_STYLES: Record<FindingStatus, string> = {
  open: 'text-rose-700',
  assigned: 'text-indigo-700',
  reopened: 'text-rose-700',
  in_progress: 'text-amber-700',
  fixed: 'text-emerald-700',
  verified: 'text-emerald-800',
  possibly_fixed: 'text-amber-700',
  stale: 'text-slate-600',
  risk_accepted: 'text-slate-600',
  accepted_risk: 'text-slate-600',
  false_positive: 'text-slate-500',
};

function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

interface DeduplicatedFindingsTabProps {
  loading: boolean;
  conflictCount: number;
  conflictsOnly: boolean;
  findingStatusFilter: string;
  findingSourceFilter: string;
  allFindingSources: readonly string[];
  filteredFindings: readonly DeduplicatedFindingRecord[];
  expandedFindingIds: Record<string, boolean>;
  onConflictsOnlyChange: (val: boolean) => void;
  onStatusFilterChange: (val: string) => void;
  onSourceFilterChange: (val: string) => void;
  onToggleExpand: (id: string) => void;
}

export function DeduplicatedFindingsTab({
  loading,
  conflictCount,
  conflictsOnly,
  findingStatusFilter,
  findingSourceFilter,
  allFindingSources,
  filteredFindings,
  expandedFindingIds,
  onConflictsOnlyChange,
  onStatusFilterChange,
  onSourceFilterChange,
  onToggleExpand,
}: DeduplicatedFindingsTabProps) {
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-200 bg-white p-4">
        <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-medium text-slate-800">
          <input
            type="checkbox"
            checked={conflictsOnly}
            onChange={(e) => {
              onConflictsOnlyChange(e.target.checked);
            }}
            className="h-4 w-4 rounded border-slate-300 text-slate-900"
          />
          Conflicts only ({conflictCount})
        </label>

        <select
          aria-label="Filter by finding status"
          value={findingStatusFilter}
          onChange={(e) => {
            onStatusFilterChange(e.target.value);
          }}
          className="min-h-9 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900"
        >
          <option value="all">All statuses</option>
          <option value="open">Open</option>
          <option value="reopened">Reopened</option>
          <option value="fixed">Fixed</option>
          <option value="stale">Stale (never auto-closed)</option>
          <option value="accepted_risk">Accepted Risk</option>
        </select>

        <select
          aria-label="Filter by reporting source"
          value={findingSourceFilter}
          onChange={(e) => {
            onSourceFilterChange(e.target.value);
          }}
          className="min-h-9 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900"
        >
          <option value="all">All sources</option>
          {allFindingSources.map((src) => (
            <option key={src} value={src}>
              {formatSourceDisplayName(src)}
            </option>
          ))}
        </select>
      </div>

      <div className="rounded-lg border border-slate-200 bg-white">
        {loading && filteredFindings.length === 0 ? (
          <div className="px-5 py-8 text-center text-sm text-slate-500">
            Loading deduplicated findings…
          </div>
        ) : filteredFindings.length === 0 ? (
          <div className="px-5 py-8 text-center text-sm text-slate-500">
            No deduplicated findings match the selected filters.
          </div>
        ) : (
          <div className="divide-y divide-slate-200">
            {filteredFindings.map((finding) => {
              const isExpanded = Boolean(expandedFindingIds[finding.id]);
              return (
                <div key={finding.id} className="p-4">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          onClick={() => {
                            onToggleExpand(finding.id);
                          }}
                          aria-expanded={isExpanded}
                          className="inline-flex items-center gap-1.5 text-left text-sm font-semibold text-slate-900 hover:underline"
                        >
                          {isExpanded ? (
                            <ChevronDown className="h-4 w-4 text-slate-500" aria-hidden="true" />
                          ) : (
                            <ChevronRight className="h-4 w-4 text-slate-500" aria-hidden="true" />
                          )}
                          <span className="font-mono">{finding.vulnerability_external_id}</span>
                        </button>
                        <span className="text-sm text-slate-800">{finding.title}</span>
                      </div>

                      <p className="mt-1 text-xs text-slate-600">
                        <span className="font-medium text-slate-800">{finding.asset_name}</span> ·{' '}
                        <span>{finding.seen_by_label}</span> · Winning source:{' '}
                        <span className="font-medium text-slate-800">
                          {formatSourceDisplayName(finding.winning_source ?? '')}
                        </span>{' '}
                        · Last seen{' '}
                        <span className="font-mono tabular-nums">
                          {formatDateTime(finding.last_seen_at)}
                        </span>
                      </p>

                      {finding.has_source_conflict && finding.conflict_summary && (
                        <p className="mt-2 inline-flex items-center gap-1.5 rounded-md border border-amber-200 bg-amber-50 px-2.5 py-1 text-xs font-medium text-amber-900">
                          <AlertTriangle
                            className="h-3.5 w-3.5 shrink-0 text-amber-700"
                            aria-hidden="true"
                          />
                          {finding.conflict_summary}
                        </p>
                      )}
                    </div>

                    <div className="flex items-center gap-4 text-xs whitespace-nowrap">
                      <span className={`uppercase ${SEVERITY_TEXT_STYLES[finding.severity]}`}>
                        {finding.severity}
                      </span>
                      <span className={`font-mono uppercase ${STATUS_TEXT_STYLES[finding.status]}`}>
                        {finding.status}
                      </span>
                    </div>
                  </div>

                  {isExpanded && (
                    <div className="mt-3 overflow-x-auto rounded-md border border-slate-200 bg-slate-50">
                      <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                        <thead className="text-slate-600">
                          <tr>
                            <th scope="col" className="px-3 py-2 font-semibold">
                              Source
                            </th>
                            <th scope="col" className="px-3 py-2 font-semibold">
                              Reported State
                            </th>
                            <th scope="col" className="px-3 py-2 font-semibold">
                              Severity / Score
                            </th>
                            <th scope="col" className="px-3 py-2 font-semibold">
                              Source Finding ID
                            </th>
                            <th scope="col" className="px-3 py-2 font-semibold">
                              Last Seen
                            </th>
                            <th scope="col" className="px-3 py-2 font-semibold">
                              Verified Fix At
                            </th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200 bg-white">
                          {finding.sources.map((src) => (
                            <tr key={src.id}>
                              <td className="px-3 py-2 font-medium text-slate-900">
                                {src.source_display_name}
                              </td>
                              <td className="px-3 py-2 font-mono uppercase text-slate-800">
                                {src.state}
                              </td>
                              <td className="px-3 py-2 font-mono tabular-nums text-slate-700">
                                {src.source_severity}
                                {src.source_score !== null
                                  ? ` (${src.source_score.toFixed(1)})`
                                  : ''}
                              </td>
                              <td className="px-3 py-2 font-mono text-slate-600">
                                {src.source_finding_id}
                              </td>
                              <td className="px-3 py-2 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                                {formatDateTime(src.last_seen)}
                              </td>
                              <td className="px-3 py-2 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                                {formatDateTime(src.verified_fix_at)}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
