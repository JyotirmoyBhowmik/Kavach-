import { Play, RefreshCw, RotateCcw } from 'lucide-react';
import { formatSyncStatusLabel } from '../lib/connectorDomain';
import type { ConnectorRecord, SyncRunRecord, SyncRunStatus } from '../types/api';

interface ConnectorSyncHistoryPanelProps {
  selectedConnector: ConnectorRecord;
  selectedRuns: SyncRunRecord[];
  loadingRuns: boolean;
  isAdmin: boolean;
  busyConnectorId: string | null;
  onRunNow: (connector: ConnectorRecord, resumeRunId?: string, sources?: string[]) => Promise<void>;
  onRefreshRuns: (connectorId: string) => Promise<unknown>;
  formatTimestamp: (iso: string | null) => string;
}

function syncStatusTextClass(status: SyncRunStatus): string {
  switch (status) {
    case 'completed':
      return 'text-emerald-700 font-medium';
    case 'partial':
      return 'text-amber-700 font-medium';
    case 'failed':
      return 'text-rose-700 font-medium';
    case 'running':
      return 'text-sky-700 font-medium';
    case 'queued':
      return 'text-slate-600 font-medium';
  }
}

export function ConnectorSyncHistoryPanel({
  selectedConnector,
  selectedRuns,
  loadingRuns,
  isAdmin,
  busyConnectorId,
  onRunNow,
  onRefreshRuns,
  formatTimestamp,
}: ConnectorSyncHistoryPanelProps) {
  return (
    <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
      <div className="flex flex-col gap-3 border-b border-slate-200 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-base font-semibold text-slate-900">
            Sync History · {selectedConnector.name}
          </h2>
          <p className="mt-0.5 text-xs text-slate-500">
            Idempotent run counts and persisted cursor checkpoints (40s serverless budget per
            invocation).
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {isAdmin &&
            selectedConnector.type === 'microsoft_defender' &&
            selectedConnector.status !== 'disabled' && (
              <>
                <button
                  type="button"
                  disabled={busyConnectorId === selectedConnector.id}
                  onClick={() => void onRunNow(selectedConnector, undefined, ['defender_cloud'])}
                  className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                >
                  <Play className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Sync Cloud only</span>
                </button>
                <button
                  type="button"
                  disabled={busyConnectorId === selectedConnector.id}
                  onClick={() => void onRunNow(selectedConnector, undefined, ['defender_endpoint'])}
                  className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                >
                  <Play className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Sync Endpoint only</span>
                </button>
              </>
            )}
          <button
            type="button"
            disabled={loadingRuns}
            onClick={() => void onRefreshRuns(selectedConnector.id)}
            className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${loadingRuns ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>{loadingRuns ? 'Loading...' : 'Refresh'}</span>
          </button>
        </div>
      </div>

      {loadingRuns && selectedRuns.length === 0 ? (
        <div className="px-6 py-10 text-center text-sm text-slate-600">
          Loading connector sync history...
        </div>
      ) : selectedRuns.length === 0 ? (
        <div className="px-6 py-10 text-center text-sm text-slate-600">
          No sync runs recorded for this connector yet.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
            <thead className="bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-600">
              <tr>
                <th scope="col" className="px-5 py-3">
                  Status
                </th>
                <th scope="col" className="px-4 py-3">
                  Started / Finished
                </th>
                <th scope="col" className="px-3 py-3 text-right">
                  New
                </th>
                <th scope="col" className="px-3 py-3 text-right">
                  Updated
                </th>
                <th scope="col" className="px-3 py-3 text-right">
                  Closed
                </th>
                <th scope="col" className="px-3 py-3 text-right">
                  Failed
                </th>
                <th scope="col" className="px-5 py-3">
                  Cursor / Error Summary
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 bg-white">
              {selectedRuns.map((run) => {
                const canResume =
                  isAdmin &&
                  selectedConnector.status !== 'disabled' &&
                  (run.status === 'partial' || run.status === 'failed') &&
                  Boolean(run.cursor);
                return (
                  <tr key={run.id} className="hover:bg-slate-50/50">
                    <td className="px-5 py-3.5 align-top whitespace-nowrap">
                      <span className={`text-xs ${syncStatusTextClass(run.status)}`}>
                        {formatSyncStatusLabel(run.status)}
                      </span>
                    </td>
                    <td className="px-4 py-3.5 align-top font-mono text-xs tabular-nums text-slate-600 whitespace-nowrap">
                      <div>{formatTimestamp(run.started_at)}</div>
                      <div className="text-slate-400">
                        {run.finished_at
                          ? formatTimestamp(run.finished_at)
                          : 'In progress / paused'}
                      </div>
                    </td>
                    <td className="px-3 py-3.5 align-top text-right font-mono text-xs tabular-nums text-slate-900">
                      {run.new_count}
                    </td>
                    <td className="px-3 py-3.5 align-top text-right font-mono text-xs tabular-nums text-slate-700">
                      {run.updated_count}
                    </td>
                    <td className="px-3 py-3.5 align-top text-right font-mono text-xs tabular-nums text-slate-700">
                      {run.closed_count}
                    </td>
                    <td className="px-3 py-3.5 align-top text-right font-mono text-xs tabular-nums text-rose-700">
                      {run.failed_count}
                    </td>
                    <td className="px-5 py-3.5 align-top">
                      <div className="flex flex-col gap-1.5 sm:flex-row sm:items-start sm:justify-between">
                        <div className="space-y-1 text-xs">
                          {run.cursor && (
                            <p className="font-mono text-slate-600">
                              cursor: {JSON.stringify(run.cursor)}
                            </p>
                          )}
                          {run.error_summary ? (
                            <p
                              className={
                                run.status === 'failed' ? 'text-rose-700' : 'text-amber-700'
                              }
                            >
                              {run.error_summary}
                            </p>
                          ) : (
                            <p className="text-slate-500">No errors reported</p>
                          )}
                        </div>
                        {canResume && (
                          <button
                            type="button"
                            disabled={busyConnectorId === selectedConnector.id}
                            onClick={() => void onRunNow(selectedConnector, run.id)}
                            className="inline-flex min-h-8 shrink-0 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-900 hover:bg-slate-50 disabled:opacity-50"
                          >
                            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>Resume</span>
                          </button>
                        )}
                      </div>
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
