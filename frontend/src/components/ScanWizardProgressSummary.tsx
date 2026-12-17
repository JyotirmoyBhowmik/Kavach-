import { CheckCircle2 } from 'lucide-react';
import { SCAN_STATUS_LABELS } from '../lib/scanDomain';
import type { ScanRecord } from '../types/api';

const PIPELINE_STAGES: readonly { threshold: number; label: string }[] = [
  { threshold: 15, label: 'Validate file size, extension, and XML/JSON safety guards' },
  { threshold: 40, label: 'Store artifact outside web root and initialize ingestion worker' },
  { threshold: 65, label: 'Run scanner parser plugin and normalize records' },
  { threshold: 85, label: 'Match/create assets, deduplicate findings, and reconcile lifecycle' },
  { threshold: 100, label: 'Persist counts, error log, and append audit trail' },
];

export function ScanWizardProgressView({
  progressPercent,
  progressStage,
}: {
  progressPercent: number;
  progressStage: string;
}) {
  return (
    <div className="rounded-lg border border-slate-200 bg-white p-6 space-y-6" aria-live="polite">
      <div>
        <h2 className="text-lg font-semibold text-slate-900">Processing Scan Artifact</h2>
        <p className="mt-1 text-sm text-slate-600">{progressStage}</p>
      </div>

      <div className="space-y-2">
        <div className="flex items-center justify-between text-xs font-medium text-slate-700">
          <span>Ingestion pipeline progress</span>
          <span className="font-mono tabular-nums">{progressPercent}%</span>
        </div>
        <div
          role="progressbar"
          aria-label="Scan ingestion progress"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={progressPercent}
          className="h-2.5 w-full overflow-hidden rounded-sm bg-slate-200"
        >
          <div
            className="h-full bg-slate-900 transition-all duration-200"
            style={{ width: `${String(progressPercent)}%` }}
          />
        </div>
      </div>

      <ul className="space-y-2.5 text-sm">
        {PIPELINE_STAGES.map((stage) => {
          const completed = progressPercent >= stage.threshold;
          return (
            <li
              key={stage.label}
              className={`flex items-center gap-2.5 ${
                completed ? 'text-slate-900 font-medium' : 'text-slate-500'
              }`}
            >
              <CheckCircle2
                className={`h-4 w-4 shrink-0 ${completed ? 'text-emerald-600' : 'text-slate-300'}`}
                aria-hidden="true"
              />
              <span>{stage.label}</span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

export function ScanWizardSummaryView({
  resultScan,
  onReset,
  onCompleted,
}: {
  resultScan: ScanRecord;
  onReset: () => void;
  onCompleted: (scan: ScanRecord) => void;
}) {
  const ingestionModeLabel = resultScan.celery_task_id?.startsWith('inline-')
    ? 'Inline Parser'
    : 'Background Worker';

  return (
    <div className="space-y-6">
      <div className="rounded-lg border border-slate-200 bg-white p-6 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
              Ingestion Completed · {resultScan.scanner.toUpperCase()} ({resultScan.scan_type})
            </p>
            <h2 className="mt-1 text-xl font-semibold text-slate-900">
              {resultScan.original_filename}
            </h2>
            <p className="mt-1 font-mono text-xs text-slate-600">
              SHA-256: {resultScan.file_sha256.slice(0, 24)}… · Mode: {ingestionModeLabel} · Scan{' '}
              {resultScan.id}
            </p>
          </div>
          <span
            className={`inline-flex items-center rounded-md border px-2.5 py-1 text-xs font-semibold ${
              resultScan.status === 'completed'
                ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                : resultScan.status === 'completed_with_errors'
                  ? 'border-amber-200 bg-amber-50 text-amber-900'
                  : 'border-red-200 bg-red-50 text-red-800'
            }`}
          >
            {SCAN_STATUS_LABELS[resultScan.status]}
          </span>
        </div>

        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
          {[
            { label: 'New Findings', value: resultScan.new_count, tone: 'text-slate-900' },
            { label: 'Updated', value: resultScan.updated_count, tone: 'text-slate-900' },
            { label: 'Auto-Reopened', value: resultScan.reopened_count, tone: 'text-amber-800' },
            {
              label: 'Possibly Fixed',
              value: resultScan.possibly_fixed_count,
              tone: 'text-emerald-800',
            },
            {
              label: 'Assets Created',
              value: resultScan.assets_created_count,
              tone: 'text-slate-900',
            },
            { label: 'Failed Rows', value: resultScan.failed_count, tone: 'text-red-700' },
          ].map((stat) => (
            <div
              key={stat.label}
              className="rounded-md border border-slate-200 bg-slate-50 px-3.5 py-3"
            >
              <p className="text-xs font-medium text-slate-600">{stat.label}</p>
              <p className={`mt-1 text-2xl font-semibold tabular-nums ${stat.tone}`}>
                {stat.value}
              </p>
            </div>
          ))}
        </div>

        {resultScan.error_log.length > 0 && (
          <div className="space-y-2">
            <h3 className="text-sm font-semibold text-slate-900">
              Row-Level Error Log ({resultScan.error_log.length})
            </h3>
            <div className="overflow-x-auto rounded-md border border-slate-200">
              <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                <thead className="bg-slate-50 text-slate-600">
                  <tr>
                    <th scope="col" className="px-3 py-2 font-semibold">
                      Record #
                    </th>
                    <th scope="col" className="px-3 py-2 font-semibold">
                      Context
                    </th>
                    <th scope="col" className="px-3 py-2 font-semibold">
                      Error Message
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 bg-white">
                  {resultScan.error_log.map((entry, idx) => (
                    <tr key={`${String(entry.record_index)}-${String(idx)}`}>
                      <td className="px-3 py-2 font-mono tabular-nums text-slate-800">
                        {entry.record_index}
                      </td>
                      <td className="px-3 py-2 font-mono text-slate-600">{entry.context ?? '—'}</td>
                      <td className="px-3 py-2 text-red-700">{entry.message}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-end gap-3 border-t border-slate-200 pt-4">
          <button
            type="button"
            onClick={onReset}
            className="inline-flex min-h-10 items-center rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50"
          >
            Import Another Scan
          </button>
          <button
            type="button"
            onClick={() => {
              onCompleted(resultScan);
            }}
            className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
          >
            Inspect in Scan History
          </button>
        </div>
      </div>
    </div>
  );
}
