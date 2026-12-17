import { AlertTriangle, CheckCircle2, Download } from 'lucide-react';
import type { CsvValidationReport } from '../lib/assetDomain';
import type { CsvImportResult } from '../types/api';

export function AssetCsvReviewStep({
  previewReport,
  teamNameById,
  importing,
  onEditInput,
  onCommitImport,
  onDownloadErrors,
}: {
  previewReport: CsvValidationReport;
  teamNameById: ReadonlyMap<string, string>;
  importing: boolean;
  onEditInput: () => void;
  onCommitImport: () => void;
  onDownloadErrors: (errors: CsvImportResult['errors']) => void;
}) {
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
            Total Rows Parsed
          </p>
          <p className="mt-1 text-2xl font-bold text-slate-900 tabular-nums">
            {previewReport.totalRows}
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
            Valid Rows Ready
          </p>
          <p className="mt-1 text-2xl font-bold text-emerald-700 tabular-nums">
            {previewReport.validRows.length}
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
            Row Validation Errors
          </p>
          <p className="mt-1 text-2xl font-bold text-red-700 tabular-nums">
            {previewReport.errors.length}
          </p>
        </div>
      </div>

      {previewReport.errors.length > 0 && (
        <div className="rounded-lg border border-red-200 bg-white overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-red-200 bg-red-50 px-5 py-3.5">
            <div className="flex items-center gap-2 text-sm font-semibold text-red-900">
              <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>Row-Level Error Report ({previewReport.errors.length} skipped)</span>
            </div>
            <button
              type="button"
              onClick={() => {
                onDownloadErrors(previewReport.errors);
              }}
              className="inline-flex min-h-8 items-center gap-1.5 rounded-md border border-red-300 bg-white px-3 py-1 text-xs font-medium text-red-800 hover:bg-red-50 whitespace-nowrap shrink-0"
            >
              <Download className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Download Error Report</span>
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
              <thead className="bg-slate-50 text-xs font-semibold uppercase tracking-wider text-slate-600">
                <tr>
                  <th scope="col" className="px-4 py-2.5">
                    Row
                  </th>
                  <th scope="col" className="px-4 py-2.5">
                    Asset Name
                  </th>
                  <th scope="col" className="px-4 py-2.5">
                    Field
                  </th>
                  <th scope="col" className="px-4 py-2.5">
                    Validation Error
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {previewReport.errors.map((err, index) => (
                  <tr key={`${String(err.row_number)}-${err.field}-${String(index)}`}>
                    <td className="px-4 py-2.5 font-mono text-xs text-slate-700 tabular-nums whitespace-nowrap">
                      Line {err.row_number}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-xs text-slate-900">
                      {err.raw_name ?? '—'}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-xs text-red-700 whitespace-nowrap">
                      {err.field}
                    </td>
                    <td className="px-4 py-2.5 text-xs text-slate-800">{err.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {previewReport.validRows.length > 0 && (
        <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
          <div className="border-b border-slate-200 px-5 py-3.5">
            <h2 className="text-sm font-semibold text-slate-900">
              Valid Rows Preview ({previewReport.validRows.length})
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
              <thead className="bg-slate-50 text-xs font-semibold uppercase tracking-wider text-slate-600">
                <tr>
                  <th scope="col" className="px-4 py-2.5">
                    Row
                  </th>
                  <th scope="col" className="px-4 py-2.5">
                    Name
                  </th>
                  <th scope="col" className="px-4 py-2.5">
                    Type
                  </th>
                  <th scope="col" className="px-4 py-2.5">
                    Env
                  </th>
                  <th scope="col" className="px-4 py-2.5">
                    Crit
                  </th>
                  <th scope="col" className="px-4 py-2.5">
                    IP / Hostname
                  </th>
                  <th scope="col" className="px-4 py-2.5">
                    Owner Team
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {previewReport.validRows.map((row) => (
                  <tr key={row.rowNumber}>
                    <td className="px-4 py-2.5 font-mono text-xs text-slate-500 tabular-nums">
                      {row.rowNumber}
                    </td>
                    <td className="px-4 py-2.5 font-medium text-slate-900">{row.values.name}</td>
                    <td className="px-4 py-2.5 font-mono text-xs text-slate-700">
                      {row.values.type}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-xs text-slate-700">
                      {row.values.environment}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-xs text-slate-900 tabular-nums">
                      {row.values.criticality}/5
                    </td>
                    <td className="px-4 py-2.5 font-mono text-xs text-slate-700">
                      {row.values.ip || row.values.hostname || '—'}
                    </td>
                    <td className="px-4 py-2.5 text-xs text-slate-700">
                      {teamNameById.get(row.values.owner_team_id) ?? row.values.owner_team_id}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-white px-5 py-4">
        <button
          type="button"
          onClick={onEditInput}
          className="inline-flex min-h-10 items-center rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
        >
          Edit CSV Input
        </button>
        <button
          type="button"
          disabled={importing || previewReport.validRows.length === 0}
          onClick={onCommitImport}
          className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap shrink-0"
        >
          {importing
            ? 'Importing...'
            : `Import ${String(previewReport.validRows.length)} Valid ${
                previewReport.validRows.length === 1 ? 'Asset' : 'Assets'
              }`}
        </button>
      </div>
    </div>
  );
}

export function AssetCsvSummaryStep({
  importResult,
  onDownloadErrors,
  onComplete,
}: {
  importResult: CsvImportResult;
  onDownloadErrors: (errors: CsvImportResult['errors']) => void;
  onComplete: (result: CsvImportResult) => void;
}) {
  return (
    <div className="rounded-lg border border-slate-200 bg-white p-6 space-y-5">
      <div className="flex items-start gap-3">
        <CheckCircle2 className="mt-0.5 h-5 w-5 text-emerald-700 shrink-0" aria-hidden="true" />
        <div>
          <h2 className="text-base font-semibold text-slate-900">Import Completed</h2>
          <p className="mt-1 text-sm text-slate-600">
            Processed <span className="font-semibold tabular-nums">{importResult.total_rows}</span>{' '}
            row(s): created{' '}
            <span className="font-semibold text-emerald-700 tabular-nums">
              {importResult.created_count}
            </span>{' '}
            asset(s) and skipped{' '}
            <span className="font-semibold text-red-700 tabular-nums">
              {importResult.failed_count}
            </span>{' '}
            row(s). An <span className="font-mono">asset.bulk_imported</span> audit event was
            recorded.
          </p>
        </div>
      </div>

      {importResult.errors.length > 0 && (
        <div className="rounded-md border border-slate-200 bg-slate-50 p-4 flex flex-wrap items-center justify-between gap-3">
          <p className="text-xs text-slate-700">
            {importResult.errors.length} row(s) failed validation and were excluded. Download the
            CSV error report to fix and re-upload them.
          </p>
          <button
            type="button"
            onClick={() => {
              onDownloadErrors(importResult.errors);
            }}
            className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap shrink-0"
          >
            <Download className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>Download Error Report</span>
          </button>
        </div>
      )}

      <div className="flex justify-end border-t border-slate-200 pt-4">
        <button
          type="button"
          onClick={() => {
            onComplete(importResult);
          }}
          className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 whitespace-nowrap shrink-0"
        >
          Return to Asset Inventory
        </button>
      </div>
    </div>
  );
}
