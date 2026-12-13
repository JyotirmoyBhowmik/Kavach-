import { useMemo, useState, type ChangeEvent } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Download,
  FileSpreadsheet,
  Upload,
} from 'lucide-react';
import {
  CSV_TEMPLATE_CONTENT,
  SAMPLE_MIXED_CSV,
  parseAndValidateAssetCsv,
} from '../lib/assetDomain';
import type { AssetRecord, CsvImportResult, TeamRecord, UserSummary } from '../types/api';

interface AssetCsvImportWizardProps {
  caller: UserSummary;
  teams: readonly TeamRecord[];
  existingAssets: readonly AssetRecord[];
  onCancel: () => void;
  onImport: (csvText: string, file?: File) => Promise<CsvImportResult>;
  onComplete: (result: CsvImportResult) => void;
}

type WizardStep = 1 | 2 | 3;

function triggerCsvDownload(filename: string, content: string): void {
  const blob = new Blob([content], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

function escapeCsvCell(value: string): string {
  if (/[",\n\r]/.test(value)) {
    return `"${value.replace(/"/g, '""')}"`;
  }
  return value;
}

export function AssetCsvImportWizard({
  caller,
  teams,
  existingAssets,
  onCancel,
  onImport,
  onComplete,
}: AssetCsvImportWizardProps) {
  const [step, setStep] = useState<WizardStep>(1);
  const [csvText, setCsvText] = useState<string>('');
  const [selectedFile, setSelectedFile] = useState<File | undefined>(undefined);
  const [fileLabel, setFileLabel] = useState<string | null>(null);
  const [stepError, setStepError] = useState<string | null>(null);
  const [importing, setImporting] = useState(false);
  const [importResult, setImportResult] = useState<CsvImportResult | null>(null);

  const teamNameById = useMemo(
    () => new Map(teams.map((team) => [team.id, team.name])),
    [teams],
  );

  const previewReport = useMemo(
    () =>
      step === 2 ? parseAndValidateAssetCsv(csvText, caller, teams, existingAssets) : null,
    [caller, csvText, existingAssets, step, teams],
  );

  const handleFileChange = async (event: ChangeEvent<HTMLInputElement>) => {
    setStepError(null);
    const file = event.target.files?.[0];
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      setStepError('CSV file exceeds the 2 MiB maximum upload limit.');
      return;
    }
    const text = await file.text();
    setSelectedFile(file);
    setFileLabel(file.name);
    setCsvText(text);
  };

  const handleLoadSample = () => {
    setStepError(null);
    setSelectedFile(undefined);
    setFileLabel('sample-mixed-assets.csv');
    setCsvText(SAMPLE_MIXED_CSV);
  };

  const handleProceedToReview = () => {
    setStepError(null);
    const check = parseAndValidateAssetCsv(csvText, caller, teams, existingAssets);
    if (check.headerError) {
      setStepError(check.headerError);
      return;
    }
    if (check.totalRows === 0) {
      setStepError('No data rows found beneath the CSV header.');
      return;
    }
    setStep(2);
  };

  const handleCommitImport = async () => {
    setStepError(null);
    setImporting(true);
    try {
      const result = await onImport(csvText, selectedFile);
      setImportResult(result);
      setStep(3);
    } catch (err) {
      setStepError(err instanceof Error ? err.message : 'Bulk CSV import failed.');
    } finally {
      setImporting(false);
    }
  };

  const handleDownloadErrorReport = (errors: CsvImportResult['errors']) => {
    const header = 'row_number,field,raw_name,message';
    const lines = errors.map((item) =>
      [
        String(item.row_number),
        escapeCsvCell(item.field),
        escapeCsvCell(item.raw_name ?? ''),
        escapeCsvCell(item.message),
      ].join(','),
    );
    triggerCsvDownload('kavach-asset-import-errors.csv', [header, ...lines].join('\n'));
  };

  return (
    <section aria-labelledby="csv-wizard-heading" className="space-y-6">
      <div>
        <button
          type="button"
          onClick={onCancel}
          className="inline-flex min-h-9 items-center gap-1.5 text-sm font-medium text-slate-600 hover:text-slate-900 whitespace-nowrap"
        >
          <ArrowLeft className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>Back to Assets</span>
        </button>
        <h1 id="csv-wizard-heading" className="mt-2 text-2xl font-bold tracking-tight text-slate-900">
          Bulk CSV Asset Import
        </h1>
        <p className="mt-1 text-sm text-slate-600">
          Validate every row for schema compliance, team authorization, and duplicate names before
          importing into inventory.
        </p>
      </div>

      {/* Stepper */}
      <nav aria-label="CSV import steps" className="rounded-lg border border-slate-200 bg-white p-4">
        <ol className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          {[
            { id: 1 as const, label: '1. Upload or Paste CSV' },
            { id: 2 as const, label: '2. Row Validation & Errors' },
            { id: 3 as const, label: '3. Import Summary' },
          ].map((item) => {
            const isCurrent = step === item.id;
            const isDone = step > item.id;
            return (
              <li
                key={item.id}
                aria-current={isCurrent ? 'step' : undefined}
                className={`rounded-md border px-3.5 py-2.5 text-sm font-medium ${
                  isCurrent
                    ? 'border-slate-900 bg-slate-900 text-white'
                    : isDone
                      ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
                      : 'border-slate-200 bg-slate-50 text-slate-500'
                }`}
              >
                {item.label}
              </li>
            );
          })}
        </ol>
      </nav>

      {stepError && (
        <div
          role="alert"
          className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800"
        >
          {stepError}
        </div>
      )}

      {/* Step 1: Upload / Paste */}
      {step === 1 && (
        <div className="rounded-lg border border-slate-200 bg-white p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900">Provide CSV Data</h2>
              <p className="mt-0.5 text-xs text-slate-600">
                Required headers: <span className="font-mono">name, type, environment</span> and{' '}
                <span className="font-mono">owner_team_slug</span> (or{' '}
                <span className="font-mono">owner_team_id</span>). Max 2 MiB / 2,000 rows.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => triggerCsvDownload('kavach-assets-template.csv', CSV_TEMPLATE_CONTENT)}
                className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
              >
                <Download className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>Download Template</span>
              </button>
              <button
                type="button"
                onClick={handleLoadSample}
                className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
              >
                <FileSpreadsheet className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>Load Sample Mixed CSV</span>
              </button>
            </div>
          </div>

          <div className="rounded-md border border-dashed border-slate-300 bg-slate-50 p-5">
            <label
              htmlFor="csv-file-input"
              className="flex flex-col items-center justify-center gap-2 cursor-pointer text-center"
            >
              <Upload className="h-6 w-6 text-slate-500" aria-hidden="true" />
              <span className="text-sm font-medium text-slate-900">
                {fileLabel ? `Loaded: ${fileLabel}` : 'Select a UTF-8 CSV file to upload'}
              </span>
              <span className="text-xs text-slate-500">
                Accepts .csv files with semicolon tags or JSON tag objects
              </span>
              <input
                id="csv-file-input"
                type="file"
                accept=".csv,text/csv"
                onChange={(e) => void handleFileChange(e)}
                className="sr-only"
              />
            </label>
          </div>

          <div>
            <label htmlFor="csv-raw-textarea" className="block text-sm font-medium text-slate-800">
              Or Paste CSV Rows Directly
            </label>
            <textarea
              id="csv-raw-textarea"
              rows={7}
              value={csvText}
              onChange={(e) => {
                setCsvText(e.target.value);
                setSelectedFile(undefined);
                if (stepError) setStepError(null);
              }}
              placeholder={CSV_TEMPLATE_CONTENT}
              className="mt-1.5 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-200"
            />
          </div>

          <div className="flex flex-wrap items-center justify-end gap-3 border-t border-slate-200 pt-4">
            <button
              type="button"
              onClick={onCancel}
              className="inline-flex min-h-10 items-center rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={handleProceedToReview}
              className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              Validate Rows
            </button>
          </div>
        </div>
      )}

      {/* Step 2: Row Validation & Error Report */}
      {step === 2 && previewReport && (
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
                  onClick={() => handleDownloadErrorReport(previewReport.errors)}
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
                      <tr key={`${err.row_number}-${err.field}-${index}`}>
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
                        <td className="px-4 py-2.5 font-medium text-slate-900">
                          {row.values.name}
                        </td>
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
              onClick={() => setStep(1)}
              className="inline-flex min-h-10 items-center rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
            >
              Edit CSV Input
            </button>
            <button
              type="button"
              disabled={importing || previewReport.validRows.length === 0}
              onClick={() => void handleCommitImport()}
              className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              {importing
                ? 'Importing...'
                : `Import ${previewReport.validRows.length} Valid ${
                    previewReport.validRows.length === 1 ? 'Asset' : 'Assets'
                  }`}
            </button>
          </div>
        </div>
      )}

      {/* Step 3: Import Summary */}
      {step === 3 && importResult && (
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
                {importResult.errors.length} row(s) failed validation and were excluded. Download
                the CSV error report to fix and re-upload them.
              </p>
              <button
                type="button"
                onClick={() => handleDownloadErrorReport(importResult.errors)}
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
              onClick={() => onComplete(importResult)}
              className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              Return to Asset Inventory
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
