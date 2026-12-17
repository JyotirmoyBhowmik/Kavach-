import { useMemo, useState, type ChangeEvent } from 'react';
import { ArrowLeft, Download, FileSpreadsheet, Upload } from 'lucide-react';
import { CSV_TEMPLATE_CONTENT, parseAndValidateAssetCsv } from '../lib/assetDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type { AssetRecord, CsvImportResult, TeamRecord, UserSummary } from '../types/api';
import { AssetCsvReviewStep, AssetCsvSummaryStep } from './AssetCsvReviewStep';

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
  const isDemoMode = import.meta.env.VITE_DEMO_MODE === 'true';
  const [step, setStep] = useState<WizardStep>(1);
  const [csvText, setCsvText] = useState<string>('');
  const [selectedFile, setSelectedFile] = useState<File | undefined>(undefined);
  const [fileLabel, setFileLabel] = useState<string | null>(null);
  const [stepError, setStepError] = useState<string | null>(null);
  const [importing, setImporting] = useState(false);
  const [importResult, setImportResult] = useState<CsvImportResult | null>(null);

  const teamNameById = useMemo(() => new Map(teams.map((team) => [team.id, team.name])), [teams]);

  const previewReport = useMemo(
    () => (step === 2 ? parseAndValidateAssetCsv(csvText, caller, teams, existingAssets) : null),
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
    if (import.meta.env.VITE_DEMO_MODE !== 'true') {
      return;
    }
    void import('../lib/demoFixtures').then((mod) => {
      setStepError(null);
      setSelectedFile(undefined);
      setFileLabel('sample-mixed-assets.csv');
      setCsvText(mod.SAMPLE_MIXED_CSV);
    });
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
      setStepError(extractApiErrorMessage(err, 'Bulk CSV import failed.'));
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
        <h1
          id="csv-wizard-heading"
          className="mt-2 text-2xl font-bold tracking-tight text-slate-900"
        >
          Bulk CSV Asset Import
        </h1>
        <p className="mt-1 text-sm text-slate-600">
          Validate every row for schema compliance, team authorization, and duplicate names before
          importing into inventory.
        </p>
      </div>

      <nav
        aria-label="CSV import steps"
        className="rounded-lg border border-slate-200 bg-white p-4"
      >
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
                onClick={() => {
                  triggerCsvDownload('kavach-assets-template.csv', CSV_TEMPLATE_CONTENT);
                }}
                className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
              >
                <Download className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>Download Template</span>
              </button>
              {isDemoMode && (
                <button
                  type="button"
                  onClick={handleLoadSample}
                  className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
                >
                  <FileSpreadsheet className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>Load Sample Mixed CSV</span>
                </button>
              )}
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

      {step === 2 && previewReport && (
        <AssetCsvReviewStep
          previewReport={previewReport}
          teamNameById={teamNameById}
          importing={importing}
          onEditInput={() => {
            setStep(1);
          }}
          onCommitImport={() => void handleCommitImport()}
          onDownloadErrors={handleDownloadErrorReport}
        />
      )}

      {step === 3 && importResult && (
        <AssetCsvSummaryStep
          importResult={importResult}
          onDownloadErrors={handleDownloadErrorReport}
          onComplete={onComplete}
        />
      )}
    </section>
  );
}
