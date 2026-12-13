import { useId, useMemo, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  FileCode2,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import {
  canUploadScanForTeam,
  MALFORMED_XXE_SAMPLE,
  SCAN_SAMPLE_FIXTURES,
  SCAN_STATUS_LABELS,
  SCANNER_OPTIONS,
  validateScanFileInput,
} from '../lib/scanDomain';
import type {
  AssetEnvironment,
  ScannerType,
  ScanRecord,
  ScanType,
} from '../types/api';

interface ScanImportWizardProps {
  onClose: () => void;
  onCompleted: (scan: ScanRecord) => void;
}

type WizardStep = 'configure' | 'progress' | 'summary';

const PIPELINE_STAGES: readonly { threshold: number; label: string }[] = [
  { threshold: 15, label: 'Validate file size, extension, and XML/JSON safety guards' },
  { threshold: 40, label: 'Store artifact outside web root and enqueue Celery task' },
  { threshold: 65, label: 'Run scanner parser plugin and normalize records' },
  { threshold: 85, label: 'Match/create assets, deduplicate findings, and reconcile lifecycle' },
  { threshold: 100, label: 'Persist counts, error log, and append audit trail' },
];

export function ScanImportWizard({ onClose, onCompleted }: ScanImportWizardProps) {
  const { user, teams, uploadAndIngestScan } = useAuth();
  const fileInputId = useId();
  const scannerSelectId = useId();
  const teamSelectId = useId();
  const scanTypeSelectId = useId();
  const envSelectId = useId();
  const payloadTextareaId = useId();

  const allowedTeams = useMemo(() => {
    if (!user) return [];
    return teams.filter((t) => canUploadScanForTeam(user, t.id));
  }, [teams, user]);

  const [step, setStep] = useState<WizardStep>('configure');
  const [scanner, setScanner] = useState<ScannerType>('nessus');
  const [ownerTeamId, setOwnerTeamId] = useState<string>(() => allowedTeams[0]?.id ?? '');
  const [scanType, setScanType] = useState<ScanType>('full');
  const [defaultEnvironment, setDefaultEnvironment] = useState<AssetEnvironment>('prod');
  const [filename, setFilename] = useState<string>('');
  const [content, setContent] = useState<string>('');
  const [selectedFile, setSelectedFile] = useState<File | undefined>(undefined);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [progressPercent, setProgressPercent] = useState<number>(0);
  const [progressStage, setProgressStage] = useState<string>('Preparing ingestion...');
  const [resultScan, setResultScan] = useState<ScanRecord | null>(null);

  const selectedSpec = useMemo(
    () => SCANNER_OPTIONS.find((item) => item.value === scanner) ?? SCANNER_OPTIONS[0]!,
    [scanner],
  );

  const handleScannerChange = (nextScanner: ScannerType) => {
    setScanner(nextScanner);
    setErrorMessage(null);
    setSelectedFile(undefined);
    setFilename('');
    setContent('');
  };

  const handleFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    setErrorMessage(null);
    setSelectedFile(file);
    setFilename(file.name);
    const reader = new FileReader();
    reader.onload = () => {
      setContent(typeof reader.result === 'string' ? reader.result : '');
    };
    reader.readAsText(file);
  };

  const handleLoadSample = () => {
    const fixture = SCAN_SAMPLE_FIXTURES[scanner];
    setSelectedFile(undefined);
    setFilename(fixture.filename);
    setContent(fixture.content);
    setErrorMessage(null);
  };

  const handleLoadMalformedXxe = () => {
    setScanner('nessus');
    setSelectedFile(undefined);
    setFilename('malicious-xxe.nessus');
    setContent(MALFORMED_XXE_SAMPLE);
    setErrorMessage(null);
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setErrorMessage(null);

    if (!ownerTeamId) {
      setErrorMessage('Select an owner team for this scan.');
      return;
    }

    const effectiveFilename = filename.trim() || `manual-upload${selectedSpec.extensions[0]}`;
    const precheckError = validateScanFileInput({
      filename: effectiveFilename,
      content,
      scanner,
      sizeBytes: selectedFile?.size,
    });
    if (precheckError) {
      setErrorMessage(precheckError);
      return;
    }

    setStep('progress');
    setProgressPercent(10);
    setProgressStage('Initializing scan upload...');

    try {
      const scan = await uploadAndIngestScan(
        {
          scanner,
          ownerTeamId,
          scanType,
          defaultEnvironment,
          filename: effectiveFilename,
          content,
          file: selectedFile,
        },
        ({ percent, stage }) => {
          setProgressPercent(percent);
          setProgressStage(stage);
        },
      );
      setResultScan(scan);
      setStep('summary');
    } catch (err) {
      setStep('configure');
      setErrorMessage(err instanceof Error ? err.message : 'Scan upload failed.');
    }
  };

  const handleResetWizard = () => {
    setStep('configure');
    setResultScan(null);
    setProgressPercent(0);
    setErrorMessage(null);
    setSelectedFile(undefined);
    setFilename('');
    setContent('');
  };

  return (
    <section aria-labelledby="scan-wizard-heading" className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <button
            type="button"
            onClick={onClose}
            className="inline-flex min-h-9 items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900"
          >
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
            Back to Scan History
          </button>
          <h1
            id="scan-wizard-heading"
            className="mt-2 text-2xl font-semibold tracking-tight text-slate-900"
          >
            Import Vulnerability Scan
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Upload scanner exports for safe background parsing, asset reconciliation, and finding
            deduplication.
          </p>
        </div>

        <ol
          aria-label="Import progress steps"
          className="flex items-center gap-2 text-xs font-medium"
        >
          {[
            { id: 'configure', label: '1. Configure & Upload' },
            { id: 'progress', label: '2. Processing' },
            { id: 'summary', label: '3. Results' },
          ].map((item) => {
            const isCurrent = step === item.id;
            const isDone =
              (item.id === 'configure' && step !== 'configure') ||
              (item.id === 'progress' && step === 'summary');
            return (
              <li
                key={item.id}
                aria-current={isCurrent ? 'step' : undefined}
                className={`rounded-md border px-2.5 py-1.5 whitespace-nowrap ${
                  isCurrent
                    ? 'border-slate-900 bg-slate-900 text-white'
                    : isDone
                      ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                      : 'border-slate-200 bg-white text-slate-500'
                }`}
              >
                {item.label}
              </li>
            );
          })}
        </ol>
      </div>

      {errorMessage && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
          <div>
            <p className="font-semibold">Upload rejected</p>
            <p className="mt-0.5">{errorMessage}</p>
          </div>
        </div>
      )}

      {step === 'configure' && (
        <form
          onSubmit={(e) => void handleSubmit(e)}
          noValidate
          className="rounded-lg border border-slate-200 bg-white p-6 space-y-6"
        >
          <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
            <div>
              <label
                htmlFor={scannerSelectId}
                className="block text-sm font-medium text-slate-800"
              >
                Scanner plugin
              </label>
              <select
                id={scannerSelectId}
                value={scanner}
                onChange={(e) => handleScannerChange(e.target.value as ScannerType)}
                className="mt-1.5 block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/15"
              >
                {SCANNER_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
              <p className="mt-1.5 text-xs text-slate-600">{selectedSpec.description}</p>
            </div>

            <div>
              <label htmlFor={teamSelectId} className="block text-sm font-medium text-slate-800">
                Owner team
              </label>
              <select
                id={teamSelectId}
                value={ownerTeamId}
                onChange={(e) => setOwnerTeamId(e.target.value)}
                className="mt-1.5 block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/15"
              >
                {allowedTeams.map((team) => (
                  <option key={team.id} value={team.id}>
                    {team.name}
                  </option>
                ))}
              </select>
              <p className="mt-1.5 text-xs text-slate-600">
                Auto-created assets and scan history are scoped to this team.
              </p>
            </div>

            <div>
              <label
                htmlFor={scanTypeSelectId}
                className="block text-sm font-medium text-slate-800"
              >
                Scan mode
              </label>
              <select
                id={scanTypeSelectId}
                value={scanType}
                onChange={(e) => setScanType(e.target.value as ScanType)}
                className="mt-1.5 block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/15"
              >
                <option value="full">Full scan (mark unseen findings as possibly fixed)</option>
                <option value="incremental">Incremental scan (upsert &amp; reopen only)</option>
              </select>
            </div>

            <div>
              <label htmlFor={envSelectId} className="block text-sm font-medium text-slate-800">
                Default environment for new assets
              </label>
              <select
                id={envSelectId}
                value={defaultEnvironment}
                onChange={(e) => setDefaultEnvironment(e.target.value as AssetEnvironment)}
                className="mt-1.5 block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/15"
              >
                <option value="prod">Production (prod)</option>
                <option value="staging">Staging (staging)</option>
                <option value="dev">Development (dev)</option>
              </select>
            </div>
          </div>

          <div className="border-t border-slate-200 pt-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <label htmlFor={fileInputId} className="block text-sm font-medium text-slate-800">
                  Scan export file ({selectedSpec.extensions.join(', ')}, max 10 MiB)
                </label>
                <p className="mt-0.5 text-xs text-slate-600">
                  Files are validated for size, extension, null bytes, and XML DTD/XXE safety before
                  storing outside the web root.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={handleLoadSample}
                  className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
                >
                  <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
                  Load Sample {selectedSpec.value.toUpperCase()}
                </button>
                <button
                  type="button"
                  onClick={handleLoadMalformedXxe}
                  className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-medium text-amber-900 hover:bg-amber-100"
                >
                  <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                  Test Malformed XXE
                </button>
              </div>
            </div>

            <div className="rounded-md border border-dashed border-slate-300 bg-slate-50 p-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <input
                  id={fileInputId}
                  type="file"
                  accept={selectedSpec.accept}
                  onChange={handleFileChange}
                  className="block w-full max-w-md text-xs text-slate-700 file:mr-3 file:rounded-md file:border file:border-slate-300 file:bg-white file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-slate-800 hover:file:bg-slate-100"
                />
                {filename && (
                  <span className="font-mono text-xs text-slate-700">
                    Selected: <strong className="font-semibold text-slate-900">{filename}</strong>
                  </span>
                )}
              </div>
            </div>

            <div>
              <label
                htmlFor={payloadTextareaId}
                className="block text-xs font-medium uppercase tracking-wider text-slate-600"
              >
                File content preview / direct paste
              </label>
              <textarea
                id={payloadTextareaId}
                rows={7}
                value={content}
                onChange={(e) => {
                  setContent(e.target.value);
                  if (!filename) {
                    setFilename(`pasted-scan${selectedSpec.extensions[0]}`);
                  }
                }}
                placeholder={`Paste ${selectedSpec.label} content here or load a sample fixture...`}
                className="mt-1.5 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/15"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-end gap-3 border-t border-slate-200 pt-5">
            <button
              type="button"
              onClick={onClose}
              className="inline-flex min-h-10 items-center rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="inline-flex min-h-10 items-center gap-2 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
            >
              <Upload className="h-4 w-4" aria-hidden="true" />
              Upload &amp; Run Ingestion
            </button>
          </div>
        </form>
      )}

      {step === 'progress' && (
        <div
          className="rounded-lg border border-slate-200 bg-white p-6 space-y-6"
          aria-live="polite"
        >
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
                style={{ width: `${progressPercent}%` }}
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
                    className={`h-4 w-4 shrink-0 ${
                      completed ? 'text-emerald-600' : 'text-slate-300'
                    }`}
                    aria-hidden="true"
                  />
                  <span>{stage.label}</span>
                </li>
              );
            })}
          </ul>
        </div>
      )}

      {step === 'summary' && resultScan && (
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
                  SHA-256: {resultScan.file_sha256.slice(0, 24)}… · Task: {resultScan.celery_task_id}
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
                        <tr key={`${entry.record_index}-${idx}`}>
                          <td className="px-3 py-2 font-mono tabular-nums text-slate-800">
                            {entry.record_index}
                          </td>
                          <td className="px-3 py-2 font-mono text-slate-600">
                            {entry.context ?? '—'}
                          </td>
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
                onClick={handleResetWizard}
                className="inline-flex min-h-10 items-center rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50"
              >
                Import Another Scan
              </button>
              <button
                type="button"
                onClick={() => onCompleted(resultScan)}
                className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
              >
                Inspect in Scan History
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
