import { useId, type ChangeEvent, type FormEvent } from 'react';
import { FileCode2, ShieldAlert, Upload } from 'lucide-react';
import { SCANNER_OPTIONS, type ScannerOptionSpec } from '../lib/scanDomain';
import type { AssetEnvironment, ScannerType, ScanType, TeamRecord } from '../types/api';

interface ScanWizardConfigureStepProps {
  scanner: ScannerType;
  selectedSpec: ScannerOptionSpec;
  ownerTeamId: string;
  allowedTeams: readonly TeamRecord[];
  scanType: ScanType;
  defaultEnvironment: AssetEnvironment;
  filename: string;
  content: string;
  isDemoMode: boolean;
  onScannerChange: (nextScanner: ScannerType) => void;
  onOwnerTeamChange: (teamId: string) => void;
  onScanTypeChange: (scanType: ScanType) => void;
  onEnvironmentChange: (env: AssetEnvironment) => void;
  onFileChange: (event: ChangeEvent<HTMLInputElement>) => void;
  onContentChange: (value: string) => void;
  onLoadSample: () => void;
  onLoadMalformedXxe: () => void;
  onClose: () => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
}

export function ScanWizardConfigureStep({
  scanner,
  selectedSpec,
  ownerTeamId,
  allowedTeams,
  scanType,
  defaultEnvironment,
  filename,
  content,
  isDemoMode,
  onScannerChange,
  onOwnerTeamChange,
  onScanTypeChange,
  onEnvironmentChange,
  onFileChange,
  onContentChange,
  onLoadSample,
  onLoadMalformedXxe,
  onClose,
  onSubmit,
}: ScanWizardConfigureStepProps) {
  const fileInputId = useId();
  const scannerSelectId = useId();
  const teamSelectId = useId();
  const scanTypeSelectId = useId();
  const envSelectId = useId();
  const payloadTextareaId = useId();

  return (
    <form
      onSubmit={onSubmit}
      noValidate
      className="rounded-lg border border-slate-200 bg-white p-6 space-y-6"
    >
      <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
        <div>
          <label htmlFor={scannerSelectId} className="block text-sm font-medium text-slate-800">
            Scanner plugin
          </label>
          <select
            id={scannerSelectId}
            value={scanner}
            onChange={(e) => {
              onScannerChange(e.target.value as ScannerType);
            }}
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
            onChange={(e) => {
              onOwnerTeamChange(e.target.value);
            }}
            className="mt-1.5 block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/15"
          >
            {allowedTeams.length === 0 && <option value="">No authorized teams available</option>}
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
          <label htmlFor={scanTypeSelectId} className="block text-sm font-medium text-slate-800">
            Scan mode
          </label>
          <select
            id={scanTypeSelectId}
            value={scanType}
            onChange={(e) => {
              onScanTypeChange(e.target.value as ScanType);
            }}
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
            onChange={(e) => {
              onEnvironmentChange(e.target.value as AssetEnvironment);
            }}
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
          {isDemoMode && (
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={onLoadSample}
                className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
              >
                <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
                Load Sample {selectedSpec.value.toUpperCase()}
              </button>
              <button
                type="button"
                onClick={onLoadMalformedXxe}
                className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-medium text-amber-900 hover:bg-amber-100"
              >
                <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                Test Malformed XXE
              </button>
            </div>
          )}
        </div>

        <div className="rounded-md border border-dashed border-slate-300 bg-slate-50 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <input
              id={fileInputId}
              type="file"
              accept={selectedSpec.accept}
              onChange={onFileChange}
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
              onContentChange(e.target.value);
            }}
            placeholder={`Paste ${selectedSpec.label} export payload here...`}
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
  );
}
