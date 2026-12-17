import { useMemo, useState, type ChangeEvent, type FormEvent } from 'react';
import { AlertTriangle, ArrowLeft } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import {
  canUploadScanForTeam,
  SCANNER_OPTIONS,
  validateScanFileInput,
  type ScannerOptionSpec,
} from '../lib/scanDomain';
import type { AssetEnvironment, ScannerType, ScanRecord, ScanType } from '../types/api';
import { ScanWizardConfigureStep } from './ScanWizardConfigureStep';
import { ScanWizardProgressView, ScanWizardSummaryView } from './ScanWizardProgressSummary';

interface ScanImportWizardProps {
  onClose: () => void;
  onCompleted: (scan: ScanRecord) => void;
}

type WizardStep = 'configure' | 'progress' | 'summary';

const DEFAULT_SCANNER_SPEC: ScannerOptionSpec = SCANNER_OPTIONS[0] ?? {
  value: 'nessus',
  label: 'Tenable Nessus (.nessus XML)',
  extensions: ['.nessus', '.xml'],
  accept: '.nessus,.xml',
  description: 'Parses ReportHost and ReportItem XML nodes.',
};

export function ScanImportWizard({ onClose, onCompleted }: ScanImportWizardProps) {
  const { user, teams, uploadAndIngestScan } = useAuth();
  const isDemoMode = import.meta.env.VITE_DEMO_MODE === 'true';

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
    () => SCANNER_OPTIONS.find((item) => item.value === scanner) ?? DEFAULT_SCANNER_SPEC,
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
    if (import.meta.env.VITE_DEMO_MODE !== 'true') {
      return;
    }
    void import('../lib/demoFixtures').then((mod) => {
      const fixture = mod.SCAN_SAMPLE_FIXTURES[scanner];
      setSelectedFile(undefined);
      setFilename(fixture.filename);
      setContent(fixture.content);
      setErrorMessage(null);
    });
  };

  const handleLoadMalformedXxe = () => {
    if (import.meta.env.VITE_DEMO_MODE !== 'true') {
      return;
    }
    void import('../lib/demoFixtures').then((mod) => {
      setScanner('nessus');
      setSelectedFile(undefined);
      setFilename('malicious-xxe.nessus');
      setContent(mod.MALFORMED_XXE_SAMPLE);
      setErrorMessage(null);
    });
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setErrorMessage(null);

    if (!ownerTeamId) {
      setErrorMessage('Select an owner team for this scan.');
      return;
    }

    const effectiveFilename =
      filename.trim() || `manual-upload${selectedSpec.extensions[0] ?? '.json'}`;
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
      setErrorMessage(extractApiErrorMessage(err, 'Scan upload failed.'));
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
        <ScanWizardConfigureStep
          scanner={scanner}
          selectedSpec={selectedSpec}
          ownerTeamId={ownerTeamId}
          allowedTeams={allowedTeams}
          scanType={scanType}
          defaultEnvironment={defaultEnvironment}
          filename={filename}
          content={content}
          isDemoMode={isDemoMode}
          onScannerChange={handleScannerChange}
          onOwnerTeamChange={setOwnerTeamId}
          onScanTypeChange={setScanType}
          onEnvironmentChange={setDefaultEnvironment}
          onFileChange={handleFileChange}
          onContentChange={(val) => {
            setContent(val);
            if (!filename) {
              setFilename(`pasted-scan${selectedSpec.extensions[0] ?? '.json'}`);
            }
          }}
          onLoadSample={handleLoadSample}
          onLoadMalformedXxe={handleLoadMalformedXxe}
          onClose={onClose}
          onSubmit={(e) => void handleSubmit(e)}
        />
      )}

      {step === 'progress' && (
        <ScanWizardProgressView progressPercent={progressPercent} progressStage={progressStage} />
      )}

      {step === 'summary' && resultScan && (
        <ScanWizardSummaryView
          resultScan={resultScan}
          onReset={handleResetWizard}
          onCompleted={onCompleted}
        />
      )}
    </section>
  );
}
