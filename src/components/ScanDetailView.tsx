import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, ArrowLeft, RefreshCw } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import { SCAN_STATUS_LABELS } from '../lib/scanDomain';
import type { IngestedFindingSummary, ScanRecord, ScanStatus, Severity } from '../types/api';

const SEVERITY_STYLES: Record<Severity, string> = {
  critical: 'border-red-200 bg-red-50 text-red-800',
  high: 'border-orange-200 bg-orange-50 text-orange-900',
  medium: 'border-amber-200 bg-amber-50 text-amber-900',
  low: 'border-sky-200 bg-sky-50 text-sky-900',
  info: 'border-slate-200 bg-slate-100 text-slate-700',
};

const STATUS_STYLES: Record<ScanStatus, string> = {
  queued: 'border-slate-200 bg-slate-100 text-slate-700',
  processing: 'border-sky-200 bg-sky-50 text-sky-900',
  completed: 'border-emerald-200 bg-emerald-50 text-emerald-800',
  completed_with_errors: 'border-amber-200 bg-amber-50 text-amber-900',
  failed: 'border-red-200 bg-red-50 text-red-800',
};

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${String(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function formatUtc(iso: string | null): string {
  if (!iso) return '—';
  return iso.replace('T', ' ').replace(/\.\d+Z$/, 'Z');
}

interface ScanDetailViewProps {
  scan: ScanRecord;
  teamNameById: ReadonlyMap<string, string>;
  onBack: () => void;
}

export function ScanDetailView({ scan, teamNameById, onBack }: ScanDetailViewProps) {
  const { listScanFindings } = useAuth();
  const [scanFindings, setScanFindings] = useState<IngestedFindingSummary[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadScanFindings = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const items = await listScanFindings(scan.id);
      setScanFindings(items);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [listScanFindings, scan.id]);

  useEffect(() => {
    void loadScanFindings();
  }, [loadScanFindings]);

  return (
    <section aria-labelledby="scan-detail-heading" className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <button
            type="button"
            onClick={onBack}
            className="inline-flex min-h-9 items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900"
          >
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
            Back to Scan History
          </button>
          <h1
            id="scan-detail-heading"
            className="mt-2 text-2xl font-semibold tracking-tight text-slate-900 break-all"
          >
            {scan.original_filename}
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            {scan.scanner.toUpperCase()} · {scan.scan_type} scan · Team:{' '}
            <span className="font-medium text-slate-800">
              {teamNameById.get(scan.owner_team_id) ?? scan.owner_team_id}
            </span>
          </p>
        </div>

        <span
          className={`inline-flex items-center rounded-md border px-3 py-1 text-xs font-semibold ${
            STATUS_STYLES[scan.status]
          }`}
        >
          {SCAN_STATUS_LABELS[scan.status]}
        </span>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        {[
          { label: 'New', value: scan.new_count },
          { label: 'Updated', value: scan.updated_count },
          { label: 'Reopened', value: scan.reopened_count },
          { label: 'Possibly Fixed', value: scan.possibly_fixed_count },
          { label: 'Assets Created', value: scan.assets_created_count },
          { label: 'Failed', value: scan.failed_count },
        ].map((item) => (
          <div key={item.label} className="rounded-lg border border-slate-200 bg-white px-4 py-3.5">
            <p className="text-xs font-medium text-slate-600">{item.label}</p>
            <p className="mt-1 text-2xl font-semibold tabular-nums text-slate-900">{item.value}</p>
          </div>
        ))}
      </div>

      <div className="rounded-lg border border-slate-200 bg-white p-5">
        <h2 className="text-sm font-semibold text-slate-900">Artifact &amp; Execution Metadata</h2>
        <dl className="mt-3 grid grid-cols-1 gap-4 text-xs sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <dt className="font-medium text-slate-500">File SHA-256</dt>
            <dd className="mt-1 font-mono text-slate-900 break-all">{scan.file_sha256}</dd>
          </div>
          <div>
            <dt className="font-medium text-slate-500">File Size</dt>
            <dd className="mt-1 font-mono tabular-nums text-slate-900">
              {formatBytes(scan.file_size_bytes)}
            </dd>
          </div>
          <div>
            <dt className="font-medium text-slate-500">Execution Reference</dt>
            <dd className="mt-1 font-mono text-slate-900">{scan.celery_task_id ?? '—'}</dd>
          </div>
          <div>
            <dt className="font-medium text-slate-500">Completed At (UTC)</dt>
            <dd className="mt-1 font-mono text-slate-900">{formatUtc(scan.completed_at)}</dd>
          </div>
        </dl>
      </div>

      {scan.error_log.length > 0 && (
        <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
          <div className="border-b border-slate-200 px-5 py-3.5">
            <h2 className="text-sm font-semibold text-slate-900">
              Parser Error Log ({scan.error_log.length})
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
              <thead className="bg-slate-50 text-slate-600">
                <tr>
                  <th scope="col" className="px-4 py-2.5 font-semibold">
                    Record #
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-semibold">
                    Context
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-semibold">
                    Message
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 bg-white">
                {scan.error_log.map((err, idx) => (
                  <tr key={`${String(err.record_index)}-${String(idx)}`}>
                    <td className="px-4 py-2.5 font-mono tabular-nums text-slate-800">
                      {err.record_index}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-600">{err.context ?? '—'}</td>
                    <td className="px-4 py-2.5 text-red-700">{err.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5">
          <h2 className="text-sm font-semibold text-slate-900">
            Findings Touched by This Scan ({scanFindings.length})
          </h2>
          <button
            type="button"
            onClick={() => void loadScanFindings()}
            disabled={loading}
            className="inline-flex min-h-8 items-center gap-1.5 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>Refresh</span>
          </button>
        </div>

        {error && (
          <div
            role="alert"
            className="m-4 flex items-start gap-2 rounded-md border border-red-200 bg-red-50 px-4 py-3 text-xs text-red-800"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        {loading && scanFindings.length === 0 ? (
          <p className="px-5 py-6 text-sm text-slate-600">Loading findings for this scan…</p>
        ) : scanFindings.length === 0 ? (
          <p className="px-5 py-6 text-sm text-slate-600">
            No findings were created or updated by this scan.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
              <thead className="bg-slate-50 text-slate-600">
                <tr>
                  <th scope="col" className="px-4 py-2.5 font-semibold">
                    Vulnerability ID
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-semibold">
                    Asset
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-semibold">
                    Severity
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-semibold">
                    Status
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-semibold">
                    Location
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-semibold">
                    Reopened
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 bg-white">
                {scanFindings.map((finding) => (
                  <tr key={finding.id}>
                    <td className="px-4 py-2.5">
                      <p className="font-mono font-semibold text-slate-900">
                        {finding.vulnerability_external_id}
                      </p>
                      <p className="mt-0.5 text-slate-600">{finding.title}</p>
                    </td>
                    <td className="px-4 py-2.5 font-medium text-slate-800 whitespace-nowrap">
                      {finding.asset_name}
                    </td>
                    <td className="px-4 py-2.5 whitespace-nowrap">
                      <span
                        className={`inline-flex rounded border px-2 py-0.5 font-semibold uppercase ${SEVERITY_STYLES[finding.severity]}`}
                      >
                        {finding.severity}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-800 whitespace-nowrap">
                      {finding.status}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-600">
                      {finding.location ?? '—'}
                    </td>
                    <td className="px-4 py-2.5 font-mono tabular-nums text-slate-800">
                      {finding.reopened_count}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
