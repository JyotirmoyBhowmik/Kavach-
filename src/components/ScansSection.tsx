import { useCallback, useEffect, useId, useMemo, useState } from 'react';
import { AlertCircle, Eye, RefreshCw, RotateCcw, Upload } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import {
  canUploadScans,
  filterVisibleScans,
  SCAN_STATUS_LABELS,
  SCANNER_OPTIONS,
} from '../lib/scanDomain';
import type { ScannerType, ScanRecord, ScanStatus } from '../types/api';
import { ScanDetailView } from './ScanDetailView';
import { ScanImportWizard } from './ScanImportWizard';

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

export function ScansSection() {
  const { user, teams, scans, refreshScans, refreshTeams } = useAuth();
  const [viewMode, setViewMode] = useState<'history' | 'wizard' | 'detail'>('history');
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [scannerFilter, setScannerFilter] = useState<ScannerType | 'all'>('all');
  const [statusFilter, setStatusFilter] = useState<ScanStatus | 'all'>('all');
  const [teamFilter, setTeamFilter] = useState<string>('all');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const scannerFilterId = useId();
  const statusFilterId = useId();
  const teamFilterId = useId();

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      await Promise.all([refreshScans(), refreshTeams()]);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [refreshScans, refreshTeams]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const teamNameById = useMemo(() => new Map(teams.map((t) => [t.id, t.name])), [teams]);

  const visibleScans = useMemo(() => {
    if (!user) return [];
    return filterVisibleScans(user, scans);
  }, [scans, user]);

  const filteredScans = useMemo(() => {
    return visibleScans.filter((scan) => {
      if (scannerFilter !== 'all' && scan.scanner !== scannerFilter) return false;
      if (statusFilter !== 'all' && scan.status !== statusFilter) return false;
      if (teamFilter !== 'all' && scan.owner_team_id !== teamFilter) return false;
      return true;
    });
  }, [scannerFilter, statusFilter, teamFilter, visibleScans]);

  const selectedScan: ScanRecord | null = useMemo(
    () => visibleScans.find((s) => s.id === selectedScanId) ?? null,
    [selectedScanId, visibleScans],
  );

  const kpis = useMemo(() => {
    return visibleScans.reduce(
      (acc, scan) => {
        acc.total += 1;
        acc.upserted += scan.new_count + scan.updated_count;
        acc.reopened += scan.reopened_count;
        acc.possiblyFixed += scan.possibly_fixed_count;
        return acc;
      },
      { total: 0, upserted: 0, reopened: 0, possiblyFixed: 0 },
    );
  }, [visibleScans]);

  if (!user) return null;

  if (viewMode === 'wizard') {
    return (
      <ScanImportWizard
        onClose={() => {
          setViewMode('history');
        }}
        onCompleted={(scan) => {
          setSelectedScanId(scan.id);
          setViewMode('detail');
        }}
      />
    );
  }

  if (viewMode === 'detail' && selectedScan) {
    return (
      <ScanDetailView
        scan={selectedScan}
        teamNameById={teamNameById}
        onBack={() => {
          setViewMode('history');
        }}
      />
    );
  }

  return (
    <section aria-labelledby="scans-heading" className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 id="scans-heading" className="text-2xl font-semibold tracking-tight text-slate-900">
            Scan Ingestion &amp; History
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Ingest Generic CSV, Nessus XML, Trivy JSON, Nuclei JSONL, and SARIF 2.1.0 scan reports
            with automatic asset matching and finding deduplication.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void loadData()}
            disabled={loading}
            className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>{loading ? 'Refreshing…' : 'Refresh'}</span>
          </button>
          {canUploadScans(user.role) && (
            <button
              type="button"
              onClick={() => {
                setViewMode('wizard');
              }}
              className="inline-flex min-h-10 items-center gap-2 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-slate-800 whitespace-nowrap"
            >
              <Upload className="h-4 w-4 shrink-0" aria-hidden="true" />
              Import Scan
            </button>
          )}
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {[
          { label: 'Visible Scans', value: kpis.total },
          { label: 'Findings Upserted', value: kpis.upserted },
          { label: 'Auto-Reopened', value: kpis.reopened },
          { label: 'Possibly Fixed', value: kpis.possiblyFixed },
        ].map((card) => (
          <div key={card.label} className="rounded-lg border border-slate-200 bg-white px-5 py-4">
            <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
              {card.label}
            </p>
            <p className="mt-1.5 text-2xl font-semibold tabular-nums text-slate-900">
              {card.value}
            </p>
          </div>
        ))}
      </div>

      <div className="rounded-lg border border-slate-200 bg-white p-4">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <label htmlFor={scannerFilterId} className="block text-xs font-medium text-slate-700">
              Scanner
            </label>
            <select
              id={scannerFilterId}
              value={scannerFilter}
              onChange={(e) => {
                setScannerFilter(e.target.value as ScannerType | 'all');
              }}
              className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
            >
              <option value="all">All scanners</option>
              {SCANNER_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor={statusFilterId} className="block text-xs font-medium text-slate-700">
              Status
            </label>
            <select
              id={statusFilterId}
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value as ScanStatus | 'all');
              }}
              className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
            >
              <option value="all">All statuses</option>
              {(Object.keys(SCAN_STATUS_LABELS) as ScanStatus[]).map((statusKey) => (
                <option key={statusKey} value={statusKey}>
                  {SCAN_STATUS_LABELS[statusKey]}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor={teamFilterId} className="block text-xs font-medium text-slate-700">
              Owner team
            </label>
            <select
              id={teamFilterId}
              value={teamFilter}
              onChange={(e) => {
                setTeamFilter(e.target.value);
              }}
              className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
            >
              <option value="all">All visible teams</option>
              {teams.map((team) => (
                <option key={team.id} value={team.id}>
                  {team.name}
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-end">
            <button
              type="button"
              onClick={() => {
                setScannerFilter('all');
                setStatusFilter('all');
                setTeamFilter('all');
              }}
              className="inline-flex w-full min-h-10 items-center justify-center gap-2 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              Reset Filters
            </button>
          </div>
        </div>
      </div>

      <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
            <thead className="bg-slate-50 text-xs font-semibold uppercase tracking-wider text-slate-600">
              <tr>
                <th scope="col" className="px-4 py-3">
                  Scan File
                </th>
                <th scope="col" className="px-4 py-3">
                  Scanner
                </th>
                <th scope="col" className="px-4 py-3">
                  Team
                </th>
                <th scope="col" className="px-4 py-3">
                  Status
                </th>
                <th scope="col" className="px-4 py-3 text-right">
                  New / Upd / Reopen
                </th>
                <th scope="col" className="px-4 py-3 text-right">
                  Possibly Fixed
                </th>
                <th scope="col" className="px-4 py-3 text-right">
                  Failed
                </th>
                <th scope="col" className="px-4 py-3 text-right">
                  Action
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 bg-white">
              {loading && filteredScans.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-sm text-slate-500">
                    Loading scan history…
                  </td>
                </tr>
              ) : filteredScans.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-sm text-slate-500">
                    No scans match the active filters.
                  </td>
                </tr>
              ) : (
                filteredScans.map((scan) => (
                  <tr key={scan.id} className="hover:bg-slate-50/80">
                    <td className="px-4 py-3">
                      <p className="font-medium text-slate-900">{scan.original_filename}</p>
                      <p className="mt-0.5 font-mono text-xs text-slate-500">
                        {scan.scan_type} · {formatBytes(scan.file_size_bytes)} ·{' '}
                        {formatUtc(scan.created_at)}
                      </p>
                    </td>
                    <td className="px-4 py-3 font-mono text-xs uppercase text-slate-800 whitespace-nowrap">
                      {scan.scanner}
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-700 whitespace-nowrap">
                      {teamNameById.get(scan.owner_team_id) ?? scan.owner_team_id}
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <span
                        className={`inline-flex rounded-md border px-2 py-0.5 text-xs font-semibold ${STATUS_STYLES[scan.status]}`}
                      >
                        {SCAN_STATUS_LABELS[scan.status]}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-right font-mono text-xs tabular-nums text-slate-800 whitespace-nowrap">
                      {scan.new_count} / {scan.updated_count} / {scan.reopened_count}
                    </td>
                    <td className="px-4 py-3 text-right font-mono text-xs tabular-nums text-slate-800 whitespace-nowrap">
                      {scan.possibly_fixed_count}
                    </td>
                    <td className="px-4 py-3 text-right font-mono text-xs tabular-nums text-slate-800 whitespace-nowrap">
                      {scan.failed_count}
                    </td>
                    <td className="px-4 py-3 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => {
                          setSelectedScanId(scan.id);
                          setViewMode('detail');
                        }}
                        aria-label={`Inspect scan ${scan.original_filename}`}
                        className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
                      >
                        <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
