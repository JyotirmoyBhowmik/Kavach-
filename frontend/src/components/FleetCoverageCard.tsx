import { useCallback, useEffect, useState } from 'react';
import { Eye, RefreshCw } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { extractApiErrorMessage } from '../lib/kavachDomain';

interface CoverageReportResponse {
  generated_at: string;
  total_assets: number;
  by_collection_method: Record<string, number>;
  by_freshness: Record<string, number>;
  visibility_matrix: Record<string, { can_see: string[]; cannot_see: string[] }>;
}

export function FleetCoverageCard() {
  const { apiClient } = useAuth();
  const [report, setReport] = useState<CoverageReportResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadReport = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await apiClient.requestJson<CoverageReportResponse>(
        '/api/v1/assets/coverage-report',
      );
      setReport(data);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [apiClient]);

  useEffect(() => {
    void loadReport();
  }, [loadReport]);

  return (
    <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Eye className="h-4 w-4 text-slate-600" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-slate-900">
            Fleet Coverage &amp; Freshness
          </h2>
        </div>
        <button
          type="button"
          onClick={() => void loadReport()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60"
        >
          <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Refresh</span>
        </button>
      </div>

      {error && <p className="text-xs text-red-700">{error}</p>}

      {report && (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <div className="rounded-md border border-slate-100 bg-slate-50 p-3">
            <p className="text-xs font-semibold text-slate-700">By Collection Method</p>
            <dl className="mt-2 grid grid-cols-2 gap-2 font-mono text-xs tabular-nums">
              {Object.entries(report.by_collection_method).map(([method, count]) => (
                <div key={method} className="flex justify-between rounded bg-white px-2 py-1">
                  <dt className="capitalize text-slate-600">{method}</dt>
                  <dd className="font-semibold text-slate-900">{count}</dd>
                </div>
              ))}
            </dl>
          </div>
          <div className="rounded-md border border-slate-100 bg-slate-50 p-3">
            <p className="text-xs font-semibold text-slate-700">By Inventory Freshness</p>
            <dl className="mt-2 grid grid-cols-2 gap-2 font-mono text-xs tabular-nums">
              {Object.entries(report.by_freshness).map(([bucket, count]) => (
                <div key={bucket} className="flex justify-between rounded bg-white px-2 py-1">
                  <dt className="text-slate-600">{bucket}</dt>
                  <dd className="font-semibold text-slate-900">{count}</dd>
                </div>
              ))}
            </dl>
          </div>
        </div>
      )}
    </section>
  );
}
