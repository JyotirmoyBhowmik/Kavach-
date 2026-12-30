import { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, Download, RefreshCw, ShieldCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { extractApiErrorMessage } from '../lib/kavachDomain';

interface FrameworkSummary {
  pass: number;
  fail: number;
  excepted: number;
  not_applicable: number;
  pass_rate_pct: number;
}

interface ComplianceDashboard {
  generated_at: string;
  frameworks: Record<string, FrameworkSummary>;
  drift_alerts: Array<{
    asset_id: string;
    check_id: string;
    title: string;
    severity: string;
    evidence: string;
  }>;
  active_exceptions_count: number;
}

interface ComplianceCheck {
  id: string;
  platform: string;
  severity: string;
  title: string;
  remediation: string;
  source_name: string;
  source_license: string;
  frameworks: Record<string, string[]>;
}

const FRAMEWORK_LABELS: Record<string, string> = {
  pci_dss: 'PCI DSS v4.0',
  iso_27001: 'ISO 27001:2022',
  nist_800_53: 'NIST 800-53 Rev 5',
  india_dpdp: 'India DPDP 2023',
};

export function ComplianceSection() {
  const { apiClient } = useAuth();
  const [dashboard, setDashboard] = useState<ComplianceDashboard | null>(null);
  const [checks, setChecks] = useState<ComplianceCheck[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [dash, cat] = await Promise.all([
        apiClient.requestJson<ComplianceDashboard>('/api/v1/compliance/dashboard'),
        apiClient.requestJson<{ checks: ComplianceCheck[] }>('/api/v1/compliance/catalog'),
      ]);
      setDashboard(dash);
      setChecks(cat.checks);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [apiClient]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleExport = async () => {
    try {
      const text = await apiClient.requestJson<string>('/api/v1/compliance/export?format=csv');
      const blob = new Blob([typeof text === 'string' ? text : JSON.stringify(text, null, 2)], {
        type: 'text/csv;charset=utf-8;',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'kavach-compliance-evidence.csv';
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-900">
            <ShieldCheck className="h-5 w-5 text-emerald-700" aria-hidden="true" />
            <span>Configuration Assessment &amp; Compliance</span>
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Openly licensed Linux &amp; Windows hardening checks mapped to PCI DSS, ISO 27001, NIST
            800-53, and India DPDP controls (zero proprietary CIS text).
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void loadData()}
            disabled={loading}
            className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            onClick={() => void handleExport()}
            className="inline-flex min-h-9 items-center gap-1.5 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Export CSV Evidence</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {Object.entries(dashboard?.frameworks ?? {}).map(([fw, stats]) => (
          <div key={fw} className="rounded-lg border border-slate-200 bg-white p-4">
            <p className="text-xs font-medium text-slate-500">{FRAMEWORK_LABELS[fw] ?? fw}</p>
            <p className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900">
              {stats.pass_rate_pct.toFixed(1)}%
            </p>
            <p className="mt-1 font-mono text-[11px] text-slate-500">
              Pass {stats.pass} · Fail {stats.fail} · Exc {stats.excepted}
            </p>
          </div>
        ))}
      </div>

      {(dashboard?.drift_alerts.length ?? 0) > 0 && (
        <section className="rounded-lg border border-amber-300 bg-amber-50 p-4">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-amber-900">
            <AlertTriangle className="h-4 w-4" aria-hidden="true" />
            <span>Drift Alerts ({dashboard?.drift_alerts.length})</span>
          </h2>
          <ul className="mt-2 space-y-1 text-xs text-amber-900">
            {dashboard?.drift_alerts.map((d) => (
              <li key={`${d.asset_id}:${d.check_id}`} className="font-mono">
                {d.check_id} ({d.asset_id}): pass → fail · {d.evidence}
              </li>
            ))}
          </ul>
        </section>
      )}

      <section className="overflow-x-auto rounded-lg border border-slate-200 bg-white">
        <table className="min-w-full divide-y divide-slate-200 text-xs">
          <thead className="bg-slate-50 text-left text-slate-600">
            <tr>
              <th className="px-4 py-3 font-medium">Check ID</th>
              <th className="px-4 py-3 font-medium">Platform</th>
              <th className="px-4 py-3 font-medium">Title &amp; Remediation</th>
              <th className="px-4 py-3 font-medium">Source License</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {checks.map((c) => (
              <tr key={c.id}>
                <td className="whitespace-nowrap px-4 py-3 font-mono font-semibold text-slate-900">
                  {c.id}
                </td>
                <td className="px-4 py-3 capitalize text-slate-600">{c.platform}</td>
                <td className="px-4 py-3">
                  <p className="font-medium text-slate-900">{c.title}</p>
                  <p className="mt-0.5 text-slate-500">{c.remediation}</p>
                </td>
                <td className="whitespace-nowrap px-4 py-3 font-mono text-slate-600">
                  {c.source_license}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
