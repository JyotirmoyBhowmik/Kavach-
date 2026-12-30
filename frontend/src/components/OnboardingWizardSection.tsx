import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Copy,
  RefreshCw,
  Rocket,
  Trash2,
} from 'lucide-react';
import {
  createDemoTenantApi,
  deleteDemoTenantApi,
  getOnboardingStatusApi,
  getPlatformOnboardingMetricsApi,
  type OnboardingStatusResponse,
  type TenantTtfvMetricItem,
} from '../api/onboardingApi';
import { useAuth } from '../context/AuthContext';
import { extractApiErrorMessage } from '../lib/kavachDomain';

type OsChoice = 'linux' | 'windows' | 'macos';

export function OnboardingWizardSection() {
  const { apiClient, user } = useAuth();
  const isPlatformAdmin = Boolean(user?.is_platform_admin);

  const [status, setStatus] = useState<OnboardingStatusResponse | null>(null);
  const [metrics, setMetrics] = useState<TenantTtfvMetricItem[]>([]);
  const [osChoice, setOsChoice] = useState<OsChoice>('linux');
  const [tokenInput, setTokenInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [busyDemo, setBusyDemo] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const next = await getOnboardingStatusApi(apiClient);
      setStatus(next);
      if (isPlatformAdmin) {
        const m = await getPlatformOnboardingMetricsApi(apiClient);
        setMetrics(m.items);
      }
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [apiClient, isPlatformAdmin]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const rawCommand = status?.install_commands?.[osChoice] ?? '';
  const installCommand = tokenInput.trim()
    ? rawCommand.replace(/<TOKEN>/g, tokenInput.trim())
    : rawCommand;

  const handleCopyCommand = async () => {
    if (!installCommand) return;
    try {
      await navigator.clipboard.writeText(installCommand);
      setNotice(`Copied ${osChoice} install command.`);
    } catch {
      setError('Unable to copy command to clipboard.');
    }
  };

  const handleCreateDemo = async () => {
    setBusyDemo(true);
    setError(null);
    setNotice(null);
    try {
      const created = await createDemoTenantApi(apiClient);
      setNotice(`Created synthetic demo tenant: ${created.name} (isolated from real data).`);
      await loadAll();
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setBusyDemo(false);
    }
  };

  const handleDeleteDemo = async (tenantId: string) => {
    setBusyDemo(true);
    setError(null);
    setNotice(null);
    try {
      await deleteDemoTenantApi(apiClient, tenantId);
      setNotice('Synthetic demo tenant deleted.');
      await loadAll();
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setBusyDemo(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-900">
            <Rocket className="h-5 w-5 text-slate-700" aria-hidden="true" />
            <span>First-Run Onboarding Wizard</span>
            {status?.is_demo && (
              <span className="rounded-xs border border-amber-300 bg-amber-50 px-2 py-0.5 text-xs font-semibold text-amber-800">
                DEMO — Synthetic data
              </span>
            )}
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Go from a brand-new tenant to your first verified vulnerability finding in under 15
            minutes.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadAll()}
          disabled={loading}
          className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Refresh Status</span>
        </button>
      </div>

      {error && (
        <div className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-md border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-800">
          {notice}
        </div>
      )}

      {status && !status.kb_readiness.ready && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-900"
        >
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-700" aria-hidden="true" />
          <div>
            <p className="font-semibold">First scan blocked — Knowledge Base not ready</p>
            <p className="mt-0.5 text-xs">{status.kb_readiness.block_reason}</p>
          </div>
        </div>
      )}

      <section className="rounded-lg border border-slate-200 bg-white p-5">
        <h2 className="text-sm font-semibold text-slate-900">Live Onboarding Checklist</h2>
        <ul className="mt-3 divide-y divide-slate-100">
          {(status?.steps ?? []).map((step) => (
            <li key={step.step} className="flex items-start justify-between gap-4 py-3 text-xs">
              <div className="flex items-start gap-2.5">
                {step.completed ? (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 text-emerald-600" aria-hidden="true" />
                ) : step.blocked ? (
                  <AlertTriangle className="mt-0.5 h-4 w-4 text-amber-600" aria-hidden="true" />
                ) : (
                  <Clock className="mt-0.5 h-4 w-4 text-slate-400" aria-hidden="true" />
                )}
                <div>
                  <p className="font-semibold text-slate-900">{step.label}</p>
                  <p className="mt-0.5 text-slate-600">{step.detail}</p>
                </div>
              </div>
              <span className="font-mono text-[11px] font-medium text-slate-500">
                {step.completed ? 'DONE' : step.blocked ? 'BLOCKED' : 'WAITING'}
              </span>
            </li>
          ))}
        </ul>
      </section>

      <section className="space-y-3 rounded-lg border border-slate-200 bg-white p-5">
        <h2 className="text-sm font-semibold text-slate-900">
          Agent Onboarding — One-Line Install Command
        </h2>
        <div className="flex flex-wrap items-center gap-3 text-xs">
          {(['linux', 'windows', 'macos'] as const).map((os) => (
            <button
              key={os}
              type="button"
              onClick={() => {
                setOsChoice(os);
              }}
              className={`rounded-md border px-3 py-1.5 font-medium capitalize ${
                osChoice === os
                  ? 'border-slate-900 bg-slate-900 text-white'
                  : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
              }`}
            >
              {os}
            </button>
          ))}
          <input
            type="text"
            value={tokenInput}
            onChange={(e) => {
              setTokenInput(e.target.value);
            }}
            placeholder="Paste enrollment token (optional)"
            className="min-w-56 flex-1 rounded-md border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
          />
        </div>
        <div className="rounded-md border border-slate-200 bg-slate-900 p-3 font-mono text-xs text-slate-100">
          <div className="flex items-start justify-between gap-3">
            <code className="break-all">{installCommand || 'Loading install command...'}</code>
            <button
              type="button"
              onClick={() => void handleCopyCommand()}
              className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-600 px-2 py-1 text-[11px] hover:bg-slate-800"
            >
              <Copy className="h-3 w-3" aria-hidden="true" />
              <span>Copy</span>
            </button>
          </div>
        </div>
        <p className="text-xs text-slate-500">
          {status?.agent_online
            ? 'Agent online — inventory & vulnerability matching run automatically.'
            : 'Waiting for first check-in from your endpoint agent...'}
        </p>
      </section>

      {isPlatformAdmin && (
        <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">
                Time-to-First-Finding (TTFV) &amp; Synthetic Demo Tenants
              </h2>
              <p className="text-xs text-slate-500">
                Privacy-respecting per-tenant milestone durations. Demo tenants are isolated and
                clearly labelled.
              </p>
            </div>
            <button
              type="button"
              disabled={busyDemo}
              onClick={() => void handleCreateDemo()}
              className="rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
            >
              Create Synthetic Demo Tenant
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-xs">
              <thead>
                <tr className="text-left text-slate-500">
                  <th className="py-2 pr-4 font-medium">Tenant</th>
                  <th className="px-3 py-2 text-right font-medium">1st Agent (m)</th>
                  <th className="px-3 py-2 text-right font-medium">1st Finding (m)</th>
                  <th className="px-3 py-2 text-right font-medium">1st Closed (m)</th>
                  <th className="px-3 py-2 font-medium">Step</th>
                  <th className="pl-3 py-2 text-right font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
                {metrics.map((row) => (
                  <tr key={row.tenant_id}>
                    <td className="py-2 pr-4 font-sans text-slate-900">
                      {row.tenant_name}{' '}
                      {row.is_demo && (
                        <span className="rounded-xs border border-amber-300 bg-amber-50 px-1.5 py-0.5 text-[10px] font-semibold text-amber-800">
                          DEMO
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2 text-right">
                      {row.minutes_to_first_agent ?? '—'}
                    </td>
                    <td className="px-3 py-2 text-right">
                      {row.minutes_to_first_finding ?? '—'}
                    </td>
                    <td className="px-3 py-2 text-right">
                      {row.minutes_to_first_closed_finding ?? '—'}
                    </td>
                    <td className="px-3 py-2 text-slate-600">{row.onboarding_step}</td>
                    <td className="pl-3 py-2 text-right">
                      {row.is_demo ? (
                        <button
                          type="button"
                          disabled={busyDemo}
                          onClick={() => void handleDeleteDemo(row.tenant_id)}
                          className="inline-flex items-center gap-1 rounded border border-red-200 px-2 py-1 font-sans text-[11px] font-medium text-red-700 hover:bg-red-50"
                        >
                          <Trash2 className="h-3 w-3" aria-hidden="true" />
                          <span>Delete Demo</span>
                        </button>
                      ) : (
                        <span className="text-slate-400">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
