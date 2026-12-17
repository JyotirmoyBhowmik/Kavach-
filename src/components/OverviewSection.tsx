import { useState, type FormEvent } from 'react';
import { RefreshCw } from 'lucide-react';
import type { ProbeSnapshot } from '../types/api';
import { getConfiguredApiBaseUrl, validateApiBaseUrl } from '../lib/apiOrigin';
import { summarizeReadiness } from '../lib/kavachDomain';

interface OverviewSectionProps {
  snapshot: ProbeSnapshot | undefined;
  isFetching: boolean;
  onRefreshProbe: () => void;
  onProbeLiveOrigin: (normalizedOrigin: string) => void;
}

export function OverviewSection({
  snapshot,
  isFetching,
  onRefreshProbe,
  onProbeLiveOrigin,
}: OverviewSectionProps) {
  const configuredOrigin = getConfiguredApiBaseUrl();
  const [originInput, setOriginInput] = useState(() => snapshot?.targetBaseUrl || configuredOrigin);
  const [validationError, setValidationError] = useState<string | null>(null);

  const summary = summarizeReadiness(snapshot?.readiness ?? null);
  const pgCheck = snapshot?.readiness?.checks.postgres;
  const redisCheck = snapshot?.readiness?.checks.redis;

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const check = validateApiBaseUrl(originInput);
    if (!check.valid) {
      setValidationError(check.error);
      return;
    }
    setValidationError(null);
    onProbeLiveOrigin(check.normalized);
  };

  return (
    <div className="space-y-8">
      <section aria-labelledby="overview-heading" className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1">
            <h1
              id="overview-heading"
              className="text-2xl font-semibold tracking-tight text-slate-900"
            >
              Platform Foundation &amp; Readiness
            </h1>
            <p className="text-sm text-slate-600 max-w-2xl">
              Verify FastAPI liveness (<code className="font-mono text-slate-800">/live</code>,{' '}
              <code className="font-mono text-slate-800">/health</code>) and backing dependency
              readiness (<code className="font-mono text-slate-800">/ready</code>) across PostgreSQL
              and Redis.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-600">
          <span>API v1</span>
          <span aria-hidden="true">·</span>
          <span>
            Status:{' '}
            <strong className="font-medium text-slate-900">
              {snapshot?.mode === 'live' && !snapshot.errorMessage
                ? 'Live API Connected'
                : snapshot?.mode === 'unconfigured'
                  ? 'API Origin Unconfigured'
                  : 'Connection Failed'}
            </strong>
          </span>
          <span aria-hidden="true">·</span>
          <span className="font-mono tabular-nums">
            X-Request-ID: {snapshot?.requestId ?? 'pending'}
          </span>
        </div>
      </section>

      <section
        aria-label="Core service metrics"
        className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4"
      >
        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-600">Liveness Probe (/live &amp; /health)</p>
          <p className="mt-2 text-xl font-semibold text-slate-900">
            {snapshot?.health?.status === 'ok' ? 'Nominal (200 OK)' : 'Unreachable'}
          </p>
          <p className="mt-1 text-xs text-slate-600 font-mono tabular-nums">
            {snapshot?.health
              ? `v${snapshot.health.version} · ${snapshot.health.environment}`
              : snapshot?.liveness?.status
                ? `status: ${snapshot.liveness.status}`
                : 'Awaiting live probe'}
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-600">Readiness Probe (/ready)</p>
          <p
            className={`mt-2 text-xl font-semibold ${
              summary.label === 'Ready'
                ? 'text-emerald-700'
                : summary.label === 'Degraded'
                  ? 'text-amber-700'
                  : 'text-red-700'
            }`}
          >
            {summary.label}
          </p>
          <p className="mt-1 text-xs text-slate-600 font-mono tabular-nums">
            {summary.passingCount} / {summary.totalCount} dependencies ready
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-600">PostgreSQL (SQLAlchemy 2.0)</p>
          <p className="mt-2 text-xl font-semibold text-slate-900 font-mono tabular-nums">
            {pgCheck ? `${pgCheck.latency_ms.toFixed(1)} ms` : '—'}
          </p>
          <p className="mt-1 text-xs text-slate-600">
            {pgCheck?.status === 'ok'
              ? 'SELECT 1 verified'
              : (pgCheck?.detail ?? 'Awaiting live API connection')}
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-600">Redis State &amp; Cache</p>
          <p className="mt-2 text-xl font-semibold text-slate-900 font-mono tabular-nums">
            {redisCheck ? `${redisCheck.latency_ms.toFixed(1)} ms` : '—'}
          </p>
          <p className="mt-1 text-xs text-slate-600">
            {redisCheck?.status === 'ok'
              ? 'PING verified'
              : (redisCheck?.detail ?? 'Awaiting live API connection')}
          </p>
        </div>
      </section>

      <section
        aria-labelledby="probe-control-heading"
        className="rounded-lg border border-slate-200 bg-white p-6 space-y-4"
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 id="probe-control-heading" className="text-base font-semibold text-slate-900">
              Live Endpoint Verification
            </h2>
            <p className="mt-1 text-sm text-slate-600">
              Probe <code className="font-mono text-slate-800">/live</code>,{' '}
              <code className="font-mono text-slate-800">/health</code>, and{' '}
              <code className="font-mono text-slate-800">/ready</code> directly against the
              configured <code className="font-mono text-slate-800">VITE_API_BASE_URL</code> origin
              or test an override origin below.
            </p>
          </div>
          <button
            type="button"
            onClick={onRefreshProbe}
            disabled={isFetching}
            className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 transition-colors hover:bg-slate-50 disabled:opacity-60 whitespace-nowrap shrink-0"
          >
            <RefreshCw
              className={`h-4 w-4 ${isFetching ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            {isFetching ? 'Checking…' : 'Re-run Check'}
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-1.5" noValidate>
          <label htmlFor="api-base-url" className="block text-sm font-medium text-slate-800">
            FastAPI Base Origin
          </label>
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
            <input
              id="api-base-url"
              name="apiBaseUrl"
              type="url"
              value={originInput}
              onChange={(event) => {
                setOriginInput(event.target.value);
                if (validationError) setValidationError(null);
              }}
              placeholder="https://api.example.com"
              aria-invalid={validationError !== null}
              aria-describedby={validationError ? 'api-url-error' : 'api-url-help'}
              className="block w-full flex-1 min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-700 focus:outline-none"
            />
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="submit"
                className="min-h-10 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                Probe Live API
              </button>
            </div>
          </div>
          {validationError ? (
            <p id="api-url-error" role="alert" className="text-xs font-medium text-red-700">
              {validationError}
            </p>
          ) : (
            <p id="api-url-help" className="text-xs text-slate-600">
              Origin only (for example from VITE_API_BASE_URL); the client appends /api/v1 once.
            </p>
          )}
        </form>

        <div aria-live="polite" className="border-t border-slate-200 pt-4">
          {snapshot?.errorMessage ? (
            <div
              role="status"
              className="rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-800"
            >
              <strong className="font-semibold">Probe status:</strong> {snapshot.errorMessage}
            </div>
          ) : (
            <p className="text-xs text-slate-600 font-mono tabular-nums">
              Last checked: {snapshot?.checkedAt ?? '—'} · Target: {snapshot?.targetBaseUrl || '—'}
            </p>
          )}
        </div>
      </section>
    </div>
  );
}
