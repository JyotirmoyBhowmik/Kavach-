import { FormEvent, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import type { ProbeSnapshot } from '../types/api';
import { summarizeReadiness, validateApiBaseUrl } from '../lib/kavachDomain';

interface OverviewSectionProps {
  snapshot: ProbeSnapshot | undefined;
  isFetching: boolean;
  onRefreshProbe: () => void;
  onProbeLiveOrigin: (normalizedOrigin: string) => void;
  onResetPreview: () => void;
}

export function OverviewSection({
  snapshot,
  isFetching,
  onRefreshProbe,
  onProbeLiveOrigin,
  onResetPreview,
}: OverviewSectionProps) {
  const [originInput, setOriginInput] = useState(snapshot?.targetBaseUrl ?? 'http://localhost:8000');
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
            <h1 id="overview-heading" className="text-2xl font-semibold tracking-tight text-slate-900">
              Platform Foundation &amp; Readiness
            </h1>
            <p className="text-sm text-slate-600 max-w-2xl">
              Verify FastAPI liveness (<code className="font-mono text-slate-800">/health</code>),
              backing dependency readiness (<code className="font-mono text-slate-800">/ready</code>),
              and request correlation across PostgreSQL, Redis, and Celery workers.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-600">
          <span>API v1</span>
          <span aria-hidden="true">·</span>
          <span>
            Mode:{' '}
            <strong className="font-medium text-slate-900">
              {snapshot?.mode === 'live' ? 'Live API Probe' : 'Local Preview Baseline'}
            </strong>
          </span>
          <span aria-hidden="true">·</span>
          <span className="font-mono tabular-nums">
            X-Request-ID: {snapshot?.requestId ?? 'pending'}
          </span>
        </div>
      </section>

      <section aria-label="Core service metrics" className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-600">Liveness Probe (/health)</p>
          <p className="mt-2 text-xl font-semibold text-slate-900">
            {snapshot?.health?.status === 'ok' ? 'Nominal (200 OK)' : 'Unreachable'}
          </p>
          <p className="mt-1 text-xs text-slate-600 font-mono tabular-nums">
            v{snapshot?.health?.version ?? '0.1.0'} · {snapshot?.health?.environment ?? 'offline'}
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
          <p className="text-xs font-medium text-slate-600">PostgreSQL 16 (SQLAlchemy 2.0)</p>
          <p className="mt-2 text-xl font-semibold text-slate-900 font-mono tabular-nums">
            {pgCheck ? `${pgCheck.latency_ms.toFixed(1)} ms` : '—'}
          </p>
          <p className="mt-1 text-xs text-slate-600">
            {pgCheck?.status === 'ok'
              ? 'SELECT 1 verified · Alembic 0001'
              : pgCheck?.detail ?? 'Awaiting live API connection'}
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-600">Redis 7 &amp; Celery Broker</p>
          <p className="mt-2 text-xl font-semibold text-slate-900 font-mono tabular-nums">
            {redisCheck ? `${redisCheck.latency_ms.toFixed(1)} ms` : '—'}
          </p>
          <p className="mt-1 text-xs text-slate-600">
            {redisCheck?.status === 'ok'
              ? 'PING verified · JSON serializer'
              : redisCheck?.detail ?? 'Awaiting live API connection'}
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
              Point the console at a running Kavach FastAPI server (started via{' '}
              <code className="font-mono text-slate-800">make up</code>) to probe{' '}
              <code className="font-mono text-slate-800">/health</code> and{' '}
              <code className="font-mono text-slate-800">/ready</code> directly with TanStack Query.
            </p>
          </div>
          <button
            type="button"
            onClick={onRefreshProbe}
            disabled={isFetching}
            className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 transition-colors hover:bg-slate-50 disabled:opacity-60 whitespace-nowrap shrink-0"
          >
            <RefreshCw className={`h-4 w-4 ${isFetching ? 'animate-spin' : ''}`} aria-hidden="true" />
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
              placeholder="http://localhost:8000"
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
              {snapshot?.mode === 'live' && (
                <button
                  type="button"
                  onClick={onResetPreview}
                  className="min-h-10 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 transition-colors hover:bg-slate-50 whitespace-nowrap shrink-0"
                >
                  Use Preview Baseline
                </button>
              )}
            </div>
          </div>
          {validationError ? (
            <p id="api-url-error" role="alert" className="text-xs font-medium text-red-700">
              {validationError}
            </p>
          ) : (
            <p id="api-url-help" className="text-xs text-slate-600">
              Explicit http:// or https:// origin matching backend CORS_ORIGINS.
            </p>
          )}
        </form>

        <div aria-live="polite" className="border-t border-slate-200 pt-4">
          {snapshot?.errorMessage ? (
            <div role="status" className="text-sm text-red-700">
              <strong className="font-semibold">Live probe failed:</strong> {snapshot.errorMessage}{' '}
              Start the Docker stack locally with <code className="font-mono">make up</code> or
              switch back to the preview baseline.
            </div>
          ) : (
            <p className="text-xs text-slate-600 font-mono tabular-nums">
              Last checked: {snapshot?.checkedAt ?? '—'} · Target: {snapshot?.targetBaseUrl ?? '—'}
            </p>
          )}
        </div>
      </section>

      <section aria-labelledby="topology-heading" className="rounded-lg border border-slate-200 bg-white">
        <div className="border-b border-slate-200 px-6 py-4">
          <h2 id="topology-heading" className="text-base font-semibold text-slate-900">
            Docker Compose Service Topology
          </h2>
          <p className="mt-1 text-sm text-slate-600">
            Isolated internal network for stateful stores with non-root runtime containers and
            mandatory readiness gates.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                <th scope="col" className="px-6 py-3 whitespace-nowrap">
                  Service
                </th>
                <th scope="col" className="px-6 py-3 whitespace-nowrap">
                  Runtime
                </th>
                <th scope="col" className="px-6 py-3 whitespace-nowrap">
                  Network &amp; Port
                </th>
                <th scope="col" className="px-6 py-3 whitespace-nowrap">
                  Health &amp; Security Controls
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-slate-800">
              <tr className="hover:bg-slate-50">
                <td className="px-6 py-3 font-medium text-slate-900 font-mono">api</td>
                <td className="px-6 py-3">FastAPI · Uvicorn · Python 3.12</td>
                <td className="px-6 py-3 font-mono tabular-nums">8000 · edge + internal</td>
                <td className="px-6 py-3 text-slate-600">
                  HTTP /ready healthcheck · non-root UID 10001 · no-new-privileges
                </td>
              </tr>
              <tr className="hover:bg-slate-50">
                <td className="px-6 py-3 font-medium text-slate-900 font-mono">worker</td>
                <td className="px-6 py-3">Celery 5 · JSON serializer</td>
                <td className="px-6 py-3 font-mono tabular-nums">internal only</td>
                <td className="px-6 py-3 text-slate-600">
                  Non-root UID 10001 · acks_late · zero exposed host ports
                </td>
              </tr>
              <tr className="hover:bg-slate-50">
                <td className="px-6 py-3 font-medium text-slate-900 font-mono">postgres</td>
                <td className="px-6 py-3">PostgreSQL 16 Alpine</td>
                <td className="px-6 py-3 font-mono tabular-nums">127.0.0.1:5432 · internal</td>
                <td className="px-6 py-3 text-slate-600">
                  pg_isready healthcheck · env-required password · persistent volume
                </td>
              </tr>
              <tr className="hover:bg-slate-50">
                <td className="px-6 py-3 font-medium text-slate-900 font-mono">redis</td>
                <td className="px-6 py-3">Redis 7 Alpine (AOF)</td>
                <td className="px-6 py-3 font-mono tabular-nums">127.0.0.1:6379 · internal</td>
                <td className="px-6 py-3 text-slate-600">
                  requirepass enabled · authenticated PING healthcheck
                </td>
              </tr>
              <tr className="hover:bg-slate-50">
                <td className="px-6 py-3 font-medium text-slate-900 font-mono">frontend</td>
                <td className="px-6 py-3">React 19 · Nginx Unprivileged</td>
                <td className="px-6 py-3 font-mono tabular-nums">5173 -&gt; 8080 · edge</td>
                <td className="px-6 py-3 text-slate-600">
                  Non-root Nginx · CSP &amp; nosniff headers · awaits healthy API
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
