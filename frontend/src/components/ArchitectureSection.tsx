import { useCallback, useEffect, useRef, useState } from 'react';
import { AlertCircle, RefreshCw, Server, ShieldCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { getConfiguredApiBaseUrl } from '../api/client';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import { runSystemProbe } from '../lib/systemProbe';
import type { OrganizationStatusResponse, ProbeSnapshot, UserSummary } from '../types/api';

export function ArchitectureSection() {
  const { user, tenant, authMode, fetchCurrentUserProfile, fetchOrganizationStatus } = useAuth();
  const apiBase = getConfiguredApiBaseUrl();
  const organizationId = user?.organization_id ?? '';

  const fetchProfileRef = useRef(fetchCurrentUserProfile);
  fetchProfileRef.current = fetchCurrentUserProfile;
  const fetchOrgStatusRef = useRef(fetchOrganizationStatus);
  fetchOrgStatusRef.current = fetchOrganizationStatus;

  const [probe, setProbe] = useState<ProbeSnapshot | null>(null);
  const [profile, setProfile] = useState<UserSummary | null>(user);
  const [orgStatus, setOrgStatus] = useState<OrganizationStatusResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadDiagnostics = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const probeResult = await runSystemProbe({ baseUrl: apiBase });
      setProbe(probeResult);
      if (probeResult.errorMessage && probeResult.mode === 'live') {
        setError(probeResult.errorMessage);
      }

      if (authMode === 'live' && apiBase && organizationId) {
        const [meRes, statusRes] = await Promise.allSettled([
          fetchProfileRef.current(),
          fetchOrgStatusRef.current(organizationId),
        ]);
        if (meRes.status === 'fulfilled' && meRes.value) {
          setProfile(meRes.value);
        }
        if (statusRes.status === 'fulfilled') {
          setOrgStatus(statusRes.value);
        } else {
          const msg = extractApiErrorMessage(statusRes.reason);
          setError((prev) => prev ?? msg);
        }
      }
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [apiBase, authMode, organizationId]);

  useEffect(() => {
    void loadDiagnostics();
  }, [loadDiagnostics]);

  return (
    <div className="space-y-6">
      <header className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Platform Health &amp; Service Diagnostics
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Live telemetry from <code className="font-mono text-xs">/live</code>,{' '}
            <code className="font-mono text-xs">/health</code>,{' '}
            <code className="font-mono text-xs">/ready</code>, and tenant authorization probes.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadDiagnostics()}
          disabled={loading}
          className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>{loading ? 'Probing API…' : 'Re-run Health Probe'}</span>
        </button>
      </header>

      {error && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {!apiBase && authMode === 'live' && (
        <div className="rounded-lg border border-amber-200 bg-amber-50 p-4 text-sm text-amber-900">
          <strong>VITE_API_BASE_URL is not configured.</strong> Set the backend origin environment
          variable to query live readiness and tenant health endpoints.
        </div>
      )}

      <section className="grid grid-cols-1 gap-4 md:grid-cols-3" aria-label="Health probe results">
        <article className="rounded-lg border border-slate-200 bg-white p-5 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wide text-slate-500">
              Liveness (/live)
            </span>
            <Server className="h-4 w-4 text-slate-400" aria-hidden="true" />
          </div>
          <p className="text-xl font-semibold text-slate-900">
            {loading && !probe ? 'Probing…' : (probe?.liveness?.status ?? 'Unavailable')}
          </p>
          <p className="text-xs font-mono text-slate-500">
            Target: {probe?.targetBaseUrl || 'not configured'}
          </p>
        </article>

        <article className="rounded-lg border border-slate-200 bg-white p-5 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wide text-slate-500">
              Application Health (/health)
            </span>
            <ShieldCheck className="h-4 w-4 text-slate-400" aria-hidden="true" />
          </div>
          <p className="text-xl font-semibold text-slate-900">
            {loading && !probe ? 'Probing…' : (probe?.health?.status ?? 'Unavailable')}
          </p>
          <p className="text-xs font-mono text-slate-500">
            Service: {probe?.health?.service ?? '—'} · v{probe?.health?.version ?? '—'}
          </p>
        </article>

        <article className="rounded-lg border border-slate-200 bg-white p-5 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wide text-slate-500">
              Readiness (/ready)
            </span>
            <Server className="h-4 w-4 text-slate-400" aria-hidden="true" />
          </div>
          <p className="text-xl font-semibold text-slate-900">
            {loading && !probe ? 'Probing…' : (probe?.readiness?.status ?? 'Unavailable')}
          </p>
          <p className="text-xs font-mono text-slate-500">
            Checks:{' '}
            {probe?.readiness?.checks
              ? Object.entries(probe.readiness.checks)
                  .map(([k, v]) => `${k}=${v.status} (${String(v.latency_ms)}ms)`)
                  .join(', ')
              : '—'}
          </p>
        </article>
      </section>

      <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
        <h2 className="text-base font-semibold text-slate-900">
          Verified Identity &amp; Tenant Boundary Context
        </h2>
        <dl className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 text-sm">
          <div>
            <dt className="text-xs font-medium text-slate-500">Authenticated Principal</dt>
            <dd className="mt-1 font-mono text-slate-900">
              {profile?.email ?? user?.email ?? '—'}
            </dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-slate-500">Active Role</dt>
            <dd className="mt-1 font-mono text-slate-900">{profile?.role ?? user?.role ?? '—'}</dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-slate-500">Tenant Scope</dt>
            <dd className="mt-1 font-mono text-slate-900">
              {tenant?.name ?? 'Tenant'} ({user?.organization_id ?? '—'})
            </dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-slate-500">Organization Status Probe</dt>
            <dd className="mt-1 font-mono text-slate-900">
              {orgStatus
                ? `${orgStatus.readiness.status} (${orgStatus.environment} · v${orgStatus.version})`
                : authMode === 'demo'
                  ? 'Demo mode active'
                  : 'Authorized role required or awaiting response'}
            </dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-slate-500">Last Probe Request ID</dt>
            <dd className="mt-1 font-mono text-xs text-slate-700">{probe?.requestId ?? '—'}</dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-slate-500">Checked Timestamp</dt>
            <dd className="mt-1 font-mono text-xs text-slate-700">{probe?.checkedAt ?? '—'}</dd>
          </div>
        </dl>
      </section>
    </div>
  );
}
