import { useCallback, useEffect, useState } from 'react';
import { Code2, KeyRound, Play, Webhook } from 'lucide-react';
import { createDemoTenantApi } from '../api/onboardingApi';
import { useAuth } from '../context/AuthContext';
import { extractApiErrorMessage } from '../lib/kavachDomain';

export function DeveloperPortalSection() {
  const { apiClient, user } = useAuth();
  const isPlatformAdmin = Boolean(user?.is_platform_admin);

  const [eventTypes, setEventTypes] = useState<string[]>([]);
  const [backoffs, setBackoffs] = useState<number[]>([]);
  const [sandboxMsg, setSandboxMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadEvents = useCallback(async () => {
    try {
      const res = await apiClient.requestJson<{
        event_types: string[];
        retry_backoff_seconds: number[];
      }>('/api/v1/webhooks/event-types');
      setEventTypes(res.event_types);
      setBackoffs(res.retry_backoff_seconds);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    }
  }, [apiClient]);

  useEffect(() => {
    void loadEvents();
  }, [loadEvents]);

  const handleLaunchSandbox = async () => {
    setError(null);
    setSandboxMsg(null);
    try {
      const demo = await createDemoTenantApi(apiClient);
      setSandboxMsg(`Sandbox tenant created: ${demo.name} (${demo.tenant_id})`);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-900">
          <Code2 className="h-5 w-5 text-slate-700" aria-hidden="true" />
          <span>Developer Portal</span>
        </h1>
        <p className="mt-1 text-sm text-slate-600">
          Scoped API keys, HMAC webhooks, typed SDKs (Python, TypeScript, Go), declarative rules
          engine, and an isolated sandbox tenant.
        </p>
      </div>

      {error && (
        <div className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
          {error}
        </div>
      )}
      {sandboxMsg && (
        <div className="rounded-md border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-800">
          {sandboxMsg}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <section className="space-y-2 rounded-lg border border-slate-200 bg-white p-5 text-xs">
          <h2 className="flex items-center gap-1.5 text-sm font-semibold text-slate-900">
            <KeyRound className="h-4 w-4 text-slate-600" aria-hidden="true" />
            <span>API Keys, Versioning &amp; SDKs</span>
          </h2>
          <p className="text-slate-600">
            Authenticate with <code className="font-mono">X-API-Key: kvc_live_...</code>. Keys
            support fine-grained scopes, expiry, and per-key rate limits (HTTP 429 +{' '}
            <code className="font-mono">Retry-After</code>).
          </p>
          <p className="text-slate-600">
            Deprecation policy: minimum 6-month window with{' '}
            <code className="font-mono">Deprecation</code>,{' '}
            <code className="font-mono">Sunset</code>, and <code className="font-mono">Link</code>{' '}
            headers. Typed Python, TypeScript, and Go SDKs build automatically from{' '}
            <code className="font-mono">backend/openapi.json</code>.
          </p>
        </section>

        <section className="space-y-2 rounded-lg border border-slate-200 bg-white p-5 text-xs">
          <h2 className="flex items-center gap-1.5 text-sm font-semibold text-slate-900">
            <Webhook className="h-4 w-4 text-slate-600" aria-hidden="true" />
            <span>Webhook Events &amp; Retry Backoff</span>
          </h2>
          <div className="flex flex-wrap gap-1.5 pt-1">
            {eventTypes.map((ev) => (
              <span
                key={ev}
                className="rounded-xs border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[11px] text-slate-800"
              >
                {ev}
              </span>
            ))}
          </div>
          {backoffs.length > 0 && (
            <p className="pt-1 font-mono text-[11px] text-slate-500">
              Retry backoff (s): {backoffs.join(' → ')}
            </p>
          )}
        </section>
      </div>

      {isPlatformAdmin && (
        <section className="rounded-lg border border-slate-200 bg-white p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">Isolated Sandbox Tenant</h2>
              <p className="text-xs text-slate-500">
                Spin up a synthetic sandbox tenant to test webhooks, rules, and SDK calls safely.
              </p>
            </div>
            <button
              type="button"
              onClick={() => void handleLaunchSandbox()}
              className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Create Sandbox Tenant</span>
            </button>
          </div>
        </section>
      )}
    </div>
  );
}
