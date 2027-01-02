import { useCallback, useEffect, useState } from 'react';
import { Code2, KeyRound, Play, Plus, Trash2, Webhook, Workflow } from 'lucide-react';
import { createDemoTenantApi } from '../api/onboardingApi';
import { useAuth } from '../context/AuthContext';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import {
  buildEvaluateRulesPayload,
  RULE_ACTION_TYPES,
  RULE_FIELDS,
  RULE_OPERATORS,
  type BuilderAction,
  type BuilderCondition,
  type RuleActionType,
  type RuleEvaluateResponse,
  type RuleOperator,
} from '../lib/ruleBuilder';

export function DeveloperPortalSection() {
  const { apiClient, user } = useAuth();
  const isPlatformAdmin = Boolean(user?.is_platform_admin);

  const [eventTypes, setEventTypes] = useState<string[]>([]);
  const [backoffs, setBackoffs] = useState<number[]>([]);
  const [sandboxMsg, setSandboxMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [ruleName, setRuleName] = useState('Escalate internet-facing KEV findings');
  const [conditions, setConditions] = useState<BuilderCondition[]>([
    { id: 'c1', field: 'is_kev', op: 'eq', value: 'true' },
    { id: 'c2', field: 'internet_exposed', op: 'eq', value: 'true' },
  ]);
  const [actions, setActions] = useState<BuilderAction[]>([
    { id: 'a1', type: 'create_ticket', target: 'secops-urgent' },
    { id: 'a2', type: 'notify_owner', target: '#vuln-alerts' },
  ]);
  const [contextJson, setContextJson] = useState(
    JSON.stringify(
      {
        severity: 'critical',
        is_kev: true,
        internet_exposed: true,
        cvss_score: 9.8,
        environment: 'prod',
      },
      null,
      2,
    ),
  );
  const [evaluating, setEvaluating] = useState(false);
  const [evalResult, setEvalResult] = useState<RuleEvaluateResponse | null>(null);
  const [ruleError, setRuleError] = useState<string | null>(null);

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

  const addCondition = () => {
    setConditions((prev) => [
      ...prev,
      { id: `c${String(Date.now())}`, field: 'severity', op: 'eq', value: 'critical' },
    ]);
  };

  const addAction = () => {
    setActions((prev) => [
      ...prev,
      { id: `a${String(Date.now())}`, type: 'escalate_sla', target: '' },
    ]);
  };

  const handleDryRun = async () => {
    setRuleError(null);
    setEvalResult(null);
    let parsedContext: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(contextJson);
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        setRuleError('Dry-run context must be a JSON object.');
        return;
      }
      parsedContext = parsed as Record<string, unknown>;
    } catch {
      setRuleError('Invalid JSON in dry-run test context.');
      return;
    }

    setEvaluating(true);
    try {
      const payload = buildEvaluateRulesPayload({
        ruleName,
        conditions,
        actions,
        context: parsedContext,
        dryRun: true,
      });
      const res = await apiClient.requestJson<RuleEvaluateResponse>('/api/v1/rules/evaluate', {
        method: 'POST',
        json: payload,
      });
      setEvalResult(res);
    } catch (err) {
      setRuleError(extractApiErrorMessage(err));
    } finally {
      setEvaluating(false);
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

      <section
        aria-label="Visual Automation Rule Builder"
        className="space-y-4 rounded-lg border border-slate-200 bg-white p-5 text-xs"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-1.5 text-sm font-semibold text-slate-900">
              <Workflow className="h-4 w-4 text-slate-600" aria-hidden="true" />
              <span>Visual Rule Builder (Dry-Run Preview)</span>
            </h2>
            <p className="mt-0.5 text-slate-500">
              Compose IF/THEN automation rules and test them safely against{' '}
              <code className="font-mono">/api/v1/rules/evaluate</code> in dry-run mode.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void handleDryRun()}
            disabled={evaluating || conditions.length === 0 || actions.length === 0}
            className="inline-flex min-h-9 items-center gap-1.5 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{evaluating ? 'Evaluating...' : 'Run Dry-Run Preview'}</span>
          </button>
        </div>

        <div>
          <label className="mb-1 block font-medium text-slate-700" htmlFor="rule-builder-name">
            Rule Name
          </label>
          <input
            id="rule-builder-name"
            type="text"
            value={ruleName}
            onChange={(e) => {
              setRuleName(e.target.value);
            }}
            className="w-full max-w-md rounded-md border border-slate-300 px-2.5 py-1.5 text-xs text-slate-900"
          />
        </div>

        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-slate-800">IF (all conditions match)</span>
            <button
              type="button"
              onClick={addCondition}
              className="inline-flex items-center gap-1 rounded border border-slate-300 px-2 py-1 font-medium text-slate-700 hover:bg-slate-50"
            >
              <Plus className="h-3 w-3" aria-hidden="true" />
              <span>Add Condition</span>
            </button>
          </div>
          {conditions.map((cond) => (
            <div key={cond.id} className="flex flex-wrap items-center gap-2">
              <select
                value={cond.field}
                aria-label="Condition field"
                onChange={(e) => {
                  const value = e.target.value;
                  setConditions((prev) =>
                    prev.map((c) => (c.id === cond.id ? { ...c, field: value } : c)),
                  );
                }}
                className="rounded-md border border-slate-300 bg-white px-2 py-1.5 font-mono text-slate-800"
              >
                {RULE_FIELDS.map((f) => (
                  <option key={f} value={f}>
                    {f}
                  </option>
                ))}
              </select>
              <select
                value={cond.op}
                aria-label="Condition operator"
                onChange={(e) => {
                  const op = e.target.value as RuleOperator;
                  setConditions((prev) =>
                    prev.map((c) => (c.id === cond.id ? { ...c, op } : c)),
                  );
                }}
                className="rounded-md border border-slate-300 bg-white px-2 py-1.5 font-mono text-slate-800"
              >
                {RULE_OPERATORS.map((op) => (
                  <option key={op} value={op}>
                    {op}
                  </option>
                ))}
              </select>
              <input
                type="text"
                value={cond.value}
                aria-label="Condition value"
                placeholder="Value (comma-separated for 'in')"
                onChange={(e) => {
                  const value = e.target.value;
                  setConditions((prev) =>
                    prev.map((c) => (c.id === cond.id ? { ...c, value } : c)),
                  );
                }}
                className="min-w-44 flex-1 rounded-md border border-slate-300 px-2.5 py-1.5 font-mono text-slate-900"
              />
              <button
                type="button"
                aria-label="Remove condition"
                onClick={() => {
                  setConditions((prev) => prev.filter((c) => c.id !== cond.id));
                }}
                className="rounded p-1.5 text-slate-400 hover:bg-red-50 hover:text-red-600"
              >
                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
          ))}
        </div>

        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-slate-800">THEN (actions to execute)</span>
            <button
              type="button"
              onClick={addAction}
              className="inline-flex items-center gap-1 rounded border border-slate-300 px-2 py-1 font-medium text-slate-700 hover:bg-slate-50"
            >
              <Plus className="h-3 w-3" aria-hidden="true" />
              <span>Add Action</span>
            </button>
          </div>
          {actions.map((act) => (
            <div key={act.id} className="flex flex-wrap items-center gap-2">
              <select
                value={act.type}
                aria-label="Action type"
                onChange={(e) => {
                  const type = e.target.value as RuleActionType;
                  setActions((prev) => prev.map((a) => (a.id === act.id ? { ...a, type } : a)));
                }}
                className="rounded-md border border-slate-300 bg-white px-2 py-1.5 font-mono text-slate-800"
              >
                {RULE_ACTION_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
              <input
                type="text"
                value={act.target}
                aria-label="Action target"
                placeholder="Optional target (e.g. #vuln-alerts, team-queue)"
                onChange={(e) => {
                  const target = e.target.value;
                  setActions((prev) => prev.map((a) => (a.id === act.id ? { ...a, target } : a)));
                }}
                className="min-w-52 flex-1 rounded-md border border-slate-300 px-2.5 py-1.5 font-mono text-slate-900"
              />
              <button
                type="button"
                aria-label="Remove action"
                onClick={() => {
                  setActions((prev) => prev.filter((a) => a.id !== act.id));
                }}
                className="rounded p-1.5 text-slate-400 hover:bg-red-50 hover:text-red-600"
              >
                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
          ))}
        </div>

        <div>
          <label className="mb-1 block font-medium text-slate-700" htmlFor="rule-dryrun-context">
            Test Finding Context (JSON)
          </label>
          <textarea
            id="rule-dryrun-context"
            rows={5}
            value={contextJson}
            onChange={(e) => {
              setContextJson(e.target.value);
            }}
            className="w-full rounded-md border border-slate-300 bg-slate-50 p-2.5 font-mono text-[11px] text-slate-800"
          />
        </div>

        {ruleError && (
          <div className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-red-800">
            {ruleError}
          </div>
        )}

        {evalResult && (
          <div
            className={`rounded-md border px-3 py-2.5 ${
              evalResult.matched_rules.length > 0
                ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
                : 'border-slate-200 bg-slate-50 text-slate-700'
            }`}
          >
            <p className="font-semibold">
              {evalResult.matched_rules.length > 0
                ? `Matched ${String(evalResult.matched_rules.length)} rule (dry-run only — no side effects executed)`
                : 'No match for the provided test context.'}
            </p>
            {evalResult.matched_rules.length > 0 && (
              <pre className="mt-2 overflow-x-auto rounded bg-white/80 p-2 font-mono text-[11px]">
                {JSON.stringify(evalResult.matched_rules[0]?.actions ?? [], null, 2)}
              </pre>
            )}
          </div>
        )}
      </section>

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
