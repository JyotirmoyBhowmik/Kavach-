import { useState, type FormEvent } from 'react';
import { Bot, Check, Copy, Lock, Send, ShieldAlert, Sparkles } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import {
  ASSISTANT_PLAYBOOKS,
  formatAssistantResponseMarkdown,
} from '../lib/assistantPlaybooks';
import { extractApiErrorMessage } from '../lib/kavachDomain';

interface AssistantResult {
  status: string;
  answer: string;
  structured_query: { tool: string; params: Record<string, unknown>; read_only: boolean } | null;
  requires_confirmation: boolean;
  refused: boolean;
  injection_detected: boolean;
  latency_ms?: number;
}

export function AssistantSection() {
  const { apiClient } = useAuth();
  const [optIn, setOptIn] = useState(true);
  const [query, setQuery] = useState('Show open critical KEV findings');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<AssistantResult | null>(null);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const runQuery = async (text: string) => {
    setBusy(true);
    setError(null);
    setCopied(false);
    try {
      const data = await apiClient.requestJson<AssistantResult>('/api/v1/assistant/ask', {
        method: 'POST',
        body: JSON.stringify({ query: text.trim(), tenant_opt_in: optIn }),
      });
      setResult(data);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleAsk = async (e: FormEvent) => {
    e.preventDefault();
    await runQuery(query);
  };

  const handleCopyMarkdown = async () => {
    if (!result) return;
    const md = formatAssistantResponseMarkdown({
      query,
      answer: result.answer,
      structuredQuery: result.structured_query,
    });
    try {
      await navigator.clipboard.writeText(md);
      setCopied(true);
      window.setTimeout(() => {
        setCopied(false);
      }, 2000);
    } catch {
      setError('Unable to copy response to clipboard.');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-900">
          <Bot className="h-5 w-5 text-slate-700" aria-hidden="true" />
          <span>Security Assistant (Read-Only &amp; Tenant-Isolated)</span>
        </h1>
        <p className="mt-1 text-sm text-slate-600">
          Uses fixed read-only tools (never raw SQL), redacts secrets before any model call,
          neutralizes prompt injection in advisory text, and requires explicit confirmation for
          drafted actions.
        </p>
      </div>

      <section aria-label="One-click prompt playbooks" className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
        {ASSISTANT_PLAYBOOKS.map((pb) => (
          <button
            key={pb.id}
            type="button"
            disabled={busy}
            onClick={() => {
              setQuery(pb.prompt);
              void runQuery(pb.prompt);
            }}
            className="flex flex-col items-start rounded-lg border border-slate-200 bg-white p-3 text-left transition-colors hover:border-slate-300 hover:bg-slate-50 disabled:opacity-60"
          >
            <span className="flex items-center gap-1.5 text-xs font-semibold text-slate-900">
              <Sparkles className="h-3.5 w-3.5 text-amber-600" aria-hidden="true" />
              <span>{pb.label}</span>
            </span>
            <span className="mt-1 text-[11px] text-slate-500">{pb.description}</span>
          </button>
        ))}
      </section>

      <form
        onSubmit={(e) => void handleAsk(e)}
        className="space-y-3 rounded-lg border border-slate-200 bg-white p-5"
      >
        <label className="inline-flex items-center gap-2 text-xs text-slate-700">
          <input
            type="checkbox"
            checked={optIn}
            onChange={(e) => {
              setOptIn(e.target.checked);
            }}
          />
          <Lock className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
          <span>Tenant opt-in enabled (zero customer-data training endpoint)</span>
        </label>
        <div className="flex gap-2">
          <input
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
            }}
            placeholder="Ask about findings, assets, patch plans, or weekly posture..."
            className="flex-1 rounded-md border border-slate-300 px-3 py-2 text-sm"
            required
          />
          <button
            type="submit"
            disabled={busy}
            className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
          >
            <Send className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{busy ? 'Running...' : 'Ask'}</span>
          </button>
        </div>
      </form>

      {error && (
        <div className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
          {error}
        </div>
      )}

      {result && (
        <section className="space-y-3 rounded-lg border border-slate-200 bg-white p-5 text-sm">
          {(result.refused || result.injection_detected) && (
            <div className="flex items-center gap-2 rounded border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900">
              <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>
                {result.refused
                  ? 'Request refused by safety policy.'
                  : 'Prompt-injection content inside untrusted advisory text was neutralized.'}
              </span>
            </div>
          )}
          <div className="flex items-center justify-between gap-2">
            <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">
              Assistant Response
            </p>
            <button
              type="button"
              onClick={() => void handleCopyMarkdown()}
              className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              {copied ? (
                <Check className="h-3.5 w-3.5 text-emerald-600" aria-hidden="true" />
              ) : (
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span>{copied ? 'Copied Markdown' : 'Copy Markdown'}</span>
            </button>
          </div>
          <p className="whitespace-pre-wrap text-slate-800">{result.answer}</p>
          {result.structured_query && (
            <div className="rounded border border-slate-200 bg-slate-50 p-3 text-xs">
              <p className="font-semibold text-slate-700">Structured Read-Only Query Used</p>
              <pre className="mt-1 overflow-auto font-mono text-[11px] text-slate-800">
                {JSON.stringify(result.structured_query, null, 2)}
              </pre>
            </div>
          )}
          {result.requires_confirmation && (
            <p className="text-xs font-medium text-amber-800">
              Draft only — explicit user confirmation is required before creating tickets or
              applying changes.
            </p>
          )}
        </section>
      )}
    </div>
  );
}
