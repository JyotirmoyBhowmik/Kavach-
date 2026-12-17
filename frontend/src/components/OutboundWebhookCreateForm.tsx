import { useState, type FormEvent } from 'react';
import { Plus, Webhook } from 'lucide-react';
import {
  ALLOWED_WEBHOOK_EVENTS,
  WEBHOOK_EVENT_LABELS,
  validateOutboundWebhookCreate,
} from '../lib/integrationDomain';
import type { OutboundWebhookCreateInput } from '../types/api';

interface OutboundWebhookCreateFormProps {
  isBusy: boolean;
  onError: (msg: string | null) => void;
  onSubmitPayload: (payload: OutboundWebhookCreateInput) => Promise<void>;
}

export function OutboundWebhookCreateForm({
  isBusy,
  onError,
  onSubmitPayload,
}: OutboundWebhookCreateFormProps) {
  const [hookName, setHookName] = useState('');
  const [hookUrl, setHookUrl] = useState('');
  const [hookEvents, setHookEvents] = useState<string[]>([
    'finding.created',
    'finding.status_changed',
    'finding.sla_breached',
  ]);
  const [hookRetries, setHookRetries] = useState(5);
  const [hookTimeout, setHookTimeout] = useState(10);

  const toggleWebhookEvent = (eventType: string) => {
    setHookEvents((prev) =>
      prev.includes(eventType) ? prev.filter((item) => item !== eventType) : [...prev, eventType],
    );
  };

  const handleCreate = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    onError(null);
    const payload: OutboundWebhookCreateInput = {
      name: hookName.trim(),
      target_url: hookUrl.trim(),
      events: hookEvents,
      is_active: true,
      max_retries: hookRetries,
      timeout_seconds: hookTimeout,
    };
    const err = validateOutboundWebhookCreate(payload);
    if (err) {
      onError(err);
      return;
    }
    await onSubmitPayload(payload);
    setHookName('');
    setHookUrl('');
  };

  return (
    <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-6">
      <div className="flex items-center gap-2">
        <Webhook className="h-4 w-4 text-slate-700" aria-hidden="true" />
        <h2 className="text-base font-semibold text-slate-900">Register Outbound Webhook</h2>
      </div>
      <form onSubmit={(e) => void handleCreate(e)} className="space-y-4">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor="hook-name" className="block text-xs font-medium text-slate-700">
              Webhook name
            </label>
            <input
              id="hook-name"
              type="text"
              value={hookName}
              onChange={(e) => {
                setHookName(e.target.value);
              }}
              placeholder="SIEM / SOAR Event Forwarder"
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
            />
          </div>
          <div>
            <label htmlFor="hook-url" className="block text-xs font-medium text-slate-700">
              Target HTTPS URL (SSRF-guarded)
            </label>
            <input
              id="hook-url"
              type="url"
              value={hookUrl}
              onChange={(e) => {
                setHookUrl(e.target.value);
              }}
              placeholder="https://hooks.example.com/kavach-events"
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900"
            />
          </div>
          <div>
            <label htmlFor="hook-retries" className="block text-xs font-medium text-slate-700">
              Max retries (0–10)
            </label>
            <input
              id="hook-retries"
              type="number"
              min={0}
              max={10}
              value={hookRetries}
              onChange={(e) => {
                setHookRetries(Number.parseInt(e.target.value || '0', 10));
              }}
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm tabular-nums text-slate-900"
            />
          </div>
          <div>
            <label htmlFor="hook-timeout" className="block text-xs font-medium text-slate-700">
              Timeout seconds (1–30)
            </label>
            <input
              id="hook-timeout"
              type="number"
              min={1}
              max={30}
              value={hookTimeout}
              onChange={(e) => {
                setHookTimeout(Number.parseInt(e.target.value || '10', 10));
              }}
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm tabular-nums text-slate-900"
            />
          </div>
        </div>

        <div>
          <span className="mb-2 block text-xs font-medium text-slate-700">Subscribed Events</span>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
            {ALLOWED_WEBHOOK_EVENTS.map((ev) => (
              <div
                key={ev}
                className="flex items-start gap-2 rounded border border-slate-200 px-3 py-2 text-xs text-slate-700"
              >
                <input
                  id={`webhook-event-${ev}`}
                  type="checkbox"
                  checked={hookEvents.includes(ev)}
                  onChange={() => {
                    toggleWebhookEvent(ev);
                  }}
                  className="mt-0.5 h-4 w-4 rounded border-slate-300"
                />
                <label htmlFor={`webhook-event-${ev}`} className="cursor-pointer">
                  <span className="block font-mono font-semibold text-slate-900">{ev}</span>
                  <span className="block text-slate-500">{WEBHOOK_EVENT_LABELS[ev]}</span>
                </label>
              </div>
            ))}
          </div>
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={isBusy}
            className="inline-flex min-h-10 shrink-0 items-center gap-2 whitespace-nowrap rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Create Outbound Webhook</span>
          </button>
        </div>
      </form>
    </section>
  );
}
