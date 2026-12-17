import { useState } from 'react';
import { Copy, RefreshCw, Send } from 'lucide-react';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type {
  OutboundWebhook,
  OutboundWebhookCreatedResult,
  OutboundWebhookCreateInput,
  OutboundWebhookDelivery,
  OutboundWebhookUpdateInput,
} from '../types/api';
import { OutboundWebhookCreateForm } from './OutboundWebhookCreateForm';

function formatDateTime(iso: string | null): string {
  if (!iso) return '—';
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return iso;
  return new Date(parsed).toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

interface OutboundWebhooksTabProps {
  outboundWebhooks: readonly OutboundWebhook[];
  webhookDeliveries: Record<string, OutboundWebhookDelivery[]>;
  canManage: boolean;
  isBusy: boolean;
  onSetBusy: (busy: boolean) => void;
  onStatus: (msg: string | null) => void;
  onError: (msg: string | null) => void;
  onCopy: (label: string, value: string) => void;
  onCreateWebhook: (payload: OutboundWebhookCreateInput) => Promise<OutboundWebhookCreatedResult>;
  onUpdateWebhook: (
    webhookId: string,
    payload: OutboundWebhookUpdateInput,
  ) => Promise<OutboundWebhookCreatedResult | OutboundWebhook>;
  onDeleteWebhook: (webhookId: string) => Promise<void>;
  onListDeliveries: (webhookId: string) => Promise<OutboundWebhookDelivery[]>;
  onTestWebhook: (webhookId: string) => Promise<OutboundWebhookDelivery>;
  onRetryDelivery: (webhookId: string, deliveryId: string) => Promise<OutboundWebhookDelivery>;
}

export function OutboundWebhooksTab({
  outboundWebhooks,
  webhookDeliveries,
  canManage,
  isBusy,
  onSetBusy,
  onStatus,
  onError,
  onCopy,
  onCreateWebhook,
  onUpdateWebhook,
  onDeleteWebhook,
  onListDeliveries,
  onTestWebhook,
  onRetryDelivery,
}: OutboundWebhooksTabProps) {
  const [revealedHookSecret, setRevealedHookSecret] = useState<{
    name: string;
    secret: string;
  } | null>(null);
  const [selectedWebhookId, setSelectedWebhookId] = useState<string | null>(null);

  const handleCreate = async (payload: OutboundWebhookCreateInput) => {
    onError(null);
    onStatus(null);
    onSetBusy(true);
    try {
      const created = await onCreateWebhook(payload);
      setRevealedHookSecret({ name: created.webhook.name, secret: created.signing_secret_once });
      setSelectedWebhookId(created.webhook.id);
      onStatus('Outbound webhook created with HMAC-SHA256 signing secret.');
    } catch (e) {
      onError(extractApiErrorMessage(e));
    } finally {
      onSetBusy(false);
    }
  };

  const handleRotateSecret = async (webhookId: string) => {
    onError(null);
    onStatus(null);
    onSetBusy(true);
    try {
      const res = await onUpdateWebhook(webhookId, { rotate_secret: true });
      if ('signing_secret_once' in res) {
        const createdRes = res;
        setRevealedHookSecret({
          name: createdRes.webhook.name,
          secret: createdRes.signing_secret_once,
        });
      }
      onStatus('Webhook signing secret rotated.');
    } catch (e) {
      onError(extractApiErrorMessage(e));
    } finally {
      onSetBusy(false);
    }
  };

  const handleToggleActive = async (webhookId: string, nextActive: boolean) => {
    onError(null);
    onStatus(null);
    onSetBusy(true);
    try {
      await onUpdateWebhook(webhookId, { is_active: nextActive });
      onStatus(nextActive ? 'Outbound webhook enabled.' : 'Outbound webhook paused.');
    } catch (e) {
      onError(extractApiErrorMessage(e));
    } finally {
      onSetBusy(false);
    }
  };

  const handleInspectDeliveries = async (webhookId: string) => {
    setSelectedWebhookId(webhookId);
    onError(null);
    try {
      await onListDeliveries(webhookId);
    } catch (e) {
      onError(extractApiErrorMessage(e));
    }
  };

  const handleTest = async (webhookId: string) => {
    onError(null);
    onStatus(null);
    onSetBusy(true);
    try {
      const delivery = await onTestWebhook(webhookId);
      setSelectedWebhookId(webhookId);
      onStatus(
        `Test delivery ${delivery.status}${delivery.last_http_status ? ` (HTTP ${String(delivery.last_http_status)})` : ''}.`,
      );
    } catch (e) {
      onError(extractApiErrorMessage(e));
    } finally {
      onSetBusy(false);
    }
  };

  const handleRetry = async (webhookId: string, deliveryId: string) => {
    onError(null);
    onStatus(null);
    onSetBusy(true);
    try {
      const updated = await onRetryDelivery(webhookId, deliveryId);
      onStatus(`Retry completed with status "${updated.status}".`);
    } catch (e) {
      onError(extractApiErrorMessage(e));
    } finally {
      onSetBusy(false);
    }
  };

  const handleDelete = async (webhookId: string, webhookName: string) => {
    onError(null);
    onStatus(null);
    onSetBusy(true);
    try {
      await onDeleteWebhook(webhookId);
      if (selectedWebhookId === webhookId) setSelectedWebhookId(null);
      onStatus(`Outbound webhook "${webhookName}" deleted.`);
    } catch (e) {
      onError(extractApiErrorMessage(e));
    } finally {
      onSetBusy(false);
    }
  };

  const selectedDeliveries = selectedWebhookId ? (webhookDeliveries[selectedWebhookId] ?? []) : [];
  const selectedWebhook = outboundWebhooks.find((w) => w.id === selectedWebhookId);

  return (
    <div className="space-y-6">
      {revealedHookSecret && (
        <div
          role="status"
          className="space-y-2 rounded-lg border border-amber-300 bg-amber-50 p-5 text-xs text-amber-950"
        >
          <p className="text-sm font-semibold">
            Webhook Signing Secret for &ldquo;{revealedHookSecret.name}&rdquo;
          </p>
          <p>
            Verify deliveries using{' '}
            <code className="font-mono">X-Kavach-Signature: sha256=&lt;hmac&gt;</code> over{' '}
            <code className="font-mono">
              &lt;timestamp&gt;.&lt;delivery_id&gt;.&lt;raw_body&gt;
            </code>
            . Stored encrypted at rest and never shown again.
          </p>
          <div className="flex items-center justify-between gap-2 rounded border border-amber-200 bg-white px-3 py-2 font-mono text-sm text-slate-900">
            <span className="select-all break-all">{revealedHookSecret.secret}</span>
            <button
              type="button"
              onClick={() => {
                onCopy('Signing secret', revealedHookSecret.secret);
              }}
              className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-300 px-2.5 py-1 font-sans text-xs font-medium text-slate-800 hover:bg-slate-50"
            >
              <Copy className="h-3 w-3" aria-hidden="true" />
              <span>Copy Secret</span>
            </button>
          </div>
        </div>
      )}

      {canManage && (
        <OutboundWebhookCreateForm
          isBusy={isBusy}
          onError={onError}
          onSubmitPayload={handleCreate}
        />
      )}

      <section className="overflow-hidden rounded-lg border border-slate-200 bg-white">
        <div className="border-b border-slate-200 px-6 py-4">
          <h2 className="text-base font-semibold text-slate-900">
            Configured Webhooks ({outboundWebhooks.length})
          </h2>
        </div>
        {outboundWebhooks.length === 0 ? (
          <p className="p-6 text-sm text-slate-500">No outbound webhooks configured.</p>
        ) : (
          <div className="divide-y divide-slate-200">
            {outboundWebhooks.map((wh) => (
              <div
                key={wh.id}
                className="flex flex-col gap-3 p-5 lg:flex-row lg:items-center lg:justify-between"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="text-sm font-semibold text-slate-900">{wh.name}</span>
                    <span aria-hidden="true">·</span>
                    <span
                      className={`font-semibold ${wh.is_active ? 'text-emerald-700' : 'text-slate-500'}`}
                    >
                      {wh.is_active ? 'Active' : 'Paused'}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums text-slate-600">
                      Secret {wh.secret_prefix}… · Max {wh.max_retries} retries
                    </span>
                  </div>
                  <p className="break-all font-mono text-xs text-slate-600">{wh.target_url}</p>
                  <p className="text-xs text-slate-500">
                    Events: <span className="font-mono">{wh.events.join(', ')}</span>
                  </p>
                  <p className="font-mono text-xs tabular-nums text-slate-500">
                    Last delivery: {formatDateTime(wh.last_delivered_at)}
                    {wh.last_status_code ? ` · HTTP ${String(wh.last_status_code)}` : ''}
                    {wh.last_error ? ` · ${wh.last_error}` : ''}
                  </p>
                </div>

                <div className="flex shrink-0 flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void handleInspectDeliveries(wh.id)}
                    className="inline-flex min-h-9 items-center whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
                  >
                    Deliveries
                  </button>
                  {canManage && (
                    <>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => void handleTest(wh.id)}
                        className="inline-flex min-h-9 items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
                      >
                        <Send className="h-3 w-3" aria-hidden="true" />
                        <span>Send Test</span>
                      </button>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => void handleRotateSecret(wh.id)}
                        className="inline-flex min-h-9 items-center whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
                      >
                        Rotate Secret
                      </button>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => void handleToggleActive(wh.id, !wh.is_active)}
                        className="inline-flex min-h-9 items-center whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
                      >
                        {wh.is_active ? 'Pause' : 'Resume'}
                      </button>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => void handleDelete(wh.id, wh.name)}
                        className="inline-flex min-h-9 shrink-0 items-center whitespace-nowrap rounded-md border border-red-300 bg-white px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50 disabled:opacity-60"
                      >
                        Delete
                      </button>
                    </>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {selectedWebhook && (
        <section className="overflow-hidden rounded-lg border border-slate-200 bg-white">
          <div className="flex items-center justify-between gap-2 border-b border-slate-200 px-6 py-4">
            <h2 className="text-base font-semibold text-slate-900">
              Delivery Log · {selectedWebhook.name} ({selectedDeliveries.length})
            </h2>
            <button
              type="button"
              onClick={() => void handleInspectDeliveries(selectedWebhook.id)}
              className="inline-flex min-h-8 items-center gap-1.5 rounded border border-slate-300 px-3 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <RefreshCw className="h-3 w-3" aria-hidden="true" />
              <span>Refresh Logs</span>
            </button>
          </div>
          {selectedDeliveries.length === 0 ? (
            <p className="p-6 text-sm text-slate-500">
              No deliveries recorded yet. Send a test event or trigger a finding change.
            </p>
          ) : (
            <div className="divide-y divide-slate-200">
              {selectedDeliveries.map((dlv) => (
                <div
                  key={dlv.id}
                  className="flex flex-wrap items-center justify-between gap-3 px-6 py-3 text-xs"
                >
                  <div className="space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-semibold text-slate-900">
                        {dlv.event_type}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span
                        className={`font-semibold ${
                          dlv.status === 'delivered'
                            ? 'text-emerald-700'
                            : dlv.status === 'dead_letter'
                              ? 'text-red-700'
                              : 'text-amber-700'
                        }`}
                      >
                        {dlv.status}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums text-slate-600">
                        Attempt {dlv.attempt_count}/{dlv.max_attempts}
                      </span>
                      {dlv.last_http_status && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono tabular-nums text-slate-600">
                            HTTP {dlv.last_http_status}
                          </span>
                        </>
                      )}
                    </div>
                    <p className="font-mono tabular-nums text-slate-500">
                      {dlv.delivered_at
                        ? `Delivered ${formatDateTime(dlv.delivered_at)}`
                        : `Next attempt ${formatDateTime(dlv.next_attempt_at)}`}
                      {dlv.last_error ? ` · ${dlv.last_error}` : ''}
                    </p>
                  </div>
                  {canManage && dlv.status !== 'delivered' && (
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => void handleRetry(selectedWebhook.id, dlv.id)}
                      className="inline-flex min-h-8 items-center rounded border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-800 hover:bg-slate-50"
                    >
                      Retry Now
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
