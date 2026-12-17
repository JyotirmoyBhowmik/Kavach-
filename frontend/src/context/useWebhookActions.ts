import { useCallback, type Dispatch, type SetStateAction } from 'react';
import type { KavachApiClient } from '../api/client';
import { canManageIntegrations, validateOutboundWebhookCreate } from '../lib/integrationDomain';
import type {
  AuditLogEntry,
  OutboundWebhook,
  OutboundWebhookCreatedResult,
  OutboundWebhookCreateInput,
  OutboundWebhookDelivery,
  OutboundWebhookUpdateInput,
  UserSummary,
} from '../types/api';

export interface WebhookHookArgs {
  apiClient: KavachApiClient;
  apiBase: string;
  user: UserSummary | null;
  outboundWebhooks: OutboundWebhook[];
  webhookDeliveries: Record<string, OutboundWebhookDelivery[]>;
  setOutboundWebhooks: Dispatch<SetStateAction<OutboundWebhook[]>>;
  setWebhookDeliveries: Dispatch<SetStateAction<Record<string, OutboundWebhookDelivery[]>>>;
  refreshIntegrations: () => Promise<void>;
  appendAudit: (entry: Omit<AuditLogEntry, 'id' | 'created_at' | 'request_id'>) => void;
}

export function useWebhookActions(args: WebhookHookArgs) {
  const {
    apiClient,
    apiBase,
    user,
    outboundWebhooks,
    webhookDeliveries,
    setOutboundWebhooks,
    setWebhookDeliveries,
    refreshIntegrations,
    appendAudit,
  } = args;

  const isDemoMode = import.meta.env.VITE_DEMO_MODE === 'true';

  const createOutboundWebhook = useCallback(
    async (payload: OutboundWebhookCreateInput): Promise<OutboundWebhookCreatedResult> => {
      if (!user) throw new Error('Authentication required.');
      if (!canManageIntegrations(user.role)) {
        throw new Error('Only tenant administrators may configure outbound webhooks.');
      }
      const err = validateOutboundWebhookCreate(payload);
      if (err) throw new Error(err);
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<OutboundWebhookCreatedResult>(
          '/api/v1/integrations/webhooks',
          {
            method: 'POST',
            json: payload,
          },
        );
        setOutboundWebhooks((prev) => [res.webhook, ...prev]);
        return res;
      }
      const now = new Date().toISOString();
      const secretOnce = payload.signing_secret?.trim() || `whsec_${Date.now().toString(36)}`;
      const webhook: OutboundWebhook = {
        id: `wh-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        name: payload.name.trim(),
        target_url: payload.target_url.trim(),
        events: [...payload.events],
        secret_prefix: secretOnce.slice(0, 9),
        secret_configured: true,
        is_active: payload.is_active,
        max_retries: payload.max_retries,
        timeout_seconds: payload.timeout_seconds,
        last_delivered_at: null,
        last_status_code: null,
        last_error: null,
        created_at: now,
        updated_at: now,
      };
      setOutboundWebhooks((prev) => [webhook, ...prev]);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'outbound_webhook.created',
        target_type: 'outbound_webhook',
        target_id: webhook.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { target_url: webhook.target_url, events: webhook.events },
      });
      return {
        webhook,
        signing_secret_once: secretOnce,
        notice: 'Save this HMAC signing secret now.',
      };
    },
    [apiBase, apiClient, appendAudit, isDemoMode, setOutboundWebhooks, user],
  );

  const updateOutboundWebhook = useCallback(
    async (
      webhookId: string,
      payload: OutboundWebhookUpdateInput,
    ): Promise<OutboundWebhookCreatedResult | OutboundWebhook> => {
      if (!user) throw new Error('Authentication required.');
      if (!canManageIntegrations(user.role))
        throw new Error('Only tenant administrators may modify outbound webhooks.');
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<OutboundWebhookCreatedResult | OutboundWebhook>(
          `/api/v1/integrations/webhooks/${encodeURIComponent(webhookId)}`,
          { method: 'PATCH', json: payload },
        );
        const hook = 'webhook' in res ? res.webhook : res;
        setOutboundWebhooks((prev) => prev.map((w) => (w.id === webhookId ? hook : w)));
        return res;
      }
      const existing = outboundWebhooks.find((w) => w.id === webhookId);
      if (!existing) throw new Error('Outbound webhook not found.');
      const newSecret = payload.rotate_secret ? `whsec_${Date.now().toString(36)}` : null;
      const updated: OutboundWebhook = {
        ...existing,
        name: payload.name ?? existing.name,
        target_url: payload.target_url ?? existing.target_url,
        events: payload.events ?? existing.events,
        is_active: payload.is_active ?? existing.is_active,
        max_retries: payload.max_retries ?? existing.max_retries,
        timeout_seconds: payload.timeout_seconds ?? existing.timeout_seconds,
        secret_prefix: newSecret ? newSecret.slice(0, 9) : existing.secret_prefix,
        updated_at: new Date().toISOString(),
      };
      setOutboundWebhooks((prev) => prev.map((w) => (w.id === webhookId ? updated : w)));
      return newSecret
        ? { webhook: updated, signing_secret_once: newSecret, notice: 'Signing secret rotated.' }
        : updated;
    },
    [apiBase, apiClient, isDemoMode, outboundWebhooks, setOutboundWebhooks, user],
  );

  const deleteOutboundWebhook = useCallback(
    async (webhookId: string): Promise<void> => {
      if (!user) throw new Error('Authentication required.');
      if (!canManageIntegrations(user.role))
        throw new Error('Only tenant administrators may remove outbound webhooks.');
      if (!isDemoMode && apiBase) {
        await apiClient.request(`/api/v1/integrations/webhooks/${encodeURIComponent(webhookId)}`, {
          method: 'DELETE',
        });
      }
      setOutboundWebhooks((prev) => prev.filter((w) => w.id !== webhookId));
    },
    [apiBase, apiClient, isDemoMode, setOutboundWebhooks, user],
  );

  const listWebhookDeliveries = useCallback(
    async (webhookId: string): Promise<OutboundWebhookDelivery[]> => {
      if (!user) return [];
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<{ items: OutboundWebhookDelivery[] }>(
          `/api/v1/integrations/webhooks/${encodeURIComponent(webhookId)}/deliveries?limit=50`,
        );
        setWebhookDeliveries((prev) => ({ ...prev, [webhookId]: res.items }));
        return res.items;
      }
      return webhookDeliveries[webhookId] ?? [];
    },
    [apiBase, apiClient, isDemoMode, setWebhookDeliveries, user, webhookDeliveries],
  );

  const testOutboundWebhook = useCallback(
    async (webhookId: string): Promise<OutboundWebhookDelivery> => {
      if (!user) throw new Error('Authentication required.');
      if (!canManageIntegrations(user.role))
        throw new Error('Only tenant administrators may test outbound webhooks.');
      if (!isDemoMode && apiBase) {
        const delivery = await apiClient.requestJson<OutboundWebhookDelivery>(
          `/api/v1/integrations/webhooks/${encodeURIComponent(webhookId)}/test`,
          { method: 'POST' },
        );
        setWebhookDeliveries((prev) => ({
          ...prev,
          [webhookId]: [delivery, ...(prev[webhookId] ?? [])],
        }));
        await refreshIntegrations().catch(() => undefined);
        return delivery;
      }
      const now = new Date().toISOString();
      const delivery: OutboundWebhookDelivery = {
        id: `del-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        webhook_id: webhookId,
        event_type: 'webhook.test',
        event_id: `evt-${Date.now().toString(36)}`,
        payload: { event: 'webhook.test', tenant_id: user.organization_id, sent_at: now },
        status: 'delivered',
        attempt_count: 1,
        max_attempts: 6,
        next_attempt_at: now,
        last_http_status: 200,
        last_error: null,
        delivered_at: now,
        created_at: now,
        updated_at: now,
      };
      setWebhookDeliveries((prev) => ({
        ...prev,
        [webhookId]: [delivery, ...(prev[webhookId] ?? [])],
      }));
      return delivery;
    },
    [apiBase, apiClient, isDemoMode, refreshIntegrations, setWebhookDeliveries, user],
  );

  const retryWebhookDelivery = useCallback(
    async (webhookId: string, deliveryId: string): Promise<OutboundWebhookDelivery> => {
      if (!user) throw new Error('Authentication required.');
      if (!canManageIntegrations(user.role))
        throw new Error('Only tenant administrators may retry deliveries.');
      if (!isDemoMode && apiBase) {
        const delivery = await apiClient.requestJson<OutboundWebhookDelivery>(
          `/api/v1/integrations/webhooks/${encodeURIComponent(webhookId)}/deliveries/${encodeURIComponent(deliveryId)}/retry`,
          { method: 'POST' },
        );
        setWebhookDeliveries((prev) => ({
          ...prev,
          [webhookId]: (prev[webhookId] ?? []).map((d) => (d.id === deliveryId ? delivery : d)),
        }));
        return delivery;
      }
      const target = (webhookDeliveries[webhookId] ?? []).find((d) => d.id === deliveryId);
      if (!target) throw new Error('Delivery record not found.');
      const now = new Date().toISOString();
      const updated: OutboundWebhookDelivery = {
        ...target,
        status: 'delivered',
        attempt_count: target.attempt_count + 1,
        last_http_status: 200,
        last_error: null,
        delivered_at: now,
        updated_at: now,
      };
      setWebhookDeliveries((prev) => ({
        ...prev,
        [webhookId]: (prev[webhookId] ?? []).map((d) => (d.id === deliveryId ? updated : d)),
      }));
      return updated;
    },
    [apiBase, apiClient, isDemoMode, setWebhookDeliveries, user, webhookDeliveries],
  );

  return {
    createOutboundWebhook,
    updateOutboundWebhook,
    deleteOutboundWebhook,
    listWebhookDeliveries,
    testOutboundWebhook,
    retryWebhookDelivery,
  };
}
