import { useCallback, type Dispatch, type SetStateAction } from 'react';
import type { KavachApiClient } from '../api/client';
import {
  canManageIntegrations,
  DEFAULT_JIRA_INBOUND_MAP,
  DEFAULT_JIRA_OUTBOUND_MAP,
  DEFAULT_SERVICENOW_INBOUND_MAP,
  DEFAULT_SERVICENOW_OUTBOUND_MAP,
  validateApiKeyCreate,
  validateTicketingForm,
} from '../lib/integrationDomain';
import type {
  ApiKeyCreatedResult,
  ApiKeyCreateInput,
  ApiKeyRecord,
  ApiKeyUpdateInput,
  AuditLogEntry,
  FindingListItem,
  FindingTicket,
  FindingTicketCreate,
  OutboundWebhook,
  TicketingIntegration,
  TicketingIntegrationUpsert,
  TicketingProvider,
  UserSummary,
} from '../types/api';

export interface IntegrationHookArgs {
  apiClient: KavachApiClient;
  apiBase: string;
  user: UserSummary | null;
  ticketingIntegrations: TicketingIntegration[];
  findingTickets: FindingTicket[];
  apiKeys: ApiKeyRecord[];
  demoFindingsItems: FindingListItem[];
  setTicketingIntegrations: Dispatch<SetStateAction<TicketingIntegration[]>>;
  setFindingTickets: Dispatch<SetStateAction<FindingTicket[]>>;
  setApiKeys: Dispatch<SetStateAction<ApiKeyRecord[]>>;
  setOutboundWebhooks: Dispatch<SetStateAction<OutboundWebhook[]>>;
  appendAudit: (entry: Omit<AuditLogEntry, 'id' | 'created_at' | 'request_id'>) => void;
}

export function useIntegrationActions(args: IntegrationHookArgs) {
  const {
    apiClient,
    apiBase,
    user,
    ticketingIntegrations,
    findingTickets,
    apiKeys,
    demoFindingsItems,
    setTicketingIntegrations,
    setFindingTickets,
    setApiKeys,
    setOutboundWebhooks,
    appendAudit,
  } = args;

  const isDemoMode = import.meta.env.VITE_DEMO_MODE === 'true';

  const refreshIntegrations = useCallback(async () => {
    if (isDemoMode || !apiBase || !user) return;
    const [tickRes, keyRes, hookRes] = await Promise.allSettled([
      apiClient.requestJson<{ items: TicketingIntegration[] }>('/api/v1/integrations/ticketing'),
      apiClient.requestJson<{ items: ApiKeyRecord[] }>('/api/v1/integrations/api-keys'),
      apiClient.requestJson<{ items: OutboundWebhook[] }>('/api/v1/integrations/webhooks'),
    ]);
    if (tickRes.status === 'fulfilled') setTicketingIntegrations(tickRes.value.items);
    if (keyRes.status === 'fulfilled') setApiKeys(keyRes.value.items);
    if (hookRes.status === 'fulfilled') setOutboundWebhooks(hookRes.value.items);
  }, [
    apiBase,
    apiClient,
    isDemoMode,
    setApiKeys,
    setOutboundWebhooks,
    setTicketingIntegrations,
    user,
  ]);

  const upsertTicketingIntegration = useCallback(
    async (
      provider: TicketingProvider,
      payload: TicketingIntegrationUpsert,
    ): Promise<TicketingIntegration> => {
      if (!user) throw new Error('Authentication required.');
      if (!canManageIntegrations(user.role)) {
        throw new Error('Only tenant administrators may configure ticketing integrations.');
      }
      const err = validateTicketingForm(provider, payload);
      if (err) throw new Error(err);
      if (!isDemoMode && apiBase) {
        const saved = await apiClient.requestJson<TicketingIntegration>(
          `/api/v1/integrations/ticketing/${provider}`,
          { method: 'PUT', json: payload },
        );
        setTicketingIntegrations((prev) => [
          ...prev.filter((item) => item.provider !== provider),
          saved,
        ]);
        return saved;
      }
      const now = new Date().toISOString();
      const existing = ticketingIntegrations.find((item) => item.provider === provider);
      const id = existing?.id ?? `tick-${provider}-${Date.now().toString(36)}`;
      const saved: TicketingIntegration = {
        id,
        tenant_id: user.organization_id,
        provider,
        name: payload.name.trim(),
        base_url: payload.base_url.trim().replace(/\/+$/, ''),
        project_or_table: payload.project_or_table.trim(),
        default_issue_type: payload.default_issue_type.trim(),
        is_enabled: payload.is_enabled,
        two_way_sync_enabled: payload.two_way_sync_enabled,
        auth_email_or_username: payload.auth_email_or_username?.trim() || null,
        credentials_configured: Boolean(
          payload.api_token_or_password?.trim() || existing?.credentials_configured,
        ),
        webhook_secret_configured: true,
        webhook_secret_prefix: existing?.webhook_secret_prefix ?? 'whsec_dm',
        inbound_webhook_url: `/api/v1/webhooks/${provider}/${user.organization_id}/${id}`,
        inbound_status_map:
          Object.keys(payload.inbound_status_map).length > 0
            ? payload.inbound_status_map
            : provider === 'jira'
              ? DEFAULT_JIRA_INBOUND_MAP
              : DEFAULT_SERVICENOW_INBOUND_MAP,
        outbound_status_map:
          Object.keys(payload.outbound_status_map).length > 0
            ? payload.outbound_status_map
            : provider === 'jira'
              ? DEFAULT_JIRA_OUTBOUND_MAP
              : DEFAULT_SERVICENOW_OUTBOUND_MAP,
        last_sync_at: existing?.last_sync_at ?? null,
        last_error: null,
        created_at: existing?.created_at ?? now,
        updated_at: now,
        generated_webhook_secret_once: payload.rotate_webhook_secret ? 'whsec_demo_rotated' : null,
      };
      setTicketingIntegrations((prev) => [
        ...prev.filter((item) => item.provider !== provider),
        saved,
      ]);
      return saved;
    },
    [apiBase, apiClient, isDemoMode, setTicketingIntegrations, ticketingIntegrations, user],
  );

  const deleteTicketingIntegration = useCallback(
    async (provider: TicketingProvider): Promise<void> => {
      if (!user) throw new Error('Authentication required.');
      if (!canManageIntegrations(user.role)) {
        throw new Error('Only tenant administrators may remove ticketing integrations.');
      }
      if (!isDemoMode && apiBase) {
        await apiClient.request(`/api/v1/integrations/ticketing/${provider}`, { method: 'DELETE' });
      }
      setTicketingIntegrations((prev) => prev.filter((item) => item.provider !== provider));
    },
    [apiBase, apiClient, isDemoMode, setTicketingIntegrations, user],
  );

  const listFindingTickets = useCallback(
    async (findingId: string): Promise<FindingTicket[]> => {
      if (!user) return [];
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<{ items: FindingTicket[] }>(
          `/api/v1/integrations/findings/${encodeURIComponent(findingId)}/tickets`,
        );
        setFindingTickets((prev) => [
          ...prev.filter((t) => t.finding_id !== findingId),
          ...res.items,
        ]);
        return res.items;
      }
      return findingTickets.filter((t) => t.finding_id === findingId);
    },
    [apiBase, apiClient, findingTickets, isDemoMode, setFindingTickets, user],
  );

  const createFindingTicket = useCallback(
    async (findingId: string, payload: FindingTicketCreate): Promise<FindingTicket> => {
      if (!user) throw new Error('Authentication required.');
      if (!isDemoMode && apiBase) {
        const created = await apiClient.requestJson<FindingTicket>(
          `/api/v1/integrations/findings/${encodeURIComponent(findingId)}/tickets`,
          { method: 'POST', json: payload },
        );
        setFindingTickets((prev) => [created, ...prev.filter((t) => t.id !== created.id)]);
        return created;
      }
      if (user.role === 'auditor' || user.role === 'executive') {
        throw new Error(`Role '${user.role}' cannot create external tickets.`);
      }
      const integration = ticketingIntegrations.find(
        (item) => item.provider === payload.provider && item.is_enabled,
      );
      if (!integration) throw new Error(`No enabled ${payload.provider} integration configured.`);
      const now = new Date().toISOString();
      const seq = Math.floor(100 + Math.random() * 899);
      const extKey =
        payload.provider === 'jira'
          ? `${integration.project_or_table}-${String(seq)}`
          : `INC00${String(seq)}92`;
      const finding = demoFindingsItems.find((f) => f.id === findingId);
      const ticket: FindingTicket = {
        id: `ft-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        finding_id: findingId,
        integration_id: integration.id,
        provider: payload.provider,
        external_ticket_id: String(10000 + seq),
        external_ticket_key: extKey,
        external_url: `${integration.base_url}/browse/${extKey}`,
        external_status: payload.provider === 'jira' ? 'To Do' : 'New',
        kavach_status: finding?.status ?? 'open',
        sync_direction: 'outbound',
        last_synced_at: now,
        last_error: null,
        created_at: now,
        updated_at: now,
      };
      setFindingTickets((prev) => [ticket, ...prev]);
      return ticket;
    },
    [
      apiBase,
      apiClient,
      demoFindingsItems,
      isDemoMode,
      setFindingTickets,
      ticketingIntegrations,
      user,
    ],
  );

  const createApiKey = useCallback(
    async (payload: ApiKeyCreateInput): Promise<ApiKeyCreatedResult> => {
      if (!user) throw new Error('Authentication required.');
      if (!canManageIntegrations(user.role)) {
        throw new Error('Only tenant administrators may issue automation API keys.');
      }
      const err = validateApiKeyCreate(payload);
      if (err) throw new Error(err);
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<ApiKeyCreatedResult>(
          '/api/v1/integrations/api-keys',
          {
            method: 'POST',
            json: payload,
          },
        );
        setApiKeys((prev) => [res.api_key, ...prev]);
        return res;
      }
      const now = new Date().toISOString();
      const plaintext = `kvc_live_demo_${Date.now().toString(16)}`;
      const record: ApiKeyRecord = {
        id: `ak-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        name: payload.name.trim(),
        description: payload.description?.trim() || null,
        key_prefix: 'kvc_live_demo',
        role: payload.role,
        scopes: [...payload.scopes],
        created_by_user_id: user.id,
        expires_at:
          payload.expires_in_days !== null
            ? new Date(Date.now() + payload.expires_in_days * 86_400_000).toISOString()
            : null,
        revoked_at: null,
        is_active: true,
        last_used_at: null,
        last_used_ip: null,
        created_at: now,
        updated_at: now,
      };
      setApiKeys((prev) => [record, ...prev]);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'api_key.created',
        target_type: 'tenant_api_key',
        target_id: record.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { role: record.role, key_prefix: record.key_prefix },
      });
      return {
        api_key: record,
        plaintext_key: plaintext,
        notice: 'Store this API key securely now.',
      };
    },
    [apiBase, apiClient, appendAudit, isDemoMode, setApiKeys, user],
  );

  const revokeApiKey = useCallback(
    async (keyId: string): Promise<ApiKeyRecord> => {
      if (!user) throw new Error('Authentication required.');
      if (!canManageIntegrations(user.role))
        throw new Error('Only tenant administrators may revoke API keys.');
      if (!isDemoMode && apiBase) {
        const updated = await apiClient.requestJson<ApiKeyRecord>(
          `/api/v1/integrations/api-keys/${encodeURIComponent(keyId)}/revoke`,
          { method: 'POST' },
        );
        setApiKeys((prev) => prev.map((k) => (k.id === keyId ? updated : k)));
        return updated;
      }
      const target = apiKeys.find((k) => k.id === keyId);
      if (!target) throw new Error('API key not found.');
      const updated: ApiKeyRecord = {
        ...target,
        is_active: false,
        revoked_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      };
      setApiKeys((prev) => prev.map((k) => (k.id === keyId ? updated : k)));
      return updated;
    },
    [apiBase, apiClient, apiKeys, isDemoMode, setApiKeys, user],
  );

  const updateApiKey = useCallback(
    async (keyId: string, payload: ApiKeyUpdateInput): Promise<ApiKeyRecord> => {
      if (!user) throw new Error('Authentication required.');
      if (!canManageIntegrations(user.role)) {
        throw new Error('Only tenant administrators may edit API keys.');
      }
      if (!isDemoMode && apiBase) {
        const updated = await apiClient.requestJson<ApiKeyRecord>(
          `/api/v1/integrations/api-keys/${encodeURIComponent(keyId)}`,
          { method: 'PATCH', json: payload },
        );
        setApiKeys((prev) => prev.map((k) => (k.id === keyId ? updated : k)));
        return updated;
      }
      const target = apiKeys.find((k) => k.id === keyId);
      if (!target) throw new Error('API key not found.');
      const updated: ApiKeyRecord = {
        ...target,
        name: payload.name?.trim() || target.name,
        description:
          payload.description !== undefined
            ? payload.description?.trim() || null
            : target.description,
        role: payload.role ?? target.role,
        scopes: payload.scopes ? [...payload.scopes] : target.scopes,
        updated_at: new Date().toISOString(),
      };
      setApiKeys((prev) => prev.map((k) => (k.id === keyId ? updated : k)));
      return updated;
    },
    [apiBase, apiClient, apiKeys, isDemoMode, setApiKeys, user],
  );

  return {
    refreshIntegrations,
    upsertTicketingIntegration,
    deleteTicketingIntegration,
    listFindingTickets,
    createFindingTicket,
    createApiKey,
    updateApiKey,
    revokeApiKey,
  };
}
