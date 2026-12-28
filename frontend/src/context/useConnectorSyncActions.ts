import { useCallback, type Dispatch, type RefObject, type SetStateAction } from 'react';
import type { KavachApiClient } from '../api/client';
import {
  buildConnectorMutationPayload,
  canManageConnectors,
  validateConnectorForm,
} from '../lib/connectorDomain';
import type {
  AuditLogEntry,
  ConnectorFormValues,
  ConnectorRecord,
  ConnectorRotateCredentialsInput,
  ConnectorTestResult,
  SyncRunRecord,
  UserSummary,
} from '../types/api';

export interface ConnectorSyncHookArgs {
  apiClient: KavachApiClient;
  apiBase: string;
  user: UserSummary | null;
  connectors: ConnectorRecord[];
  syncRuns: SyncRunRecord[];
  demoConnectorCredsRef: RefObject<Record<string, Record<string, string>>>;
  setConnectors: Dispatch<SetStateAction<ConnectorRecord[]>>;
  setSyncRuns: Dispatch<SetStateAction<SyncRunRecord[]>>;
  refreshConnectors: () => Promise<void>;
  appendAudit: (entry: Omit<AuditLogEntry, 'id' | 'created_at' | 'request_id'>) => void;
}

export function useConnectorSyncActions(args: ConnectorSyncHookArgs) {
  const {
    apiClient,
    apiBase,
    user,
    connectors,
    syncRuns,
    demoConnectorCredsRef,
    setConnectors,
    setSyncRuns,
    refreshConnectors,
    appendAudit,
  } = args;

  const loadConnectorRuns = useCallback(
    async (connectorId: string): Promise<SyncRunRecord[]> => {
      if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase) {
        return syncRuns.filter((run) => run.connector_id === connectorId);
      }
      const resp = await apiClient.requestJson<{ items: SyncRunRecord[] }>(
        `/api/v1/connectors/${encodeURIComponent(connectorId)}/runs?limit=50`,
      );
      setSyncRuns((prev) => [
        ...resp.items,
        ...prev.filter((item) => item.connector_id !== connectorId),
      ]);
      return resp.items;
    },
    [apiBase, apiClient, setSyncRuns, syncRuns],
  );

  const createConnector = useCallback(
    async (values: ConnectorFormValues): Promise<ConnectorRecord> => {
      const payload = buildConnectorMutationPayload(values, false);
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const created = await apiClient.requestJson<ConnectorRecord>('/api/v1/connectors', {
          method: 'POST',
          json: payload,
        });
        setConnectors((prev) => [created, ...prev]);
        return created;
      }
      if (!user || !canManageConnectors(user.role)) {
        throw new Error('Only administrators can create connectors.');
      }
      const formErrors = validateConnectorForm(values, connectors, null);
      const firstErr = (Object.values(formErrors) as Array<string | undefined>).find(
        (msg): msg is string => typeof msg === 'string' && msg.length > 0,
      );
      if (firstErr) throw new Error(firstErr);

      const now = new Date().toISOString();
      const id =
        typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
          ? crypto.randomUUID()
          : `conn-${Date.now().toString(36)}`;
      const created: ConnectorRecord = {
        id,
        tenant_id: user.organization_id,
        owner_group_id: payload.owner_group_id,
        type: payload.type ?? 'fake',
        name: payload.name,
        config: payload.config,
        has_credentials: true,
        credentials_key_id: 'k-2026-q4',
        status: 'active',
        schedule: payload.schedule,
        last_success_at: null,
        last_error: null,
        created_by_user_id: user.id,
        created_at: now,
        updated_at: now,
      };
      if (payload.credentials) demoConnectorCredsRef.current[id] = payload.credentials;
      setConnectors((prev) => [created, ...prev]);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'connector.created',
        target_type: 'connector',
        target_id: created.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { connector_type: created.type, name: created.name, schedule: created.schedule },
      });
      return created;
    },
    [apiClient, appendAudit, connectors, demoConnectorCredsRef, setConnectors, user],
  );

  const updateConnector = useCallback(
    async (connectorId: string, values: ConnectorFormValues): Promise<ConnectorRecord> => {
      const payload = buildConnectorMutationPayload(values, true);
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<ConnectorRecord>(
          `/api/v1/connectors/${encodeURIComponent(connectorId)}`,
          { method: 'PATCH', json: payload },
        );
        setConnectors((prev) => prev.map((item) => (item.id === connectorId ? updated : item)));
        return updated;
      }
      if (!user || !canManageConnectors(user.role)) {
        throw new Error('Only administrators can edit connectors.');
      }
      const existing = connectors.find((item) => item.id === connectorId);
      if (!existing) throw new Error('Connector not found.');
      const formErrors = validateConnectorForm(values, connectors, connectorId);
      const firstErr = (Object.values(formErrors) as Array<string | undefined>).find(
        (msg): msg is string => typeof msg === 'string' && msg.length > 0,
      );
      if (firstErr) throw new Error(firstErr);
      if (payload.credentials) demoConnectorCredsRef.current[connectorId] = payload.credentials;
      const updated: ConnectorRecord = {
        ...existing,
        name: payload.name,
        owner_group_id: payload.owner_group_id,
        schedule: payload.schedule,
        config: payload.config,
        credentials_key_id: payload.credentials ? 'k-2026-q4' : existing.credentials_key_id,
        updated_at: new Date().toISOString(),
      };
      setConnectors((prev) => prev.map((item) => (item.id === connectorId ? updated : item)));
      return updated;
    },
    [apiClient, connectors, demoConnectorCredsRef, setConnectors, user],
  );

  const testConnector = useCallback(
    async (connectorId: string): Promise<ConnectorTestResult> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const result = await apiClient.requestJson<ConnectorTestResult>(
          `/api/v1/connectors/${encodeURIComponent(connectorId)}/test`,
          { method: 'POST' },
        );
        await refreshConnectors().catch(() => undefined);
        return result;
      }
      if (!user || !canManageConnectors(user.role)) {
        throw new Error('Only administrators can test connectors.');
      }
      const existing = connectors.find((item) => item.id === connectorId);
      if (!existing) throw new Error('Connector not found.');
      const savedCreds = demoConnectorCredsRef.current[connectorId];
      const token =
        savedCreds?.api_token ?? savedCreds?.client_secret ?? savedCreds?.secret_key ?? 'valid';
      const ok = Boolean(token) && !token.toLowerCase().startsWith('invalid');
      const now = new Date().toISOString();
      const result: ConnectorTestResult = {
        connector_id: connectorId,
        ok,
        message: ok
          ? 'Read-only credentials validated successfully.'
          : 'Remote authentication rejected the supplied credentials.',
        checked_host:
          typeof existing.config.base_url === 'string' && existing.config.base_url
            ? existing.config.base_url
            : 'connector.internal',
        latency_ms: ok ? 18 : 24,
        tested_at: now,
      };
      setConnectors((prev) =>
        prev.map((item) =>
          item.id === connectorId
            ? {
                ...item,
                status: ok
                  ? item.status === 'error'
                    ? 'active'
                    : item.status
                  : item.status === 'disabled'
                    ? 'disabled'
                    : 'error',
                last_error: ok ? null : result.message,
                updated_at: now,
              }
            : item,
        ),
      );
      return result;
    },
    [apiClient, connectors, demoConnectorCredsRef, refreshConnectors, setConnectors, user],
  );

  const toggleConnectorStatus = useCallback(
    async (connectorId: string, disable: boolean): Promise<ConnectorRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<ConnectorRecord>(
          `/api/v1/connectors/${encodeURIComponent(connectorId)}/${disable ? 'disable' : 'enable'}`,
          { method: 'POST' },
        );
        setConnectors((prev) => prev.map((item) => (item.id === connectorId ? updated : item)));
        return updated;
      }
      if (!user || !canManageConnectors(user.role)) {
        throw new Error('Only administrators can change connector status.');
      }
      const existing = connectors.find((item) => item.id === connectorId);
      if (!existing) throw new Error('Connector not found.');
      const updated: ConnectorRecord = {
        ...existing,
        status: disable ? 'disabled' : 'active',
        last_error: disable ? existing.last_error : null,
        updated_at: new Date().toISOString(),
      };
      setConnectors((prev) => prev.map((item) => (item.id === connectorId ? updated : item)));
      return updated;
    },
    [apiClient, connectors, setConnectors, user],
  );

  const triggerConnectorSync = useCallback(
    async (
      connectorId: string,
      options?: { resumeRunId?: string; sources?: string[] },
    ): Promise<SyncRunRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const body: Record<string, unknown> = {};
        if (options?.resumeRunId) body.resume_run_id = options.resumeRunId;
        if (options?.sources && options.sources.length > 0) body.sources = options.sources;
        const run = await apiClient.requestJson<SyncRunRecord>(
          `/api/v1/connectors/${encodeURIComponent(connectorId)}/runs`,
          { method: 'POST', json: body },
        );
        setSyncRuns((prev) =>
          prev.some((item) => item.id === run.id)
            ? prev.map((item) => (item.id === run.id ? run : item))
            : [run, ...prev],
        );
        await refreshConnectors().catch(() => undefined);
        return run;
      }

      if (!user || !canManageConnectors(user.role)) {
        throw new Error('Only administrators can trigger connector sync runs.');
      }
      const existing = connectors.find((item) => item.id === connectorId);
      if (!existing) throw new Error('Connector not found.');
      if (existing.status === 'disabled') throw new Error('Cannot run a disabled connector.');
      const now = new Date().toISOString();
      const run: SyncRunRecord = {
        id: `run-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        connector_id: connectorId,
        triggered_by_user_id: user.id,
        status: 'completed',
        started_at: now,
        finished_at: now,
        cursor: null,
        new_count: 2,
        updated_count: 1,
        closed_count: 0,
        failed_count: 0,
        error_summary: null,
        last_payload_sha256: null,
        created_at: now,
        updated_at: now,
      };
      setSyncRuns((prev) => [run, ...prev]);
      return run;
    },
    [apiClient, connectors, refreshConnectors, setSyncRuns, user],
  );

  const rotateConnectorCredentials = useCallback(
    async (
      connectorId: string,
      payload: ConnectorRotateCredentialsInput,
    ): Promise<ConnectorRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<ConnectorRecord>(
          `/api/v1/connectors/${encodeURIComponent(connectorId)}/rotate-credentials`,
          { method: 'POST', json: payload },
        );
        setConnectors((prev) => prev.map((item) => (item.id === connectorId ? updated : item)));
        return updated;
      }
      if (!user || !canManageConnectors(user.role)) {
        throw new Error('Only administrators can rotate connector credentials.');
      }
      const existing = connectors.find((item) => item.id === connectorId);
      if (!existing) throw new Error('Connector not found.');
      demoConnectorCredsRef.current[connectorId] = payload.credentials;
      const updated: ConnectorRecord = {
        ...existing,
        has_credentials: true,
        credentials_key_id: 'k-2026-q4-rot',
        last_error: payload.clear_last_error === false ? existing.last_error : null,
        status: existing.status === 'error' ? 'active' : existing.status,
        updated_at: new Date().toISOString(),
      };
      setConnectors((prev) => prev.map((item) => (item.id === connectorId ? updated : item)));
      return updated;
    },
    [apiClient, connectors, demoConnectorCredsRef, setConnectors, user],
  );

  return {
    loadConnectorRuns,
    createConnector,
    updateConnector,
    rotateConnectorCredentials,
    testConnector,
    toggleConnectorStatus,
    triggerConnectorSync,
  };
}
