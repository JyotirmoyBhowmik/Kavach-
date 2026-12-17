import { useCallback, type Dispatch, type RefObject, type SetStateAction } from 'react';
import type { KavachApiClient } from '../api/client';
import {
  canManageConnectors,
  DEFAULT_CONNECTOR_DESCRIPTORS,
  validateGenericConnectorConfigClient,
} from '../lib/connectorDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type {
  ConnectorAlertRecord,
  ConnectorDescriptor,
  ConnectorRecord,
  GenericConnectorMode,
  GenericMappingPreviewResponse,
  MappingTemplateExportPayload,
  MappingTemplateRecord,
  TeamRecord,
  UserSummary,
} from '../types/api';

export interface ConnectorTemplateHookArgs {
  apiClient: KavachApiClient;
  apiBase: string;
  user: UserSummary | null;
  teams: TeamRecord[];
  mappingTemplates: MappingTemplateRecord[];
  demoGenericPreviewRef: RefObject<
    | ((input: {
        mapping: Record<string, unknown>;
        sample_payload: unknown;
        payload_format: 'json' | 'csv';
        csv_delimiter?: string;
      }) => GenericMappingPreviewResponse)
    | null
  >;
  setTeams: Dispatch<SetStateAction<TeamRecord[]>>;
  setConnectors: Dispatch<SetStateAction<ConnectorRecord[]>>;
  setConnectorAlerts: Dispatch<SetStateAction<ConnectorAlertRecord[]>>;
  setConnectorDescriptors: Dispatch<SetStateAction<readonly ConnectorDescriptor[]>>;
  setMappingTemplates: Dispatch<SetStateAction<MappingTemplateRecord[]>>;
}

export function useConnectorTemplateActions(args: ConnectorTemplateHookArgs) {
  const {
    apiClient,
    apiBase,
    user,
    teams,
    mappingTemplates,
    demoGenericPreviewRef,
    setTeams,
    setConnectors,
    setConnectorAlerts,
    setConnectorDescriptors,
    setMappingTemplates,
  } = args;

  const refreshConnectors = useCallback(async (): Promise<void> => {
    if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase) return;
    const [listResp, typesResp, alertsResp] = await Promise.all([
      apiClient.requestJson<{ items: ConnectorRecord[] }>('/api/v1/connectors?limit=100'),
      apiClient
        .requestJson<ConnectorDescriptor[]>('/api/v1/connectors/types')
        .catch(() => [...DEFAULT_CONNECTOR_DESCRIPTORS]),
      apiClient
        .requestJson<{
          items: ConnectorAlertRecord[];
        }>('/api/v1/connectors/alerts?status=open&limit=50')
        .catch(() => ({ items: [] as ConnectorAlertRecord[] })),
    ]);
    setConnectors(listResp.items);
    setConnectorAlerts(alertsResp.items);
    if (typesResp.length > 0) setConnectorDescriptors(typesResp);
    if (teams.length === 0) {
      void apiClient
        .requestJson<{ items?: TeamRecord[] } | TeamRecord[]>('/api/v1/teams')
        .then((res) => {
          const teamItems = Array.isArray(res) ? res : (res.items ?? []);
          if (teamItems.length > 0) setTeams(teamItems);
        })
        .catch(() => undefined);
    }
  }, [
    apiBase,
    apiClient,
    setConnectorAlerts,
    setConnectorDescriptors,
    setConnectors,
    setTeams,
    teams.length,
  ]);

  const refreshConnectorAlerts = useCallback(async (): Promise<void> => {
    if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase) return;
    const resp = await apiClient.requestJson<{ items: ConnectorAlertRecord[] }>(
      '/api/v1/connectors/alerts?status=open&limit=50',
    );
    setConnectorAlerts(resp.items);
  }, [apiBase, apiClient, setConnectorAlerts]);

  const acknowledgeConnectorAlert = useCallback(
    async (alertId: string): Promise<void> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true' && apiBase) {
        const updated = await apiClient.requestJson<ConnectorAlertRecord>(
          `/api/v1/connectors/alerts/${encodeURIComponent(alertId)}/acknowledge`,
          { method: 'POST' },
        );
        setConnectorAlerts((prev) => prev.filter((item) => item.id !== updated.id));
        return;
      }
      setConnectorAlerts((prev) => prev.filter((item) => item.id !== alertId));
    },
    [apiBase, apiClient, setConnectorAlerts],
  );

  const refreshMappingTemplates = useCallback(async (): Promise<void> => {
    if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase) return;
    const resp = await apiClient.requestJson<{ items: MappingTemplateRecord[] }>(
      '/api/v1/connectors/mapping-templates?limit=100',
    );
    setMappingTemplates(resp.items);
  }, [apiBase, apiClient, setMappingTemplates]);

  const previewGenericMapping = useCallback(
    async (input: {
      mapping: Record<string, unknown>;
      sample_payload: unknown;
      payload_format: 'json' | 'csv';
      csv_delimiter?: string;
    }): Promise<GenericMappingPreviewResponse> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        return apiClient.requestJson<GenericMappingPreviewResponse>(
          '/api/v1/connectors/generic/preview',
          {
            method: 'POST',
            json: {
              mapping: input.mapping,
              sample_payload: input.sample_payload,
              payload_format: input.payload_format,
              csv_delimiter: input.csv_delimiter ?? ',',
            },
          },
        );
      }
      if (!demoGenericPreviewRef.current) {
        throw new Error('Demo preview simulator is not initialized.');
      }
      return demoGenericPreviewRef.current(input);
    },
    [apiClient, demoGenericPreviewRef],
  );

  const createMappingTemplate = useCallback(
    async (input: {
      name: string;
      description?: string | null;
      mode: GenericConnectorMode;
      vendor_hint?: string | null;
      definition: Record<string, unknown>;
    }): Promise<MappingTemplateRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const created = await apiClient.requestJson<MappingTemplateRecord>(
          '/api/v1/connectors/mapping-templates',
          { method: 'POST', json: input },
        );
        setMappingTemplates((prev) => [created, ...prev]);
        return created;
      }
      if (!user || !canManageConnectors(user.role)) {
        throw new Error('Only administrators can save mapping templates.');
      }
      if ('credentials' in input.definition) {
        throw new Error('Mapping templates must never contain credentials.');
      }
      const validationErr = validateGenericConnectorConfigClient({
        ...input.definition,
        mode: input.mode,
      });
      if (validationErr) throw new Error(validationErr);
      const now = new Date().toISOString();
      const created: MappingTemplateRecord = {
        id:
          typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
            ? crypto.randomUUID()
            : `tpl-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        name: input.name.trim(),
        description: input.description?.trim() || null,
        mode: input.mode,
        vendor_hint: input.vendor_hint?.trim() || null,
        schema_version: '1.0',
        definition: input.definition,
        created_by_user_id: user.id,
        created_at: now,
        updated_at: now,
      };
      setMappingTemplates((prev) => [created, ...prev]);
      return created;
    },
    [apiClient, setMappingTemplates, user],
  );

  const exportMappingTemplate = useCallback(
    async (templateId: string): Promise<MappingTemplateExportPayload> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        return apiClient.requestJson<MappingTemplateExportPayload>(
          `/api/v1/connectors/mapping-templates/${encodeURIComponent(templateId)}/export`,
        );
      }
      const found = mappingTemplates.find((item) => item.id === templateId);
      if (!found) throw new Error('Mapping template not found.');
      return {
        schema_version: found.schema_version,
        exported_at: new Date().toISOString(),
        name: found.name,
        description: found.description,
        mode: found.mode,
        vendor_hint: found.vendor_hint,
        definition: found.definition,
      };
    },
    [apiClient, mappingTemplates],
  );

  const importMappingTemplate = useCallback(
    async (payload: Record<string, unknown>): Promise<MappingTemplateRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const imported = await apiClient.requestJson<MappingTemplateRecord>(
          '/api/v1/connectors/mapping-templates/import',
          { method: 'POST', json: payload },
        );
        setMappingTemplates((prev) => [imported, ...prev]);
        return imported;
      }
      if (!user || !canManageConnectors(user.role)) {
        throw new Error('Only administrators can import mapping templates.');
      }
      const name = typeof payload.name === 'string' ? payload.name.trim() : '';
      const rawMode = typeof payload.mode === 'string' ? payload.mode.trim() : 'rest_pull';
      const mode: GenericConnectorMode =
        rawMode === 'webhook'
          ? 'webhook'
          : rawMode === 'file_fetch' || rawMode === 's3_csv' || rawMode === 's3_json'
            ? 'file_fetch'
            : 'rest_pull';
      const rawDef = payload.definition;
      const definition =
        rawDef && typeof rawDef === 'object' && !Array.isArray(rawDef)
          ? (rawDef as Record<string, unknown>)
          : null;
      if (!name || !definition) {
        throw new Error('Imported template JSON must include "name" and "definition".');
      }
      return createMappingTemplate({
        name,
        description: typeof payload.description === 'string' ? payload.description : null,
        mode,
        vendor_hint: typeof payload.vendor_hint === 'string' ? payload.vendor_hint : null,
        definition,
      });
    },
    [apiClient, createMappingTemplate, setMappingTemplates, user],
  );

  const deleteMappingTemplate = useCallback(
    async (templateId: string): Promise<void> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const resp = await apiClient.request(
          `/api/v1/connectors/mapping-templates/${encodeURIComponent(templateId)}`,
          { method: 'DELETE' },
        );
        if (!resp.ok && resp.status !== 204) {
          const data: unknown = await resp.json().catch(() => null);
          throw new Error(
            extractApiErrorMessage(data, resp.headers.get('X-Request-ID'), resp.status),
          );
        }
      }
      setMappingTemplates((prev) => prev.filter((item) => item.id !== templateId));
    },
    [apiClient, setMappingTemplates],
  );

  return {
    refreshConnectors,
    refreshConnectorAlerts,
    acknowledgeConnectorAlert,
    refreshMappingTemplates,
    previewGenericMapping,
    createMappingTemplate,
    exportMappingTemplate,
    importMappingTemplate,
    deleteMappingTemplate,
  };
}
