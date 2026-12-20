import { useCallback, useRef, type Dispatch, type SetStateAction } from 'react';
import type { KavachApiClient } from '../api/client';
import {
  computeOfflineCollectorAlerts,
  DEFAULT_COLLECTOR_CONFIG,
  normalizeMtlsFingerprint,
  validateCollectorForm,
} from '../lib/collectorDomain';
import type {
  AuditLogEntry,
  CollectorCreateResponse,
  CollectorFormValues,
  CollectorOfflineAlert,
  CollectorRecord,
  UserSummary,
} from '../types/api';

export interface CollectorHookArgs {
  apiClient: KavachApiClient;
  user: UserSummary | null;
  collectors: CollectorRecord[];
  setCollectors: Dispatch<SetStateAction<CollectorRecord[]>>;
  setCollectorAlerts: Dispatch<SetStateAction<CollectorOfflineAlert[]>>;
  appendAudit: (entry: Omit<AuditLogEntry, 'id' | 'created_at' | 'request_id'>) => void;
}

export function useCollectorActions(args: CollectorHookArgs) {
  const { apiClient, user, collectors, setCollectors, setCollectorAlerts, appendAudit } = args;

  const collectorsRef = useRef(collectors);
  collectorsRef.current = collectors;

  const refreshCollectors = useCallback(async () => {
    if (!user) return;
    if (import.meta.env.VITE_DEMO_MODE !== 'true') {
      const [listData, alertData] = await Promise.all([
        apiClient.requestJson<{ items: CollectorRecord[] }>('/api/v1/collectors?limit=100'),
        apiClient.requestJson<{ items: CollectorOfflineAlert[] }>('/api/v1/collectors/alerts'),
      ]);
      setCollectors(listData.items);
      setCollectorAlerts(alertData.items);
      return;
    }
    setCollectorAlerts(computeOfflineCollectorAlerts(collectorsRef.current));
  }, [apiClient, setCollectorAlerts, setCollectors, user]);

  const createCollector = useCallback(
    async (values: CollectorFormValues): Promise<CollectorCreateResponse> => {
      if (!user) throw new Error('You must be signed in.');
      if (user.role !== 'admin') {
        throw new Error('Only administrators may register private-network collectors.');
      }
      const validationError = validateCollectorForm(values);
      if (validationError) throw new Error(validationError);

      const parsedLocalConnectors = values.local_connectors_json.trim()
        ? (JSON.parse(
            values.local_connectors_json,
          ) as CollectorRecord['config']['local_connectors'])
        : [];
      const mtlsPin = normalizeMtlsFingerprint(values.mtls_cert_sha256) || null;
      const configPayload = {
        ...DEFAULT_COLLECTOR_CONFIG,
        watch_folder: {
          ...DEFAULT_COLLECTOR_CONFIG.watch_folder,
          enabled: values.watch_enabled,
          poll_interval_seconds: values.watch_poll_interval_seconds,
          allowed_scanners: values.allowed_scanners,
        },
        local_connectors: parsedLocalConnectors,
      };

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const created = await apiClient.requestJson<CollectorCreateResponse>('/api/v1/collectors', {
          method: 'POST',
          json: {
            name: values.name.trim(),
            owner_group_id: values.owner_group_id,
            rate_limit_per_minute: values.rate_limit_per_minute,
            mtls_cert_sha256: mtlsPin,
            config: configPayload,
          },
        });
        await refreshCollectors();
        return created;
      }

      const now = new Date().toISOString();
      const expiresAt = new Date(Date.now() + 24 * 3_600_000).toISOString();
      const tokenBytes = new Uint8Array(24);
      if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
        crypto.getRandomValues(tokenBytes);
      }
      const enrollmentToken = `kvc_enroll_${Array.from(tokenBytes, (b) => b.toString(16).padStart(2, '0')).join('')}`;
      const record: CollectorRecord = {
        id:
          typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
            ? crypto.randomUUID()
            : `col-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        owner_group_id: values.owner_group_id,
        name: values.name.trim(),
        status: 'pending_enrollment',
        version: null,
        last_heartbeat: null,
        host_info: {},
        queue_depth: 0,
        config: configPayload,
        config_version: 1,
        credential_id: null,
        credential_expires_at: null,
        enrollment_token_expires_at: expiresAt,
        mtls_required: Boolean(mtlsPin),
        mtls_cert_sha256: mtlsPin,
        rate_limit_per_minute: values.rate_limit_per_minute,
        is_offline: false,
        offline_since: null,
        offline_alerted_at: null,
        revoked_at: null,
        created_by_user_id: user.id,
        created_at: now,
        updated_at: now,
      };
      setCollectors((prev) => [record, ...prev]);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'collector.created',
        target_type: 'collector',
        target_id: record.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { name: record.name, rate_limit_per_minute: record.rate_limit_per_minute },
      });
      return {
        collector: record,
        enrollment_token: enrollmentToken,
        enrollment_token_expires_at: expiresAt,
        notice:
          'Store this one-time enrollment token securely and pass it to the Kavach Collector container. It cannot be retrieved again.',
      };
    },
    [apiClient, appendAudit, refreshCollectors, setCollectors, user],
  );

  const updateCollector = useCallback(
    async (collectorId: string, values: CollectorFormValues): Promise<CollectorRecord> => {
      if (!user) throw new Error('You must be signed in.');
      if (user.role !== 'admin') throw new Error('Only administrators may update collectors.');
      const validationError = validateCollectorForm(values);
      if (validationError) throw new Error(validationError);

      const parsedLocalConnectors = values.local_connectors_json.trim()
        ? (JSON.parse(
            values.local_connectors_json,
          ) as CollectorRecord['config']['local_connectors'])
        : [];
      const mtlsPin = normalizeMtlsFingerprint(values.mtls_cert_sha256) || null;
      const configPayload = {
        ...DEFAULT_COLLECTOR_CONFIG,
        watch_folder: {
          ...DEFAULT_COLLECTOR_CONFIG.watch_folder,
          enabled: values.watch_enabled,
          poll_interval_seconds: values.watch_poll_interval_seconds,
          allowed_scanners: values.allowed_scanners,
        },
        local_connectors: parsedLocalConnectors,
      };

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<CollectorRecord>(
          `/api/v1/collectors/${encodeURIComponent(collectorId)}`,
          {
            method: 'PATCH',
            json: {
              name: values.name.trim(),
              rate_limit_per_minute: values.rate_limit_per_minute,
              mtls_cert_sha256: mtlsPin,
              clear_mtls_pin: mtlsPin === null,
              config: configPayload,
            },
          },
        );
        await refreshCollectors();
        return updated;
      }

      const existing = collectors.find((item) => item.id === collectorId);
      if (!existing) throw new Error('Collector not found.');
      const updatedRecord: CollectorRecord = {
        ...existing,
        name: values.name.trim(),
        rate_limit_per_minute: values.rate_limit_per_minute,
        mtls_required: Boolean(mtlsPin),
        mtls_cert_sha256: mtlsPin,
        config: configPayload,
        config_version: existing.config_version + 1,
        updated_at: new Date().toISOString(),
      };
      setCollectors((prev) => prev.map((item) => (item.id === collectorId ? updatedRecord : item)));
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'collector.updated',
        target_type: 'collector',
        target_id: collectorId,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { config_version: updatedRecord.config_version },
      });
      return updatedRecord;
    },
    [apiClient, appendAudit, collectors, refreshCollectors, setCollectors, user],
  );

  const revokeCollector = useCallback(
    async (collectorId: string): Promise<CollectorRecord> => {
      if (!user) throw new Error('You must be signed in.');
      if (user.role !== 'admin') throw new Error('Only administrators may revoke collectors.');
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const revoked = await apiClient.requestJson<CollectorRecord>(
          `/api/v1/collectors/${encodeURIComponent(collectorId)}/revoke`,
          { method: 'POST' },
        );
        await refreshCollectors();
        return revoked;
      }

      const existing = collectors.find((item) => item.id === collectorId);
      if (!existing) throw new Error('Collector not found.');
      const now = new Date().toISOString();
      const revokedRecord: CollectorRecord = {
        ...existing,
        status: 'revoked',
        is_offline: false,
        offline_since: null,
        offline_alerted_at: null,
        revoked_at: now,
        credential_id: null,
        credential_expires_at: null,
        enrollment_token_expires_at: null,
        updated_at: now,
      };
      const nextCollectors = collectors.map((item) =>
        item.id === collectorId ? revokedRecord : item,
      );
      setCollectors(nextCollectors);
      setCollectorAlerts(computeOfflineCollectorAlerts(nextCollectors));
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'collector.revoked',
        target_type: 'collector',
        target_id: collectorId,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { name: revokedRecord.name },
      });
      return revokedRecord;
    },
    [
      apiClient,
      appendAudit,
      collectors,
      refreshCollectors,
      setCollectorAlerts,
      setCollectors,
      user,
    ],
  );

  return { refreshCollectors, createCollector, updateCollector, revokeCollector };
}
