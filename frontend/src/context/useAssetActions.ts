import { useCallback, useRef, type Dispatch, type SetStateAction } from 'react';
import type { KavachApiClient } from '../api/client';
import {
  canMutateAssetForTeam,
  canMutateAssets,
  parseAndValidateAssetCsv,
  validateAssetForm,
} from '../lib/assetDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type {
  AssetFormValues,
  AssetRecord,
  AuditLogEntry,
  CsvImportResult,
  TeamRecord,
  UserSummary,
} from '../types/api';

export interface AssetHookArgs {
  apiClient: KavachApiClient;
  apiBase: string;
  user: UserSummary | null;
  teams: TeamRecord[];
  assets: AssetRecord[];
  setAssets: Dispatch<SetStateAction<AssetRecord[]>>;
  appendAudit: (entry: Omit<AuditLogEntry, 'id' | 'created_at' | 'request_id'>) => void;
}

export function useAssetActions(args: AssetHookArgs) {
  const { apiClient, apiBase, user, teams, assets, setAssets, appendAudit } = args;

  const assetsRef = useRef(assets);
  assetsRef.current = assets;

  const refreshAssets = useCallback(async (): Promise<AssetRecord[]> => {
    if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase) {
      return assetsRef.current;
    }
    const resp = await apiClient.requestJson<{ items: AssetRecord[]; total: number }>(
      '/api/v1/assets?page=1&page_size=100',
    );
    setAssets(resp.items);
    return resp.items;
  }, [apiBase, apiClient, setAssets]);

  const getAssetDetail = useCallback(
    async (assetId: string): Promise<AssetRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true' && apiBase) {
        const detail = await apiClient.requestJson<AssetRecord>(
          `/api/v1/assets/${encodeURIComponent(assetId)}`,
        );
        setAssets((prev) => prev.map((a) => (a.id === assetId ? detail : a)));
        return detail;
      }
      const existing = assets.find((a) => a.id === assetId && !a.deleted_at);
      if (!existing) throw new Error('Asset not found.');
      return existing;
    },
    [apiBase, apiClient, assets, setAssets],
  );

  const createAsset = useCallback(
    async (values: AssetFormValues): Promise<AssetRecord> => {
      const payload = {
        name: values.name.trim(),
        type: values.type,
        hostname: values.hostname.trim() || null,
        ip: values.ip.trim() || null,
        environment: values.environment,
        criticality: values.criticality,
        internet_exposed: values.internet_exposed,
        owner_team_id: values.owner_team_id,
        tags: values.tags,
      };
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const created = await apiClient.requestJson<AssetRecord>('/api/v1/assets', {
          method: 'POST',
          json: payload,
        });
        setAssets((prev) => [created, ...prev]);
        return created;
      }
      if (!user) throw new Error('Authentication required.');
      if (!canMutateAssets(user.role) || !canMutateAssetForTeam(user, values.owner_team_id)) {
        appendAudit({
          organization_id: user.organization_id,
          actor_user_id: user.id,
          actor_email: user.email,
          action: 'permission.denied',
          target_type: 'asset',
          target_id: null,
          ip_address: '127.0.0.1',
          outcome: 'denied',
          details: { reason: 'asset_create_forbidden', owner_team_id: values.owner_team_id },
        });
        throw new Error('You are not authorized to create assets for this team.');
      }
      const validationErrors = validateAssetForm(values, assets, null);
      const firstError = Object.values(validationErrors)[0];
      if (firstError) throw new Error(firstError);
      const now = new Date().toISOString();
      const created: AssetRecord = {
        id:
          typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
            ? crypto.randomUUID()
            : `ast-${Date.now().toString(36)}`,
        organization_id: user.organization_id,
        ...payload,
        created_at: now,
        updated_at: now,
        deleted_at: null,
      };
      setAssets((prev) => [created, ...prev]);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'asset.created',
        target_type: 'asset',
        target_id: created.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { name: created.name, type: created.type },
      });
      return created;
    },
    [apiClient, appendAudit, assets, setAssets, user],
  );

  const updateAsset = useCallback(
    async (assetId: string, values: AssetFormValues): Promise<AssetRecord> => {
      const payload = {
        name: values.name.trim(),
        type: values.type,
        hostname: values.hostname.trim() || null,
        ip: values.ip.trim() || null,
        environment: values.environment,
        criticality: values.criticality,
        internet_exposed: values.internet_exposed,
        owner_team_id: values.owner_team_id,
        tags: values.tags,
      };
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<AssetRecord>(
          `/api/v1/assets/${encodeURIComponent(assetId)}`,
          { method: 'PATCH', json: payload },
        );
        setAssets((prev) => prev.map((a) => (a.id === assetId ? updated : a)));
        return updated;
      }
      if (!user) throw new Error('Authentication required.');
      const existing = assets.find((a) => a.id === assetId && !a.deleted_at);
      if (!existing) throw new Error('Asset not found.');
      if (
        !canMutateAssets(user.role) ||
        !canMutateAssetForTeam(user, existing.owner_team_id) ||
        !canMutateAssetForTeam(user, values.owner_team_id)
      ) {
        throw new Error('You are not authorized to modify this asset.');
      }
      const validationErrors = validateAssetForm(values, assets, assetId);
      const firstError = Object.values(validationErrors)[0];
      if (firstError) throw new Error(firstError);
      const updated: AssetRecord = {
        ...existing,
        ...payload,
        updated_at: new Date().toISOString(),
      };
      setAssets((prev) => prev.map((a) => (a.id === assetId ? updated : a)));
      return updated;
    },
    [apiClient, assets, setAssets, user],
  );

  const softDeleteAsset = useCallback(
    async (assetId: string): Promise<void> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const resp = await apiClient.request(`/api/v1/assets/${encodeURIComponent(assetId)}`, {
          method: 'DELETE',
        });
        const data: unknown = await resp.json().catch(() => null);
        if (!resp.ok) {
          throw new Error(
            extractApiErrorMessage(data, resp.headers.get('X-Request-ID'), resp.status),
          );
        }
        setAssets((prev) =>
          prev.map((a) => (a.id === assetId ? { ...a, deleted_at: new Date().toISOString() } : a)),
        );
        return;
      }
      if (!user) throw new Error('Authentication required.');
      const existing = assets.find((a) => a.id === assetId && !a.deleted_at);
      if (!existing) throw new Error('Asset not found.');
      if (!canMutateAssets(user.role) || !canMutateAssetForTeam(user, existing.owner_team_id)) {
        throw new Error('You are not authorized to delete this asset.');
      }
      const deletedAt = new Date().toISOString();
      setAssets((prev) =>
        prev.map((a) => (a.id === assetId ? { ...a, deleted_at: deletedAt } : a)),
      );
    },
    [apiClient, assets, setAssets, user],
  );

  const bulkDeleteAssets = useCallback(
    async (
      assetIds: string[],
    ): Promise<{ deleted_count: number; skipped_ids: string[]; blocked_ids?: string[] }> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const res = await apiClient.requestJson<{
          deleted_count: number;
          skipped_ids?: string[];
          not_found_ids?: string[];
          blocked_ids?: string[];
          deleted_ids?: string[];
        }>('/api/v1/assets/bulk-delete', {
          method: 'POST',
          json: { asset_ids: assetIds },
        });
        const blockedIds = res.blocked_ids ?? [];
        const skippedIds = res.skipped_ids ?? res.not_found_ids ?? [];
        const deletedSet = new Set(
          res.deleted_ids ??
            assetIds.filter((id) => !skippedIds.includes(id) && !blockedIds.includes(id)),
        );
        const deletedAt = new Date().toISOString();
        setAssets((prev) =>
          prev.map((a) => (deletedSet.has(a.id) ? { ...a, deleted_at: deletedAt } : a)),
        );
        return {
          deleted_count: res.deleted_count,
          skipped_ids: skippedIds,
          blocked_ids: blockedIds,
        };
      }
      if (!user || !canMutateAssets(user.role)) {
        throw new Error('You are not authorized to delete assets.');
      }
      const skipped: string[] = [];
      const deletedIds = new Set<string>();
      for (const id of assetIds) {
        const item = assets.find((a) => a.id === id && !a.deleted_at);
        if (!item || !canMutateAssetForTeam(user, item.owner_team_id)) {
          skipped.push(id);
        } else {
          deletedIds.add(id);
        }
      }
      const deletedAt = new Date().toISOString();
      setAssets((prev) =>
        prev.map((a) => (deletedIds.has(a.id) ? { ...a, deleted_at: deletedAt } : a)),
      );
      return { deleted_count: deletedIds.size, skipped_ids: skipped, blocked_ids: [] };
    },
    [apiClient, assets, setAssets, user],
  );

  const importAssetsCsv = useCallback(
    async (csvText: string, file?: File): Promise<CsvImportResult> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const formData = new FormData();
        const upload =
          file ?? new File([csvText], 'assets-import.csv', { type: 'text/csv;charset=utf-8' });
        formData.append('file', upload);
        const result = await apiClient.requestJson<CsvImportResult>('/api/v1/assets/import', {
          method: 'POST',
          body: formData,
        });
        await refreshAssets().catch(() => undefined);
        return result;
      }

      if (!user) throw new Error('Authentication required.');
      if (!canMutateAssets(user.role)) {
        throw new Error('Only administrators and analysts can import assets.');
      }
      const report = parseAndValidateAssetCsv(csvText, user, teams, assets);
      if (report.headerError) throw new Error(report.headerError);
      const now = new Date().toISOString();
      const createdRecords: AssetRecord[] = report.validRows.map((entry, idx) => ({
        id:
          typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
            ? crypto.randomUUID()
            : `ast-csv-${Date.now().toString(36)}-${String(idx)}`,
        organization_id: user.organization_id,
        owner_team_id: entry.values.owner_team_id,
        name: entry.values.name.trim(),
        type: entry.values.type,
        hostname: entry.values.hostname.trim() || null,
        ip: entry.values.ip.trim() || null,
        environment: entry.values.environment,
        criticality: entry.values.criticality,
        internet_exposed: entry.values.internet_exposed,
        tags: entry.values.tags,
        created_at: now,
        updated_at: now,
        deleted_at: null,
      }));
      if (createdRecords.length > 0) {
        setAssets((prev) => [...createdRecords, ...prev]);
      }
      return {
        total_rows: report.totalRows,
        created_count: createdRecords.length,
        failed_count: report.errors.length,
        created_ids: createdRecords.map((r) => r.id),
        errors: report.errors,
      };
    },
    [apiClient, assets, refreshAssets, setAssets, teams, user],
  );

  return {
    refreshAssets,
    getAssetDetail,
    createAsset,
    updateAsset,
    softDeleteAsset,
    bulkDeleteAssets,
    importAssetsCsv,
  };
}
