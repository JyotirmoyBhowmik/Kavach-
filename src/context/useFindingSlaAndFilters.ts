import { useCallback, type Dispatch, type SetStateAction } from 'react';
import type { KavachApiClient } from '../api/client';
import { validateSlaPolicyUpdateClient } from '../lib/findingDomain';
import type {
  FindingFilterCriteria,
  FindingListItem,
  FindingListResponse,
  FindingSavedFilter,
  TenantSlaPolicy,
  TenantSlaPolicyUpdate,
  UserSummary,
} from '../types/api';

interface FindingSlaAndFilterArgs {
  apiClient: KavachApiClient;
  apiBase: string;
  isDemoMode: boolean;
  user: UserSummary | null;
  savedFilters: FindingSavedFilter[];
  setLiveFindingsList: Dispatch<SetStateAction<FindingListItem[]>>;
  setLiveFindingsMeta: Dispatch<
    SetStateAction<{
      total: number;
      overdue_count: number;
      approaching_count: number;
      by_status: Record<string, number>;
    }>
  >;
  setSlaPolicy: Dispatch<SetStateAction<TenantSlaPolicy>>;
  setSavedFilters: Dispatch<SetStateAction<FindingSavedFilter[]>>;
}

export function useFindingSlaAndFilters({
  apiClient,
  apiBase,
  isDemoMode,
  user,
  savedFilters,
  setLiveFindingsList,
  setLiveFindingsMeta,
  setSlaPolicy,
  setSavedFilters,
}: FindingSlaAndFilterArgs) {
  const refreshFindings = useCallback(async () => {
    if (isDemoMode || !apiBase || !user) return;
    const [listRes, slaRes, filtersRes] = await Promise.allSettled([
      apiClient.requestJson<FindingListResponse>('/api/v1/findings?limit=200'),
      apiClient.requestJson<TenantSlaPolicy>('/api/v1/findings/sla-policy'),
      apiClient.requestJson<{ items: FindingSavedFilter[] }>('/api/v1/findings/saved-filters'),
    ]);
    if (listRes.status === 'fulfilled') {
      setLiveFindingsList(listRes.value.items);
      setLiveFindingsMeta({
        total: listRes.value.total,
        overdue_count: listRes.value.overdue_count,
        approaching_count: listRes.value.approaching_count,
        by_status: listRes.value.by_status,
      });
    }
    if (slaRes.status === 'fulfilled') setSlaPolicy(slaRes.value);
    if (filtersRes.status === 'fulfilled') setSavedFilters(filtersRes.value.items);
  }, [
    apiBase,
    apiClient,
    isDemoMode,
    setLiveFindingsList,
    setLiveFindingsMeta,
    setSavedFilters,
    setSlaPolicy,
    user,
  ]);

  const updateSlaPolicy = useCallback(
    async (payload: TenantSlaPolicyUpdate): Promise<TenantSlaPolicy> => {
      if (!user) throw new Error('Authentication required.');
      if (user.role !== 'admin') {
        throw new Error('Only tenant administrators may modify SLA policies.');
      }
      const errMsg = validateSlaPolicyUpdateClient(payload);
      if (errMsg) throw new Error(errMsg);
      if (!isDemoMode && apiBase) {
        const updated = await apiClient.requestJson<TenantSlaPolicy>(
          '/api/v1/findings/sla-policy',
          { method: 'PUT', json: payload },
        );
        setSlaPolicy(updated);
        await refreshFindings().catch(() => undefined);
        return updated;
      }
      const updated: TenantSlaPolicy = {
        tenant_id: user.organization_id,
        ...payload,
        is_custom: true,
        updated_at: new Date().toISOString(),
      };
      setSlaPolicy(updated);
      return updated;
    },
    [apiBase, apiClient, isDemoMode, refreshFindings, setSlaPolicy, user],
  );

  const createSavedFilter = useCallback(
    async (payload: {
      name: string;
      is_shared: boolean;
      filters: FindingFilterCriteria;
    }): Promise<FindingSavedFilter> => {
      if (!user) throw new Error('Authentication required.');
      const trimmed = payload.name.trim();
      if (!trimmed) throw new Error('Filter name cannot be empty.');
      if (!isDemoMode && apiBase) {
        const created = await apiClient.requestJson<FindingSavedFilter>(
          '/api/v1/findings/saved-filters',
          { method: 'POST', json: { ...payload, name: trimmed } },
        );
        setSavedFilters((prev) => [created, ...prev]);
        return created;
      }
      const now = new Date().toISOString();
      const created: FindingSavedFilter = {
        id: `fsf-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        owner_user_id: user.id,
        name: trimmed,
        is_shared: payload.is_shared && (user.role === 'admin' || user.role === 'analyst'),
        filters: payload.filters,
        created_at: now,
        updated_at: now,
      };
      setSavedFilters((prev) => [created, ...prev]);
      return created;
    },
    [apiBase, apiClient, isDemoMode, setSavedFilters, user],
  );

  const deleteSavedFilter = useCallback(
    async (filterId: string): Promise<void> => {
      if (!user) throw new Error('Authentication required.');
      if (!isDemoMode && apiBase) {
        await apiClient.request(`/api/v1/findings/saved-filters/${encodeURIComponent(filterId)}`, {
          method: 'DELETE',
        });
        setSavedFilters((prev) => prev.filter((f) => f.id !== filterId));
        return;
      }
      const target = savedFilters.find((f) => f.id === filterId);
      if (!target) throw new Error('Saved filter not found.');
      if (target.owner_user_id !== user.id && user.role !== 'admin') {
        throw new Error('Only the filter owner or a tenant_admin may delete this preset.');
      }
      setSavedFilters((prev) => prev.filter((f) => f.id !== filterId));
    },
    [apiBase, apiClient, isDemoMode, savedFilters, setSavedFilters, user],
  );

  return { refreshFindings, updateSlaPolicy, createSavedFilter, deleteSavedFilter };
}
