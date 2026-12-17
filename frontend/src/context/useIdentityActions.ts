import { useCallback, type Dispatch, type SetStateAction } from 'react';
import type { KavachApiClient } from '../api/client';
import { canMutateAssets } from '../lib/assetDomain';
import { reconcileFindingSourcesClient } from '../lib/identityDomain';
import type {
  AssetIdentifierItem,
  AssetMatchCandidateRecord,
  AssetMergeEventRecord,
  AssetRecord,
  AuditLogEntry,
  DeduplicatedFindingRecord,
  TenantSourcePriorityRecord,
  UserSummary,
} from '../types/api';

export interface IdentityHookArgs {
  apiClient: KavachApiClient;
  apiBase: string;
  user: UserSummary | null;
  assets: AssetRecord[];
  assetIdentifiers: AssetIdentifierItem[];
  matchCandidates: AssetMatchCandidateRecord[];
  sourcePriority: TenantSourcePriorityRecord;
  setAssets: Dispatch<SetStateAction<AssetRecord[]>>;
  setAssetIdentifiers: Dispatch<SetStateAction<AssetIdentifierItem[]>>;
  setMatchCandidates: Dispatch<SetStateAction<AssetMatchCandidateRecord[]>>;
  setMergeEvents: Dispatch<SetStateAction<AssetMergeEventRecord[]>>;
  setDeduplicatedFindings: Dispatch<SetStateAction<DeduplicatedFindingRecord[]>>;
  setSourcePriority: Dispatch<SetStateAction<TenantSourcePriorityRecord>>;
  appendAudit: (entry: Omit<AuditLogEntry, 'id' | 'created_at' | 'request_id'>) => void;
}

interface RawMatchCandidateAsset {
  id: string;
  name: string;
  hostname: string | null;
  ip: string | null;
  environment: string;
  owner_group_id: string;
  identifiers: AssetIdentifierItem[];
}

export function useIdentityActions(args: IdentityHookArgs) {
  const {
    apiClient,
    apiBase,
    user,
    assets,
    assetIdentifiers,
    matchCandidates,
    setAssets,
    setAssetIdentifiers,
    setMatchCandidates,
    setMergeEvents,
    setDeduplicatedFindings,
    setSourcePriority,
    appendAudit,
  } = args;

  const isDemoMode = import.meta.env.VITE_DEMO_MODE === 'true';

  const refreshIdentityData = useCallback(async () => {
    if (isDemoMode || !apiBase || !user) return;
    const [candRes, findRes, eventRes, prioRes] = await Promise.allSettled([
      apiClient.requestJson<{
        items: Array<{
          id: string;
          tenant_id: string;
          source_asset: RawMatchCandidateAsset | null;
          target_asset: RawMatchCandidateAsset | null;
          match_kind: string;
          match_value: string;
          confidence_tier: AssetMatchCandidateRecord['confidence_tier'];
          confidence_score: number;
          status: AssetMatchCandidateRecord['status'];
          reason: string;
          detected_source: string;
          resolved_by_user_id: string | null;
          resolved_at: string | null;
          created_at: string;
          updated_at: string;
        }>;
      }>('/api/v1/identity/match-candidates?limit=100'),
      apiClient.requestJson<{ items: DeduplicatedFindingRecord[] }>(
        '/api/v1/identity/findings?limit=200',
      ),
      apiClient.requestJson<
        Array<{
          id: string;
          tenant_id: string;
          action: 'merge' | 'split';
          primary_asset_id: string;
          secondary_asset_id: string;
          actor_user_id: string | null;
          reason: string | null;
          created_at: string;
        }>
      >('/api/v1/identity/merge-events?limit=100'),
      apiClient.requestJson<TenantSourcePriorityRecord>('/api/v1/identity/source-priority'),
    ]);

    if (candRes.status === 'fulfilled') {
      const normalized: AssetMatchCandidateRecord[] = [];
      for (const c of candRes.value.items) {
        if (!c.source_asset || !c.target_asset) continue;
        normalized.push({
          id: c.id,
          tenant_id: c.tenant_id,
          source_asset: { ...c.source_asset, type: 'host' },
          target_asset: { ...c.target_asset, type: 'host' },
          confidence_tier: c.confidence_tier,
          confidence_score: c.confidence_score,
          match_reason: c.reason,
          matched_identifiers: [
            { kind: c.match_kind, value: c.match_value, source: c.detected_source },
          ],
          status: c.status,
          resolution_note: null,
          resolved_by_user_id: c.resolved_by_user_id,
          resolved_at: c.resolved_at,
          created_at: c.created_at,
          updated_at: c.updated_at,
        });
      }
      setMatchCandidates(normalized);
    }
    if (findRes.status === 'fulfilled') setDeduplicatedFindings(findRes.value.items);
    if (eventRes.status === 'fulfilled') {
      setMergeEvents(
        eventRes.value.map((ev) => ({
          id: ev.id,
          tenant_id: ev.tenant_id,
          action: ev.action,
          source_asset_id: ev.secondary_asset_id,
          target_asset_id: ev.primary_asset_id,
          performed_by_user_id: ev.actor_user_id,
          performed_by_email: null,
          reason: ev.reason,
          details: {},
          created_at: ev.created_at,
        })),
      );
    }
    if (prioRes.status === 'fulfilled') setSourcePriority(prioRes.value);
  }, [
    apiBase,
    apiClient,
    isDemoMode,
    setDeduplicatedFindings,
    setMatchCandidates,
    setMergeEvents,
    setSourcePriority,
    user,
  ]);

  const loadAssetIdentifiers = useCallback(
    async (assetId: string): Promise<AssetIdentifierItem[]> => {
      if (!isDemoMode && apiBase) {
        const items = await apiClient.requestJson<AssetIdentifierItem[]>(
          `/api/v1/identity/assets/${encodeURIComponent(assetId)}/identifiers`,
        );
        setAssetIdentifiers((prev) => [...prev.filter((i) => i.asset_id !== assetId), ...items]);
        return items;
      }
      return assetIdentifiers.filter((i) => i.asset_id === assetId);
    },
    [apiBase, apiClient, assetIdentifiers, isDemoMode, setAssetIdentifiers],
  );

  const mergeAssets = useCallback(
    async (input: {
      source_asset_ids: string[];
      target_asset_id: string;
      reason?: string;
    }): Promise<{ findings_merged: number; identifiers_moved: number }> => {
      if (!user) throw new Error('Authentication required.');
      if (!canMutateAssets(user.role)) {
        throw new Error('Only administrators and security analysts can merge assets.');
      }
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<{
          findings_consolidated: number;
          identifiers_moved: number;
        }>('/api/v1/identity/assets/merge', {
          method: 'POST',
          json: input,
        });
        await refreshIdentityData();
        return {
          findings_merged: res.findings_consolidated,
          identifiers_moved: res.identifiers_moved,
        };
      }
      const target = assets.find((a) => a.id === input.target_asset_id && !a.deleted_at);
      if (!target) throw new Error('Target asset was not found.');
      const sourceIds = new Set(input.source_asset_ids.filter((id) => id !== target.id));
      if (sourceIds.size === 0) throw new Error('Select at least one source asset to merge.');
      const now = new Date().toISOString();
      let identifiersMoved = 0;
      setAssetIdentifiers((prev) =>
        prev.map((ident) => {
          if (!sourceIds.has(ident.asset_id)) return ident;
          identifiersMoved += 1;
          return { ...ident, asset_id: target.id, updated_at: now };
        }),
      );
      setAssets((prev) =>
        prev.map((a) => (sourceIds.has(a.id) ? { ...a, deleted_at: now, updated_at: now } : a)),
      );
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'asset.merged',
        target_type: 'asset',
        target_id: target.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { source_asset_ids: Array.from(sourceIds), target_asset_id: target.id },
      });
      return { findings_merged: 0, identifiers_moved: identifiersMoved };
    },
    [
      apiBase,
      apiClient,
      appendAudit,
      assets,
      isDemoMode,
      refreshIdentityData,
      setAssetIdentifiers,
      setAssets,
      user,
    ],
  );

  const resolveMatchCandidate = useCallback(
    async (
      candidateId: string,
      action: 'merge' | 'dismiss',
      note?: string,
    ): Promise<AssetMatchCandidateRecord> => {
      if (!user) throw new Error('Authentication required.');
      if (!canMutateAssets(user.role)) {
        throw new Error('Only administrators and security analysts can resolve match candidates.');
      }
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<AssetMatchCandidateRecord>(
          `/api/v1/identity/match-candidates/${encodeURIComponent(candidateId)}/resolve`,
          {
            method: 'POST',
            json: {
              action: action === 'merge' ? 'approve_merge' : 'dismiss',
              reason: note || null,
            },
          },
        );
        await refreshIdentityData();
        return res;
      }
      const candidate = matchCandidates.find((c) => c.id === candidateId);
      if (!candidate) throw new Error('Match candidate not found.');
      if (action === 'merge') {
        await mergeAssets({
          source_asset_ids: [candidate.source_asset.id],
          target_asset_id: candidate.target_asset.id,
          reason: note || `Approved match candidate (${candidate.confidence_tier})`,
        });
      }
      const now = new Date().toISOString();
      const updated: AssetMatchCandidateRecord = {
        ...candidate,
        status: action === 'merge' ? 'merged' : 'dismissed',
        resolution_note: note ?? null,
        resolved_by_user_id: user.id,
        resolved_at: now,
        updated_at: now,
      };
      setMatchCandidates((prev) => prev.map((c) => (c.id === candidateId ? updated : c)));
      return updated;
    },
    [
      apiBase,
      apiClient,
      isDemoMode,
      matchCandidates,
      mergeAssets,
      refreshIdentityData,
      setMatchCandidates,
      user,
    ],
  );

  const splitAsset = useCallback(
    async (
      assetId: string,
      input: {
        new_asset_name: string;
        identifier_ids: string[];
        sources_to_move: string[];
        reason?: string;
      },
    ): Promise<{ new_asset_id: string; identifiers_moved: number }> => {
      if (!user) throw new Error('Authentication required.');
      if (!canMutateAssets(user.role)) {
        throw new Error('Only administrators and security analysts can split assets.');
      }
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<{
          new_asset_id: string;
          identifiers_moved: number;
        }>(`/api/v1/identity/assets/${encodeURIComponent(assetId)}/split`, {
          method: 'POST',
          json: input,
        });
        await refreshIdentityData();
        return res;
      }
      const sourceAsset = assets.find((a) => a.id === assetId && !a.deleted_at);
      if (!sourceAsset) throw new Error('Source asset was not found.');
      const trimmedName = input.new_asset_name.trim();
      if (!trimmedName) throw new Error('New asset name is required.');
      const now = new Date().toISOString();
      const newAssetId = `split-${Date.now().toString(36)}`;
      setAssets((prev) => [
        { ...sourceAsset, id: newAssetId, name: trimmedName, created_at: now, updated_at: now },
        ...prev,
      ]);
      return { new_asset_id: newAssetId, identifiers_moved: input.identifier_ids.length };
    },
    [apiBase, apiClient, assets, isDemoMode, refreshIdentityData, setAssets, user],
  );

  const updateSourcePriority = useCallback(
    async (sourceOrder: string[]): Promise<TenantSourcePriorityRecord> => {
      if (!user) throw new Error('Authentication required.');
      if (user.role !== 'admin')
        throw new Error('Only tenant administrators can update source priority.');
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<TenantSourcePriorityRecord>(
          '/api/v1/identity/source-priority',
          { method: 'PUT', json: { source_order: sourceOrder } },
        );
        setSourcePriority(res);
        await refreshIdentityData();
        return res;
      }
      const updated: TenantSourcePriorityRecord = {
        tenant_id: user.organization_id,
        source_order: [...sourceOrder],
        updated_by_user_id: user.id,
        updated_at: new Date().toISOString(),
      };
      setSourcePriority(updated);
      setDeduplicatedFindings((prev) =>
        prev.map((f) => ({ ...f, ...reconcileFindingSourcesClient(f.sources, sourceOrder) })),
      );
      return updated;
    },
    [
      apiBase,
      apiClient,
      isDemoMode,
      refreshIdentityData,
      setDeduplicatedFindings,
      setSourcePriority,
      user,
    ],
  );

  return {
    refreshIdentityData,
    loadAssetIdentifiers,
    mergeAssets,
    resolveMatchCandidate,
    splitAsset,
    updateSourcePriority,
  };
}
