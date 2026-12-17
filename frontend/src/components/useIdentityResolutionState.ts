import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { useAuth } from '../context/AuthContext';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type { AssetIdentifierItem } from '../types/api';

export function useIdentityResolutionState() {
  const {
    user,
    assets,
    assetIdentifiers,
    matchCandidates,
    mergeEvents,
    deduplicatedFindings,
    sourcePriority,
    refreshIdentityData,
    loadAssetIdentifiers,
    resolveMatchCandidate,
    mergeAssets,
    splitAsset,
    updateSourcePriority,
  } = useAuth();

  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);

  const [candidateNotes, setCandidateNotes] = useState<Record<string, string>>({});
  const [mergeSourceIds, setMergeSourceIds] = useState<string[]>([]);
  const [mergeTargetId, setMergeTargetId] = useState<string>('');
  const [mergeReason, setMergeReason] = useState('');

  const [splitAssetId, setSplitAssetId] = useState<string>('');
  const [splitLoadedIdentifiers, setSplitLoadedIdentifiers] = useState<AssetIdentifierItem[]>([]);
  const [splitSelectedIdentIds, setSplitSelectedIdentIds] = useState<string[]>([]);
  const [splitSelectedSources, setSplitSelectedSources] = useState<string[]>([]);
  const [splitNewName, setSplitNewName] = useState('');
  const [splitReason, setSplitReason] = useState('');
  const [priorityDraft, setPriorityDraft] = useState<string[]>(sourcePriority.source_order);

  useEffect(() => {
    setPriorityDraft(sourcePriority.source_order);
  }, [sourcePriority.source_order]);

  const loadData = useCallback(async () => {
    setLoading(true);
    setErrorMessage(null);
    try {
      await refreshIdentityData();
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [refreshIdentityData]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useEffect(() => {
    if (!splitAssetId) {
      setSplitLoadedIdentifiers([]);
      setSplitSelectedIdentIds([]);
      setSplitSelectedSources([]);
      return;
    }
    let cancelled = false;
    void loadAssetIdentifiers(splitAssetId)
      .then((items) => {
        if (!cancelled) {
          setSplitLoadedIdentifiers(items);
          setSplitSelectedIdentIds([]);
          setSplitSelectedSources([]);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setErrorMessage(extractApiErrorMessage(err));
          setSplitLoadedIdentifiers(
            assetIdentifiers.filter((item) => item.asset_id === splitAssetId),
          );
        }
      });
    return () => {
      cancelled = true;
    };
  }, [assetIdentifiers, loadAssetIdentifiers, splitAssetId]);

  const handleResolveCandidate = async (candidateId: string, action: 'merge' | 'dismiss') => {
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      await resolveMatchCandidate(candidateId, action, candidateNotes[candidateId] || undefined);
      setStatusMessage(
        action === 'merge'
          ? 'Match candidate approved — assets merged and logged to the audit trail.'
          : 'Match candidate dismissed — assets kept separate.',
      );
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleManualMerge = async (e: FormEvent) => {
    e.preventDefault();
    if (!mergeTargetId || mergeSourceIds.length === 0) {
      setErrorMessage('Select a target asset and at least one source asset to merge.');
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const result = await mergeAssets({
        source_asset_ids: mergeSourceIds,
        target_asset_id: mergeTargetId,
        reason: mergeReason.trim() || undefined,
      });
      setMergeSourceIds([]);
      setMergeReason('');
      setStatusMessage(
        `Merged ${String(mergeSourceIds.length)} asset(s): moved ${String(result.identifiers_moved)} identifier(s) and consolidated ${String(result.findings_merged)} finding(s).`,
      );
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleManualSplit = async (e: FormEvent) => {
    e.preventDefault();
    if (!splitAssetId || !splitNewName.trim()) {
      setErrorMessage('Choose an asset and provide a name for the split asset.');
      return;
    }
    if (splitSelectedIdentIds.length === 0 && splitSelectedSources.length === 0) {
      setErrorMessage('Select at least one identifier or source to move to the new asset.');
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const result = await splitAsset(splitAssetId, {
        new_asset_name: splitNewName.trim(),
        identifier_ids: splitSelectedIdentIds,
        sources_to_move: splitSelectedSources,
        reason: splitReason.trim() || undefined,
      });
      setSplitNewName('');
      setSplitReason('');
      setSplitSelectedIdentIds([]);
      setSplitSelectedSources([]);
      setStatusMessage(
        `Split asset created ("${splitNewName.trim()}") with ${String(result.identifiers_moved)} moved identifier(s).`,
      );
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSavePriority = async () => {
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      await updateSourcePriority(priorityDraft);
      setStatusMessage('Tenant source priority updated and canonical findings re-reconciled.');
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return {
    user,
    assets,
    matchCandidates,
    mergeEvents,
    deduplicatedFindings,
    sourcePriority,
    statusMessage,
    setStatusMessage,
    errorMessage,
    setErrorMessage,
    loading,
    busy,
    candidateNotes,
    setCandidateNotes,
    mergeSourceIds,
    setMergeSourceIds,
    mergeTargetId,
    setMergeTargetId,
    mergeReason,
    setMergeReason,
    splitAssetId,
    setSplitAssetId,
    splitLoadedIdentifiers,
    splitSelectedIdentIds,
    setSplitSelectedIdentIds,
    splitSelectedSources,
    setSplitSelectedSources,
    splitNewName,
    setSplitNewName,
    splitReason,
    setSplitReason,
    priorityDraft,
    setPriorityDraft,
    loadData,
    handleResolveCandidate,
    handleManualMerge,
    handleManualSplit,
    handleSavePriority,
  };
}
