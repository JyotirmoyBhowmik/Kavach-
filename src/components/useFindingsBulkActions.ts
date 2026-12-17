import { useState, type Dispatch, type SetStateAction } from 'react';
import { FINDING_STATUS_LABELS } from '../lib/findingDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type {
  FindingBulkActionInput,
  FindingBulkActionResponse,
  FindingStatus,
  RemediationSweepSummary,
} from '../types/api';

interface FindingsBulkArgs {
  selectedIds: Set<string>;
  bulkStatus: FindingStatus;
  bulkAssignUserId: string;
  bulkAssignGroupId: string;
  setSelectedIds: Dispatch<SetStateAction<Set<string>>>;
  setStatusMessage: Dispatch<SetStateAction<string | null>>;
  setErrorMessage: Dispatch<SetStateAction<string | null>>;
  bulkFindingAction: (payload: FindingBulkActionInput) => Promise<FindingBulkActionResponse>;
  triggerRemediationSweep: () => Promise<RemediationSweepSummary>;
}

export function useFindingsBulkActions({
  selectedIds,
  bulkStatus,
  bulkAssignUserId,
  bulkAssignGroupId,
  setSelectedIds,
  setStatusMessage,
  setErrorMessage,
  bulkFindingAction,
  triggerRemediationSweep,
}: FindingsBulkArgs) {
  const [isBulkBusy, setIsBulkBusy] = useState(false);
  const [isSweeping, setIsSweeping] = useState(false);

  const handleBulkTransition = async () => {
    if (selectedIds.size === 0) return;
    setIsBulkBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const res = await bulkFindingAction({
        finding_ids: Array.from(selectedIds),
        action: 'transition',
        status: bulkStatus,
      });
      setStatusMessage(
        `Bulk transition to ${FINDING_STATUS_LABELS[bulkStatus]}: ${String(res.succeeded_count)} succeeded, ${String(res.failed_count)} failed.`,
      );
      if (res.failed_count > 0) {
        const firstErr = res.results.find((r) => !r.success)?.error;
        if (firstErr) setErrorMessage(firstErr);
      }
      setSelectedIds(new Set());
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setIsBulkBusy(false);
    }
  };

  const handleBulkAssign = async () => {
    if (selectedIds.size === 0) return;
    setIsBulkBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const res = await bulkFindingAction({
        finding_ids: Array.from(selectedIds),
        action: 'assign',
        assigned_to_user_id: bulkAssignUserId || null,
        assigned_to_group_id: bulkAssignGroupId || null,
      });
      setStatusMessage(
        `Bulk assignment completed: ${String(res.succeeded_count)} succeeded, ${String(res.failed_count)} failed.`,
      );
      setSelectedIds(new Set());
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setIsBulkBusy(false);
    }
  };

  const handleRunSweep = async () => {
    setIsSweeping(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const summary = await triggerRemediationSweep();
      setStatusMessage(
        `Sweep completed: ${String(summary.expired_exceptions_reopened)} expired exceptions reopened · ${String(summary.sla_approaching_notified)} approaching · ${String(summary.sla_breached_notified)} overdue.`,
      );
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setIsSweeping(false);
    }
  };

  return { isBulkBusy, isSweeping, handleBulkTransition, handleBulkAssign, handleRunSweep };
}
