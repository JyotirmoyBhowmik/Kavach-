import { useCallback, type Dispatch, type SetStateAction } from 'react';
import type { KavachApiClient } from '../api/client';
import { canCommentOrAttach, canDecideException, canRequestException } from '../lib/findingDomain';
import type {
  AuditLogEntry,
  DemoFindingWorkflowStateSeed,
  ExceptionType,
  FindingActivity,
  FindingAttachment,
  FindingComment,
  FindingException,
  FindingListItem,
  FindingStatus,
  UserSummary,
} from '../types/api';

export interface FindingCollaborationHookArgs {
  apiClient: KavachApiClient;
  apiBase: string;
  user: UserSummary | null;
  demoFindingsItems: FindingListItem[];
  demoFindingExceptions: FindingException[];
  setDemoFindingComments: Dispatch<SetStateAction<FindingComment[]>>;
  setDemoFindingAttachments: Dispatch<SetStateAction<FindingAttachment[]>>;
  setDemoFindingExceptions: Dispatch<SetStateAction<FindingException[]>>;
  setDemoFindingActivities: Dispatch<SetStateAction<FindingActivity[]>>;
  setDemoWorkflowOverrides: Dispatch<SetStateAction<Record<string, DemoFindingWorkflowStateSeed>>>;
  refreshFindings: () => Promise<void>;
  appendAudit: (entry: Omit<AuditLogEntry, 'id' | 'created_at' | 'request_id'>) => void;
}

export function useFindingCollaborationActions(args: FindingCollaborationHookArgs) {
  const {
    apiClient,
    apiBase,
    user,
    demoFindingsItems,
    demoFindingExceptions,
    setDemoFindingComments,
    setDemoFindingAttachments,
    setDemoFindingExceptions,
    setDemoFindingActivities,
    setDemoWorkflowOverrides,
    refreshFindings,
    appendAudit,
  } = args;

  const isDemoMode = import.meta.env.VITE_DEMO_MODE === 'true';

  const addFindingComment = useCallback(
    async (findingId: string, body: string): Promise<FindingComment> => {
      if (!user) throw new Error('Authentication required.');
      const trimmed = body.trim();
      if (!trimmed) throw new Error('Comment cannot be empty.');
      if (!isDemoMode && apiBase) {
        const created = await apiClient.requestJson<FindingComment>(
          `/api/v1/findings/${encodeURIComponent(findingId)}/comments`,
          { method: 'POST', json: { body: trimmed } },
        );
        await refreshFindings().catch(() => undefined);
        return created;
      }
      if (!canCommentOrAttach(user.role)) {
        throw new Error(`Role '${user.role}' is read-only and cannot post comments.`);
      }
      const now = new Date().toISOString();
      const comment: FindingComment = {
        id: `fc-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        finding_id: findingId,
        author_user_id: user.id,
        author_email: user.email,
        body: trimmed,
        created_at: now,
        updated_at: now,
      };
      setDemoFindingComments((prev) => [...prev, comment]);
      setDemoFindingActivities((prev) => [
        {
          id: `act-${Date.now().toString(36)}`,
          tenant_id: user.organization_id,
          finding_id: findingId,
          actor_user_id: user.id,
          actor_email: user.email,
          event_type: 'comment_added',
          from_status: null,
          to_status: null,
          summary: `${user.email} added a remediation comment`,
          details: { comment_id: comment.id },
          created_at: now,
        },
        ...prev,
      ]);
      return comment;
    },
    [
      apiBase,
      apiClient,
      isDemoMode,
      refreshFindings,
      setDemoFindingActivities,
      setDemoFindingComments,
      user,
    ],
  );

  const uploadFindingAttachment = useCallback(
    async (findingId: string, file: File): Promise<FindingAttachment> => {
      if (!user) throw new Error('Authentication required.');
      if (file.size <= 0) throw new Error('Uploaded file cannot be empty.');
      if (file.size > 2 * 1024 * 1024) throw new Error('Attachment exceeds the 2 MiB limit.');
      if (!isDemoMode && apiBase) {
        const formData = new FormData();
        formData.append('file', file);
        const created = await apiClient.requestJson<FindingAttachment>(
          `/api/v1/findings/${encodeURIComponent(findingId)}/attachments`,
          { method: 'POST', body: formData },
        );
        await refreshFindings().catch(() => undefined);
        return created;
      }
      if (!canCommentOrAttach(user.role)) {
        throw new Error(`Role '${user.role}' is read-only and cannot upload attachments.`);
      }
      const allowedExt = new Set([
        '.txt',
        '.log',
        '.json',
        '.csv',
        '.pdf',
        '.png',
        '.jpg',
        '.jpeg',
        '.md',
      ]);
      const extMatch = file.name.toLowerCase().match(/\.[a-z0-9]+$/);
      if (!extMatch || !allowedExt.has(extMatch[0])) {
        throw new Error(
          'Unsupported attachment extension. Allowed: txt, log, json, csv, pdf, png, jpg, md.',
        );
      }
      const now = new Date().toISOString();
      const id = `fa-${Date.now().toString(36)}`;
      const attachment: FindingAttachment = {
        id,
        tenant_id: user.organization_id,
        finding_id: findingId,
        uploaded_by_user_id: user.id,
        uploaded_by_email: user.email,
        filename: file.name,
        content_type: file.type || 'application/octet-stream',
        size_bytes: file.size,
        sha256: id.padEnd(64, '0'),
        download_url: `/api/v1/findings/${findingId}/attachments/${id}/download`,
        created_at: now,
      };
      setDemoFindingAttachments((prev) => [attachment, ...prev]);
      return attachment;
    },
    [apiBase, apiClient, isDemoMode, refreshFindings, setDemoFindingAttachments, user],
  );

  const downloadFindingAttachment = useCallback(
    async (findingId: string, attachmentId: string, filename: string): Promise<void> => {
      if (!user) throw new Error('Authentication required.');
      let blob: Blob;
      if (!isDemoMode && apiBase) {
        const res = await apiClient.request(
          `/api/v1/findings/${encodeURIComponent(findingId)}/attachments/${encodeURIComponent(attachmentId)}/download`,
        );
        if (!res.ok) throw new Error(`Attachment download failed (${String(res.status)}).`);
        blob = await res.blob();
      } else {
        blob = new Blob(
          [
            `Kavach Remediation Evidence\nFinding: ${findingId}\nAttachment: ${filename}\nExported at: ${new Date().toISOString()}\n`,
          ],
          { type: 'text/plain;charset=utf-8' },
        );
      }
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    },
    [apiBase, apiClient, isDemoMode, user],
  );

  const requestFindingException = useCallback(
    async (
      findingId: string,
      payload: { exception_type: ExceptionType; reason: string; expires_at: string },
    ): Promise<FindingException> => {
      if (!user) throw new Error('Authentication required.');
      if (!payload.reason.trim() || payload.reason.trim().length < 5) {
        throw new Error('Provide an exception justification of at least 5 characters.');
      }
      if (!isDemoMode && apiBase) {
        const created = await apiClient.requestJson<FindingException>(
          `/api/v1/findings/${encodeURIComponent(findingId)}/exceptions`,
          { method: 'POST', json: payload },
        );
        await refreshFindings().catch(() => undefined);
        return created;
      }
      if (!canRequestException(user.role)) {
        throw new Error(`Role '${user.role}' cannot request remediation exceptions.`);
      }
      const expMs = Date.parse(payload.expires_at);
      if (!Number.isFinite(expMs) || expMs <= Date.now()) {
        throw new Error('Exception expiry timestamp must be in the future.');
      }
      const now = new Date().toISOString();
      const ex: FindingException = {
        id: `fe-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        finding_id: findingId,
        exception_type: payload.exception_type,
        status: 'pending',
        reason: payload.reason.trim(),
        requested_by_user_id: user.id,
        requested_by_email: user.email,
        approved_by_user_id: null,
        approved_by_email: null,
        decision_note: null,
        decided_at: null,
        expires_at: new Date(expMs).toISOString(),
        expired_reopened_at: null,
        created_at: now,
        updated_at: now,
      };
      setDemoFindingExceptions((prev) => [ex, ...prev]);
      return ex;
    },
    [apiBase, apiClient, isDemoMode, refreshFindings, setDemoFindingExceptions, user],
  );

  const decideFindingException = useCallback(
    async (
      findingId: string,
      exceptionId: string,
      payload: { approve: boolean; decision_note?: string | null },
    ): Promise<FindingException> => {
      if (!user) throw new Error('Authentication required.');
      if (!isDemoMode && apiBase) {
        const decided = await apiClient.requestJson<FindingException>(
          `/api/v1/findings/${encodeURIComponent(findingId)}/exceptions/${encodeURIComponent(exceptionId)}/decide`,
          {
            method: 'POST',
            json: {
              decision: payload.approve ? 'approve' : 'reject',
              note: payload.decision_note?.trim() || null,
            },
          },
        );
        await refreshFindings().catch(() => undefined);
        return decided;
      }
      const existing = demoFindingExceptions.find(
        (e) => e.id === exceptionId && e.finding_id === findingId,
      );
      if (!existing) throw new Error('Exception request was not found.');
      if (existing.status !== 'pending') throw new Error('Exception has already been decided.');
      const check = canDecideException(user.role, user.id, existing.requested_by_user_id);
      if (!check.allowed) throw new Error(check.reason ?? 'Forbidden.');
      const now = new Date().toISOString();
      const updated: FindingException = {
        ...existing,
        status: payload.approve ? 'approved' : 'rejected',
        approved_by_user_id: user.id,
        approved_by_email: user.email,
        decision_note: payload.decision_note?.trim() || null,
        decided_at: now,
        updated_at: now,
      };
      setDemoFindingExceptions((prev) => prev.map((e) => (e.id === exceptionId ? updated : e)));
      const currentItem = demoFindingsItems.find((f) => f.id === findingId);
      if (payload.approve && currentItem) {
        const nextStatus: FindingStatus = existing.exception_type;
        setDemoWorkflowOverrides((prev) => ({
          ...prev,
          [findingId]: {
            finding_id: findingId,
            status: nextStatus,
            assigned_to_user_id: currentItem.assigned_to_user_id,
            assigned_to_group_id: currentItem.assigned_to_group_id,
            assigned_at: currentItem.assigned_at,
            fixed_at: currentItem.fixed_at,
            verified_at: currentItem.verified_at,
            reopened_count: currentItem.reopened_count,
            verification_status: 'none',
          },
        }));
      }
      setDemoFindingActivities((prev) => [
        {
          id: `act-ex-${Date.now().toString(36)}`,
          tenant_id: user.organization_id,
          finding_id: findingId,
          actor_user_id: user.id,
          actor_email: user.email,
          event_type: payload.approve ? 'exception_approved' : 'exception_rejected',
          from_status: currentItem?.status ?? null,
          to_status: payload.approve ? existing.exception_type : (currentItem?.status ?? null),
          summary: `${payload.approve ? 'Approved' : 'Rejected'} ${existing.exception_type} exception`,
          details: {
            evidence: {
              exception_id: exceptionId,
              exception_type: existing.exception_type,
              expires_at: existing.expires_at,
              approved_by: user.email,
              requested_by: existing.requested_by_email,
              decision_note: payload.decision_note?.trim() || null,
            },
          },
          created_at: now,
        },
        ...prev,
      ]);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: payload.approve ? 'finding.exception_approved' : 'finding.exception_rejected',
        target_type: 'finding_exception',
        target_id: exceptionId,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { finding_id: findingId, exception_type: existing.exception_type },
      });
      return updated;
    },
    [
      apiBase,
      apiClient,
      appendAudit,
      demoFindingExceptions,
      demoFindingsItems,
      isDemoMode,
      refreshFindings,
      setDemoFindingActivities,
      setDemoFindingExceptions,
      setDemoWorkflowOverrides,
      user,
    ],
  );

  return {
    addFindingComment,
    uploadFindingAttachment,
    downloadFindingAttachment,
    requestFindingException,
    decideFindingException,
  };
}
