import { useCallback, useEffect, useRef, useState } from 'react';
import { ArrowLeft, RefreshCw } from 'lucide-react';
import type { KavachApiClient } from '../api/client';
import { FINDING_STATUS_LABELS } from '../lib/findingDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type {
  ExceptionType,
  FindingDetail,
  FindingStatus,
  FindingTicket,
  TeamRecord,
  TicketingProvider,
  UserSummary,
} from '../types/api';
import { FindingDetailView } from './FindingDetailView';

interface FindingDetailContainerProps {
  findingId: string;
  apiClient: KavachApiClient;
  isLiveBackend: boolean;
  user: UserSummary | null;
  users: readonly UserSummary[];
  teams: readonly TeamRecord[];
  findingTickets: readonly FindingTicket[];
  isAdmin: boolean;
  canCreateTicket: boolean;
  isSweeping: boolean;
  loadFindingDetail: (findingId: string) => Promise<FindingDetail>;
  refreshFindings: () => Promise<void>;
  listFindingTickets: (findingId: string) => Promise<FindingTicket[]>;
  transitionFinding: (
    findingId: string,
    status: FindingStatus,
    note?: string | null,
  ) => Promise<unknown>;
  triggerFindingVerification: (findingId: string) => Promise<unknown>;
  simulateFindingVerificationOutcome: (
    findingId: string,
    outcome: 'verified' | 'regressed',
  ) => Promise<unknown>;
  assignFinding: (
    findingId: string,
    payload: { assigned_to_user_id: string | null; assigned_to_group_id: string | null },
  ) => Promise<unknown>;
  createFindingTicket: (
    findingId: string,
    payload: { provider: TicketingProvider },
  ) => Promise<FindingTicket>;
  addFindingComment: (findingId: string, body: string) => Promise<unknown>;
  uploadFindingAttachment: (findingId: string, file: File) => Promise<unknown>;
  downloadFindingAttachment: (findingId: string, attId: string, filename: string) => Promise<void>;
  requestFindingException: (
    findingId: string,
    payload: { exception_type: ExceptionType; reason: string; expires_at: string },
  ) => Promise<unknown>;
  decideFindingException: (
    findingId: string,
    exceptionId: string,
    payload: { approve: boolean; decision_note?: string | null },
  ) => Promise<unknown>;
  onRunSweep: () => Promise<void>;
  onBack: () => void;
}

export function FindingDetailContainer({
  findingId,
  apiClient,
  isLiveBackend,
  user,
  users,
  teams,
  findingTickets,
  isAdmin,
  canCreateTicket,
  isSweeping,
  loadFindingDetail,
  refreshFindings,
  listFindingTickets,
  transitionFinding,
  triggerFindingVerification,
  simulateFindingVerificationOutcome,
  assignFinding,
  createFindingTicket,
  addFindingComment,
  uploadFindingAttachment,
  downloadFindingAttachment,
  requestFindingException,
  decideFindingException,
  onRunSweep,
  onBack,
}: FindingDetailContainerProps) {
  const [detail, setDetail] = useState<FindingDetail | null>(null);
  const [isLoadingDetail, setIsLoadingDetail] = useState(false);
  const [assignUserId, setAssignUserId] = useState('');
  const [assignGroupId, setAssignGroupId] = useState('');
  const [isDetailBusy, setIsDetailBusy] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const reloadDetail = useCallback(
    async (id: string) => {
      const [loaded] = await Promise.all([loadFindingDetail(id), listFindingTickets(id)]);
      setDetail(loaded);
      setAssignUserId(loaded.assigned_to_user_id ?? '');
      setAssignGroupId(loaded.assigned_to_group_id ?? '');
    },
    [listFindingTickets, loadFindingDetail],
  );

  const reloadDetailRef = useRef(reloadDetail);
  reloadDetailRef.current = reloadDetail;

  useEffect(() => {
    let cancelled = false;
    setIsLoadingDetail(true);
    setErrorMessage(null);
    void reloadDetailRef
      .current(findingId)
      .catch((err: unknown) => {
        if (!cancelled) setErrorMessage(extractApiErrorMessage(err));
      })
      .finally(() => {
        if (!cancelled) setIsLoadingDetail(false);
      });
    return () => {
      cancelled = true;
    };
  }, [findingId]);

  // Keep demo detail view in sync after async context state commits (comments, exceptions, sweeps).
  useEffect(() => {
    if (isLiveBackend) return;
    let cancelled = false;
    void loadFindingDetail(findingId)
      .then((fresh) => {
        if (!cancelled) {
          setDetail(fresh);
          setAssignUserId(fresh.assigned_to_user_id ?? '');
          setAssignGroupId(fresh.assigned_to_group_id ?? '');
        }
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [findingId, isLiveBackend, loadFindingDetail]);

  const isFindingDetail = (value: unknown): value is FindingDetail =>
    Boolean(
      value &&
        typeof value === 'object' &&
        'id' in value &&
        'status' in value &&
        'activities' in value,
    );

  const runDetailMutation = async (action: () => Promise<unknown>, successMsg?: string) => {
    setIsDetailBusy(true);
    setErrorMessage(null);
    if (successMsg) setStatusMessage(null);
    try {
      const result = await action();
      if (isFindingDetail(result)) {
        setDetail(result);
        setAssignUserId(result.assigned_to_user_id ?? '');
        setAssignGroupId(result.assigned_to_group_id ?? '');
        await listFindingTickets(findingId);
      } else if (isLiveBackend) {
        await reloadDetail(findingId);
      } else {
        await listFindingTickets(findingId);
      }
      if (successMsg) setStatusMessage(successMsg);
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setIsDetailBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex min-h-10 shrink-0 items-center gap-2 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Back to Findings Queue</span>
        </button>
        {isAdmin && (
          <button
            type="button"
            onClick={() => void onRunSweep().then(() => reloadDetail(findingId))}
            disabled={isSweeping}
            className="inline-flex min-h-10 shrink-0 items-center gap-2 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${isSweeping ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>Run SLA &amp; Expiry Check</span>
          </button>
        )}
      </div>

      {statusMessage && (
        <div
          role="status"
          className="rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900"
        >
          {statusMessage}
        </div>
      )}
      {errorMessage && (
        <div
          role="alert"
          className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-900"
        >
          {errorMessage}
        </div>
      )}

      {isLoadingDetail || !detail ? (
        <div className="rounded-lg border border-slate-200 bg-white p-8 text-sm text-slate-600">
          Loading finding remediation detail...
        </div>
      ) : (
        <FindingDetailView
          detail={detail}
          apiClient={apiClient}
          isLiveBackend={isLiveBackend}
          canManageVex={user?.role === 'admin' || user?.role === 'analyst'}
          user={user}
          users={users}
          teams={teams}
          findingTickets={findingTickets}
          canCreateTicket={canCreateTicket}
          isDetailBusy={isDetailBusy}
          assignUserId={assignUserId}
          assignGroupId={assignGroupId}
          onChangeAssignUserId={setAssignUserId}
          onChangeAssignGroupId={setAssignGroupId}
          onTransition={(nextStatus, note) =>
            runDetailMutation(
              () => transitionFinding(detail.id, nextStatus, note),
              `Finding transitioned to ${FINDING_STATUS_LABELS[nextStatus]}.`,
            )
          }
          onTriggerVerification={() =>
            runDetailMutation(
              () => triggerFindingVerification(detail.id),
              'Targeted verification check scheduled.',
            )
          }
          onSimulateVerificationOutcome={(outcome) =>
            runDetailMutation(
              () => simulateFindingVerificationOutcome(detail.id, outcome),
              outcome === 'verified'
                ? 'Verification passed: finding automatically transitioned to Verified.'
                : 'Regression detected: finding automatically reopened and SLA recomputed.',
            )
          }
          onAssign={(event) => {
            event.preventDefault();
            return runDetailMutation(
              () =>
                assignFinding(detail.id, {
                  assigned_to_user_id: assignUserId || null,
                  assigned_to_group_id: assignGroupId || null,
                }),
              'Finding assignment updated.',
            );
          }}
          onCreateTicket={(provider) =>
            runDetailMutation(async () => {
              const created = await createFindingTicket(detail.id, { provider });
              setStatusMessage(
                `${provider === 'jira' ? 'Jira' : 'ServiceNow'} ticket ${created.external_ticket_key} linked with two-way sync.`,
              );
            })
          }
          onAddComment={(body) =>
            runDetailMutation(async () => {
              await addFindingComment(detail.id, body);
            })
          }
          onUploadAttachment={(file) =>
            runDetailMutation(async () => {
              await uploadFindingAttachment(detail.id, file);
            }, `Uploaded attachment "${file.name}".`)
          }
          onDownloadAttachment={async (attId, filename) => {
            try {
              await downloadFindingAttachment(detail.id, attId, filename);
            } catch (err) {
              setErrorMessage(extractApiErrorMessage(err));
            }
          }}
          onRequestException={(payload) =>
            runDetailMutation(async () => {
              await requestFindingException(detail.id, payload);
            }, 'Exception request submitted for peer approval.')
          }
          onDecideException={(exId, approve, note) =>
            runDetailMutation(
              async () => {
                await decideFindingException(detail.id, exId, { approve, decision_note: note });
              },
              approve ? 'Exception approved and finding updated.' : 'Exception rejected.',
            )
          }
          onVexChanged={async () => {
            await Promise.all([reloadDetail(detail.id), refreshFindings().catch(() => undefined)]);
          }}
        />
      )}
    </div>
  );
}
