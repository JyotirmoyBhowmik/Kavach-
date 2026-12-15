import { useEffect, useMemo, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  Bell,
  Bookmark,
  Check,
  CheckCircle2,
  Columns3,
  Download,
  FileText,
  ListFilter,
  MessageSquare,
  Paperclip,
  RefreshCw,
  Search,
  Send,
  SlidersHorizontal,
  Ticket,
  Trash2,
  UserPlus,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import {
  allowedTransitionsForRole,
  canAssignFindings,
  canDecideException,
  FILTER_SEVERITIES_LIST,
  FINDING_STATUS_LABELS,
  filterFindingsClient,
  validateSlackWebhookClient,
  validateSlaPolicyUpdateClient,
  WORKFLOW_KANBAN_STATUSES,
} from '../lib/findingDomain';
import { formatSourceDisplayName } from '../lib/identityDomain';
import type {
  ExceptionType,
  FindingDetail,
  FindingFilterCriteria,
  FindingListItem,
  FindingStatus,
  Severity,
  TenantNotificationChannelUpdate,
  TenantSlaPolicyUpdate,
  TicketingProvider,
} from '../types/api';

type WorkspaceTab = 'list' | 'kanban' | 'inbox' | 'settings';

const SEVERITY_TEXT_STYLES: Record<Severity, string> = {
  critical: 'text-red-700 font-semibold',
  high: 'text-orange-700 font-semibold',
  medium: 'text-amber-700 font-medium',
  low: 'text-slate-700',
  info: 'text-slate-500',
};

const SLA_TEXT_STYLES: Record<string, string> = {
  overdue: 'text-red-700 font-semibold',
  approaching: 'text-amber-700 font-semibold',
  ok: 'text-emerald-700',
  closed: 'text-slate-500',
  none: 'text-slate-400',
};

const FACTOR_BAR_STYLES: Record<string, string> = {
  cvss: 'bg-slate-900',
  epss: 'bg-orange-600',
  kev: 'bg-red-600',
  vendor_score: 'bg-indigo-600',
  asset_criticality: 'bg-teal-600',
  internet_exposure: 'bg-amber-600',
};

function formatDateTime(iso: string | null): string {
  if (!iso) return '—';
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return iso;
  return new Date(parsed).toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function formatShortDate(iso: string | null): string {
  if (!iso) return '—';
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return iso;
  return new Date(parsed).toLocaleDateString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });
}

function formatSlaCountdown(item: FindingListItem): string {
  if (item.sla_status === 'closed') return 'Closed';
  if (!item.sla_due || item.hours_remaining === null) return 'No SLA';
  const absHours = Math.abs(item.hours_remaining);
  const label =
    absHours >= 48 ? `${Math.round(absHours / 24)}d` : `${Math.round(absHours)}h`;
  if (item.is_overdue) return `Overdue by ${label}`;
  if (item.sla_status === 'approaching') return `Due in ${label} (Approaching)`;
  return `Due in ${label}`;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function defaultExpiryDateInput(): string {
  const dt = new Date(Date.now() + 14 * 86_400_000);
  return dt.toISOString().slice(0, 10);
}

export function FindingsSection() {
  const {
    user,
    users,
    teams,
    findingsList,
    findingsOverdueCount,
    findingsApproachingCount,
    slaPolicy,
    savedFilters,
    inAppNotifications,
    unreadNotificationsCount,
    notificationChannel,
    refreshFindings,
    loadFindingDetail,
    transitionFinding,
    assignFinding,
    addFindingComment,
    uploadFindingAttachment,
    downloadFindingAttachment,
    requestFindingException,
    decideFindingException,
    bulkFindingAction,
    updateSlaPolicy,
    createSavedFilter,
    deleteSavedFilter,
    refreshInAppNotifications,
    markNotificationRead,
    markAllNotificationsRead,
    refreshNotificationChannel,
    updateNotificationChannel,
    testSlackWebhook,
    triggerRemediationSweep,
    findingTickets,
    listFindingTickets,
    createFindingTicket,
  } = useAuth();

  const isAdmin = user?.role === 'admin';
  const canShareFilter = user?.role === 'admin' || user?.role === 'analyst';
  const canAssign = user ? canAssignFindings(user.role) : false;
  const canCreateTicket =
    user?.role === 'admin' || user?.role === 'analyst' || user?.role === 'remediator';

  const [activeTab, setActiveTab] = useState<WorkspaceTab>('list');
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [detail, setDetail] = useState<FindingDetail | null>(null);
  const [isLoadingDetail, setIsLoadingDetail] = useState(false);

  // Filters & Saved Presets
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<FindingStatus | ''>('');
  const [severityFilter, setSeverityFilter] = useState<Severity | ''>('');
  const [kevOnly, setKevOnly] = useState(false);
  const [overdueOnly, setOverdueOnly] = useState(false);
  const [unassignedOnly, setUnassignedOnly] = useState(false);
  const [activePresetId, setActivePresetId] = useState<string | null>(null);
  const [showSaveFilterForm, setShowSaveFilterForm] = useState(false);
  const [newFilterName, setNewFilterName] = useState('');
  const [newFilterShared, setNewFilterShared] = useState(false);

  // Bulk Selection & Actions
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const [bulkStatus, setBulkStatus] = useState<FindingStatus>('in_progress');
  const [bulkAssignUserId, setBulkAssignUserId] = useState<string>('');
  const [bulkAssignGroupId, setBulkAssignGroupId] = useState<string>('');
  const [isBulkBusy, setIsBulkBusy] = useState(false);

  // Detail Interactive Forms
  const [transitionNote, setTransitionNote] = useState('');
  const [assignUserId, setAssignUserId] = useState<string>('');
  const [assignGroupId, setAssignGroupId] = useState<string>('');
  const [commentBody, setCommentBody] = useState('');
  const [exceptionType, setExceptionType] = useState<ExceptionType>('risk_accepted');
  const [exceptionReason, setExceptionReason] = useState('');
  const [exceptionExpiresDate, setExceptionExpiresDate] = useState<string>(defaultExpiryDateInput);
  const [decisionNotes, setDecisionNotes] = useState<Record<string, string>>({});
  const [isDetailBusy, setIsDetailBusy] = useState(false);

  // Admin SLA & Channel Settings
  const [slaDraft, setSlaDraft] = useState<TenantSlaPolicyUpdate>({
    critical_days: slaPolicy.critical_days,
    high_days: slaPolicy.high_days,
    medium_days: slaPolicy.medium_days,
    low_days: slaPolicy.low_days,
    info_days: slaPolicy.info_days,
    approaching_threshold_hours: slaPolicy.approaching_threshold_hours,
    kev_sla_override: slaPolicy.kev_sla_override,
  });
  const [channelDraft, setChannelDraft] = useState<TenantNotificationChannelUpdate>({
    in_app_enabled: notificationChannel.in_app_enabled,
    email_enabled: notificationChannel.email_enabled,
    slack_enabled: notificationChannel.slack_enabled,
    slack_webhook_url: '',
    clear_slack_webhook: false,
    slack_channel_label: notificationChannel.slack_channel_label ?? '',
    notify_on_assignment: notificationChannel.notify_on_assignment,
    notify_on_sla_approaching: notificationChannel.notify_on_sla_approaching,
    notify_on_sla_breach: notificationChannel.notify_on_sla_breach,
    notify_on_exception_expiry: notificationChannel.notify_on_exception_expiry,
  });
  const [isSavingAdmin, setIsSavingAdmin] = useState(false);
  const [isSweeping, setIsSweeping] = useState(false);

  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    void Promise.allSettled([
      refreshFindings(),
      refreshInAppNotifications(),
      refreshNotificationChannel(),
    ]);
  }, [refreshFindings, refreshInAppNotifications, refreshNotificationChannel]);

  useEffect(() => {
    setSlaDraft({
      critical_days: slaPolicy.critical_days,
      high_days: slaPolicy.high_days,
      medium_days: slaPolicy.medium_days,
      low_days: slaPolicy.low_days,
      info_days: slaPolicy.info_days,
      approaching_threshold_hours: slaPolicy.approaching_threshold_hours,
      kev_sla_override: slaPolicy.kev_sla_override,
    });
  }, [slaPolicy]);

  useEffect(() => {
    setChannelDraft((prev) => ({
      ...prev,
      in_app_enabled: notificationChannel.in_app_enabled,
      email_enabled: notificationChannel.email_enabled,
      slack_enabled: notificationChannel.slack_enabled,
      slack_channel_label: notificationChannel.slack_channel_label ?? '',
      notify_on_assignment: notificationChannel.notify_on_assignment,
      notify_on_sla_approaching: notificationChannel.notify_on_sla_approaching,
      notify_on_sla_breach: notificationChannel.notify_on_sla_breach,
      notify_on_exception_expiry: notificationChannel.notify_on_exception_expiry,
    }));
  }, [notificationChannel]);

  useEffect(() => {
    if (!selectedFindingId) {
      setDetail(null);
      return;
    }
    let cancelled = false;
    setIsLoadingDetail(true);
    setErrorMessage(null);
    void Promise.all([
      loadFindingDetail(selectedFindingId),
      listFindingTickets(selectedFindingId).catch(() => []),
    ])
      .then(([loaded]) => {
        if (cancelled) return;
        setDetail(loaded);
        setAssignUserId(loaded.assigned_to_user_id ?? '');
        setAssignGroupId(loaded.assigned_to_group_id ?? '');
      })
      .catch((err) => {
        if (cancelled) return;
        setErrorMessage(err instanceof Error ? err.message : 'Unable to load finding detail.');
      })
      .finally(() => {
        if (!cancelled) setIsLoadingDetail(false);
      });
    return () => {
      cancelled = true;
    };
  }, [listFindingTickets, loadFindingDetail, selectedFindingId]);

  const currentCriteria: FindingFilterCriteria = useMemo(
    () => ({
      search: searchQuery.trim() || undefined,
      statuses: statusFilter ? [statusFilter] : undefined,
      severities: severityFilter ? [severityFilter] : undefined,
      is_kev: kevOnly ? true : undefined,
      overdue_only: overdueOnly || undefined,
      unassigned_only: unassignedOnly || undefined,
    }),
    [kevOnly, overdueOnly, searchQuery, severityFilter, statusFilter, unassignedOnly],
  );

  const filteredFindings = useMemo(
    () => filterFindingsClient(findingsList, currentCriteria),
    [currentCriteria, findingsList],
  );

  const pendingExceptionsTotal = useMemo(
    () => findingsList.reduce((acc, item) => acc + item.pending_exceptions_count, 0),
    [findingsList],
  );

  const unassignedTotal = useMemo(
    () =>
      findingsList.filter(
        (item) =>
          !item.assigned_to_user_id &&
          !item.assigned_to_group_id &&
          item.status !== 'verified' &&
          item.status !== 'false_positive' &&
          item.status !== 'risk_accepted',
      ).length,
    [findingsList],
  );

  const applyPreset = (filters: FindingFilterCriteria, presetId: string) => {
    setActivePresetId(presetId);
    setSearchQuery(filters.search ?? '');
    setStatusFilter(filters.statuses?.[0] ?? '');
    setSeverityFilter(filters.severities?.[0] ?? '');
    setKevOnly(Boolean(filters.is_kev));
    setOverdueOnly(Boolean(filters.overdue_only));
    setUnassignedOnly(Boolean(filters.unassigned_only));
  };

  const resetAllFilters = () => {
    setActivePresetId(null);
    setSearchQuery('');
    setStatusFilter('');
    setSeverityFilter('');
    setKevOnly(false);
    setOverdueOnly(false);
    setUnassignedOnly(false);
  };

  const toggleSelectId = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleSelectAllVisible = () => {
    if (filteredFindings.length === 0) return;
    const allSelected = filteredFindings.every((f) => selectedIds.has(f.id));
    if (allSelected) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(filteredFindings.map((f) => f.id)));
    }
  };

  const reloadDetailIfOpen = async (findingId: string) => {
    const [refreshed] = await Promise.all([
      loadFindingDetail(findingId),
      listFindingTickets(findingId).catch(() => []),
    ]);
    setDetail(refreshed);
    setAssignUserId(refreshed.assigned_to_user_id ?? '');
    setAssignGroupId(refreshed.assigned_to_group_id ?? '');
  };

  const handleCreateTicket = async (provider: TicketingProvider) => {
    if (!detail) return;
    setIsDetailBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const created = await createFindingTicket(detail.id, { provider });
      await reloadDetailIfOpen(detail.id);
      setStatusMessage(
        `${provider === 'jira' ? 'Jira' : 'ServiceNow'} ticket ${created.external_ticket_key} linked with two-way sync.`,
      );
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Unable to create external ticket.');
    } finally {
      setIsDetailBusy(false);
    }
  };

  const handleSaveFilterPreset = async (event: FormEvent) => {
    event.preventDefault();
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const created = await createSavedFilter({
        name: newFilterName,
        is_shared: newFilterShared && canShareFilter,
        filters: currentCriteria,
      });
      setNewFilterName('');
      setNewFilterShared(false);
      setShowSaveFilterForm(false);
      setActivePresetId(created.id);
      setStatusMessage(`Saved filter preset "${created.name}".`);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Unable to save filter preset.');
    }
  };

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
        `Bulk transition to ${FINDING_STATUS_LABELS[bulkStatus]}: ${res.succeeded_count} succeeded, ${res.failed_count} failed.`,
      );
      if (res.failed_count > 0) {
        const firstErr = res.results.find((r) => !r.success)?.error;
        if (firstErr) setErrorMessage(firstErr);
      }
      setSelectedIds(new Set());
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Bulk transition failed.');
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
        `Bulk assignment completed: ${res.succeeded_count} succeeded, ${res.failed_count} failed.`,
      );
      setSelectedIds(new Set());
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Bulk assignment failed.');
    } finally {
      setIsBulkBusy(false);
    }
  };

  const handleTransition = async (nextStatus: FindingStatus) => {
    if (!detail) return;
    setIsDetailBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      await transitionFinding(detail.id, nextStatus, transitionNote.trim() || null);
      setTransitionNote('');
      await reloadDetailIfOpen(detail.id);
      setStatusMessage(`Finding transitioned to ${FINDING_STATUS_LABELS[nextStatus]}.`);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Status transition failed.');
    } finally {
      setIsDetailBusy(false);
    }
  };

  const handleAssignSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (!detail) return;
    setIsDetailBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      await assignFinding(detail.id, {
        assigned_to_user_id: assignUserId || null,
        assigned_to_group_id: assignGroupId || null,
      });
      await reloadDetailIfOpen(detail.id);
      setStatusMessage('Finding assignment updated.');
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Unable to update assignment.');
    } finally {
      setIsDetailBusy(false);
    }
  };

  const handleAddComment = async (event: FormEvent) => {
    event.preventDefault();
    if (!detail) return;
    setIsDetailBusy(true);
    setErrorMessage(null);
    try {
      await addFindingComment(detail.id, commentBody);
      setCommentBody('');
      await reloadDetailIfOpen(detail.id);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Unable to post comment.');
    } finally {
      setIsDetailBusy(false);
    }
  };

  const handleFileUpload = async (event: ChangeEvent<HTMLInputElement>) => {
    if (!detail) return;
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    setIsDetailBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      await uploadFindingAttachment(detail.id, file);
      await reloadDetailIfOpen(detail.id);
      setStatusMessage(`Uploaded attachment "${file.name}".`);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Attachment upload failed.');
    } finally {
      setIsDetailBusy(false);
    }
  };

  const handleRequestException = async (event: FormEvent) => {
    event.preventDefault();
    if (!detail) return;
    setIsDetailBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      await requestFindingException(detail.id, {
        exception_type: exceptionType,
        reason: exceptionReason,
        expires_at: `${exceptionExpiresDate}T23:59:59Z`,
      });
      setExceptionReason('');
      await reloadDetailIfOpen(detail.id);
      setStatusMessage('Exception request submitted for peer approval.');
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Unable to submit exception.');
    } finally {
      setIsDetailBusy(false);
    }
  };

  const handleDecideException = async (exceptionId: string, approve: boolean) => {
    if (!detail) return;
    setIsDetailBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      await decideFindingException(detail.id, exceptionId, {
        approve,
        decision_note: decisionNotes[exceptionId] ?? null,
      });
      await reloadDetailIfOpen(detail.id);
      setStatusMessage(approve ? 'Exception approved and finding updated.' : 'Exception rejected.');
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Decision failed.');
    } finally {
      setIsDetailBusy(false);
    }
  };

  const handleSaveSlaPolicy = async (event: FormEvent) => {
    event.preventDefault();
    setErrorMessage(null);
    setStatusMessage(null);
    const valErr = validateSlaPolicyUpdateClient(slaDraft);
    if (valErr) {
      setErrorMessage(valErr);
      return;
    }
    setIsSavingAdmin(true);
    try {
      await updateSlaPolicy(slaDraft);
      setStatusMessage('SLA policy updated and active finding deadlines recomputed.');
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Unable to save SLA policy.');
    } finally {
      setIsSavingAdmin(false);
    }
  };

  const handleSaveNotificationChannel = async (event: FormEvent) => {
    event.preventDefault();
    setErrorMessage(null);
    setStatusMessage(null);
    if (channelDraft.slack_webhook_url && channelDraft.slack_webhook_url.trim()) {
      const urlErr = validateSlackWebhookClient(channelDraft.slack_webhook_url);
      if (urlErr) {
        setErrorMessage(urlErr);
        return;
      }
    }
    setIsSavingAdmin(true);
    try {
      await updateNotificationChannel({
        ...channelDraft,
        slack_webhook_url: channelDraft.slack_webhook_url?.trim() || null,
        slack_channel_label: channelDraft.slack_channel_label?.trim() || null,
      });
      setChannelDraft((prev) => ({ ...prev, slack_webhook_url: '', clear_slack_webhook: false }));
      setStatusMessage('Notification channels saved.');
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Unable to save notification channels.');
    } finally {
      setIsSavingAdmin(false);
    }
  };

  const handleTestSlack = async () => {
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const res = await testSlackWebhook(channelDraft.slack_webhook_url?.trim() || null);
      if (res.ok) setStatusMessage(res.detail);
      else setErrorMessage(res.detail);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Slack webhook test failed.');
    }
  };

  const handleRunSweep = async () => {
    setIsSweeping(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const summary = await triggerRemediationSweep();
      setStatusMessage(
        `Sweep completed: ${summary.expired_exceptions_reopened} expired exceptions reopened · ${summary.sla_approaching_notified} approaching · ${summary.sla_breached_notified} overdue.`,
      );
      if (selectedFindingId) {
        await reloadDetailIfOpen(selectedFindingId).catch(() => undefined);
      }
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Remediation sweep failed.');
    } finally {
      setIsSweeping(false);
    }
  };

  // ==================== DETAIL VIEW ====================
  if (selectedFindingId) {
    return (
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            onClick={() => {
              setSelectedFindingId(null);
              setErrorMessage(null);
              setStatusMessage(null);
            }}
            className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap shrink-0"
          >
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Back to Findings Queue</span>
          </button>

          {isAdmin && (
            <button
              type="button"
              onClick={() => void handleRunSweep()}
              disabled={isSweeping}
              className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60 whitespace-nowrap shrink-0"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${isSweeping ? 'animate-spin' : ''}`} aria-hidden="true" />
              <span>Run SLA & Expiry Check</span>
            </button>
          )}
        </div>

        {statusMessage && (
          <div role="status" className="rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900">
            {statusMessage}
          </div>
        )}
        {errorMessage && (
          <div role="alert" className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-900">
            {errorMessage}
          </div>
        )}

        {isLoadingDetail || !detail ? (
          <div className="rounded-lg border border-slate-200 bg-white p-8 text-sm text-slate-600">
            Loading finding remediation detail...
          </div>
        ) : (
          <>
            {/* Summary Header */}
            <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="space-y-1.5 min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-600">
                    <span className="font-mono font-semibold text-slate-900">
                      {detail.cve_id ?? detail.external_id}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className={SEVERITY_TEXT_STYLES[detail.severity]}>
                      {detail.severity.toUpperCase()}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="font-medium text-slate-900">
                      {FINDING_STATUS_LABELS[detail.status]}
                    </span>
                    {detail.is_kev && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="font-semibold text-red-700">CISA KEV</span>
                      </>
                    )}
                    {detail.reopened_count > 0 && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono tabular-nums text-amber-700">
                          Reopened {detail.reopened_count}×
                        </span>
                      </>
                    )}
                  </div>
                  <h2 className="text-lg font-semibold text-slate-900">{detail.title}</h2>
                  <p className="text-xs text-slate-600">
                    Asset: <span className="font-medium text-slate-900">{detail.asset_name}</span>
                    {' · '}Env: <span className="font-mono">{detail.asset_environment}</span>
                    {' · '}Criticality: <span className="font-mono tabular-nums">{detail.asset_criticality}/5</span>
                    {' · '}Exposure: <span>{detail.internet_exposed ? 'Internet-exposed' : 'Internal'}</span>
                  </p>
                </div>

                <div className="flex items-start gap-6 shrink-0">
                  <div className="text-right">
                    <p className="text-xs text-slate-500">Risk Score</p>
                    <p className="text-2xl font-bold font-mono tabular-nums text-slate-900">
                      {detail.risk_score.toFixed(1)}
                    </p>
                  </div>
                  <div className="text-right">
                    <p className="text-xs text-slate-500">SLA Status</p>
                    <p className={`text-sm font-mono tabular-nums ${SLA_TEXT_STYLES[detail.sla_status]}`}>
                      {formatSlaCountdown(detail)}
                    </p>
                    {detail.sla_due && (
                      <p className="text-xs font-mono tabular-nums text-slate-500">
                        {formatShortDate(detail.sla_due)}
                      </p>
                    )}
                  </div>
                </div>
              </div>

              {detail.vulnerability_description && (
                <p className="text-sm leading-relaxed text-slate-700">{detail.vulnerability_description}</p>
              )}

              {/* Provenance / Seen By + Conflict Notice */}
              <div className="border-t border-slate-200 pt-4 space-y-2 text-xs text-slate-600">
                <p>
                  <span className="font-medium text-slate-900">{detail.seen_by_label}</span>
                  {' · '}First seen <span className="font-mono tabular-nums">{formatDateTime(detail.first_seen_at)}</span>
                  {' · '}Last seen <span className="font-mono tabular-nums">{formatDateTime(detail.last_seen_at)}</span>
                </p>
                {detail.has_source_conflict && detail.conflict_summary && (
                  <div className="rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900 flex items-center gap-2">
                    <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
                    <span>{detail.conflict_summary}</span>
                  </div>
                )}
              </div>
            </section>

            {/* Workflow Controls: Status Transitions + Assignment */}
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
              <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
                <h3 className="text-sm font-semibold text-slate-900">Workflow Status Transitions</h3>
                <p className="text-xs text-slate-600">
                  Current state:{' '}
                  <span className="font-semibold text-slate-900">
                    {FINDING_STATUS_LABELS[detail.status]}
                  </span>
                </p>
                {detail.allowed_transitions.length === 0 ? (
                  <p className="text-xs text-slate-500">
                    No transitions are permitted for your role from the current status.
                  </p>
                ) : (
                  <>
                    <div>
                      <label htmlFor="transition-note" className="block text-xs font-medium text-slate-700">
                        Transition note (optional)
                      </label>
                      <input
                        id="transition-note"
                        type="text"
                        value={transitionNote}
                        onChange={(e) => setTransitionNote(e.target.value)}
                        placeholder="PR link, verification command, or rollout note"
                        className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
                      />
                    </div>
                    <div className="flex flex-wrap gap-2">
                      {detail.allowed_transitions.map((next) => (
                        <button
                          key={next}
                          type="button"
                          disabled={isDetailBusy}
                          onClick={() => void handleTransition(next)}
                          className="inline-flex min-h-10 items-center rounded-md border border-slate-300 bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap shrink-0"
                        >
                          Move to {FINDING_STATUS_LABELS[next]}
                        </button>
                      ))}
                    </div>
                  </>
                )}
              </section>

              <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
                <div className="flex items-center gap-2">
                  <UserPlus className="h-4 w-4 text-slate-600" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-slate-900">Assignment</h3>
                </div>
                <form onSubmit={(e) => void handleAssignSubmit(e)} className="space-y-3">
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <div>
                      <label htmlFor="assign-user" className="block text-xs font-medium text-slate-700">
                        Assignee user
                      </label>
                      <select
                        id="assign-user"
                        value={assignUserId}
                        disabled={!detail.can_assign || isDetailBusy}
                        onChange={(e) => setAssignUserId(e.target.value)}
                        className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 disabled:bg-slate-100"
                      >
                        <option value="">Unassigned</option>
                        {users
                          .filter((u) => u.is_active)
                          .map((u) => (
                            <option key={u.id} value={u.id}>
                              {u.full_name} ({u.email})
                            </option>
                          ))}
                      </select>
                    </div>
                    <div>
                      <label htmlFor="assign-group" className="block text-xs font-medium text-slate-700">
                        Assignee group
                      </label>
                      <select
                        id="assign-group"
                        value={assignGroupId}
                        disabled={!detail.can_assign || isDetailBusy}
                        onChange={(e) => setAssignGroupId(e.target.value)}
                        className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 disabled:bg-slate-100"
                      >
                        <option value="">No group</option>
                        {teams.map((t) => (
                          <option key={t.id} value={t.id}>
                            {t.name}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs text-slate-500">
                      Current: {detail.assigned_to_email ?? detail.assigned_to_group_name ?? 'Unassigned'}
                    </span>
                    {detail.can_assign && (
                      <button
                        type="submit"
                        disabled={isDetailBusy}
                        className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap shrink-0"
                      >
                        Update Assignment
                      </button>
                    )}
                  </div>
                </form>
              </section>
            </div>

            {/* Risk Breakdown + Sources */}
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
              <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
                <h3 className="text-sm font-semibold text-slate-900">Risk Score Factor Breakdown</h3>
                {detail.risk_breakdown ? (
                  <div className="space-y-3">
                    {detail.risk_breakdown.factors.map((factor) => (
                      <div key={factor.factor} className="space-y-1">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-medium text-slate-800">{factor.label}</span>
                          <span className="font-mono tabular-nums text-slate-600">
                            {factor.contribution.toFixed(1)} / {factor.effective_weight_pct.toFixed(0)} pts
                          </span>
                        </div>
                        <div className="h-2 w-full overflow-hidden rounded-sm bg-slate-100">
                          <div
                            className={`h-full ${FACTOR_BAR_STYLES[factor.factor] ?? 'bg-slate-700'}`}
                            style={{ width: `${Math.min(100, Math.round(factor.normalized_score))}%` }}
                          />
                        </div>
                        <p className="text-xs text-slate-500">{factor.explanation}</p>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-slate-500">Score breakdown will appear after risk recomputation.</p>
                )}
              </section>

              <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-3">
                <h3 className="text-sm font-semibold text-slate-900">
                  Source Provenance ({detail.sources.length || detail.seen_sources.length})
                </h3>
                {detail.sources.length > 0 ? (
                  <div className="divide-y divide-slate-200">
                    {detail.sources.map((src) => (
                      <div key={src.id} className="py-2.5 flex items-center justify-between gap-3 text-xs">
                        <div>
                          <p className="font-medium text-slate-900">{formatSourceDisplayName(src.source)}</p>
                          <p className="font-mono text-slate-500">{src.source_finding_id}</p>
                        </div>
                        <div className="text-right font-mono tabular-nums">
                          <p className="text-slate-800">{src.state}</p>
                          <p className="text-slate-500">{formatShortDate(src.last_seen_at)}</p>
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-slate-600">{detail.seen_by_label}</p>
                )}
              </section>
            </div>

            {/* External Tickets (Jira / ServiceNow Two-Way Sync) */}
            {(() => {
              const linkedTickets = findingTickets.filter((t) => t.finding_id === detail.id);
              return (
                <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex items-center gap-2">
                      <Ticket className="h-4 w-4 text-slate-600" aria-hidden="true" />
                      <div>
                        <h3 className="text-sm font-semibold text-slate-900">
                          External Tickets ({linkedTickets.length})
                        </h3>
                        <p className="text-xs text-slate-500">
                          Jira and ServiceNow tickets with two-way status synchronization.
                        </p>
                      </div>
                    </div>
                    {canCreateTicket && (
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          disabled={isDetailBusy}
                          onClick={() => void handleCreateTicket('jira')}
                          className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60 whitespace-nowrap"
                        >
                          <Ticket className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Create Jira Ticket</span>
                        </button>
                        <button
                          type="button"
                          disabled={isDetailBusy}
                          onClick={() => void handleCreateTicket('servicenow')}
                          className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60 whitespace-nowrap"
                        >
                          <Ticket className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Create ServiceNow Ticket</span>
                        </button>
                      </div>
                    )}
                  </div>

                  {linkedTickets.length === 0 ? (
                    <p className="text-xs text-slate-500">
                      No Jira or ServiceNow tickets linked to this finding yet.
                    </p>
                  ) : (
                    <div className="divide-y divide-slate-200 border-t border-slate-200">
                      {linkedTickets.map((t) => (
                        <div
                          key={t.id}
                          className="py-3 flex flex-wrap items-center justify-between gap-3 text-xs"
                        >
                          <div className="space-y-0.5">
                            <p className="font-semibold text-slate-900">
                              {t.provider === 'jira' ? 'Jira' : 'ServiceNow'} ·{' '}
                              {t.external_url ? (
                                <a
                                  href={t.external_url}
                                  target="_blank"
                                  rel="noreferrer"
                                  className="font-mono underline hover:text-blue-700"
                                >
                                  {t.external_ticket_key}
                                </a>
                              ) : (
                                <span className="font-mono">{t.external_ticket_key}</span>
                              )}
                            </p>
                            <p className="text-slate-500 font-mono tabular-nums">
                              External status: {t.external_status} · Synced {formatDateTime(t.last_synced_at)} ({t.sync_direction})
                            </p>
                          </div>
                          {t.last_error && (
                            <span className="text-red-700 font-mono">{t.last_error}</span>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </section>
              );
            })()}

            {/* Comments + Attachments */}
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
              <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
                <div className="flex items-center gap-2">
                  <MessageSquare className="h-4 w-4 text-slate-600" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-slate-900">
                    Comments ({detail.comments.length})
                  </h3>
                </div>
                <div className="space-y-3 max-h-64 overflow-y-auto">
                  {detail.comments.length === 0 ? (
                    <p className="text-xs text-slate-500">No remediation comments yet.</p>
                  ) : (
                    detail.comments.map((c) => (
                      <div key={c.id} className="rounded-md border border-slate-200 bg-slate-50 p-3 space-y-1">
                        <div className="flex items-center justify-between gap-2 text-xs text-slate-500">
                          <span className="font-medium text-slate-800">{c.author_email}</span>
                          <span className="font-mono tabular-nums">{formatDateTime(c.created_at)}</span>
                        </div>
                        <p className="text-sm text-slate-800 whitespace-pre-wrap">{c.body}</p>
                      </div>
                    ))
                  )}
                </div>
                {detail.can_comment && (
                  <form onSubmit={(e) => void handleAddComment(e)} className="space-y-2 border-t border-slate-200 pt-3">
                    <label htmlFor="finding-comment-input" className="sr-only">
                      Add remediation comment
                    </label>
                    <textarea
                      id="finding-comment-input"
                      rows={2}
                      value={commentBody}
                      onChange={(e) => setCommentBody(e.target.value)}
                      placeholder="Document patch rollout, compensating controls, or test results..."
                      className="block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
                    />
                    <div className="flex justify-end">
                      <button
                        type="submit"
                        disabled={isDetailBusy || !commentBody.trim()}
                        className="inline-flex min-h-10 items-center gap-2 rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap shrink-0"
                      >
                        <Send className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Post Comment</span>
                      </button>
                    </div>
                  </form>
                )}
              </section>

              <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Paperclip className="h-4 w-4 text-slate-600" aria-hidden="true" />
                    <h3 className="text-sm font-semibold text-slate-900">
                      Evidence Attachments ({detail.attachments.length})
                    </h3>
                  </div>
                  {detail.can_comment && (
                    <label className="inline-flex min-h-10 cursor-pointer items-center gap-2 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap shrink-0">
                      <Paperclip className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Upload Evidence</span>
                      <input
                        type="file"
                        className="sr-only"
                        accept=".txt,.log,.json,.csv,.pdf,.png,.jpg,.jpeg,.md"
                        onChange={(e) => void handleFileUpload(e)}
                        disabled={isDetailBusy}
                      />
                    </label>
                  )}
                </div>
                <p className="text-xs text-slate-500">
                  Max 2 MiB per file · Allowed: txt, log, json, csv, pdf, png, jpg, md
                </p>
                {detail.attachments.length === 0 ? (
                  <p className="text-xs text-slate-500">No evidence files uploaded.</p>
                ) : (
                  <div className="divide-y divide-slate-200">
                    {detail.attachments.map((att) => (
                      <div key={att.id} className="py-2.5 flex items-center justify-between gap-3">
                        <div className="min-w-0">
                          <p className="text-sm font-medium text-slate-900 truncate">{att.filename}</p>
                          <p className="text-xs text-slate-500 font-mono tabular-nums">
                            {formatBytes(att.size_bytes)} · {att.uploaded_by_email} · {formatShortDate(att.created_at)}
                          </p>
                        </div>
                        <button
                          type="button"
                          onClick={() => void downloadFindingAttachment(detail.id, att.id, att.filename)}
                          className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap shrink-0"
                        >
                          <Download className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Download</span>
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </div>

            {/* Exceptions (Four-Eyes Approval & Expiry Auto-Reopen) */}
            <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold text-slate-900">
                    Risk Acceptance & False Positive Exceptions ({detail.exceptions.length})
                  </h3>
                  <p className="text-xs text-slate-600">
                    Requires peer approval (approver must differ from requester). Findings auto-reopen upon expiry.
                  </p>
                </div>
              </div>

              {detail.exceptions.length > 0 && (
                <div className="divide-y divide-slate-200 border-t border-slate-200">
                  {detail.exceptions.map((ex) => {
                    const decisionCheck = user
                      ? canDecideException(user.role, user.id, ex.requested_by_user_id)
                      : { allowed: false, reason: 'Authentication required.' };
                    return (
                      <div key={ex.id} className="py-4 space-y-2">
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-semibold text-slate-900">
                              {ex.exception_type === 'risk_accepted' ? 'Risk Acceptance' : 'False Positive'}
                            </span>
                            <span aria-hidden="true">·</span>
                            <span
                              className={`font-semibold ${
                                ex.status === 'approved'
                                  ? 'text-emerald-700'
                                  : ex.status === 'pending'
                                    ? 'text-amber-700'
                                    : 'text-red-700'
                              }`}
                            >
                              {ex.status.toUpperCase()}
                            </span>
                            <span aria-hidden="true">·</span>
                            <span className="text-slate-600">Requested by {ex.requested_by_email}</span>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono tabular-nums text-slate-600">
                              Expires {formatShortDate(ex.expires_at)}
                            </span>
                          </div>
                          {ex.approved_by_email && (
                            <span className="text-slate-500">
                              Decided by {ex.approved_by_email}
                            </span>
                          )}
                        </div>
                        <p className="text-sm text-slate-800">{ex.reason}</p>
                        {ex.decision_note && (
                          <p className="text-xs text-slate-600">Decision note: {ex.decision_note}</p>
                        )}
                        {ex.status === 'pending' && (
                          <div className="pt-2 flex flex-wrap items-center gap-2">
                            {decisionCheck.allowed ? (
                              <>
                                <input
                                  type="text"
                                  value={decisionNotes[ex.id] ?? ''}
                                  onChange={(e) =>
                                    setDecisionNotes((prev) => ({ ...prev, [ex.id]: e.target.value }))
                                  }
                                  placeholder="Optional approval/rejection note"
                                  aria-label="Exception decision note"
                                  className="min-w-56 flex-1 rounded-md border border-slate-300 px-3 py-1.5 text-xs text-slate-900"
                                />
                                <button
                                  type="button"
                                  disabled={isDetailBusy}
                                  onClick={() => void handleDecideException(ex.id, true)}
                                  className="inline-flex min-h-9 items-center rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 whitespace-nowrap shrink-0"
                                >
                                  Approve Exception
                                </button>
                                <button
                                  type="button"
                                  disabled={isDetailBusy}
                                  onClick={() => void handleDecideException(ex.id, false)}
                                  className="inline-flex min-h-9 items-center rounded-md border border-red-300 bg-white px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50 whitespace-nowrap shrink-0"
                                >
                                  Reject
                                </button>
                              </>
                            ) : (
                              <p className="text-xs text-slate-500">{decisionCheck.reason}</p>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}

              {detail.can_request_exception && (
                <form
                  onSubmit={(e) => void handleRequestException(e)}
                  className="border-t border-slate-200 pt-4 space-y-3"
                >
                  <p className="text-xs font-semibold text-slate-800">Request New Exception</p>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                    <div>
                      <label htmlFor="ex-type" className="block text-xs font-medium text-slate-700">
                        Exception type
                      </label>
                      <select
                        id="ex-type"
                        value={exceptionType}
                        onChange={(e) => setExceptionType(e.target.value as ExceptionType)}
                        className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
                      >
                        <option value="risk_accepted">Risk Acceptance</option>
                        <option value="false_positive">False Positive</option>
                      </select>
                    </div>
                    <div>
                      <label htmlFor="ex-expiry" className="block text-xs font-medium text-slate-700">
                        Expiry date (auto-reopens)
                      </label>
                      <input
                        id="ex-expiry"
                        type="date"
                        value={exceptionExpiresDate}
                        onChange={(e) => setExceptionExpiresDate(e.target.value)}
                        required
                        className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
                      />
                    </div>
                    <div className="sm:col-span-3">
                      <label htmlFor="ex-reason" className="block text-xs font-medium text-slate-700">
                        Compensating control / justification
                      </label>
                      <input
                        id="ex-reason"
                        type="text"
                        value={exceptionReason}
                        onChange={(e) => setExceptionReason(e.target.value)}
                        placeholder="Describe WAF rules, network segmentation, or scanner false-positive evidence..."
                        required
                        className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
                      />
                    </div>
                  </div>
                  <div className="flex justify-end">
                    <button
                      type="submit"
                      disabled={isDetailBusy}
                      className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap shrink-0"
                    >
                      Submit Exception Request
                    </button>
                  </div>
                </form>
              )}
            </section>

            {/* Activity Timeline */}
            <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
              <div className="flex items-center gap-2">
                <FileText className="h-4 w-4 text-slate-600" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-slate-900">
                  Activity Timeline ({detail.activities.length})
                </h3>
              </div>
              {detail.activities.length === 0 ? (
                <p className="text-xs text-slate-500">No remediation events recorded yet.</p>
              ) : (
                <div className="divide-y divide-slate-200">
                  {detail.activities.map((act) => (
                    <div key={act.id} className="py-3 flex flex-wrap items-center justify-between gap-2 text-xs">
                      <div className="space-y-0.5">
                        <p className="text-sm text-slate-900">{act.summary}</p>
                        <p className="text-slate-500">
                          {act.actor_email ?? 'system'} · <span className="font-mono">{act.event_type}</span>
                          {act.from_status && act.to_status && act.from_status !== act.to_status && (
                            <>
                              {' · '}
                              <span className="font-mono">
                                {act.from_status} → {act.to_status}
                              </span>
                            </>
                          )}
                        </p>
                      </div>
                      <span className="font-mono tabular-nums text-slate-500">
                        {formatDateTime(act.created_at)}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </>
        )}
      </div>
    );
  }

  // ==================== WORKSPACE VIEW ====================
  return (
    <div className="space-y-6">
      {/* Header & Workspace Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">Findings & Remediation</h1>
          <p className="mt-1 text-sm text-slate-600">
            Track triage state transitions, SLA deadlines, peer-approved exceptions, and remediation evidence.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center gap-1 rounded-lg bg-slate-100 p-1">
            <button
              type="button"
              onClick={() => setActiveTab('list')}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                activeTab === 'list' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <ListFilter className="h-3.5 w-3.5" aria-hidden="true" />
              <span>List</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('kanban')}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                activeTab === 'kanban' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Columns3 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Kanban</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('inbox')}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                activeTab === 'inbox' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Bell className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="tabular-nums">
                Inbox{unreadNotificationsCount > 0 ? ` (${unreadNotificationsCount})` : ''}
              </span>
            </button>
            {isAdmin && (
              <button
                type="button"
                onClick={() => setActiveTab('settings')}
                className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  activeTab === 'settings' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
                <span>SLA & Channels</span>
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Metrics Strip */}
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3">
          <p className="text-xs text-slate-500">Scoped Findings</p>
          <p className="mt-1 text-2xl font-bold font-mono tabular-nums text-slate-900">
            {findingsList.length}
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3">
          <p className="text-xs text-slate-500">Overdue SLA</p>
          <p className="mt-1 text-2xl font-bold font-mono tabular-nums text-red-700">
            {findingsOverdueCount}
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3">
          <p className="text-xs text-slate-500">Approaching SLA ({slaPolicy.approaching_threshold_hours}h)</p>
          <p className="mt-1 text-2xl font-bold font-mono tabular-nums text-amber-700">
            {findingsApproachingCount}
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3">
          <p className="text-xs text-slate-500">Unassigned · Pending Exceptions</p>
          <p className="mt-1 text-2xl font-bold font-mono tabular-nums text-slate-900">
            {unassignedTotal} · {pendingExceptionsTotal}
          </p>
        </div>
      </div>

      {statusMessage && (
        <div role="status" className="rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900">
          {statusMessage}
        </div>
      )}
      {errorMessage && (
        <div role="alert" className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-900">
          {errorMessage}
        </div>
      )}

      {/* ==================== LIST & KANBAN SHARED FILTER BAR ==================== */}
      {(activeTab === 'list' || activeTab === 'kanban') && (
        <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-4">
          {/* Saved Filter Presets */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600">
                <Bookmark className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Saved filters:</span>
              </span>
              {savedFilters.map((preset) => {
                const canDelete = isAdmin || preset.owner_user_id === user?.id;
                const isActive = activePresetId === preset.id;
                return (
                  <div key={preset.id} className="inline-flex items-center rounded-md border border-slate-200 bg-slate-50">
                    <button
                      type="button"
                      onClick={() => applyPreset(preset.filters, preset.id)}
                      className={`px-2.5 py-1 text-xs font-medium whitespace-nowrap ${
                        isActive ? 'bg-slate-900 text-white rounded-l-md' : 'text-slate-700 hover:text-slate-900'
                      }`}
                    >
                      {preset.name}
                    </button>
                    {canDelete && (
                      <button
                        type="button"
                        aria-label={`Delete preset ${preset.name}`}
                        onClick={() => void deleteSavedFilter(preset.id)}
                        className="px-1.5 py-1 text-slate-400 hover:text-red-700"
                      >
                        <Trash2 className="h-3 w-3" aria-hidden="true" />
                      </button>
                    )}
                  </div>
                );
              })}
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setShowSaveFilterForm((prev) => !prev)}
                className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap shrink-0"
              >
                <Bookmark className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Save Filter</span>
              </button>
              <button
                type="button"
                onClick={resetAllFilters}
                className="inline-flex min-h-9 items-center rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
              >
                Reset
              </button>
            </div>
          </div>

          {showSaveFilterForm && (
            <form
              onSubmit={(e) => void handleSaveFilterPreset(e)}
              className="flex flex-wrap items-center gap-3 border-t border-slate-200 pt-3"
            >
              <input
                type="text"
                value={newFilterName}
                onChange={(e) => setNewFilterName(e.target.value)}
                placeholder="Preset name (e.g. Overdue Prod KEV)"
                required
                className="min-w-60 flex-1 rounded-md border border-slate-300 px-3 py-1.5 text-xs text-slate-900"
              />
              {canShareFilter && (
                <label className="inline-flex items-center gap-2 text-xs text-slate-700">
                  <input
                    type="checkbox"
                    checked={newFilterShared}
                    onChange={(e) => setNewFilterShared(e.target.checked)}
                    className="rounded border-slate-300"
                  />
                  <span>Share with tenant</span>
                </label>
              )}
              <button
                type="submit"
                className="inline-flex min-h-9 items-center rounded-md bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                Save Preset
              </button>
            </form>
          )}

          {/* Filter Inputs */}
          <div className="grid grid-cols-1 gap-3 md:grid-cols-6">
            <div className="relative md:col-span-2">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" aria-hidden="true" />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => {
                  setActivePresetId(null);
                  setSearchQuery(e.target.value);
                }}
                placeholder="Search CVE, title, asset..."
                aria-label="Search findings"
                className="block w-full rounded-md border border-slate-300 pl-9 pr-3 py-2 text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>

            <select
              aria-label="Filter by workflow status"
              value={statusFilter}
              onChange={(e) => {
                setActivePresetId(null);
                setStatusFilter(e.target.value as FindingStatus | '');
              }}
              className="rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
            >
              <option value="">All Statuses</option>
              {Object.entries(FINDING_STATUS_LABELS).map(([k, label]) => (
                <option key={k} value={k}>
                  {label}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by severity"
              value={severityFilter}
              onChange={(e) => {
                setActivePresetId(null);
                setSeverityFilter(e.target.value as Severity | '');
              }}
              className="rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
            >
              <option value="">All Severities</option>
              {FILTER_SEVERITIES_LIST.map((sev) => (
                <option key={sev} value={sev}>
                  {sev.toUpperCase()}
                </option>
              ))}
            </select>

            <div className="md:col-span-2 flex flex-wrap items-center gap-4 text-xs text-slate-700">
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={kevOnly}
                  onChange={(e) => {
                    setActivePresetId(null);
                    setKevOnly(e.target.checked);
                  }}
                />
                <span>KEV Only</span>
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={overdueOnly}
                  onChange={(e) => {
                    setActivePresetId(null);
                    setOverdueOnly(e.target.checked);
                  }}
                />
                <span>Overdue SLA</span>
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={unassignedOnly}
                  onChange={(e) => {
                    setActivePresetId(null);
                    setUnassignedOnly(e.target.checked);
                  }}
                />
                <span>Unassigned</span>
              </label>
            </div>
          </div>
        </section>
      )}

      {/* ==================== LIST VIEW + BULK ACTIONS ==================== */}
      {activeTab === 'list' && (
        <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
          {selectedIds.size > 0 && canAssign && (
            <div className="border-b border-slate-200 bg-slate-50 px-4 py-3 flex flex-wrap items-center justify-between gap-3">
              <span className="text-xs font-semibold text-slate-900 font-mono tabular-nums">
                {selectedIds.size} selected
              </span>
              <div className="flex flex-wrap items-center gap-2">
                <select
                  aria-label="Bulk target status"
                  value={bulkStatus}
                  onChange={(e) => setBulkStatus(e.target.value as FindingStatus)}
                  className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900"
                >
                  {WORKFLOW_KANBAN_STATUSES.map((st) => (
                    <option key={st} value={st}>
                      {FINDING_STATUS_LABELS[st]}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  disabled={isBulkBusy}
                  onClick={() => void handleBulkTransition()}
                  className="inline-flex min-h-9 items-center rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 whitespace-nowrap shrink-0"
                >
                  Bulk Transition
                </button>

                <span className="mx-1 text-slate-300">|</span>

                <select
                  aria-label="Bulk assignee user"
                  value={bulkAssignUserId}
                  onChange={(e) => setBulkAssignUserId(e.target.value)}
                  className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900"
                >
                  <option value="">Assignee user...</option>
                  {users
                    .filter((u) => u.is_active)
                    .map((u) => (
                      <option key={u.id} value={u.id}>
                        {u.email}
                      </option>
                    ))}
                </select>
                <select
                  aria-label="Bulk assignee group"
                  value={bulkAssignGroupId}
                  onChange={(e) => setBulkAssignGroupId(e.target.value)}
                  className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900"
                >
                  <option value="">Group...</option>
                  {teams.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  disabled={isBulkBusy}
                  onClick={() => void handleBulkAssign()}
                  className="inline-flex min-h-9 items-center rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-900 hover:bg-slate-100 whitespace-nowrap shrink-0"
                >
                  Bulk Assign
                </button>
              </div>
            </div>
          )}

          {filteredFindings.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-600">
              No findings match the active filter criteria.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
                <thead className="bg-slate-50 text-xs font-semibold text-slate-600">
                  <tr>
                    <th className="w-10 px-4 py-3">
                      <input
                        type="checkbox"
                        aria-label="Select all visible findings"
                        checked={
                          filteredFindings.length > 0 &&
                          filteredFindings.every((f) => selectedIds.has(f.id))
                        }
                        onChange={toggleSelectAllVisible}
                      />
                    </th>
                    <th className="px-4 py-3">Finding & Asset</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Assignee</th>
                    <th className="px-4 py-3 text-right">Risk</th>
                    <th className="px-4 py-3">SLA</th>
                    <th className="px-4 py-3">Sources</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {filteredFindings.map((item) => (
                    <tr
                      key={item.id}
                      className="hover:bg-slate-50 transition-colors"
                    >
                      <td className="px-4 py-3 align-top">
                        <input
                          type="checkbox"
                          aria-label={`Select ${item.cve_id ?? item.external_id}`}
                          checked={selectedIds.has(item.id)}
                          onChange={() => toggleSelectId(item.id)}
                        />
                      </td>
                      <td className="px-4 py-3">
                        <button
                          type="button"
                          onClick={() => setSelectedFindingId(item.id)}
                          className="text-left group"
                        >
                          <p className="text-xs text-slate-600">
                            <span className="font-mono font-semibold text-slate-900 group-hover:underline">
                              {item.cve_id ?? item.external_id}
                            </span>
                            {' · '}
                            <span className={SEVERITY_TEXT_STYLES[item.severity]}>
                              {item.severity.toUpperCase()}
                            </span>
                            {item.is_kev && (
                              <>
                                {' · '}
                                <span className="font-semibold text-red-700">KEV</span>
                              </>
                            )}
                            {item.pending_exceptions_count > 0 && (
                              <>
                                {' · '}
                                <span className="text-amber-700 font-medium">Exception pending</span>
                              </>
                            )}
                          </p>
                          <p className="mt-0.5 font-medium text-slate-900 group-hover:underline">
                            {item.title}
                          </p>
                          <p className="mt-0.5 text-xs text-slate-500">
                            {item.asset_name} · {item.asset_environment}
                            {item.comments_count > 0 ? ` · ${item.comments_count} comments` : ''}
                            {item.attachments_count > 0 ? ` · ${item.attachments_count} files` : ''}
                          </p>
                        </button>
                      </td>
                      <td className="px-4 py-3 text-xs font-medium text-slate-900 whitespace-nowrap">
                        {FINDING_STATUS_LABELS[item.status]}
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-700">
                        <p>{item.assigned_to_email ?? 'Unassigned'}</p>
                        {item.assigned_to_group_name && (
                          <p className="text-slate-500">{item.assigned_to_group_name}</p>
                        )}
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums font-semibold text-slate-900 whitespace-nowrap">
                        {item.risk_score.toFixed(1)}
                      </td>
                      <td className={`px-4 py-3 text-xs font-mono tabular-nums whitespace-nowrap ${SLA_TEXT_STYLES[item.sla_status]}`}>
                        {formatSlaCountdown(item)}
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-600">
                        <span>{item.seen_by_label}</span>
                        {item.has_source_conflict && (
                          <p className="text-amber-700 font-medium">Source conflict</p>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* ==================== KANBAN BOARD BY STATUS ==================== */}
      {activeTab === 'kanban' && (
        <div className="overflow-x-auto pb-2">
          <div className="grid min-w-[1120px] grid-cols-7 gap-3 items-start">
            {WORKFLOW_KANBAN_STATUSES.map((colStatus) => {
              const colItems = filteredFindings.filter((f) => f.status === colStatus);
              return (
                <section
                  key={colStatus}
                  className="rounded-lg border border-slate-200 bg-slate-50 p-3 space-y-3"
                >
                  <header className="flex items-center justify-between border-b border-slate-200 pb-2">
                    <h2 className="text-xs font-semibold text-slate-900">
                      {FINDING_STATUS_LABELS[colStatus]}
                    </h2>
                    <span className="font-mono tabular-nums text-xs text-slate-500">
                      {colItems.length}
                    </span>
                  </header>

                  {colItems.length === 0 ? (
                    <p className="py-4 text-center text-xs text-slate-400">No items</p>
                  ) : (
                    <div className="space-y-2.5">
                      {colItems.map((item) => {
                        const transitions = user
                          ? allowedTransitionsForRole(user.role, item.status)
                          : [];
                        return (
                          <div
                            key={item.id}
                            className="rounded-md border border-slate-200 bg-white p-3 space-y-2"
                          >
                            <button
                              type="button"
                              onClick={() => setSelectedFindingId(item.id)}
                              className="w-full text-left space-y-1"
                            >
                              <div className="flex items-center justify-between gap-1 text-xs">
                                <span className="font-mono font-semibold text-slate-900 truncate">
                                  {item.cve_id ?? item.external_id}
                                </span>
                                <span className="font-mono tabular-nums font-semibold text-slate-900">
                                  {item.risk_score.toFixed(0)}
                                </span>
                              </div>
                              <p className="text-xs font-medium text-slate-800 line-clamp-2">
                                {item.title}
                              </p>
                              <p className="text-xs text-slate-500 truncate">
                                {item.asset_name} · <span className={SEVERITY_TEXT_STYLES[item.severity]}>{item.severity}</span>
                              </p>
                              <p className={`text-xs font-mono tabular-nums ${SLA_TEXT_STYLES[item.sla_status]}`}>
                                {formatSlaCountdown(item)}
                              </p>
                            </button>

                            {transitions.length > 0 && (
                              <select
                                aria-label={`Move ${item.cve_id ?? item.external_id} status`}
                                value=""
                                onChange={(e) => {
                                  const next = e.target.value as FindingStatus;
                                  if (!next) return;
                                  void transitionFinding(item.id, next).catch((err) =>
                                    setErrorMessage(err instanceof Error ? err.message : 'Transition failed.'),
                                  );
                                }}
                                className="block w-full rounded border border-slate-300 bg-slate-50 px-2 py-1 text-xs text-slate-800"
                              >
                                <option value="">Move status...</option>
                                {transitions.map((next) => (
                                  <option key={next} value={next}>
                                    → {FINDING_STATUS_LABELS[next]}
                                  </option>
                                ))}
                              </select>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </section>
              );
            })}
          </div>
        </div>
      )}

      {/* ==================== IN-APP NOTIFICATION INBOX ==================== */}
      {activeTab === 'inbox' && (
        <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
          <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">
                Remediation Alerts ({unreadNotificationsCount} unread)
              </h2>
              <p className="text-xs text-slate-500">
                Real-time notifications for finding assignments, approaching SLAs, breaches, and exception expiries.
              </p>
            </div>
            {unreadNotificationsCount > 0 && (
              <button
                type="button"
                onClick={() => void markAllNotificationsRead()}
                className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap shrink-0"
              >
                <Check className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Mark All Read</span>
              </button>
            )}
          </div>

          {inAppNotifications.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-500">
              No notifications in your inbox.
            </div>
          ) : (
            <div className="divide-y divide-slate-200">
              {inAppNotifications.map((notif) => (
                <div
                  key={notif.id}
                  className={`px-6 py-4 flex flex-wrap items-start justify-between gap-4 ${
                    notif.read_at ? 'bg-white' : 'bg-slate-50'
                  }`}
                >
                  <div className="space-y-1 min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
                      <span className="font-mono font-semibold text-slate-800">{notif.event_type}</span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums">{formatDateTime(notif.created_at)}</span>
                      {!notif.read_at && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="font-semibold text-slate-900">Unread</span>
                        </>
                      )}
                    </div>
                    <p className="text-sm font-semibold text-slate-900">{notif.title}</p>
                    <p className="text-xs text-slate-600">{notif.body}</p>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    {notif.finding_id && (
                      <button
                        type="button"
                        onClick={() => setSelectedFindingId(notif.finding_id)}
                        className="inline-flex min-h-9 items-center rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap shrink-0"
                      >
                        Open Finding
                      </button>
                    )}
                    {!notif.read_at && (
                      <button
                        type="button"
                        onClick={() => void markNotificationRead(notif.id)}
                        className="inline-flex min-h-9 items-center rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 whitespace-nowrap shrink-0"
                      >
                        Mark Read
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {/* ==================== ADMIN: SLA POLICY & NOTIFICATION CHANNELS ==================== */}
      {activeTab === 'settings' && isAdmin && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">SLA Policy by Severity</h2>
                <p className="text-xs text-slate-500">
                  Defaults: Critical 7d · High 30d · Medium 90d · Low 180d. Updating recomputes active deadlines.
                </p>
              </div>
              <button
                type="button"
                onClick={() => void handleRunSweep()}
                disabled={isSweeping}
                className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap shrink-0"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${isSweeping ? 'animate-spin' : ''}`} aria-hidden="true" />
                <span>Sweep SLAs & Expired Exceptions</span>
              </button>
            </div>

            <form onSubmit={(e) => void handleSaveSlaPolicy(e)} className="space-y-4">
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
                <div>
                  <label htmlFor="sla-crit" className="block text-xs font-medium text-slate-700">
                    Critical (days)
                  </label>
                  <input
                    id="sla-crit"
                    type="number"
                    min={1}
                    max={365}
                    value={slaDraft.critical_days}
                    onChange={(e) => setSlaDraft({ ...slaDraft, critical_days: Number(e.target.value) })}
                    className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm font-mono tabular-nums"
                  />
                </div>
                <div>
                  <label htmlFor="sla-high" className="block text-xs font-medium text-slate-700">
                    High (days)
                  </label>
                  <input
                    id="sla-high"
                    type="number"
                    min={1}
                    max={365}
                    value={slaDraft.high_days}
                    onChange={(e) => setSlaDraft({ ...slaDraft, high_days: Number(e.target.value) })}
                    className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm font-mono tabular-nums"
                  />
                </div>
                <div>
                  <label htmlFor="sla-med" className="block text-xs font-medium text-slate-700">
                    Medium (days)
                  </label>
                  <input
                    id="sla-med"
                    type="number"
                    min={1}
                    max={730}
                    value={slaDraft.medium_days}
                    onChange={(e) => setSlaDraft({ ...slaDraft, medium_days: Number(e.target.value) })}
                    className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm font-mono tabular-nums"
                  />
                </div>
                <div>
                  <label htmlFor="sla-low" className="block text-xs font-medium text-slate-700">
                    Low (days)
                  </label>
                  <input
                    id="sla-low"
                    type="number"
                    min={1}
                    max={1095}
                    value={slaDraft.low_days}
                    onChange={(e) => setSlaDraft({ ...slaDraft, low_days: Number(e.target.value) })}
                    className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm font-mono tabular-nums"
                  />
                </div>
                <div>
                  <label htmlFor="sla-info" className="block text-xs font-medium text-slate-700">
                    Info (days)
                  </label>
                  <input
                    id="sla-info"
                    type="number"
                    min={1}
                    max={1095}
                    value={slaDraft.info_days}
                    onChange={(e) => setSlaDraft({ ...slaDraft, info_days: Number(e.target.value) })}
                    className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm font-mono tabular-nums"
                  />
                </div>
                <div>
                  <label htmlFor="sla-approach" className="block text-xs font-medium text-slate-700">
                    Approaching alert (hours)
                  </label>
                  <input
                    id="sla-approach"
                    type="number"
                    min={1}
                    max={336}
                    value={slaDraft.approaching_threshold_hours}
                    onChange={(e) =>
                      setSlaDraft({ ...slaDraft, approaching_threshold_hours: Number(e.target.value) })
                    }
                    className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm font-mono tabular-nums"
                  />
                </div>
              </div>

              <label className="flex items-center gap-2 text-xs text-slate-700">
                <input
                  type="checkbox"
                  checked={slaDraft.kev_sla_override}
                  onChange={(e) => setSlaDraft({ ...slaDraft, kev_sla_override: e.target.checked })}
                />
                <span>Cap KEV finding SLA deadlines to CISA BOD due date when earlier</span>
              </label>

              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={isSavingAdmin}
                  className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap shrink-0"
                >
                  Save SLA Policy
                </button>
              </div>
            </form>
          </section>

          <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">Notification Channels</h2>
              <p className="text-xs text-slate-500">
                Deliver remediation alerts via in-app inbox, SMTP email, and encrypted Slack webhooks.
              </p>
            </div>

            <form onSubmit={(e) => void handleSaveNotificationChannel(e)} className="space-y-4">
              <div className="flex flex-wrap gap-5 text-xs font-medium text-slate-800">
                <label className="inline-flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={channelDraft.in_app_enabled}
                    onChange={(e) => setChannelDraft({ ...channelDraft, in_app_enabled: e.target.checked })}
                  />
                  <span>In-App Inbox</span>
                </label>
                <label className="inline-flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={channelDraft.email_enabled}
                    onChange={(e) => setChannelDraft({ ...channelDraft, email_enabled: e.target.checked })}
                  />
                  <span>Email (SMTP)</span>
                </label>
                <label className="inline-flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={channelDraft.slack_enabled}
                    onChange={(e) => setChannelDraft({ ...channelDraft, slack_enabled: e.target.checked })}
                  />
                  <span>Slack Webhook</span>
                </label>
              </div>

              <div className="space-y-3 border-t border-slate-200 pt-3">
                <div>
                  <label htmlFor="slack-url" className="block text-xs font-medium text-slate-700">
                    Slack Incoming Webhook URL (allowlisted https://hooks.slack.com/services/...)
                  </label>
                  <input
                    id="slack-url"
                    type="url"
                    value={channelDraft.slack_webhook_url ?? ''}
                    onChange={(e) =>
                      setChannelDraft({ ...channelDraft, slack_webhook_url: e.target.value })
                    }
                    placeholder={
                      notificationChannel.slack_webhook_configured
                        ? `Configured (${notificationChannel.slack_webhook_masked})`
                        : 'https://hooks.slack.com/services/T.../B.../...'
                    }
                    className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-xs font-mono text-slate-900"
                  />
                </div>
                <div>
                  <label htmlFor="slack-label" className="block text-xs font-medium text-slate-700">
                    Slack channel label
                  </label>
                  <input
                    id="slack-label"
                    type="text"
                    value={channelDraft.slack_channel_label ?? ''}
                    onChange={(e) =>
                      setChannelDraft({ ...channelDraft, slack_channel_label: e.target.value })
                    }
                    placeholder="#secops-sla-alerts"
                    className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-xs text-slate-900"
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2 border-t border-slate-200 pt-3 text-xs text-slate-700">
                <label className="inline-flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={channelDraft.notify_on_assignment}
                    onChange={(e) =>
                      setChannelDraft({ ...channelDraft, notify_on_assignment: e.target.checked })
                    }
                  />
                  <span>Assignment</span>
                </label>
                <label className="inline-flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={channelDraft.notify_on_sla_approaching}
                    onChange={(e) =>
                      setChannelDraft({
                        ...channelDraft,
                        notify_on_sla_approaching: e.target.checked,
                      })
                    }
                  />
                  <span>Approaching SLA</span>
                </label>
                <label className="inline-flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={channelDraft.notify_on_sla_breach}
                    onChange={(e) =>
                      setChannelDraft({ ...channelDraft, notify_on_sla_breach: e.target.checked })
                    }
                  />
                  <span>SLA Breach</span>
                </label>
                <label className="inline-flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={channelDraft.notify_on_exception_expiry}
                    onChange={(e) =>
                      setChannelDraft({
                        ...channelDraft,
                        notify_on_exception_expiry: e.target.checked,
                      })
                    }
                  />
                  <span>Exception Expiry</span>
                </label>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => void handleTestSlack()}
                  className="inline-flex min-h-10 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap shrink-0"
                >
                  <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Send Test Slack Alert</span>
                </button>
                <button
                  type="submit"
                  disabled={isSavingAdmin}
                  className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap shrink-0"
                >
                  Save Channels
                </button>
              </div>
            </form>
          </section>
        </div>
      )}
    </div>
  );
}
