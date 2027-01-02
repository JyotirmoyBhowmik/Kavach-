import { useCallback, useEffect, useMemo, useState } from 'react';
import { getMatchingStatusApi, triggerVulnerabilityMatchingApi } from '../api/matchingApi';
import { useAuth } from '../context/AuthContext';
import { canAssignFindings, filterFindingsClient } from '../lib/findingDomain';
import {
  getShareableFilterUrl,
  readFindingFiltersFromSearch,
  syncUrlQuerySilently,
  writeFindingFiltersToSearch,
} from '../lib/filterUrlSync';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import { formatMatchRunSummary } from '../lib/matchingDomain';
import type { FindingFilterCriteria, FindingStatus, MatchJobStatus, Severity } from '../types/api';
import { FindingAdminSettingsContainer } from './FindingAdminSettingsContainer';
import { FindingDetailContainer } from './FindingDetailContainer';
import { FindingFilterBar } from './FindingFilterBar';
import { FindingInboxTab } from './FindingInboxAndSettings';
import { FindingKanbanBoard, FindingListView } from './FindingListAndKanban';
import { FindingSummaryHeader, type FindingsWorkspaceTab } from './FindingSummaryHeader';
import { FleetPatchPlanPanel } from './FleetPatchPlanPanel';
import { useFindingsBulkActions } from './useFindingsBulkActions';

export function FindingsSection() {
  const {
    apiClient,
    authMode,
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
    findingTickets,
    refreshFindings,
    loadFindingDetail,
    transitionFinding,
    triggerFindingVerification,
    simulateFindingVerificationOutcome,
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
    listFindingTickets,
    createFindingTicket,
  } = useAuth();

  const isAdmin = user?.role === 'admin';
  const canShareFilter = user?.role === 'admin' || user?.role === 'analyst';
  const canAssign = user ? canAssignFindings(user.role) : false;
  const canCreateTicket =
    user?.role === 'admin' || user?.role === 'analyst' || user?.role === 'remediator';

  const [activeTab, setActiveTab] = useState<FindingsWorkspaceTab>('list');
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [loadingList, setLoadingList] = useState(false);

  const [initialUrlFilters] = useState(() => readFindingFiltersFromSearch(window.location.search));
  const [searchQuery, setSearchQuery] = useState(initialUrlFilters.search);
  const [statusFilter, setStatusFilter] = useState<FindingStatus | ''>(initialUrlFilters.status);
  const [severityFilter, setSeverityFilter] = useState<Severity | ''>(initialUrlFilters.severity);
  const [kevOnly, setKevOnly] = useState(initialUrlFilters.kevOnly);
  const [overdueOnly, setOverdueOnly] = useState(initialUrlFilters.overdueOnly);
  const [unassignedOnly, setUnassignedOnly] = useState(initialUrlFilters.unassignedOnly);
  const [activePresetId, setActivePresetId] = useState<string | null>(null);

  useEffect(() => {
    const nextSearch = writeFindingFiltersToSearch(window.location.search, {
      search: searchQuery,
      status: statusFilter,
      severity: severityFilter,
      kevOnly,
      overdueOnly,
      unassignedOnly,
    });
    syncUrlQuerySilently(nextSearch);
  }, [searchQuery, statusFilter, severityFilter, kevOnly, overdueOnly, unassignedOnly]);

  const handleCopyShareLink = useCallback(async () => {
    const nextSearch = writeFindingFiltersToSearch(window.location.search, {
      search: searchQuery,
      status: statusFilter,
      severity: severityFilter,
      kevOnly,
      overdueOnly,
      unassignedOnly,
    });
    syncUrlQuerySilently(nextSearch);
    try {
      await navigator.clipboard.writeText(getShareableFilterUrl(nextSearch));
      setStatusMessage('Copied shareable findings filter URL to clipboard.');
    } catch {
      setErrorMessage('Unable to copy filter link to clipboard.');
    }
  }, [searchQuery, statusFilter, severityFilter, kevOnly, overdueOnly, unassignedOnly]);

  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const [bulkStatus, setBulkStatus] = useState<FindingStatus>('in_progress');
  const [bulkAssignUserId, setBulkAssignUserId] = useState('');
  const [bulkAssignGroupId, setBulkAssignGroupId] = useState('');
  const [matchStatus, setMatchStatus] = useState<MatchJobStatus | null>(null);
  const [isRunningMatch, setIsRunningMatch] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const isLiveBackend = authMode === 'live';

  const { isBulkBusy, isSweeping, handleBulkTransition, handleBulkAssign, handleRunSweep } =
    useFindingsBulkActions({
      selectedIds,
      bulkStatus,
      bulkAssignUserId,
      bulkAssignGroupId,
      setSelectedIds,
      setStatusMessage,
      setErrorMessage,
      bulkFindingAction,
      triggerRemediationSweep,
    });

  const loadWorkspace = useCallback(async () => {
    setLoadingList(true);
    setErrorMessage(null);
    try {
      await Promise.all([
        refreshFindings(),
        refreshInAppNotifications(),
        refreshNotificationChannel(),
        isLiveBackend
          ? getMatchingStatusApi(apiClient)
              .then((st) => {
                setMatchStatus(st);
              })
              .catch(() => undefined)
          : Promise.resolve(),
      ]);
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setLoadingList(false);
    }
  }, [
    apiClient,
    isLiveBackend,
    refreshFindings,
    refreshInAppNotifications,
    refreshNotificationChannel,
  ]);

  const handleRunMatching = useCallback(async () => {
    if (!isLiveBackend) return;
    setIsRunningMatch(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const summary = await triggerVulnerabilityMatchingApi(apiClient, {});
      setStatusMessage(formatMatchRunSummary(summary));
      await Promise.all([
        refreshFindings(),
        getMatchingStatusApi(apiClient)
          .then((st) => {
            setMatchStatus(st);
          })
          .catch(() => undefined),
      ]);
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setIsRunningMatch(false);
    }
  }, [apiClient, isLiveBackend, refreshFindings]);

  useEffect(() => {
    void loadWorkspace();
  }, [loadWorkspace]);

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

  if (selectedFindingId) {
    return (
      <FindingDetailContainer
        findingId={selectedFindingId}
        apiClient={apiClient}
        isLiveBackend={isLiveBackend}
        user={user}
        users={users}
        teams={teams}
        findingTickets={findingTickets}
        isAdmin={isAdmin}
        canCreateTicket={canCreateTicket}
        isSweeping={isSweeping}
        loadFindingDetail={loadFindingDetail}
        refreshFindings={refreshFindings}
        listFindingTickets={listFindingTickets}
        transitionFinding={transitionFinding}
        triggerFindingVerification={triggerFindingVerification}
        simulateFindingVerificationOutcome={simulateFindingVerificationOutcome}
        assignFinding={assignFinding}
        createFindingTicket={createFindingTicket}
        addFindingComment={addFindingComment}
        uploadFindingAttachment={uploadFindingAttachment}
        downloadFindingAttachment={downloadFindingAttachment}
        requestFindingException={requestFindingException}
        decideFindingException={decideFindingException}
        onRunSweep={handleRunSweep}
        onBack={() => {
          setSelectedFindingId(null);
          setErrorMessage(null);
          setStatusMessage(null);
        }}
      />
    );
  }

  return (
    <div className="space-y-6">
      <FindingSummaryHeader
        activeTab={activeTab}
        loadingList={loadingList}
        isAdmin={isAdmin}
        canRunMatching={isLiveBackend && canShareFilter}
        isRunningMatch={isRunningMatch}
        matchStatus={matchStatus}
        unreadNotificationsCount={unreadNotificationsCount}
        findingsCount={findingsList.length}
        overdueCount={findingsOverdueCount}
        approachingCount={findingsApproachingCount}
        approachingThresholdHours={slaPolicy.approaching_threshold_hours}
        unassignedTotal={unassignedTotal}
        pendingExceptionsTotal={pendingExceptionsTotal}
        overdueOnly={overdueOnly}
        isSweeping={isSweeping}
        onRefresh={() => void loadWorkspace()}
        onRunMatching={() => void handleRunMatching()}
        onToggleOverdueFilter={() => {
          setActivePresetId(null);
          setOverdueOnly((prev) => !prev);
        }}
        onRunSweep={() => void handleRunSweep()}
        onChangeTab={setActiveTab}
      />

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

      {(activeTab === 'list' || activeTab === 'kanban') && (
        <FindingFilterBar
          savedFilters={savedFilters}
          activePresetId={activePresetId}
          isAdmin={isAdmin}
          canShareFilter={canShareFilter}
          currentUserId={user?.id ?? null}
          searchQuery={searchQuery}
          statusFilter={statusFilter}
          severityFilter={severityFilter}
          kevOnly={kevOnly}
          overdueOnly={overdueOnly}
          unassignedOnly={unassignedOnly}
          onSearchChange={(val) => {
            setActivePresetId(null);
            setSearchQuery(val);
          }}
          onStatusChange={(val) => {
            setActivePresetId(null);
            setStatusFilter(val);
          }}
          onSeverityChange={(val) => {
            setActivePresetId(null);
            setSeverityFilter(val);
          }}
          onKevOnlyChange={(val) => {
            setActivePresetId(null);
            setKevOnly(val);
          }}
          onOverdueOnlyChange={(val) => {
            setActivePresetId(null);
            setOverdueOnly(val);
          }}
          onUnassignedOnlyChange={(val) => {
            setActivePresetId(null);
            setUnassignedOnly(val);
          }}
          onApplyPreset={(filters, presetId) => {
            setActivePresetId(presetId);
            setSearchQuery(filters.search ?? '');
            setStatusFilter(filters.statuses?.[0] ?? '');
            setSeverityFilter(filters.severities?.[0] ?? '');
            setKevOnly(Boolean(filters.is_kev));
            setOverdueOnly(Boolean(filters.overdue_only));
            setUnassignedOnly(Boolean(filters.unassigned_only));
          }}
          onDeletePreset={async (presetId) => {
            try {
              await deleteSavedFilter(presetId);
            } catch (err) {
              setErrorMessage(extractApiErrorMessage(err));
            }
          }}
          onCopyShareLink={handleCopyShareLink}
          onSavePreset={async (name, isShared) => {
            setErrorMessage(null);
            setStatusMessage(null);
            try {
              const created = await createSavedFilter({
                name,
                is_shared: isShared,
                filters: currentCriteria,
              });
              setActivePresetId(created.id);
              setStatusMessage(`Saved filter preset "${created.name}".`);
            } catch (err) {
              setErrorMessage(extractApiErrorMessage(err));
            }
          }}
          onResetAll={() => {
            setActivePresetId(null);
            setSearchQuery('');
            setStatusFilter('');
            setSeverityFilter('');
            setKevOnly(false);
            setOverdueOnly(false);
            setUnassignedOnly(false);
          }}
        />
      )}

      {activeTab === 'list' && (
        <FindingListView
          loading={loadingList}
          filteredFindings={filteredFindings}
          selectedIds={selectedIds}
          canAssign={canAssign}
          users={users}
          teams={teams}
          bulkStatus={bulkStatus}
          bulkAssignUserId={bulkAssignUserId}
          bulkAssignGroupId={bulkAssignGroupId}
          isBulkBusy={isBulkBusy}
          onChangeBulkStatus={setBulkStatus}
          onChangeBulkAssignUser={setBulkAssignUserId}
          onChangeBulkAssignGroup={setBulkAssignGroupId}
          onToggleSelect={(id) => {
            setSelectedIds((prev) => {
              const next = new Set(prev);
              if (next.has(id)) next.delete(id);
              else next.add(id);
              return next;
            });
          }}
          onToggleSelectAll={() => {
            if (filteredFindings.length === 0) return;
            const allSelected = filteredFindings.every((f) => selectedIds.has(f.id));
            setSelectedIds(allSelected ? new Set() : new Set(filteredFindings.map((f) => f.id)));
          }}
          onBulkTransition={handleBulkTransition}
          onBulkAssign={handleBulkAssign}
          onSelectFinding={setSelectedFindingId}
        />
      )}

      {activeTab === 'kanban' && (
        <FindingKanbanBoard
          filteredFindings={filteredFindings}
          userRole={user?.role ?? null}
          onSelectFinding={setSelectedFindingId}
          onQuickTransition={async (findingId, nextStatus) => {
            try {
              await transitionFinding(findingId, nextStatus);
            } catch (err) {
              setErrorMessage(extractApiErrorMessage(err));
            }
          }}
        />
      )}

      {activeTab === 'patch-plan' && (
        <FleetPatchPlanPanel
          apiClient={apiClient}
          isLiveBackend={isLiveBackend}
          findingsList={findingsList}
          onSelectFinding={setSelectedFindingId}
        />
      )}

      {activeTab === 'inbox' && (
        <FindingInboxTab
          inAppNotifications={inAppNotifications}
          unreadNotificationsCount={unreadNotificationsCount}
          onMarkAllRead={markAllNotificationsRead}
          onMarkRead={markNotificationRead}
          onOpenFinding={setSelectedFindingId}
        />
      )}

      {activeTab === 'settings' && isAdmin && (
        <FindingAdminSettingsContainer
          slaPolicy={slaPolicy}
          notificationChannel={notificationChannel}
          isSweeping={isSweeping}
          onRunSweep={handleRunSweep}
          onUpdateSlaPolicy={updateSlaPolicy}
          onUpdateNotificationChannel={updateNotificationChannel}
          onTestSlackWebhook={testSlackWebhook}
          onStatusMessage={setStatusMessage}
          onErrorMessage={setErrorMessage}
        />
      )}
    </div>
  );
}
