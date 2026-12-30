import { useEffect, useMemo, useRef, useState } from 'react';
import { createKavachApiClient, getConfiguredApiBaseUrl } from '../api/client';
import { normalizeUserSummary } from '../lib/authDomain';
import { DEFAULT_CONNECTOR_DESCRIPTORS } from '../lib/connectorDomain';
import { createDefaultTenantSlaPolicy } from '../lib/findingDomain';
import { DEFAULT_SOURCE_PRIORITY } from '../lib/identityDomain';
import { createDefaultScoringConfig } from '../lib/riskScoringDomain';
import type {
  ActingSessionState,
  AgentSummary,
  ApiKeyRecord,
  AssetIdentifierItem,
  AssetMatchCandidateRecord,
  AssetMergeEventRecord,
  AssetRecord,
  AuditLogEntry,
  AuthSessionResponse,
  CollectorOfflineAlert,
  CollectorRecord,
  ConnectorAlertRecord,
  ConnectorDescriptor,
  ConnectorRecord,
  DashboardMetricsResponse,
  DeduplicatedFindingRecord,
  DemoAccountSeed,
  DemoFindingWorkflowStateSeed,
  DemoVulnerabilitySeed,
  DomainRecord,
  EnrichmentFeedState,
  FindingActivity,
  FindingAttachment,
  FindingComment,
  FindingException,
  FindingListItem,
  FindingSavedFilter,
  FindingTicket,
  FindingVerification,
  GenericMappingPreviewResponse,
  GroupRecord,
  InAppNotification,
  IngestedFindingSummary,
  MappingTemplateRecord,
  NotificationPreferences,
  OutboundWebhook,
  OutboundWebhookDelivery,
  PlatformAlertEntry,
  PlatformAuditLogEntry,
  PlatformTenantCounts,
  ReportExportRecord,
  ScanRecord,
  SessionTenantSummary,
  SyncRunRecord,
  TeamRecord,
  TenantNotificationChannel,
  TenantResponse,
  TenantRiskScoringConfig,
  TenantSlaPolicy,
  TenantSourcePriorityRecord,
  TicketingIntegration,
  UserSummary,
  VulnerabilityCatalogItem,
} from '../types/api';
import type { DemoRuntimeConfig, PendingMfaChallenge } from './authContextTypes';
import { loadDemoFixturesIntoState } from './demoStateAdapter';

const INITIAL_NOTIFICATION_CHANNEL: TenantNotificationChannel = {
  tenant_id: '',
  in_app_enabled: true,
  email_enabled: true,
  slack_enabled: false,
  slack_webhook_configured: false,
  slack_webhook_masked: null,
  slack_channel_label: null,
  notify_on_assignment: true,
  notify_on_sla_approaching: true,
  notify_on_sla_breach: true,
  notify_on_exception_expiry: true,
  updated_at: null,
};

export function useAuthProviderState() {
  const apiBase = getConfiguredApiBaseUrl();
  const isDemoMode = import.meta.env.VITE_DEMO_MODE === 'true';

  const [accessToken, setAccessToken] = useState<string | null>(null);
  const [user, setUser] = useState<UserSummary | null>(null);
  const [tenant, setTenant] = useState<SessionTenantSummary | null>(null);
  const [pendingMfa, setPendingMfa] = useState<PendingMfaChallenge | null>(null);
  const [isBootstrapping, setIsBootstrapping] = useState<boolean>(
    () => !isDemoMode && Boolean(apiBase),
  );

  const [users, setUsers] = useState<UserSummary[]>([]);
  const [teams, setTeams] = useState<TeamRecord[]>([]);
  const [domains, setDomains] = useState<DomainRecord[]>([]);
  const [groups, setGroups] = useState<GroupRecord[]>([]);
  const [tenantSettings, setTenantSettings] = useState<TenantResponse | null>(null);
  const [assets, setAssets] = useState<AssetRecord[]>([]);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [findings, setFindings] = useState<IngestedFindingSummary[]>([]);
  const [connectors, setConnectors] = useState<ConnectorRecord[]>([]);
  const [connectorAlerts, setConnectorAlerts] = useState<ConnectorAlertRecord[]>([]);
  const [connectorDescriptors, setConnectorDescriptors] = useState<readonly ConnectorDescriptor[]>(
    DEFAULT_CONNECTOR_DESCRIPTORS,
  );
  const [mappingTemplates, setMappingTemplates] = useState<MappingTemplateRecord[]>([]);
  const [syncRuns, setSyncRuns] = useState<SyncRunRecord[]>([]);
  const [collectors, setCollectors] = useState<CollectorRecord[]>([]);
  const [agents, setAgents] = useState<AgentSummary[]>([]);
  const [collectorAlerts, setCollectorAlerts] = useState<CollectorOfflineAlert[]>([]);
  const [assetIdentifiers, setAssetIdentifiers] = useState<AssetIdentifierItem[]>([]);
  const [matchCandidates, setMatchCandidates] = useState<AssetMatchCandidateRecord[]>([]);
  const [mergeEvents, setMergeEvents] = useState<AssetMergeEventRecord[]>([]);
  const [deduplicatedFindings, setDeduplicatedFindings] = useState<DeduplicatedFindingRecord[]>([]);
  const [sourcePriority, setSourcePriority] = useState<TenantSourcePriorityRecord>({
    tenant_id: '',
    source_order: [...DEFAULT_SOURCE_PRIORITY],
    updated_by_user_id: null,
    updated_at: null,
  });
  const [liveVulnerabilities, setLiveVulnerabilities] = useState<VulnerabilityCatalogItem[]>([]);
  const [demoVulnerabilitySeeds, setDemoVulnerabilitySeeds] = useState<DemoVulnerabilitySeed[]>([]);
  const [riskScoringConfig, setRiskScoringConfig] = useState<TenantRiskScoringConfig>(() =>
    createDefaultScoringConfig(''),
  );
  const [enrichmentStatuses, setEnrichmentStatuses] = useState<EnrichmentFeedState[]>([]);
  const [liveFindingsList, setLiveFindingsList] = useState<FindingListItem[]>([]);
  const [liveFindingsMeta, setLiveFindingsMeta] = useState<{
    total: number;
    overdue_count: number;
    approaching_count: number;
    by_status: Record<string, number>;
  }>({ total: 0, overdue_count: 0, approaching_count: 0, by_status: {} });
  const [slaPolicy, setSlaPolicy] = useState<TenantSlaPolicy>(() =>
    createDefaultTenantSlaPolicy(''),
  );
  const [demoWorkflowOverrides, setDemoWorkflowOverrides] = useState<
    Record<string, DemoFindingWorkflowStateSeed>
  >({});
  const [demoFindingComments, setDemoFindingComments] = useState<FindingComment[]>([]);
  const [demoFindingAttachments, setDemoFindingAttachments] = useState<FindingAttachment[]>([]);
  const [demoFindingExceptions, setDemoFindingExceptions] = useState<FindingException[]>([]);
  const [demoFindingActivities, setDemoFindingActivities] = useState<FindingActivity[]>([]);
  const [demoFindingVerifications, setDemoFindingVerifications] = useState<FindingVerification[]>(
    [],
  );
  const [savedFilters, setSavedFilters] = useState<FindingSavedFilter[]>([]);
  const [inAppNotifications, setInAppNotifications] = useState<InAppNotification[]>([]);
  const [notificationChannel, setNotificationChannel] = useState<TenantNotificationChannel>(
    INITIAL_NOTIFICATION_CHANNEL,
  );
  const [liveNotificationPreferences, setLiveNotificationPreferences] =
    useState<NotificationPreferences | null>(null);
  const [demoNotificationPrefsByUser, setDemoNotificationPrefsByUser] = useState<
    Record<string, NotificationPreferences>
  >({});
  const [ticketingIntegrations, setTicketingIntegrations] = useState<TicketingIntegration[]>([]);
  const [findingTickets, setFindingTickets] = useState<FindingTicket[]>([]);
  const [apiKeys, setApiKeys] = useState<ApiKeyRecord[]>([]);
  const [outboundWebhooks, setOutboundWebhooks] = useState<OutboundWebhook[]>([]);
  const [webhookDeliveries, setWebhookDeliveries] = useState<
    Record<string, OutboundWebhookDelivery[]>
  >({});
  const [liveDashboardMetrics, setLiveDashboardMetrics] = useState<DashboardMetricsResponse | null>(
    null,
  );
  const [liveReportExports, setLiveReportExports] = useState<ReportExportRecord[]>([]);
  const [demoReportExports, setDemoReportExports] = useState<ReportExportRecord[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [auditLogsTotal, setAuditLogsTotal] = useState<number>(0);
  const [auditLogsNextCursor, setAuditLogsNextCursor] = useState<string | null>(null);
  const [auditLogsHasMore, setAuditLogsHasMore] = useState<boolean>(false);
  const [demoAccounts, setDemoAccounts] = useState<readonly DemoAccountSeed[]>([]);
  const [actingSession, setActingSession] = useState<ActingSessionState | null>(null);
  const [platformTenants, setPlatformTenants] = useState<PlatformTenantCounts[]>([]);
  const [platformAuditLogs, setPlatformAuditLogs] = useState<PlatformAuditLogEntry[]>([]);
  const [platformAlerts, setPlatformAlerts] = useState<PlatformAlertEntry[]>([]);
  const [failedAttempts, setFailedAttempts] = useState<Record<string, number>>({});
  const [usedRecoveryCodes, setUsedRecoveryCodes] = useState<string[]>([]);

  const demoConfigRef = useRef<DemoRuntimeConfig | null>(null);
  const demoConnectorCredsRef = useRef<Record<string, Record<string, string>>>({});
  const demoGenericPreviewRef = useRef<
    | ((input: {
        mapping: Record<string, unknown>;
        sample_payload: unknown;
        payload_format: 'json' | 'csv';
        csv_delimiter?: string;
      }) => GenericMappingPreviewResponse)
    | null
  >(null);

  const apiClient = useMemo(
    () =>
      createKavachApiClient({
        baseUrl: apiBase,
        onTokenRefreshed: (tokens) => {
          setAccessToken(tokens.access_token);
          if (tokens.user) {
            setUser(normalizeUserSummary(tokens.user as UserSummary));
          }
        },
        onAuthFailure: () => {
          setAccessToken(null);
          setUser(null);
          setTenant(null);
          setPendingMfa(null);
          setActingSession(null);
        },
      }),
    [apiBase],
  );

  useEffect(() => {
    if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase) {
      setIsBootstrapping(false);
      return;
    }
    let cancelled = false;
    setIsBootstrapping(true);
    void apiClient
      .bootstrapSession()
      .then((res) => {
        const session = res as AuthSessionResponse | null;
        if (cancelled) return;
        if (session?.authenticated) {
          setAccessToken(apiClient.getAccessToken());
          setUser(normalizeUserSummary(session.user));
          setTenant(session.tenant);
        }
      })
      .finally(() => {
        if (!cancelled) setIsBootstrapping(false);
      });
    return () => {
      cancelled = true;
    };
  }, [apiBase, apiClient]);

  useEffect(() => {
    let cancelled = false;
    void loadDemoFixturesIntoState(
      {
        demoConfigRef,
        demoGenericPreviewRef,
        setTeams,
        setUsers,
        setAssets,
        setScans,
        setFindings,
        setConnectors,
        setMappingTemplates,
        setSyncRuns,
        setCollectors,
        setAgents,
        setCollectorAlerts,
        setAssetIdentifiers,
        setMatchCandidates,
        setMergeEvents,
        setDeduplicatedFindings,
        setSourcePriority,
        setDemoVulnerabilitySeeds,
        setRiskScoringConfig,
        setEnrichmentStatuses,
        setSlaPolicy,
        setDemoWorkflowOverrides,
        setDemoFindingComments,
        setDemoFindingAttachments,
        setDemoFindingExceptions,
        setDemoFindingActivities,
        setDemoFindingVerifications,
        setSavedFilters,
        setInAppNotifications,
        setNotificationChannel,
        setDemoNotificationPrefsByUser,
        setTicketingIntegrations,
        setFindingTickets,
        setApiKeys,
        setOutboundWebhooks,
        setWebhookDeliveries,
        setAuditLogs,
        setDemoAccounts,
        setConnectorDescriptors,
        setPlatformTenants,
        setPlatformAuditLogs,
        setPlatformAlerts,
      },
      () => cancelled,
    );
    return () => {
      cancelled = true;
    };
  }, []);

  return {
    apiBase,
    apiClient,
    isDemoMode,
    accessToken,
    setAccessToken,
    user,
    setUser,
    tenant,
    setTenant,
    pendingMfa,
    setPendingMfa,
    isBootstrapping,
    users,
    setUsers,
    teams,
    setTeams,
    domains,
    setDomains,
    groups,
    setGroups,
    tenantSettings,
    setTenantSettings,
    assets,
    setAssets,
    scans,
    setScans,
    findings,
    setFindings,
    connectors,
    setConnectors,
    connectorAlerts,
    setConnectorAlerts,
    connectorDescriptors,
    setConnectorDescriptors,
    mappingTemplates,
    setMappingTemplates,
    syncRuns,
    setSyncRuns,
    collectors,
    setCollectors,
    agents,
    setAgents,
    collectorAlerts,
    setCollectorAlerts,
    assetIdentifiers,
    setAssetIdentifiers,
    matchCandidates,
    setMatchCandidates,
    mergeEvents,
    setMergeEvents,
    deduplicatedFindings,
    setDeduplicatedFindings,
    sourcePriority,
    setSourcePriority,
    liveVulnerabilities,
    setLiveVulnerabilities,
    demoVulnerabilitySeeds,
    setDemoVulnerabilitySeeds,
    riskScoringConfig,
    setRiskScoringConfig,
    enrichmentStatuses,
    setEnrichmentStatuses,
    liveFindingsList,
    setLiveFindingsList,
    liveFindingsMeta,
    setLiveFindingsMeta,
    slaPolicy,
    setSlaPolicy,
    demoWorkflowOverrides,
    setDemoWorkflowOverrides,
    demoFindingComments,
    setDemoFindingComments,
    demoFindingAttachments,
    setDemoFindingAttachments,
    demoFindingExceptions,
    setDemoFindingExceptions,
    demoFindingActivities,
    setDemoFindingActivities,
    demoFindingVerifications,
    setDemoFindingVerifications,
    savedFilters,
    setSavedFilters,
    inAppNotifications,
    setInAppNotifications,
    notificationChannel,
    setNotificationChannel,
    liveNotificationPreferences,
    setLiveNotificationPreferences,
    demoNotificationPrefsByUser,
    setDemoNotificationPrefsByUser,
    ticketingIntegrations,
    setTicketingIntegrations,
    findingTickets,
    setFindingTickets,
    apiKeys,
    setApiKeys,
    outboundWebhooks,
    setOutboundWebhooks,
    webhookDeliveries,
    setWebhookDeliveries,
    liveDashboardMetrics,
    setLiveDashboardMetrics,
    liveReportExports,
    setLiveReportExports,
    demoReportExports,
    setDemoReportExports,
    auditLogs,
    setAuditLogs,
    auditLogsTotal,
    setAuditLogsTotal,
    auditLogsNextCursor,
    setAuditLogsNextCursor,
    auditLogsHasMore,
    setAuditLogsHasMore,
    demoAccounts,
    actingSession,
    setActingSession,
    platformTenants,
    setPlatformTenants,
    platformAuditLogs,
    setPlatformAuditLogs,
    platformAlerts,
    setPlatformAlerts,
    failedAttempts,
    setFailedAttempts,
    usedRecoveryCodes,
    setUsedRecoveryCodes,
    demoConfigRef,
    demoConnectorCredsRef,
    demoGenericPreviewRef,
  };
}
