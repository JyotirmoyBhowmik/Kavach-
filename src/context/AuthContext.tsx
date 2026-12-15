import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { createKavachApiClient, getConfiguredApiBaseUrl } from '../lib/apiClient';
import { normalizeUserSummary } from '../lib/authDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import {
  canMutateAssetForTeam,
  canMutateAssets,
  parseAndValidateAssetCsv,
  validateAssetForm,
} from '../lib/assetDomain';
import {
  canUploadScanForTeam,
  canUploadScans,
  ingestParsedScan,
  validateScanFileInput,
} from '../lib/scanDomain';
import {
  buildConnectorMutationPayload,
  canManageConnectors,
  DEFAULT_CONNECTOR_DESCRIPTORS,
  runLocalDemoGenericPreview,
  validateConnectorForm,
  validateGenericConnectorConfigClient,
} from '../lib/connectorDomain';
import {
  computeOfflineCollectorAlerts,
  DEFAULT_COLLECTOR_CONFIG,
  normalizeMtlsFingerprint,
  validateCollectorForm,
} from '../lib/collectorDomain';
import {
  DEFAULT_SOURCE_PRIORITY,
  reconcileFindingSourcesClient,
} from '../lib/identityDomain';
import {
  computeRiskScoreClient,
  computeSlaDueClient,
  createDefaultScoringConfig,
  riskTierForScore,
  validateRiskScoringConfig,
} from '../lib/riskScoringDomain';
import {
  allowedTransitionsForRole,
  canAssignFindings,
  canCommentOrAttach,
  canDecideException,
  canRequestException,
  canRolePerformTransition,
  CLOSED_REMEDIATION_STATUSES,
  computeSeveritySlaDueClient,
  createDefaultTenantSlaPolicy,
  evaluateSlaStateClient,
  validateSlackWebhookClient,
  validateSlaPolicyUpdateClient,
} from '../lib/findingDomain';
import {
  canManageIntegrations,
  DEFAULT_JIRA_INBOUND_MAP,
  DEFAULT_JIRA_OUTBOUND_MAP,
  DEFAULT_SERVICENOW_INBOUND_MAP,
  DEFAULT_SERVICENOW_OUTBOUND_MAP,
  validateApiKeyCreate,
  validateOutboundWebhookCreate,
  validateTicketingForm,
} from '../lib/integrationDomain';
import {
  buildCompactSecurityPdfClient,
  buildDashboardCsvStringClient,
  computeDashboardMetricsClient,
} from '../lib/reportingDomain';
import type {
  DemoAccountSeed,
  DemoFindingWorkflowStateSeed,
  DemoVulnerabilitySeed,
} from '../lib/demoFixtures';
import type {
  ApiKeyCreatedResult,
  ApiKeyCreateInput,
  ApiKeyRecord,
  AssetEnvironment,
  AssetFormValues,
  AssetIdentifierItem,
  AssetMatchCandidateRecord,
  AssetMergeEventRecord,
  AssetRecord,
  AuditLogEntry,
  CollectorCreateResponse,
  CollectorFormValues,
  CollectorOfflineAlert,
  CollectorRecord,
  ConnectorAlertRecord,
  ConnectorDescriptor,
  ConnectorFormValues,
  ConnectorRecord,
  ConnectorTestResult,
  CsvImportResult,
  DashboardMetricsResponse,
  DeduplicatedFindingRecord,
  EnrichmentFeed,
  EnrichmentFeedState,
  EnrichmentSyncStepResult,
  ExceptionType,
  FindingActivity,
  FindingAttachment,
  FindingBulkActionInput,
  FindingBulkActionItemResult,
  FindingBulkActionResponse,
  FindingComment,
  FindingDetail,
  FindingException,
  FindingFilterCriteria,
  FindingListItem,
  FindingListResponse,
  FindingSavedFilter,
  FindingStatus,
  FindingTicket,
  FindingTicketCreate,
  GenericConnectorMode,
  GenericMappingPreviewResponse,
  InAppNotification,
  InAppNotificationListResponse,
  IngestedFindingSummary,
  LoginResponse,
  MappingTemplateExportPayload,
  MappingTemplateRecord,
  MfaEnrollResponse,
  NotificationPreferences,
  NotificationPreferencesUpdate,
  OutboundWebhook,
  OutboundWebhookCreatedResult,
  OutboundWebhookCreateInput,
  OutboundWebhookDelivery,
  OutboundWebhookUpdateInput,
  RemediationSweepSummary,
  ReportExportCreateInput,
  ReportExportRecord,
  ReportType,
  Role,
  ScannerType,
  ScanRecord,
  ScanType,
  SessionTenantSummary,
  SyncRunRecord,
  TeamRecord,
  TenantNotificationChannel,
  TenantNotificationChannelUpdate,
  TenantRiskScoringConfig,
  TenantRiskScoringConfigUpdate,
  TenantSlaPolicy,
  TenantSlaPolicyUpdate,
  TenantSourcePriorityRecord,
  TicketingIntegration,
  TicketingIntegrationUpsert,
  TicketingProvider,
  UserSummary,
  VulnerabilityAffectedFinding,
  VulnerabilityCatalogItem,
  VulnerabilityDetail,
} from '../types/api';

interface PendingMfaChallenge {
  email: string;
  challengeToken: string;
  expiresIn: number;
  demoHintCode?: string;
}

interface DemoRuntimeConfig {
  orgId: string;
  totpCode: string;
  recoveryCodes: readonly string[];
}

export type PreviewAccountSeed = DemoAccountSeed;

interface AuthContextValue {
  user: UserSummary | null;
  tenant: SessionTenantSummary | null;
  accessToken: string | null;
  pendingMfa: PendingMfaChallenge | null;
  authMode: 'live' | 'demo';
  isAuthenticated: boolean;
  isBootstrapping: boolean;
  users: UserSummary[];
  teams: TeamRecord[];
  assets: AssetRecord[];
  scans: ScanRecord[];
  findings: IngestedFindingSummary[];
  connectors: ConnectorRecord[];
  connectorAlerts: ConnectorAlertRecord[];
  connectorDescriptors: readonly ConnectorDescriptor[];
  mappingTemplates: MappingTemplateRecord[];
  syncRuns: SyncRunRecord[];
  collectors: CollectorRecord[];
  collectorAlerts: CollectorOfflineAlert[];
  assetIdentifiers: AssetIdentifierItem[];
  matchCandidates: AssetMatchCandidateRecord[];
  mergeEvents: AssetMergeEventRecord[];
  deduplicatedFindings: DeduplicatedFindingRecord[];
  sourcePriority: TenantSourcePriorityRecord;
  vulnerabilities: VulnerabilityCatalogItem[];
  riskScoringConfig: TenantRiskScoringConfig;
  enrichmentStatuses: EnrichmentFeedState[];
  findingsList: FindingListItem[];
  findingsTotal: number;
  findingsOverdueCount: number;
  findingsApproachingCount: number;
  findingsByStatus: Record<string, number>;
  slaPolicy: TenantSlaPolicy;
  savedFilters: FindingSavedFilter[];
  inAppNotifications: InAppNotification[];
  unreadNotificationsCount: number;
  notificationChannel: TenantNotificationChannel;
  userNotificationPreferences: NotificationPreferences | null;
  ticketingIntegrations: TicketingIntegration[];
  findingTickets: FindingTicket[];
  apiKeys: ApiKeyRecord[];
  outboundWebhooks: OutboundWebhook[];
  webhookDeliveries: Record<string, OutboundWebhookDelivery[]>;
  dashboardMetrics: DashboardMetricsResponse | null;
  reportExports: ReportExportRecord[];
  auditLogs: AuditLogEntry[];
  demoAccounts: readonly DemoAccountSeed[];
  login: (email: string, password: string) => Promise<{ mfaRequired: boolean }>;
  verifyMfa: (code: string) => Promise<void>;
  cancelMfa: () => void;
  logout: () => Promise<void>;
  refreshAccessToken: () => Promise<void>;
  enrollMfa: () => Promise<MfaEnrollResponse>;
  confirmMfaEnrollment: (code: string) => Promise<void>;
  createUser: (input: {
    email: string;
    fullName: string;
    password: string;
    role: Role;
    teamIds: string[];
  }) => Promise<UserSummary>;
  updateUserRole: (userId: string, newRole: Role) => Promise<void>;
  updateUserStatus: (userId: string, isActive: boolean) => Promise<void>;
  createAsset: (values: AssetFormValues) => Promise<AssetRecord>;
  updateAsset: (assetId: string, values: AssetFormValues) => Promise<AssetRecord>;
  softDeleteAsset: (assetId: string) => Promise<void>;
  importAssetsCsv: (csvText: string, file?: File) => Promise<CsvImportResult>;
  uploadAndIngestScan: (
    input: {
      scanner: ScannerType;
      ownerTeamId: string;
      scanType: ScanType;
      defaultEnvironment: AssetEnvironment;
      filename: string;
      content: string;
      file?: File;
    },
    onProgress?: (progress: { percent: number; stage: string }) => void,
  ) => Promise<ScanRecord>;
  refreshConnectors: () => Promise<void>;
  refreshConnectorAlerts: () => Promise<void>;
  acknowledgeConnectorAlert: (alertId: string) => Promise<void>;
  refreshMappingTemplates: () => Promise<void>;
  previewGenericMapping: (input: {
    mapping: Record<string, unknown>;
    sample_payload: unknown;
    payload_format: 'json' | 'csv';
    csv_delimiter?: string;
  }) => Promise<GenericMappingPreviewResponse>;
  createMappingTemplate: (input: {
    name: string;
    description?: string | null;
    mode: GenericConnectorMode;
    vendor_hint?: string | null;
    definition: Record<string, unknown>;
  }) => Promise<MappingTemplateRecord>;
  exportMappingTemplate: (templateId: string) => Promise<MappingTemplateExportPayload>;
  importMappingTemplate: (payload: Record<string, unknown>) => Promise<MappingTemplateRecord>;
  deleteMappingTemplate: (templateId: string) => Promise<void>;
  loadConnectorRuns: (connectorId: string) => Promise<SyncRunRecord[]>;
  createConnector: (values: ConnectorFormValues) => Promise<ConnectorRecord>;
  updateConnector: (connectorId: string, values: ConnectorFormValues) => Promise<ConnectorRecord>;
  testConnector: (connectorId: string) => Promise<ConnectorTestResult>;
  toggleConnectorStatus: (connectorId: string, disable: boolean) => Promise<ConnectorRecord>;
  triggerConnectorSync: (
    connectorId: string,
    options?: { resumeRunId?: string; sources?: string[] },
  ) => Promise<SyncRunRecord>;
  refreshCollectors: () => Promise<void>;
  createCollector: (values: CollectorFormValues) => Promise<CollectorCreateResponse>;
  updateCollector: (collectorId: string, values: CollectorFormValues) => Promise<CollectorRecord>;
  revokeCollector: (collectorId: string) => Promise<CollectorRecord>;
  refreshIdentityData: () => Promise<void>;
  loadAssetIdentifiers: (assetId: string) => Promise<AssetIdentifierItem[]>;
  resolveMatchCandidate: (
    candidateId: string,
    action: 'merge' | 'dismiss',
    note?: string,
  ) => Promise<AssetMatchCandidateRecord>;
  mergeAssets: (input: {
    source_asset_ids: string[];
    target_asset_id: string;
    reason?: string;
  }) => Promise<{ findings_merged: number; identifiers_moved: number }>;
  splitAsset: (
    assetId: string,
    input: {
      new_asset_name: string;
      identifier_ids: string[];
      sources_to_move: string[];
      reason?: string;
    },
  ) => Promise<{ new_asset_id: string; identifiers_moved: number }>;
  updateSourcePriority: (sourceOrder: string[]) => Promise<TenantSourcePriorityRecord>;
  refreshVulnerabilities: () => Promise<void>;
  loadVulnerabilityDetail: (vulnerabilityId: string) => Promise<VulnerabilityDetail>;
  updateRiskScoringConfig: (
    payload: TenantRiskScoringConfigUpdate,
  ) => Promise<TenantRiskScoringConfig>;
  triggerEnrichmentSync: (feeds?: EnrichmentFeed[]) => Promise<EnrichmentSyncStepResult[]>;
  refreshFindings: () => Promise<void>;
  loadFindingDetail: (findingId: string) => Promise<FindingDetail>;
  transitionFinding: (
    findingId: string,
    status: FindingStatus,
    note?: string | null,
  ) => Promise<FindingDetail>;
  assignFinding: (
    findingId: string,
    payload: {
      assigned_to_user_id?: string | null;
      assigned_to_group_id?: string | null;
      note?: string | null;
    },
  ) => Promise<FindingDetail>;
  addFindingComment: (findingId: string, body: string) => Promise<FindingComment>;
  uploadFindingAttachment: (findingId: string, file: File) => Promise<FindingAttachment>;
  downloadFindingAttachment: (
    findingId: string,
    attachmentId: string,
    filename: string,
  ) => Promise<void>;
  requestFindingException: (
    findingId: string,
    payload: { exception_type: ExceptionType; reason: string; expires_at: string },
  ) => Promise<FindingException>;
  decideFindingException: (
    findingId: string,
    exceptionId: string,
    payload: { approve: boolean; decision_note?: string | null },
  ) => Promise<FindingException>;
  bulkFindingAction: (payload: FindingBulkActionInput) => Promise<FindingBulkActionResponse>;
  updateSlaPolicy: (payload: TenantSlaPolicyUpdate) => Promise<TenantSlaPolicy>;
  createSavedFilter: (payload: {
    name: string;
    is_shared: boolean;
    filters: FindingFilterCriteria;
  }) => Promise<FindingSavedFilter>;
  deleteSavedFilter: (filterId: string) => Promise<void>;
  refreshInAppNotifications: () => Promise<void>;
  markNotificationRead: (notificationId: string) => Promise<void>;
  markAllNotificationsRead: () => Promise<void>;
  refreshNotificationChannel: () => Promise<void>;
  updateNotificationChannel: (
    payload: TenantNotificationChannelUpdate,
  ) => Promise<TenantNotificationChannel>;
  testSlackWebhook: (
    webhookUrl?: string | null,
  ) => Promise<{ ok: boolean; status_code: number | null; detail: string }>;
  triggerRemediationSweep: () => Promise<RemediationSweepSummary>;
  refreshUserNotificationPreferences: () => Promise<NotificationPreferences | null>;
  updateUserNotificationPreferences: (
    payload: NotificationPreferencesUpdate,
  ) => Promise<NotificationPreferences>;
  refreshIntegrations: () => Promise<void>;
  upsertTicketingIntegration: (
    provider: TicketingProvider,
    payload: TicketingIntegrationUpsert,
  ) => Promise<TicketingIntegration>;
  deleteTicketingIntegration: (provider: TicketingProvider) => Promise<void>;
  listFindingTickets: (findingId: string) => Promise<FindingTicket[]>;
  createFindingTicket: (
    findingId: string,
    payload: FindingTicketCreate,
  ) => Promise<FindingTicket>;
  createApiKey: (payload: ApiKeyCreateInput) => Promise<ApiKeyCreatedResult>;
  revokeApiKey: (keyId: string) => Promise<ApiKeyRecord>;
  createOutboundWebhook: (
    payload: OutboundWebhookCreateInput,
  ) => Promise<OutboundWebhookCreatedResult>;
  updateOutboundWebhook: (
    webhookId: string,
    payload: OutboundWebhookUpdateInput,
  ) => Promise<OutboundWebhookCreatedResult | OutboundWebhook>;
  deleteOutboundWebhook: (webhookId: string) => Promise<void>;
  listWebhookDeliveries: (webhookId: string) => Promise<OutboundWebhookDelivery[]>;
  testOutboundWebhook: (webhookId: string) => Promise<OutboundWebhookDelivery>;
  retryWebhookDelivery: (
    webhookId: string,
    deliveryId: string,
  ) => Promise<OutboundWebhookDelivery>;
  refreshDashboardMetrics: (refresh?: boolean) => Promise<DashboardMetricsResponse | null>;
  refreshMyReports: () => Promise<ReportExportRecord[]>;
  generateReportExport: (input: ReportExportCreateInput) => Promise<ReportExportRecord>;
  downloadReportExport: (reportId: string) => Promise<void>;
  streamCsvReport: (reportType: ReportType) => Promise<void>;
  recordPermissionDenial: (routeId: string, requiredRoles: readonly Role[]) => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function nextRequestId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `req-${Date.now().toString(36)}`;
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const apiBase = getConfiguredApiBaseUrl();
  // Demo mode is ONLY enabled when VITE_DEMO_MODE === "true" (development only; never set in production).
  const isDemoMode = import.meta.env.VITE_DEMO_MODE === 'true';
  const authMode: 'live' | 'demo' = isDemoMode ? 'demo' : 'live';

  // Access token is stored strictly in memory (never localStorage or sessionStorage).
  const [accessToken, setAccessToken] = useState<string | null>(null);
  const [user, setUser] = useState<UserSummary | null>(null);
  const [tenant, setTenant] = useState<SessionTenantSummary | null>(null);
  const [pendingMfa, setPendingMfa] = useState<PendingMfaChallenge | null>(null);
  const [isBootstrapping, setIsBootstrapping] = useState<boolean>(
    () => !isDemoMode && Boolean(apiBase),
  );

  const [users, setUsers] = useState<UserSummary[]>([]);
  const [teams, setTeams] = useState<TeamRecord[]>([]);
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
  const [slaPolicy, setSlaPolicy] = useState<TenantSlaPolicy>(() => createDefaultTenantSlaPolicy(''));
  const [demoWorkflowOverrides, setDemoWorkflowOverrides] = useState<
    Record<string, DemoFindingWorkflowStateSeed>
  >({});
  const [demoFindingComments, setDemoFindingComments] = useState<FindingComment[]>([]);
  const [demoFindingAttachments, setDemoFindingAttachments] = useState<FindingAttachment[]>([]);
  const [demoFindingExceptions, setDemoFindingExceptions] = useState<FindingException[]>([]);
  const [demoFindingActivities, setDemoFindingActivities] = useState<FindingActivity[]>([]);
  const [savedFilters, setSavedFilters] = useState<FindingSavedFilter[]>([]);
  const [inAppNotifications, setInAppNotifications] = useState<InAppNotification[]>([]);
  const [notificationChannel, setNotificationChannel] = useState<TenantNotificationChannel>({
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
  });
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
  const [liveDashboardMetrics, setLiveDashboardMetrics] =
    useState<DashboardMetricsResponse | null>(null);
  const [liveReportExports, setLiveReportExports] = useState<ReportExportRecord[]>([]);
  const [demoReportExports, setDemoReportExports] = useState<ReportExportRecord[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [demoAccounts, setDemoAccounts] = useState<readonly DemoAccountSeed[]>([]);
  const [failedAttempts, setFailedAttempts] = useState<Record<string, number>>({});
  const [usedRecoveryCodes, setUsedRecoveryCodes] = useState<string[]>([]);
  const demoConfigRef = useRef<DemoRuntimeConfig | null>(null);
  const demoConnectorCredsRef = useRef<Record<string, Record<string, string>>>({});

  const apiClient = useMemo(
    () =>
      createKavachApiClient({
        baseUrl: apiBase,
        onTokenRefreshed: (tokens) => {
          setAccessToken(tokens.access_token);
          if (tokens.user) {
            setUser(normalizeUserSummary(tokens.user));
          }
        },
        onAuthFailure: () => {
          setAccessToken(null);
          setUser(null);
          setTenant(null);
          setPendingMfa(null);
        },
      }),
    [apiBase],
  );

  // Restore session on page load in live mode via HttpOnly refresh cookie + GET /api/v1/auth/session.
  useEffect(() => {
    if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase) {
      setIsBootstrapping(false);
      return;
    }
    let cancelled = false;
    setIsBootstrapping(true);
    void apiClient
      .bootstrapSession()
      .then((session) => {
        if (cancelled) return;
        if (session?.authenticated) {
          setAccessToken(apiClient.getAccessToken());
          setUser(normalizeUserSummary(session.user));
          setTenant(session.tenant);
        }
      })
      .finally(() => {
        if (!cancelled) {
          setIsBootstrapping(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [apiBase, apiClient]);

  // Dynamically load dev-only demo fixtures ONLY when VITE_DEMO_MODE === "true".
  // Vite statically folds this branch to false in production builds, excluding demoFixtures.ts entirely.
  useEffect(() => {
    if (import.meta.env.VITE_DEMO_MODE !== 'true') {
      return;
    }
    let cancelled = false;
    void import('../lib/demoFixtures').then((mod) => {
      if (cancelled) return;
      demoConfigRef.current = {
        orgId: mod.DEMO_ORG_ID,
        totpCode: mod.DEMO_TOTP_CODE,
        recoveryCodes: mod.DEMO_RECOVERY_CODES,
      };
      setTeams(mod.DEMO_TEAMS);
      setUsers(mod.DEMO_USERS);
      setAssets(mod.DEMO_ASSETS);
      setScans(mod.DEMO_SCANS);
      setFindings(mod.DEMO_FINDINGS);
      setConnectors(mod.DEMO_CONNECTORS);
      setMappingTemplates(mod.DEMO_MAPPING_TEMPLATES);
      setSyncRuns(mod.DEMO_SYNC_RUNS);
      setCollectors(mod.DEMO_COLLECTORS);
      setCollectorAlerts(computeOfflineCollectorAlerts(mod.DEMO_COLLECTORS));
      setAssetIdentifiers(mod.DEMO_ASSET_IDENTIFIERS);
      setMatchCandidates(mod.DEMO_MATCH_CANDIDATES);
      setMergeEvents(mod.DEMO_MERGE_EVENTS);
      setDeduplicatedFindings(mod.DEMO_DEDUPLICATED_FINDINGS);
      setSourcePriority(mod.DEMO_SOURCE_PRIORITY);
      setDemoVulnerabilitySeeds(mod.DEMO_VULNERABILITY_SEEDS);
      setRiskScoringConfig(mod.DEMO_RISK_SCORING_CONFIG);
      setEnrichmentStatuses(mod.DEMO_ENRICHMENT_STATES);
      setSlaPolicy(mod.DEMO_TENANT_SLA_POLICY);
      setDemoWorkflowOverrides(mod.DEMO_FINDING_WORKFLOW_OVERRIDES);
      setDemoFindingComments(mod.DEMO_FINDING_COMMENTS);
      setDemoFindingAttachments(mod.DEMO_FINDING_ATTACHMENTS);
      setDemoFindingExceptions(mod.DEMO_FINDING_EXCEPTIONS);
      setDemoFindingActivities(mod.DEMO_FINDING_ACTIVITIES);
      setSavedFilters(mod.DEMO_SAVED_FILTERS);
      setInAppNotifications(mod.DEMO_IN_APP_NOTIFICATIONS);
      setNotificationChannel(mod.DEMO_NOTIFICATION_CHANNEL);
      setDemoNotificationPrefsByUser(mod.DEMO_NOTIFICATION_PREFERENCES_BY_USER);
      setTicketingIntegrations(mod.DEMO_TICKETING_INTEGRATIONS);
      setFindingTickets(mod.DEMO_FINDING_TICKETS);
      setApiKeys(mod.DEMO_API_KEYS);
      setOutboundWebhooks(mod.DEMO_OUTBOUND_WEBHOOKS);
      setWebhookDeliveries(mod.DEMO_WEBHOOK_DELIVERIES);
      setAuditLogs(mod.DEMO_AUDIT_LOGS);
      setDemoAccounts(mod.DEMO_ACCOUNTS);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  const appendAudit = useCallback(
    (entry: Omit<AuditLogEntry, 'id' | 'created_at' | 'request_id'>) => {
      const record: AuditLogEntry = {
        ...entry,
        id: `aud-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
        request_id: nextRequestId(),
        created_at: new Date().toISOString(),
      };
      setAuditLogs((prev) => [record, ...prev]);
    },
    [],
  );

  const login = useCallback(
    async (email: string, password: string): Promise<{ mfaRequired: boolean }> => {
      const normalized = email.trim().toLowerCase();

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const parsed = await apiClient.requestJson<LoginResponse>('/api/v1/auth/login', {
          method: 'POST',
          credentials: 'include',
          skipAuthRefresh: true,
          json: { email: normalized, password, client_type: 'web' },
        });
        if (parsed.mfa_required && parsed.mfa_challenge_token) {
          setPendingMfa({
            email: normalized,
            challengeToken: parsed.mfa_challenge_token,
            expiresIn: parsed.expires_in,
          });
          return { mfaRequired: true };
        }
        apiClient.setAccessToken(parsed.access_token);
        setAccessToken(parsed.access_token);
        setUser(parsed.user ? normalizeUserSummary(parsed.user) : null);
        setPendingMfa(null);
        void apiClient
          .fetchSession()
          .then((session) => {
            setUser(normalizeUserSummary(session.user));
            setTenant(session.tenant);
          })
          .catch(() => undefined);
        return { mfaRequired: false };
      }

      // Development-only demo mode (never included in production bundles)
      const demoCfg = demoConfigRef.current;
      const orgId = demoCfg?.orgId ?? 'demo-org';
      const target = users.find((u) => u.email === normalized);
      const currentFails = failedAttempts[normalized] ?? 0;

      if (currentFails >= 5) {
        appendAudit({
          organization_id: target?.organization_id ?? orgId,
          actor_user_id: target?.id ?? null,
          actor_email: normalized,
          action: 'auth.login.locked',
          target_type: 'user',
          target_id: target?.id ?? null,
          ip_address: '127.0.0.1',
          outcome: 'denied',
          details: { retry_after_seconds: 900 },
        });
        throw new Error('Account is temporarily locked due to repeated failed login attempts.');
      }

      if (!target || !target.is_active || password.length < 8) {
        const nextFails = currentFails + 1;
        setFailedAttempts((prev) => ({ ...prev, [normalized]: nextFails }));
        appendAudit({
          organization_id: target?.organization_id ?? orgId,
          actor_user_id: target?.id ?? null,
          actor_email: normalized,
          action: nextFails >= 5 ? 'auth.login.locked' : 'auth.login.failed',
          target_type: 'user',
          target_id: target?.id ?? null,
          ip_address: '127.0.0.1',
          outcome: 'failure',
          details: { failed_attempts: nextFails },
        });
        if (nextFails >= 5) {
          throw new Error('Account is temporarily locked due to repeated failed login attempts.');
        }
        throw new Error('Invalid email or password.');
      }

      setFailedAttempts((prev) => ({ ...prev, [normalized]: 0 }));

      if (target.mfa_enabled) {
        appendAudit({
          organization_id: target.organization_id,
          actor_user_id: target.id,
          actor_email: target.email,
          action: 'auth.mfa.challenged',
          target_type: 'user',
          target_id: target.id,
          ip_address: '127.0.0.1',
          outcome: 'success',
          details: {},
        });
        setPendingMfa({
          email: target.email,
          challengeToken: `mfa.challenge.${target.id}`,
          expiresIn: 300,
          demoHintCode: demoCfg?.totpCode,
        });
        return { mfaRequired: true };
      }

      const now = new Date().toISOString();
      const updatedUser: UserSummary = { ...target, last_login_at: now };
      setUsers((prev) => prev.map((u) => (u.id === target.id ? updatedUser : u)));
      setAccessToken(`demo.jwt.${target.role}.${Date.now()}`);
      setUser(updatedUser);
      setPendingMfa(null);
      appendAudit({
        organization_id: target.organization_id,
        actor_user_id: target.id,
        actor_email: target.email,
        action: 'auth.login.succeeded',
        target_type: 'user',
        target_id: target.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { mfa_verified: false },
      });
      return { mfaRequired: false };
    },
    [apiClient, appendAudit, failedAttempts, users],
  );

  const verifyMfa = useCallback(
    async (code: string): Promise<void> => {
      if (!pendingMfa) {
        throw new Error('No active MFA challenge.');
      }
      const cleaned = code.trim().toUpperCase();

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const parsed = await apiClient.requestJson<LoginResponse>('/api/v1/auth/mfa/verify', {
          method: 'POST',
          credentials: 'include',
          skipAuthRefresh: true,
          json: {
            mfa_challenge_token: pendingMfa.challengeToken,
            code: cleaned,
            client_type: 'web',
          },
        });
        apiClient.setAccessToken(parsed.access_token);
        setAccessToken(parsed.access_token);
        setUser(parsed.user ? normalizeUserSummary(parsed.user) : null);
        setPendingMfa(null);
        void apiClient
          .fetchSession()
          .then((session) => {
            setUser(normalizeUserSummary(session.user));
            setTenant(session.tenant);
          })
          .catch(() => undefined);
        return;
      }

      const target = users.find((u) => u.email === pendingMfa.email);
      const demoCfg = demoConfigRef.current;
      if (!target || !demoCfg) {
        throw new Error('MFA verification could not be completed.');
      }

      const isTotp = cleaned === demoCfg.totpCode;
      const isRecovery =
        demoCfg.recoveryCodes.includes(cleaned) && !usedRecoveryCodes.includes(cleaned);

      if (!isTotp && !isRecovery) {
        appendAudit({
          organization_id: target.organization_id,
          actor_user_id: target.id,
          actor_email: target.email,
          action: 'auth.mfa.failed',
          target_type: 'user',
          target_id: target.id,
          ip_address: '127.0.0.1',
          outcome: 'failure',
          details: {},
        });
        throw new Error('Invalid MFA verification code.');
      }

      if (isRecovery) {
        setUsedRecoveryCodes((prev) => [...prev, cleaned]);
      }

      const updatedUser: UserSummary = { ...target, last_login_at: new Date().toISOString() };
      setUsers((prev) => prev.map((u) => (u.id === target.id ? updatedUser : u)));
      setAccessToken(`demo.jwt.mfa.${target.role}.${Date.now()}`);
      setUser(updatedUser);
      setPendingMfa(null);
      appendAudit({
        organization_id: target.organization_id,
        actor_user_id: target.id,
        actor_email: target.email,
        action: 'auth.login.succeeded',
        target_type: 'user',
        target_id: target.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { mfa_method: isRecovery ? 'recovery_code' : 'totp' },
      });
    },
    [apiClient, appendAudit, pendingMfa, usedRecoveryCodes, users],
  );

  const cancelMfa = useCallback(() => {
    setPendingMfa(null);
  }, []);

  const logout = useCallback(async () => {
    const current = user;
    if (import.meta.env.VITE_DEMO_MODE !== 'true') {
      await apiClient
        .request('/api/v1/auth/logout', {
          method: 'POST',
          credentials: 'include',
          skipAuthRefresh: true,
        })
        .catch(() => undefined);
      apiClient.clearSession();
    } else if (current) {
      appendAudit({
        organization_id: current.organization_id,
        actor_user_id: current.id,
        actor_email: current.email,
        action: 'auth.logout',
        target_type: 'session',
        target_id: current.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: {},
      });
    }
    setAccessToken(null);
    setUser(null);
    setTenant(null);
    setPendingMfa(null);
  }, [apiClient, appendAudit, user]);

  const refreshAccessToken = useCallback(async () => {
    if (import.meta.env.VITE_DEMO_MODE !== 'true') {
      const parsed = await apiClient.refreshSession();
      setAccessToken(parsed.access_token);
      setUser(parsed.user ? normalizeUserSummary(parsed.user) : null);
      return;
    }

    if (user) {
      setAccessToken(`demo.jwt.rotated.${user.role}.${Date.now()}`);
    }
  }, [apiClient, user]);

  const enrollMfa = useCallback(async (): Promise<MfaEnrollResponse> => {
    if (!user) throw new Error('Authentication required.');

    if (import.meta.env.VITE_DEMO_MODE !== 'true') {
      return apiClient.requestJson<MfaEnrollResponse>('/api/v1/auth/mfa/enroll', {
        method: 'POST',
        credentials: 'include',
      });
    }

    const secret = 'JBSWY3DPEHPK3PXP';
    appendAudit({
      organization_id: user.organization_id,
      actor_user_id: user.id,
      actor_email: user.email,
      action: 'auth.mfa.enrollment_started',
      target_type: 'user',
      target_id: user.id,
      ip_address: '127.0.0.1',
      outcome: 'success',
      details: {},
    });
    return {
      secret,
      provisioning_uri: `otpauth://totp/Kavach:${encodeURIComponent(user.email)}?secret=${secret}&issuer=Kavach`,
      recovery_codes: [...(demoConfigRef.current?.recoveryCodes ?? [])],
    };
  }, [apiClient, appendAudit, user]);

  const confirmMfaEnrollment = useCallback(
    async (code: string): Promise<void> => {
      if (!user) throw new Error('Authentication required.');

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        await apiClient.requestJson<{ mfa_enabled: boolean }>('/api/v1/auth/mfa/confirm', {
          method: 'POST',
          credentials: 'include',
          json: { code },
        });
        setUser({ ...user, mfa_enabled: true });
        return;
      }

      const expectedCode = demoConfigRef.current?.totpCode;
      if (!expectedCode || code.trim() !== expectedCode) {
        throw new Error('Invalid 6-digit TOTP verification code.');
      }
      const updated: UserSummary = { ...user, mfa_enabled: true };
      setUser(updated);
      setUsers((prev) => prev.map((u) => (u.id === user.id ? updated : u)));
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'auth.mfa.enrolled',
        target_type: 'user',
        target_id: user.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: {},
      });
    },
    [apiClient, appendAudit, user],
  );

  const createUser = useCallback(
    async (input: {
      email: string;
      fullName: string;
      password: string;
      role: Role;
      teamIds: string[];
    }): Promise<UserSummary> => {
      const normalized = input.email.trim().toLowerCase();

      // In live mode, the API is the sole authority for RBAC, validation, and tenant isolation.
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const created = normalizeUserSummary(
          await apiClient.requestJson<UserSummary>('/api/v1/users', {
            method: 'POST',
            json: {
              email: normalized,
              full_name: input.fullName.trim(),
              password: input.password,
              role: input.role,
              team_ids: input.teamIds,
            },
          }),
        );
        setUsers((prev) => [created, ...prev]);
        return created;
      }

      if (!user || user.role !== 'admin') {
        throw new Error('Only administrators can create users.');
      }
      if (users.some((u) => u.email === normalized)) {
        throw new Error('A user with this email already exists in the organization.');
      }
      const created: UserSummary = {
        id: `u-${Date.now().toString(36)}`,
        organization_id: user.organization_id,
        email: normalized,
        full_name: input.fullName.trim(),
        role: input.role,
        team_ids: input.teamIds,
        mfa_enabled: false,
        is_active: true,
        auth_provider: 'local',
        last_login_at: null,
      };
      setUsers((prev) => [created, ...prev]);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'user.created',
        target_type: 'user',
        target_id: created.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { email: created.email, assigned_role: created.role },
      });
      return created;
    },
    [apiClient, appendAudit, user, users],
  );

  const updateUserRole = useCallback(
    async (userId: string, newRole: Role): Promise<void> => {
      // In live mode, delegate RBAC and role transition rules exclusively to the API.
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        await apiClient.requestJson<UserSummary>(`/api/v1/users/${userId}/role`, {
          method: 'PATCH',
          json: { role: newRole },
        });
        setUsers((prev) => prev.map((u) => (u.id === userId ? { ...u, role: newRole } : u)));
        return;
      }

      if (!user || user.role !== 'admin') {
        throw new Error('Only administrators can modify roles.');
      }
      const target = users.find((u) => u.id === userId);
      if (!target) throw new Error('User not found.');
      const previousRole = target.role;
      if (previousRole === newRole) return;

      setUsers((prev) => prev.map((u) => (u.id === userId ? { ...u, role: newRole } : u)));
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'user.role.changed',
        target_type: 'user',
        target_id: target.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { target_email: target.email, previous_role: previousRole, new_role: newRole },
      });
    },
    [apiClient, appendAudit, user, users],
  );

  const updateUserStatus = useCallback(
    async (userId: string, isActive: boolean): Promise<void> => {
      // In live mode, delegate RBAC and self-deactivation rules exclusively to the API.
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        await apiClient.requestJson<UserSummary>(`/api/v1/users/${userId}/status`, {
          method: 'PATCH',
          json: { is_active: isActive },
        });
        setUsers((prev) => prev.map((u) => (u.id === userId ? { ...u, is_active: isActive } : u)));
        return;
      }

      if (!user || user.role !== 'admin') {
        throw new Error('Only administrators can change account status.');
      }
      if (userId === user.id && !isActive) {
        throw new Error('Administrators cannot deactivate their own account.');
      }
      const target = users.find((u) => u.id === userId);
      if (!target) throw new Error('User not found.');
      setUsers((prev) => prev.map((u) => (u.id === userId ? { ...u, is_active: isActive } : u)));
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'user.status.changed',
        target_type: 'user',
        target_id: target.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { target_email: target.email, is_active: isActive },
      });
    },
    [apiClient, appendAudit, user, users],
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

      // In live mode, delegate RBAC, group scope, and uniqueness validation solely to the API.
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
      if (firstError) {
        throw new Error(firstError);
      }

      const now = new Date().toISOString();
      const created: AssetRecord = {
        id:
          typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
            ? crypto.randomUUID()
            : `ast-${Date.now().toString(36)}`,
        organization_id: user.organization_id,
        owner_team_id: payload.owner_team_id,
        name: payload.name,
        type: payload.type,
        hostname: payload.hostname,
        ip: payload.ip,
        environment: payload.environment,
        criticality: payload.criticality,
        internet_exposed: payload.internet_exposed,
        tags: payload.tags,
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
        details: {
          name: created.name,
          type: created.type,
          environment: created.environment,
          criticality: created.criticality,
          owner_team_id: created.owner_team_id,
        },
      });
      return created;
    },
    [apiClient, appendAudit, assets, user],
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

      // In live mode, delegate RBAC, group scope, and validation solely to the API.
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<AssetRecord>(`/api/v1/assets/${assetId}`, {
          method: 'PATCH',
          json: payload,
        });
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
        appendAudit({
          organization_id: user.organization_id,
          actor_user_id: user.id,
          actor_email: user.email,
          action: 'permission.denied',
          target_type: 'asset',
          target_id: assetId,
          ip_address: '127.0.0.1',
          outcome: 'denied',
          details: { reason: 'asset_update_forbidden', owner_team_id: values.owner_team_id },
        });
        throw new Error('You are not authorized to modify this asset.');
      }

      const validationErrors = validateAssetForm(values, assets, assetId);
      const firstError = Object.values(validationErrors)[0];
      if (firstError) {
        throw new Error(firstError);
      }

      const changes: Record<string, { before: unknown; after: unknown }> = {};
      const fields = [
        'name',
        'type',
        'hostname',
        'ip',
        'environment',
        'criticality',
        'internet_exposed',
        'owner_team_id',
        'tags',
      ] as const;
      for (const field of fields) {
        if (JSON.stringify(existing[field]) !== JSON.stringify(payload[field])) {
          changes[field] = { before: existing[field], after: payload[field] };
        }
      }

      const updated: AssetRecord = {
        ...existing,
        ...payload,
        updated_at: new Date().toISOString(),
      };
      setAssets((prev) => prev.map((a) => (a.id === assetId ? updated : a)));

      if (Object.keys(changes).length > 0) {
        appendAudit({
          organization_id: user.organization_id,
          actor_user_id: user.id,
          actor_email: user.email,
          action: 'asset.updated',
          target_type: 'asset',
          target_id: updated.id,
          ip_address: '127.0.0.1',
          outcome: 'success',
          details: { name: updated.name, changes },
        });
      }
      return updated;
    },
    [apiClient, appendAudit, assets, user],
  );

  const softDeleteAsset = useCallback(
    async (assetId: string): Promise<void> => {
      // In live mode, delegate RBAC and ownership enforcement solely to the API.
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const resp = await apiClient.request(`/api/v1/assets/${assetId}`, {
          method: 'DELETE',
        });
        const data: unknown = await resp.json().catch(() => null);
        if (!resp.ok) {
          throw new Error(
            extractApiErrorMessage(data, resp.headers.get('X-Request-ID'), resp.status),
          );
        }
        setAssets((prev) =>
          prev.map((a) =>
            a.id === assetId ? { ...a, deleted_at: new Date().toISOString() } : a,
          ),
        );
        return;
      }

      if (!user) throw new Error('Authentication required.');
      const existing = assets.find((a) => a.id === assetId && !a.deleted_at);
      if (!existing) throw new Error('Asset not found.');

      if (!canMutateAssets(user.role) || !canMutateAssetForTeam(user, existing.owner_team_id)) {
        appendAudit({
          organization_id: user.organization_id,
          actor_user_id: user.id,
          actor_email: user.email,
          action: 'permission.denied',
          target_type: 'asset',
          target_id: assetId,
          ip_address: '127.0.0.1',
          outcome: 'denied',
          details: { reason: 'asset_delete_forbidden' },
        });
        throw new Error('You are not authorized to delete this asset.');
      }

      const deletedAt = new Date().toISOString();
      setAssets((prev) =>
        prev.map((a) => (a.id === assetId ? { ...a, deleted_at: deletedAt } : a)),
      );
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'asset.deleted',
        target_type: 'asset',
        target_id: existing.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: {
          name: existing.name,
          owner_team_id: existing.owner_team_id,
          soft_delete: true,
        },
      });
    },
    [apiClient, appendAudit, assets, user],
  );

  const importAssetsCsv = useCallback(
    async (csvText: string, file?: File): Promise<CsvImportResult> => {
      // In live mode, delegate CSV parsing, RBAC, and validation solely to the API.
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const formData = new FormData();
        const upload =
          file ?? new File([csvText], 'assets-import.csv', { type: 'text/csv;charset=utf-8' });
        formData.append('file', upload);
        return apiClient.requestJson<CsvImportResult>('/api/v1/assets/import', {
          method: 'POST',
          body: formData,
        });
      }

      if (!user) throw new Error('Authentication required.');
      if (!canMutateAssets(user.role)) {
        appendAudit({
          organization_id: user.organization_id,
          actor_user_id: user.id,
          actor_email: user.email,
          action: 'permission.denied',
          target_type: 'asset',
          target_id: null,
          ip_address: '127.0.0.1',
          outcome: 'denied',
          details: { reason: 'asset_import_forbidden' },
        });
        throw new Error('Only administrators and analysts can import assets.');
      }

      const report = parseAndValidateAssetCsv(csvText, user, teams, assets);
      if (report.headerError) {
        throw new Error(report.headerError);
      }

      const now = new Date().toISOString();
      const createdRecords: AssetRecord[] = report.validRows.map((entry, idx) => ({
        id:
          typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
            ? crypto.randomUUID()
            : `ast-csv-${Date.now().toString(36)}-${idx}`,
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

      const result: CsvImportResult = {
        total_rows: report.totalRows,
        created_count: createdRecords.length,
        failed_count: report.errors.length,
        created_ids: createdRecords.map((r) => r.id),
        errors: report.errors,
      };

      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'asset.bulk_imported',
        target_type: 'asset',
        target_id: null,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: {
          total_rows: result.total_rows,
          created_count: result.created_count,
          failed_count: result.failed_count,
        },
      });
      return result;
    },
    [apiClient, appendAudit, assets, teams, user],
  );

  const uploadAndIngestScan = useCallback(
    async (
      input: {
        scanner: ScannerType;
        ownerTeamId: string;
        scanType: ScanType;
        defaultEnvironment: AssetEnvironment;
        filename: string;
        content: string;
        file?: File;
      },
      onProgress?: (progress: { percent: number; stage: string }) => void,
    ): Promise<ScanRecord> => {
      // In live mode, delegate RBAC, file validation, parsing, and deduplication solely to the API.
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        onProgress?.({ percent: 25, stage: 'Uploading scan report to Kavach API' });
        const formData = new FormData();
        const upload =
          input.file ?? new File([input.content], input.filename, { type: 'text/plain;charset=utf-8' });
        formData.append('file', upload);
        formData.append('scanner', input.scanner);
        formData.append('owner_group_id', input.ownerTeamId);
        formData.append('scan_type', input.scanType);
        formData.append('default_environment', input.defaultEnvironment);

        const uploadResp = await apiClient.request('/api/v1/scans/upload', {
          method: 'POST',
          body: formData,
        });
        const uploadData: unknown = await uploadResp.json().catch(() => null);
        if (!uploadResp.ok) {
          throw new Error(
            extractApiErrorMessage(
              uploadData,
              uploadResp.headers.get('X-Request-ID'),
              uploadResp.status,
              '/api/v1/scans/upload',
            ),
          );
        }
        let currentScan = uploadData as ScanRecord;
        let lastEtag: string | null = uploadResp.headers.get('ETag');
        setScans((prev) => [currentScan, ...prev]);

        if (currentScan.status === 'queued' || currentScan.status === 'processing') {
          onProgress?.({ percent: 55, stage: 'Waiting for scan ingestion to finish' });
        }
        for (let attempt = 0; attempt < 20; attempt += 1) {
          if (currentScan.status !== 'queued' && currentScan.status !== 'processing') {
            break;
          }
          await new Promise((resolve) => setTimeout(resolve, 600));
          const pollHeaders: Record<string, string> = {};
          if (lastEtag) {
            pollHeaders['If-None-Match'] = lastEtag;
          }
          const pollResp = await apiClient.request(`/api/v1/scans/${currentScan.id}`, {
            method: 'GET',
            headers: pollHeaders,
          });
          if (pollResp.status === 304) {
            continue;
          }
          if (pollResp.ok) {
            lastEtag = pollResp.headers.get('ETag') ?? lastEtag;
            currentScan = (await pollResp.json()) as ScanRecord;
            setScans((prev) => prev.map((s) => (s.id === currentScan.id ? currentScan : s)));
            onProgress?.({
              percent: currentScan.status === 'processing' ? 80 : 100,
              stage:
                currentScan.status === 'processing'
                  ? 'Deduplicating findings and reconciling assets'
                  : 'Ingestion finished',
            });
          }
        }
        onProgress?.({ percent: 100, stage: 'Ingestion finished' });
        return currentScan;
      }

      if (!user) throw new Error('Authentication required.');
      if (!canUploadScans(user.role) || !canUploadScanForTeam(user, input.ownerTeamId)) {
        appendAudit({
          organization_id: user.organization_id,
          actor_user_id: user.id,
          actor_email: user.email,
          action: 'permission.denied',
          target_type: 'scan',
          target_id: null,
          ip_address: '127.0.0.1',
          outcome: 'denied',
          details: { reason: 'scan_upload_forbidden', owner_team_id: input.ownerTeamId },
        });
        throw new Error('You are not authorized to upload scans for this team.');
      }

      const validationError = validateScanFileInput({
        filename: input.filename,
        content: input.content,
        scanner: input.scanner,
        sizeBytes: input.file?.size,
      });
      if (validationError) {
        throw new Error(validationError);
      }

      const waitTick = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
      const scanId =
        typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
          ? crypto.randomUUID()
          : `scan-${Date.now().toString(36)}`;

      onProgress?.({ percent: 15, stage: 'Validating file signature, size, and safe XML/JSON rules' });
      await waitTick(110);

      onProgress?.({ percent: 40, stage: 'Persisting artifact outside web root and queuing Celery job' });
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'scan.uploaded',
        target_type: 'scan',
        target_id: scanId,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: {
          scanner: input.scanner,
          scan_type: input.scanType,
          owner_team_id: input.ownerTeamId,
          original_filename: input.filename,
        },
      });
      await waitTick(120);

      onProgress?.({ percent: 65, stage: `Parsing ${input.scanner.toUpperCase()} plugin output` });
      await waitTick(120);

      onProgress?.({
        percent: 85,
        stage: 'Matching/creating assets, deduplicating findings, and reconciling status',
      });
      const result = ingestParsedScan({
        scanId,
        organizationId: user.organization_id,
        ownerTeamId: input.ownerTeamId,
        uploadedByUserId: user.id,
        scanner: input.scanner,
        scanType: input.scanType,
        defaultEnvironment: input.defaultEnvironment,
        filename: input.filename,
        content: input.content,
        existingAssets: assets,
        existingFindings: findings,
      });
      await waitTick(100);

      if (result.createdAssets.length > 0) {
        setAssets((prev) => [...result.createdAssets, ...prev]);
      }
      setFindings(result.nextFindings);
      setScans((prev) => [result.scan, ...prev]);

      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'scan.processed',
        target_type: 'scan',
        target_id: result.scan.id,
        ip_address: '127.0.0.1',
        outcome: result.scan.status === 'failed' ? 'failure' : 'success',
        details: {
          scanner: result.scan.scanner,
          status: result.scan.status,
          new_count: result.scan.new_count,
          updated_count: result.scan.updated_count,
          reopened_count: result.scan.reopened_count,
          possibly_fixed_count: result.scan.possibly_fixed_count,
          failed_count: result.scan.failed_count,
          assets_created_count: result.scan.assets_created_count,
        },
      });

      onProgress?.({ percent: 100, stage: 'Scan ingestion complete' });
      return result.scan;
    },
    [apiClient, appendAudit, assets, findings, user],
  );

  const refreshConnectors = useCallback(async (): Promise<void> => {
    if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase) {
      return;
    }
    const [listResp, typesResp, alertsResp] = await Promise.all([
      apiClient.requestJson<{ items: ConnectorRecord[] }>('/api/v1/connectors?limit=100'),
      apiClient
        .requestJson<ConnectorDescriptor[]>('/api/v1/connectors/types')
        .catch(() => [...DEFAULT_CONNECTOR_DESCRIPTORS]),
      apiClient
        .requestJson<{ items: ConnectorAlertRecord[] }>('/api/v1/connectors/alerts?status=open&limit=50')
        .catch(() => ({ items: [] as ConnectorAlertRecord[] })),
    ]);
    setConnectors(listResp.items);
    setConnectorAlerts(alertsResp.items);
    if (typesResp.length > 0) {
      setConnectorDescriptors(typesResp);
    }
    if (teams.length === 0) {
      void apiClient
        .requestJson<{ items?: TeamRecord[] } | TeamRecord[]>('/api/v1/teams')
        .then((res) => {
          const teamItems = Array.isArray(res) ? res : (res?.items ?? []);
          if (teamItems.length > 0) {
            setTeams(teamItems);
          }
        })
        .catch(() => undefined);
    }
  }, [apiBase, apiClient, teams.length]);

  const refreshConnectorAlerts = useCallback(async (): Promise<void> => {
    if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase) {
      return;
    }
    const resp = await apiClient.requestJson<{ items: ConnectorAlertRecord[] }>(
      '/api/v1/connectors/alerts?status=open&limit=50',
    );
    setConnectorAlerts(resp.items);
  }, [apiBase, apiClient]);

  const acknowledgeConnectorAlert = useCallback(
    async (alertId: string): Promise<void> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true' && apiBase) {
        const updated = await apiClient.requestJson<ConnectorAlertRecord>(
          `/api/v1/connectors/alerts/${alertId}/acknowledge`,
          { method: 'POST' },
        );
        setConnectorAlerts((prev) => prev.filter((item) => item.id !== updated.id));
        return;
      }
      setConnectorAlerts((prev) => prev.filter((item) => item.id !== alertId));
    },
    [apiBase, apiClient],
  );

  const refreshMappingTemplates = useCallback(async (): Promise<void> => {
    if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase) {
      return;
    }
    const resp = await apiClient.requestJson<{ items: MappingTemplateRecord[] }>(
      '/api/v1/connectors/mapping-templates?limit=100',
    );
    setMappingTemplates(resp.items);
  }, [apiBase, apiClient]);

  const previewGenericMapping = useCallback(
    async (input: {
      mapping: Record<string, unknown>;
      sample_payload: unknown;
      payload_format: 'json' | 'csv';
      csv_delimiter?: string;
    }): Promise<GenericMappingPreviewResponse> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        return apiClient.requestJson<GenericMappingPreviewResponse>(
          '/api/v1/connectors/generic/preview',
          {
            method: 'POST',
            json: {
              mapping: input.mapping,
              sample_payload: input.sample_payload,
              payload_format: input.payload_format,
              csv_delimiter: input.csv_delimiter ?? ',',
            },
          },
        );
      }
      return runLocalDemoGenericPreview(input);
    },
    [apiClient],
  );

  const createMappingTemplate = useCallback(
    async (input: {
      name: string;
      description?: string | null;
      mode: GenericConnectorMode;
      vendor_hint?: string | null;
      definition: Record<string, unknown>;
    }): Promise<MappingTemplateRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const created = await apiClient.requestJson<MappingTemplateRecord>(
          '/api/v1/connectors/mapping-templates',
          {
            method: 'POST',
            json: input,
          },
        );
        setMappingTemplates((prev) => [created, ...prev]);
        return created;
      }
      if (!user || !canManageConnectors(user.role)) {
        throw new Error('Only administrators can save mapping templates.');
      }
      if ('credentials' in input.definition) {
        throw new Error('Mapping templates must never contain credentials.');
      }
      const validationErr = validateGenericConnectorConfigClient({
        ...input.definition,
        mode: input.mode,
      });
      if (validationErr) {
        throw new Error(validationErr);
      }
      const now = new Date().toISOString();
      const created: MappingTemplateRecord = {
        id:
          typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
            ? crypto.randomUUID()
            : `tpl-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        name: input.name.trim(),
        description: input.description?.trim() || null,
        mode: input.mode,
        vendor_hint: input.vendor_hint?.trim() || null,
        schema_version: '1.0',
        definition: input.definition,
        created_by_user_id: user.id,
        created_at: now,
        updated_at: now,
      };
      setMappingTemplates((prev) => [created, ...prev]);
      return created;
    },
    [apiClient, user],
  );

  const exportMappingTemplate = useCallback(
    async (templateId: string): Promise<MappingTemplateExportPayload> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        return apiClient.requestJson<MappingTemplateExportPayload>(
          `/api/v1/connectors/mapping-templates/${templateId}/export`,
        );
      }
      const found = mappingTemplates.find((item) => item.id === templateId);
      if (!found) {
        throw new Error('Mapping template not found.');
      }
      return {
        schema_version: found.schema_version,
        exported_at: new Date().toISOString(),
        name: found.name,
        description: found.description,
        mode: found.mode,
        vendor_hint: found.vendor_hint,
        definition: found.definition,
      };
    },
    [apiClient, mappingTemplates],
  );

  const importMappingTemplate = useCallback(
    async (payload: Record<string, unknown>): Promise<MappingTemplateRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const imported = await apiClient.requestJson<MappingTemplateRecord>(
          '/api/v1/connectors/mapping-templates/import',
          {
            method: 'POST',
            json: payload,
          },
        );
        setMappingTemplates((prev) => [imported, ...prev]);
        return imported;
      }
      if (!user || !canManageConnectors(user.role)) {
        throw new Error('Only administrators can import mapping templates.');
      }
      const name = String(payload.name ?? '').trim();
      const mode = String(payload.mode ?? 'rest_pull').trim() as GenericConnectorMode;
      const definition =
        payload.definition && typeof payload.definition === 'object' && !Array.isArray(payload.definition)
          ? (payload.definition as Record<string, unknown>)
          : null;
      if (!name || !definition) {
        throw new Error('Imported template JSON must include "name" and "definition".');
      }
      return createMappingTemplate({
        name,
        description: typeof payload.description === 'string' ? payload.description : null,
        mode,
        vendor_hint: typeof payload.vendor_hint === 'string' ? payload.vendor_hint : null,
        definition,
      });
    },
    [apiClient, createMappingTemplate, user],
  );

  const deleteMappingTemplate = useCallback(
    async (templateId: string): Promise<void> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const resp = await apiClient.request(
          `/api/v1/connectors/mapping-templates/${templateId}`,
          { method: 'DELETE' },
        );
        if (!resp.ok && resp.status !== 204) {
          const data: unknown = await resp.json().catch(() => null);
          throw new Error(
            extractApiErrorMessage(data, resp.headers.get('X-Request-ID'), resp.status),
          );
        }
        setMappingTemplates((prev) => prev.filter((item) => item.id !== templateId));
        return;
      }
      setMappingTemplates((prev) => prev.filter((item) => item.id !== templateId));
    },
    [apiClient],
  );

  const loadConnectorRuns = useCallback(
    async (connectorId: string): Promise<SyncRunRecord[]> => {
      if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase) {
        return syncRuns.filter((run) => run.connector_id === connectorId);
      }
      const resp = await apiClient.requestJson<{ items: SyncRunRecord[] }>(
        `/api/v1/connectors/${connectorId}/runs?limit=50`,
      );
      setSyncRuns((prev) => [
        ...resp.items,
        ...prev.filter((item) => item.connector_id !== connectorId),
      ]);
      return resp.items;
    },
    [apiBase, apiClient, syncRuns],
  );

  const createConnector = useCallback(
    async (values: ConnectorFormValues): Promise<ConnectorRecord> => {
      const payload = buildConnectorMutationPayload(values, false);

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const created = await apiClient.requestJson<ConnectorRecord>('/api/v1/connectors', {
          method: 'POST',
          json: payload,
        });
        setConnectors((prev) => [created, ...prev]);
        return created;
      }

      if (!user || !canManageConnectors(user.role)) {
        throw new Error('Only administrators can create connectors.');
      }
      const errors = validateConnectorForm(values, connectors, null);
      const firstErr = Object.values(errors)[0];
      if (firstErr) {
        throw new Error(firstErr);
      }

      const now = new Date().toISOString();
      const id =
        typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
          ? crypto.randomUUID()
          : `conn-${Date.now().toString(36)}`;

      const created: ConnectorRecord = {
        id,
        tenant_id: user.organization_id,
        owner_group_id: payload.owner_group_id,
        type: payload.type ?? 'fake',
        name: payload.name,
        config: payload.config,
        has_credentials: true,
        credentials_key_id: 'k-2026-q4',
        status: 'active',
        schedule: payload.schedule,
        last_success_at: null,
        last_error: null,
        created_by_user_id: user.id,
        created_at: now,
        updated_at: now,
      };
      if (payload.credentials) {
        demoConnectorCredsRef.current[id] = payload.credentials;
      }
      setConnectors((prev) => [created, ...prev]);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'connector.created',
        target_type: 'connector',
        target_id: created.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: {
          connector_type: created.type,
          name: created.name,
          schedule: created.schedule,
          credentials_key_id: created.credentials_key_id,
        },
      });
      return created;
    },
    [apiClient, appendAudit, connectors, user],
  );

  const updateConnector = useCallback(
    async (connectorId: string, values: ConnectorFormValues): Promise<ConnectorRecord> => {
      const payload = buildConnectorMutationPayload(values, true);

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<ConnectorRecord>(
          `/api/v1/connectors/${connectorId}`,
          {
            method: 'PATCH',
            json: payload,
          },
        );
        setConnectors((prev) => prev.map((item) => (item.id === connectorId ? updated : item)));
        return updated;
      }

      if (!user || !canManageConnectors(user.role)) {
        throw new Error('Only administrators can edit connectors.');
      }
      const existing = connectors.find((item) => item.id === connectorId);
      if (!existing) {
        throw new Error('Connector not found.');
      }
      const errors = validateConnectorForm(values, connectors, connectorId);
      const firstErr = Object.values(errors)[0];
      if (firstErr) {
        throw new Error(firstErr);
      }

      if (payload.credentials) {
        demoConnectorCredsRef.current[connectorId] = payload.credentials;
      }
      const updated: ConnectorRecord = {
        ...existing,
        name: payload.name,
        owner_group_id: payload.owner_group_id,
        schedule: payload.schedule,
        config: payload.config,
        credentials_key_id: payload.credentials ? 'k-2026-q4' : existing.credentials_key_id,
        updated_at: new Date().toISOString(),
      };
      setConnectors((prev) => prev.map((item) => (item.id === connectorId ? updated : item)));
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'connector.updated',
        target_type: 'connector',
        target_id: updated.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: {
          name: updated.name,
          schedule: updated.schedule,
          credentials_replaced: Boolean(payload.credentials),
        },
      });
      return updated;
    },
    [apiClient, appendAudit, connectors, user],
  );

  const testConnector = useCallback(
    async (connectorId: string): Promise<ConnectorTestResult> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const result = await apiClient.requestJson<ConnectorTestResult>(
          `/api/v1/connectors/${connectorId}/test`,
          { method: 'POST' },
        );
        await refreshConnectors().catch(() => undefined);
        return result;
      }

      if (!user || !canManageConnectors(user.role)) {
        throw new Error('Only administrators can test connectors.');
      }
      const existing = connectors.find((item) => item.id === connectorId);
      if (!existing) {
        throw new Error('Connector not found.');
      }
      const savedCreds = demoConnectorCredsRef.current[connectorId];
      const isTenable = existing.type === 'tenable';
      const isMicrosoftDefender = existing.type === 'microsoft_defender';
      const isCrowdStrike = existing.type === 'crowdstrike_falcon';
      const isGeneric = existing.type === 'generic';
      let ok = true;
      let checkedHost = 'fake.connector.invalid';
      let message = 'Read-only credentials validated successfully.';
      if (isGeneric) {
        const mode = String(existing.config?.mode ?? 'rest_pull');
        const hosts = Array.isArray(existing.config?.allowed_hosts)
          ? (existing.config.allowed_hosts as string[])
          : [];
        checkedHost = mode === 'webhook' ? 'webhook-receiver' : (hosts[0] ?? 'api.scanner.example.com');
        ok = true;
        message =
          mode === 'webhook'
            ? 'Signed webhook secret and JSONPath mapping configuration validated.'
            : `Generic ${mode} endpoint and auth credentials verified against allowlisted host ${checkedHost}.`;
      } else if (isCrowdStrike) {
        const rawBase = String(existing.config?.base_url ?? 'https://api.crowdstrike.com');
        try {
          checkedHost = new URL(rawBase).hostname;
        } catch {
          checkedHost = 'api.crowdstrike.com';
        }
        const secret = savedCreds?.client_secret ?? 'demo_falcon_secret';
        ok = Boolean(secret) && !secret.toLowerCase().startsWith('invalid');
        message = ok
          ? `CrowdStrike Falcon OAuth2 credentials and Spotlight Read scope verified against ${checkedHost}.`
          : 'CrowdStrike Falcon OAuth2 token acquisition failed (HTTP 403: access denied).';
      } else if (isMicrosoftDefender) {
        checkedHost = 'management.azure.com, api.security.microsoft.com';
        const secret = savedCreds?.client_secret ?? 'demo_entra_secret';
        ok = Boolean(secret) && !secret.toLowerCase().startsWith('invalid');
        message = ok
          ? 'Microsoft Entra ID client credentials verified for Defender for Cloud (ARM/ARG) and Defender Vulnerability Management.'
          : 'Microsoft Entra ID token acquisition failed (HTTP 401: invalid_client).';
      } else if (isTenable) {
        checkedHost = 'cloud.tenable.com';
        const ak = savedCreds?.access_key ?? 'demo_access_key';
        const sk = savedCreds?.secret_key ?? 'demo_secret_key';
        ok =
          Boolean(ak && sk) &&
          !ak.toLowerCase().startsWith('invalid') &&
          !sk.toLowerCase().startsWith('invalid');
        message = ok
          ? 'Tenable.io X-ApiKeys validated via GET /server/status.'
          : 'Tenable.io rejected the supplied API key pair (HTTP 401).';
      } else {
        const token = savedCreds?.api_token ?? 'ro_demo_valid';
        ok = !token.toLowerCase().startsWith('invalid') && !token.toLowerCase().startsWith('write_');
        message = ok
          ? 'Read-only credentials validated successfully.'
          : 'Remote authentication rejected the supplied API token.';
      }
      const now = new Date().toISOString();
      const result: ConnectorTestResult = {
        connector_id: connectorId,
        ok,
        message,
        checked_host: checkedHost,
        latency_ms: ok ? 18 : 24,
        tested_at: now,
      };
      setConnectors((prev) =>
        prev.map((item) =>
          item.id === connectorId
            ? {
                ...item,
                status: ok
                  ? item.status === 'error'
                    ? 'active'
                    : item.status
                  : item.status === 'disabled'
                    ? 'disabled'
                    : 'error',
                last_error: ok ? null : result.message,
                updated_at: now,
              }
            : item,
        ),
      );
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'connector.tested',
        target_type: 'connector',
        target_id: connectorId,
        ip_address: '127.0.0.1',
        outcome: ok ? 'success' : 'failure',
        details: { ok, latency_ms: result.latency_ms, checked_host: result.checked_host },
      });
      return result;
    },
    [apiClient, appendAudit, connectors, refreshConnectors, user],
  );

  const toggleConnectorStatus = useCallback(
    async (connectorId: string, disable: boolean): Promise<ConnectorRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<ConnectorRecord>(
          `/api/v1/connectors/${connectorId}/${disable ? 'disable' : 'enable'}`,
          { method: 'POST' },
        );
        setConnectors((prev) => prev.map((item) => (item.id === connectorId ? updated : item)));
        return updated;
      }

      if (!user || !canManageConnectors(user.role)) {
        throw new Error('Only administrators can change connector status.');
      }
      const existing = connectors.find((item) => item.id === connectorId);
      if (!existing) {
        throw new Error('Connector not found.');
      }
      const now = new Date().toISOString();
      const updated: ConnectorRecord = {
        ...existing,
        status: disable ? 'disabled' : 'active',
        last_error: disable ? existing.last_error : null,
        updated_at: now,
      };
      setConnectors((prev) => prev.map((item) => (item.id === connectorId ? updated : item)));
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: disable ? 'connector.disabled' : 'connector.enabled',
        target_type: 'connector',
        target_id: connectorId,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { status: updated.status },
      });
      return updated;
    },
    [apiClient, appendAudit, connectors, user],
  );

  const triggerConnectorSync = useCallback(
    async (
      connectorId: string,
      options?: { resumeRunId?: string; sources?: string[] },
    ): Promise<SyncRunRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const body: Record<string, unknown> = {};
        if (options?.resumeRunId) {
          body.resume_run_id = options.resumeRunId;
        }
        if (options?.sources && options.sources.length > 0) {
          body.sources = options.sources;
        }
        const run = await apiClient.requestJson<SyncRunRecord>(
          `/api/v1/connectors/${connectorId}/runs`,
          {
            method: 'POST',
            json: body,
          },
        );
        setSyncRuns((prev) => {
          const exists = prev.some((item) => item.id === run.id);
          return exists ? prev.map((item) => (item.id === run.id ? run : item)) : [run, ...prev];
        });
        await refreshConnectors().catch(() => undefined);
        return run;
      }

      if (!user || !canManageConnectors(user.role)) {
        throw new Error('Only administrators can trigger connector sync runs.');
      }
      const existing = connectors.find((item) => item.id === connectorId);
      if (!existing) {
        throw new Error('Connector not found.');
      }
      if (existing.status === 'disabled') {
        throw new Error('Cannot run a disabled connector. Enable it first.');
      }

      const now = new Date().toISOString();
      const pageSize = Number(existing.config.page_size ?? 2) || 2;
      const totalPages = Number(existing.config.total_pages ?? 2) || 2;

      if (options?.resumeRunId) {
        const prevRun = syncRuns.find(
          (item) => item.id === options.resumeRunId && item.connector_id === connectorId,
        );
        if (!prevRun) {
          throw new Error('Sync run to resume was not found.');
        }
        const completedRun: SyncRunRecord = {
          ...prevRun,
          status: 'completed',
          finished_at: now,
          cursor: null,
          new_count: prevRun.new_count + pageSize,
          updated_count: prevRun.updated_count + 1,
          error_summary: null,
          updated_at: now,
        };
        setSyncRuns((prev) =>
          prev.map((item) => (item.id === completedRun.id ? completedRun : item)),
        );
        setConnectors((prev) =>
          prev.map((item) =>
            item.id === connectorId
              ? { ...item, status: 'active', last_success_at: now, last_error: null, updated_at: now }
              : item,
          ),
        );
        appendAudit({
          organization_id: user.organization_id,
          actor_user_id: user.id,
          actor_email: user.email,
          action: 'connector.sync_resumed',
          target_type: 'connector',
          target_id: connectorId,
          ip_address: '127.0.0.1',
          outcome: 'success',
          details: {
            sync_run_id: completedRun.id,
            status: completedRun.status,
            new_count: completedRun.new_count,
            updated_count: completedRun.updated_count,
          },
        });
        return completedRun;
      }

      const shouldInterrupt = Boolean(existing.config.interrupt_after_pages) && totalPages > 1;
      const runId =
        typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
          ? crypto.randomUUID()
          : `run-${Date.now().toString(36)}`;
      const newRun: SyncRunRecord = {
        id: runId,
        tenant_id: user.organization_id,
        connector_id: connectorId,
        triggered_by_user_id: user.id,
        status: shouldInterrupt ? 'partial' : 'completed',
        started_at: now,
        finished_at: shouldInterrupt ? null : now,
        cursor: shouldInterrupt ? { next_page: 2, total_pages: totalPages } : null,
        new_count: shouldInterrupt ? pageSize : pageSize * totalPages,
        updated_count: shouldInterrupt ? 0 : 1,
        closed_count: shouldInterrupt ? 0 : 1,
        failed_count: 0,
        error_summary: shouldInterrupt
          ? 'Checkpoint saved before invocation limit; resume to ingest remaining pages.'
          : null,
        last_payload_sha256: 'a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0',
        created_at: now,
        updated_at: now,
      };
      setSyncRuns((prev) => [newRun, ...prev]);
      if (!shouldInterrupt) {
        setConnectors((prev) =>
          prev.map((item) =>
            item.id === connectorId
              ? { ...item, status: 'active', last_success_at: now, last_error: null, updated_at: now }
              : item,
          ),
        );
      }
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'connector.sync_run',
        target_type: 'connector',
        target_id: connectorId,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: {
          sync_run_id: newRun.id,
          status: newRun.status,
          new_count: newRun.new_count,
          updated_count: newRun.updated_count,
          closed_count: newRun.closed_count,
        },
      });
      return newRun;
    },
    [apiClient, appendAudit, connectors, refreshConnectors, syncRuns, user],
  );

  const refreshCollectors = useCallback(async () => {
    if (!user) return;
    if (import.meta.env.VITE_DEMO_MODE !== 'true') {
      const [listData, alertData] = await Promise.all([
        apiClient.requestJson<{ items: CollectorRecord[] }>('/api/v1/collectors?limit=100'),
        apiClient.requestJson<{ items: CollectorOfflineAlert[] }>('/api/v1/collectors/alerts'),
      ]);
      setCollectors(listData.items);
      setCollectorAlerts(alertData.items);
      return;
    }
    setCollectorAlerts(computeOfflineCollectorAlerts(collectors));
  }, [apiClient, collectors, user]);

  const createCollector = useCallback(
    async (values: CollectorFormValues): Promise<CollectorCreateResponse> => {
      if (!user) throw new Error('You must be signed in.');
      if (user.role !== 'admin') {
        throw new Error('Only administrators may register private-network collectors.');
      }
      const validationError = validateCollectorForm(values);
      if (validationError) throw new Error(validationError);

      const parsedLocalConnectors = values.local_connectors_json.trim()
        ? (JSON.parse(values.local_connectors_json) as CollectorRecord['config']['local_connectors'])
        : [];
      const mtlsPin = normalizeMtlsFingerprint(values.mtls_cert_sha256) || null;
      const configPayload = {
        ...DEFAULT_COLLECTOR_CONFIG,
        watch_folder: {
          ...DEFAULT_COLLECTOR_CONFIG.watch_folder,
          enabled: values.watch_enabled,
          poll_interval_seconds: values.watch_poll_interval_seconds,
          allowed_scanners: values.allowed_scanners,
        },
        local_connectors: parsedLocalConnectors,
      };

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const created = await apiClient.requestJson<CollectorCreateResponse>('/api/v1/collectors', {
          method: 'POST',
          json: {
            name: values.name.trim(),
            owner_group_id: values.owner_group_id,
            rate_limit_per_minute: values.rate_limit_per_minute,
            mtls_cert_sha256: mtlsPin,
            config: configPayload,
          },
        });
        await refreshCollectors();
        return created;
      }

      const now = new Date().toISOString();
      const expiresAt = new Date(Date.now() + 24 * 3_600_000).toISOString();
      const tokenBytes = new Uint8Array(24);
      if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
        crypto.getRandomValues(tokenBytes);
      }
      const enrollmentToken = `kvc_enroll_${Array.from(tokenBytes, (b) => b.toString(16).padStart(2, '0')).join('')}`;
      const record: CollectorRecord = {
        id: nextRequestId(),
        tenant_id: user.organization_id,
        owner_group_id: values.owner_group_id,
        name: values.name.trim(),
        status: 'pending_enrollment',
        version: null,
        last_heartbeat: null,
        host_info: {},
        queue_depth: 0,
        config: configPayload,
        config_version: 1,
        credential_id: null,
        credential_expires_at: null,
        enrollment_token_expires_at: expiresAt,
        mtls_required: Boolean(mtlsPin),
        mtls_cert_sha256: mtlsPin,
        rate_limit_per_minute: values.rate_limit_per_minute,
        is_offline: false,
        offline_since: null,
        offline_alerted_at: null,
        revoked_at: null,
        created_by_user_id: user.id,
        created_at: now,
        updated_at: now,
      };
      setCollectors((prev) => [record, ...prev]);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'collector.created',
        target_type: 'collector',
        target_id: record.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: {
          name: record.name,
          rate_limit_per_minute: record.rate_limit_per_minute,
          mtls_required: record.mtls_required,
        },
      });
      return {
        collector: record,
        enrollment_token: enrollmentToken,
        enrollment_token_expires_at: expiresAt,
        notice:
          'Store this one-time enrollment token securely and pass it to the Kavach Collector container. It cannot be retrieved again.',
      };
    },
    [apiClient, appendAudit, refreshCollectors, user],
  );

  const updateCollector = useCallback(
    async (collectorId: string, values: CollectorFormValues): Promise<CollectorRecord> => {
      if (!user) throw new Error('You must be signed in.');
      if (user.role !== 'admin') {
        throw new Error('Only administrators may update collectors.');
      }
      const validationError = validateCollectorForm(values);
      if (validationError) throw new Error(validationError);

      const parsedLocalConnectors = values.local_connectors_json.trim()
        ? (JSON.parse(values.local_connectors_json) as CollectorRecord['config']['local_connectors'])
        : [];
      const mtlsPin = normalizeMtlsFingerprint(values.mtls_cert_sha256) || null;
      const configPayload = {
        ...DEFAULT_COLLECTOR_CONFIG,
        watch_folder: {
          ...DEFAULT_COLLECTOR_CONFIG.watch_folder,
          enabled: values.watch_enabled,
          poll_interval_seconds: values.watch_poll_interval_seconds,
          allowed_scanners: values.allowed_scanners,
        },
        local_connectors: parsedLocalConnectors,
      };

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<CollectorRecord>(
          `/api/v1/collectors/${collectorId}`,
          {
            method: 'PATCH',
            json: {
              name: values.name.trim(),
              rate_limit_per_minute: values.rate_limit_per_minute,
              mtls_cert_sha256: mtlsPin,
              clear_mtls_pin: mtlsPin === null,
              config: configPayload,
            },
          },
        );
        await refreshCollectors();
        return updated;
      }

      const now = new Date().toISOString();
      let updatedRecord: CollectorRecord | null = null;
      setCollectors((prev) =>
        prev.map((item) => {
          if (item.id !== collectorId) return item;
          updatedRecord = {
            ...item,
            name: values.name.trim(),
            rate_limit_per_minute: values.rate_limit_per_minute,
            mtls_required: Boolean(mtlsPin),
            mtls_cert_sha256: mtlsPin,
            config: configPayload,
            config_version: item.config_version + 1,
            updated_at: now,
          };
          return updatedRecord;
        }),
      );
      if (!updatedRecord) throw new Error('Collector not found.');
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'collector.updated',
        target_type: 'collector',
        target_id: collectorId,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { config_version: (updatedRecord as CollectorRecord).config_version },
      });
      return updatedRecord;
    },
    [apiClient, appendAudit, refreshCollectors, user],
  );

  const revokeCollector = useCallback(
    async (collectorId: string): Promise<CollectorRecord> => {
      if (!user) throw new Error('You must be signed in.');
      if (user.role !== 'admin') {
        throw new Error('Only administrators may revoke collectors.');
      }

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const revoked = await apiClient.requestJson<CollectorRecord>(
          `/api/v1/collectors/${collectorId}/revoke`,
          { method: 'POST' },
        );
        await refreshCollectors();
        return revoked;
      }

      const now = new Date().toISOString();
      let revokedRecord: CollectorRecord | null = null;
      const nextCollectors = collectors.map((item) => {
        if (item.id !== collectorId) return item;
        revokedRecord = {
          ...item,
          status: 'revoked',
          is_offline: false,
          offline_since: null,
          offline_alerted_at: null,
          revoked_at: now,
          credential_id: null,
          credential_expires_at: null,
          enrollment_token_expires_at: null,
          updated_at: now,
        };
        return revokedRecord;
      });
      if (!revokedRecord) throw new Error('Collector not found.');
      setCollectors(nextCollectors);
      setCollectorAlerts(computeOfflineCollectorAlerts(nextCollectors));
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'collector.revoked',
        target_type: 'collector',
        target_id: collectorId,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { name: (revokedRecord as CollectorRecord).name },
      });
      return revokedRecord;
    },
    [apiClient, appendAudit, collectors, refreshCollectors, user],
  );

  const refreshIdentityData = useCallback(async () => {
    if (isDemoMode || !apiBase || !user) return;
    const [candRes, findRes, eventRes, prioRes] = await Promise.allSettled([
      apiClient.requestJson<{
        items: Array<{
          id: string;
          tenant_id: string;
          source_asset_id: string;
          target_asset_id: string;
          source_asset: {
            id: string;
            name: string;
            hostname: string | null;
            ip: string | null;
            environment: string;
            owner_group_id: string;
            identifiers: AssetIdentifierItem[];
          } | null;
          target_asset: {
            id: string;
            name: string;
            hostname: string | null;
            ip: string | null;
            environment: string;
            owner_group_id: string;
            identifiers: AssetIdentifierItem[];
          } | null;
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
      }>('/api/v1/identity/match-candidates?limit=100', { method: 'GET' }),
      apiClient.requestJson<{ items: DeduplicatedFindingRecord[] }>(
        '/api/v1/identity/findings?limit=200',
        { method: 'GET' },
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
      >('/api/v1/identity/merge-events?limit=100', { method: 'GET' }),
      apiClient.requestJson<TenantSourcePriorityRecord>('/api/v1/identity/source-priority', {
        method: 'GET',
      }),
    ]);

    if (candRes.status === 'fulfilled') {
      setMatchCandidates(
        candRes.value.items
          .filter((c) => c.source_asset && c.target_asset)
          .map((c) => ({
            id: c.id,
            tenant_id: c.tenant_id,
            source_asset: { ...c.source_asset!, type: 'host' },
            target_asset: { ...c.target_asset!, type: 'host' },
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
          })),
      );
    }
    if (findRes.status === 'fulfilled') {
      setDeduplicatedFindings(findRes.value.items);
    }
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
    if (prioRes.status === 'fulfilled') {
      setSourcePriority(prioRes.value);
    }
  }, [apiBase, apiClient, isDemoMode, user]);

  const loadAssetIdentifiers = useCallback(
    async (assetId: string): Promise<AssetIdentifierItem[]> => {
      if (!isDemoMode && apiBase) {
        const items = await apiClient.requestJson<AssetIdentifierItem[]>(
          `/api/v1/identity/assets/${encodeURIComponent(assetId)}/identifiers`,
          { method: 'GET' },
        );
        setAssetIdentifiers((prev) => [
          ...prev.filter((i) => i.asset_id !== assetId),
          ...items,
        ]);
        return items;
      }
      return assetIdentifiers.filter((i) => i.asset_id === assetId);
    },
    [apiBase, apiClient, assetIdentifiers, isDemoMode],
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
          body: JSON.stringify(input),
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
          if (sourceIds.has(ident.asset_id)) {
            identifiersMoved += 1;
            return { ...ident, asset_id: target.id, updated_at: now };
          }
          return ident;
        }),
      );

      let findingsMerged = 0;
      setDeduplicatedFindings((prev) => {
        const byVuln = new Map<string, DeduplicatedFindingRecord>();
        const untouched: DeduplicatedFindingRecord[] = [];
        for (const f of prev) {
          if (f.asset_id === target.id || sourceIds.has(f.asset_id)) {
            const existing = byVuln.get(f.vulnerability_id);
            if (!existing) {
              byVuln.set(f.vulnerability_id, {
                ...f,
                asset_id: target.id,
                asset_name: target.name,
              });
            } else {
              findingsMerged += 1;
              const mergedSources = [...existing.sources];
              for (const s of f.sources) {
                if (
                  !mergedSources.some(
                    (e) => e.source === s.source && e.source_finding_id === s.source_finding_id,
                  )
                ) {
                  mergedSources.push({ ...s, finding_id: existing.id });
                }
              }
              const rec = reconcileFindingSourcesClient(mergedSources, sourcePriority.source_order);
              byVuln.set(f.vulnerability_id, {
                ...existing,
                asset_id: target.id,
                asset_name: target.name,
                sources: mergedSources,
                status: rec.status,
                severity: rec.severity,
                winning_source: rec.winning_source,
                seen_sources: rec.seen_sources,
                seen_by_label: rec.seen_by_label,
                has_source_conflict: rec.has_source_conflict,
                conflict_summary: rec.conflict_summary,
              });
            }
          } else {
            untouched.push(f);
          }
        }
        return [...byVuln.values(), ...untouched];
      });

      setAssets((prev) =>
        prev.map((a) => (sourceIds.has(a.id) ? { ...a, deleted_at: now, updated_at: now } : a)),
      );
      setMatchCandidates((prev) =>
        prev.map((mc) =>
          mc.status === 'pending' &&
          (sourceIds.has(mc.source_asset.id) || sourceIds.has(mc.target_asset.id))
            ? {
                ...mc,
                status: 'merged',
                resolution_note: input.reason ?? 'Merged manually',
                resolved_by_user_id: user.id,
                resolved_at: now,
                updated_at: now,
              }
            : mc,
        ),
      );

      const newEvents: AssetMergeEventRecord[] = Array.from(sourceIds).map((srcId) => {
        const srcAsset = assets.find((a) => a.id === srcId);
        return {
          id: `me-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
          tenant_id: user.organization_id,
          action: 'merge',
          source_asset_id: srcId,
          target_asset_id: target.id,
          performed_by_user_id: user.id,
          performed_by_email: user.email,
          reason: input.reason ?? null,
          details: {
            source_asset_name: srcAsset?.name ?? srcId,
            target_asset_name: target.name,
            identifiers_moved: identifiersMoved,
            findings_merged: findingsMerged,
          },
          created_at: now,
        };
      });
      setMergeEvents((prev) => [...newEvents, ...prev]);

      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'asset.merged',
        target_type: 'asset',
        target_id: target.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: {
          source_asset_ids: Array.from(sourceIds),
          target_asset_id: target.id,
          reason: input.reason ?? null,
        },
      });
      return { findings_merged: findingsMerged, identifiers_moved: identifiersMoved };
    },
    [apiBase, apiClient, appendAudit, assets, isDemoMode, refreshIdentityData, sourcePriority.source_order, user],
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
            body: JSON.stringify({
              action: action === 'merge' ? 'approve_merge' : 'dismiss',
              reason: note || null,
            }),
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
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'asset.match_candidate_resolved',
        target_type: 'asset_match_candidate',
        target_id: candidateId,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { action, note: note ?? null },
      });
      return updated;
    },
    [apiBase, apiClient, appendAudit, isDemoMode, matchCandidates, mergeAssets, refreshIdentityData, user],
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
          body: JSON.stringify(input),
        });
        await refreshIdentityData();
        return {
          new_asset_id: res.new_asset_id,
          identifiers_moved: res.identifiers_moved,
        };
      }

      const sourceAsset = assets.find((a) => a.id === assetId && !a.deleted_at);
      if (!sourceAsset) throw new Error('Source asset was not found.');
      const trimmedName = input.new_asset_name.trim();
      if (!trimmedName) throw new Error('New asset name is required.');

      const now = new Date().toISOString();
      const newAssetId = `33333333-3333-4333-8333-${Date.now().toString(16).slice(-12).padStart(12, '0')}`;
      const movedIdSet = new Set(input.identifier_ids);
      const movedSourceSet = new Set(input.sources_to_move.map((s) => s.toLowerCase()));

      let movedCount = 0;
      let newHostname: string | null = null;
      let newIp: string | null = null;
      setAssetIdentifiers((prev) =>
        prev.map((ident) => {
          if (ident.asset_id === assetId && movedIdSet.has(ident.id)) {
            movedCount += 1;
            if ((ident.kind === 'fqdn' || ident.kind === 'hostname') && !newHostname) {
              newHostname = ident.value;
            }
            if (ident.kind === 'ip' && !newIp) {
              newIp = ident.value;
            }
            return { ...ident, asset_id: newAssetId, updated_at: now };
          }
          return ident;
        }),
      );

      const newAsset: AssetRecord = {
        ...sourceAsset,
        id: newAssetId,
        name: trimmedName,
        hostname: newHostname,
        ip: newIp,
        created_at: now,
        updated_at: now,
        deleted_at: null,
      };
      setAssets((prev) => [newAsset, ...prev]);

      if (movedSourceSet.size > 0) {
        setDeduplicatedFindings((prev) => {
          const nextList: DeduplicatedFindingRecord[] = [];
          for (const finding of prev) {
            if (finding.asset_id !== assetId) {
              nextList.push(finding);
              continue;
            }
            const moved = finding.sources.filter((s) => movedSourceSet.has(s.source.toLowerCase()));
            const remaining = finding.sources.filter(
              (s) => !movedSourceSet.has(s.source.toLowerCase()),
            );
            if (moved.length === 0) {
              nextList.push(finding);
              continue;
            }
            if (remaining.length > 0) {
              const recRem = reconcileFindingSourcesClient(remaining, sourcePriority.source_order);
              nextList.push({
                ...finding,
                sources: remaining,
                status: recRem.status,
                severity: recRem.severity,
                winning_source: recRem.winning_source,
                seen_sources: recRem.seen_sources,
                seen_by_label: recRem.seen_by_label,
                has_source_conflict: recRem.has_source_conflict,
                conflict_summary: recRem.conflict_summary,
              });
            }
            const newFindingId = `f-split-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
            const recMoved = reconcileFindingSourcesClient(moved, sourcePriority.source_order);
            nextList.push({
              ...finding,
              id: newFindingId,
              asset_id: newAssetId,
              asset_name: trimmedName,
              sources: moved.map((s) => ({ ...s, finding_id: newFindingId })),
              status: recMoved.status,
              severity: recMoved.severity,
              winning_source: recMoved.winning_source,
              seen_sources: recMoved.seen_sources,
              seen_by_label: recMoved.seen_by_label,
              has_source_conflict: recMoved.has_source_conflict,
              conflict_summary: recMoved.conflict_summary,
            });
          }
          return nextList;
        });
      }

      const event: AssetMergeEventRecord = {
        id: `me-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
        tenant_id: user.organization_id,
        action: 'split',
        source_asset_id: assetId,
        target_asset_id: newAssetId,
        performed_by_user_id: user.id,
        performed_by_email: user.email,
        reason: input.reason ?? null,
        details: {
          source_asset_name: sourceAsset.name,
          new_asset_name: trimmedName,
          identifiers_moved: movedCount,
          sources_moved: Array.from(movedSourceSet),
        },
        created_at: now,
      };
      setMergeEvents((prev) => [event, ...prev]);

      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'asset.split',
        target_type: 'asset',
        target_id: assetId,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: {
          new_asset_id: newAssetId,
          new_asset_name: trimmedName,
          identifiers_moved: movedCount,
          sources_moved: Array.from(movedSourceSet),
        },
      });
      return { new_asset_id: newAssetId, identifiers_moved: movedCount };
    },
    [apiBase, apiClient, appendAudit, assets, isDemoMode, refreshIdentityData, sourcePriority.source_order, user],
  );

  const updateSourcePriority = useCallback(
    async (sourceOrder: string[]): Promise<TenantSourcePriorityRecord> => {
      if (!user) throw new Error('Authentication required.');
      if (user.role !== 'admin') {
        throw new Error('Only tenant administrators can update source priority.');
      }

      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<TenantSourcePriorityRecord>(
          '/api/v1/identity/source-priority',
          {
            method: 'PUT',
            body: JSON.stringify({ source_order: sourceOrder }),
          },
        );
        setSourcePriority(res);
        await refreshIdentityData();
        return res;
      }

      const now = new Date().toISOString();
      const updated: TenantSourcePriorityRecord = {
        tenant_id: user.organization_id,
        source_order: [...sourceOrder],
        updated_by_user_id: user.id,
        updated_at: now,
      };
      setSourcePriority(updated);
      setDeduplicatedFindings((prev) =>
        prev.map((f) => {
          const rec = reconcileFindingSourcesClient(f.sources, sourceOrder);
          return {
            ...f,
            status: rec.status,
            severity: rec.severity,
            winning_source: rec.winning_source,
            seen_sources: rec.seen_sources,
            seen_by_label: rec.seen_by_label,
            has_source_conflict: rec.has_source_conflict,
            conflict_summary: rec.conflict_summary,
          };
        }),
      );
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'tenant.source_priority_updated',
        target_type: 'tenant_source_priority',
        target_id: user.organization_id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { source_order: sourceOrder },
      });
      return updated;
    },
    [apiBase, apiClient, appendAudit, isDemoMode, refreshIdentityData, user],
  );

  const buildDemoVulnerabilityDetail = useCallback(
    (seed: DemoVulnerabilitySeed): VulnerabilityDetail => {
      const assetsById = new Map(assets.map((a) => [a.id, a]));
      const nowMs = Date.now();
      const canSeeAll = !user || user.role === 'admin' || user.role === 'auditor';
      const userTeams = new Set(user?.team_ids ?? []);

      const affectedFindings: VulnerabilityAffectedFinding[] = [];
      for (const f of seed.findings) {
        const asset = assetsById.get(f.asset_id);
        if (!asset || asset.deleted_at) continue;
        if (!canSeeAll && !userTeams.has(asset.owner_team_id)) continue;

        const breakdown = computeRiskScoreClient(
          {
            cvss_score: seed.cvss_score,
            epss_score: seed.epss_score,
            epss_percentile: seed.epss_percentile,
            is_kev: seed.is_kev,
            kev_due_date: seed.kev_due_date,
            vendor_scores: f.vendor_scores,
            asset_criticality: asset.criticality,
            internet_exposed: asset.internet_exposed,
          },
          riskScoringConfig,
        );
        const slaDue = computeSlaDueClient({
          risk_score: breakdown.score,
          first_seen_at: f.first_seen_at,
          status: f.status,
          is_kev: seed.is_kev,
          kev_due_date: seed.kev_due_date,
          policy: riskScoringConfig,
        });
        const slaOverdue = Boolean(slaDue && Date.parse(slaDue) < nowMs);
        affectedFindings.push({
          finding_id: f.finding_id,
          asset_id: asset.id,
          asset_name: asset.name,
          asset_environment: asset.environment,
          asset_criticality: asset.criticality,
          internet_exposed: asset.internet_exposed,
          owner_group_id: asset.owner_team_id,
          status: f.status,
          severity: f.severity,
          risk_score: breakdown.score,
          risk_tier: breakdown.tier,
          risk_breakdown: breakdown,
          sla_due: slaDue,
          sla_overdue: slaOverdue,
          seen_sources: f.seen_sources,
          seen_by_label: f.seen_by_label,
          has_source_conflict: f.has_source_conflict,
          conflict_summary: f.conflict_summary,
          first_seen_at: f.first_seen_at,
          last_seen_at: f.last_seen_at,
        });
      }

      affectedFindings.sort((a, b) => b.risk_score - a.risk_score);
      const maxScore = affectedFindings[0]?.risk_score ?? 0;

      return {
        id: seed.id,
        tenant_id: seed.tenant_id,
        external_id: seed.external_id,
        cve_id: seed.cve_id,
        title: seed.title,
        description: seed.description,
        severity: seed.severity,
        cvss_score: seed.cvss_score,
        cvss_vector: seed.cvss_vector,
        cwe: seed.cwe,
        epss_score: seed.epss_score,
        epss_percentile: seed.epss_percentile,
        is_kev: seed.is_kev,
        kev_due_date: seed.kev_due_date,
        kev_date_added: seed.kev_date_added,
        kev_ransomware_use: seed.kev_ransomware_use,
        nvd_published_at: seed.nvd_published_at,
        nvd_last_modified_at: seed.nvd_last_modified_at,
        enriched_at: seed.enriched_at,
        remediation: seed.remediation,
        references: seed.references,
        max_risk_score: maxScore,
        max_risk_tier: riskTierForScore(maxScore),
        affected_findings: affectedFindings,
        scoring_config: riskScoringConfig,
      };
    },
    [assets, riskScoringConfig, user],
  );

  const demoVulnerabilities = useMemo<VulnerabilityCatalogItem[]>(() => {
    if (!isDemoMode) return [];
    const items: VulnerabilityCatalogItem[] = [];
    for (const seed of demoVulnerabilitySeeds) {
      const detail = buildDemoVulnerabilityDetail(seed);
      const openFindings = detail.affected_findings.filter(
        (f) => f.status !== 'fixed' && f.status !== 'false_positive' && f.status !== 'accepted_risk',
      );
      const slaDates = openFindings
        .map((f) => f.sla_due)
        .filter((d): d is string => Boolean(d))
        .sort();
      items.push({
        id: seed.id,
        tenant_id: seed.tenant_id,
        external_id: seed.external_id,
        cve_id: seed.cve_id,
        title: seed.title,
        severity: seed.severity,
        cvss_score: seed.cvss_score,
        cvss_vector: seed.cvss_vector,
        cwe: seed.cwe,
        epss_score: seed.epss_score,
        epss_percentile: seed.epss_percentile,
        is_kev: seed.is_kev,
        kev_due_date: seed.kev_due_date,
        affected_findings_count: detail.affected_findings.length,
        open_findings_count: openFindings.length,
        max_risk_score: detail.max_risk_score,
        max_risk_tier: detail.max_risk_tier,
        earliest_sla_due: slaDates[0] ?? null,
        enriched_at: seed.enriched_at,
        updated_at: seed.updated_at,
      });
    }
    items.sort((a, b) => b.max_risk_score - a.max_risk_score);
    return items;
  }, [buildDemoVulnerabilityDetail, demoVulnerabilitySeeds, isDemoMode]);

  const vulnerabilities = isDemoMode ? demoVulnerabilities : liveVulnerabilities;

  const refreshVulnerabilities = useCallback(async () => {
    if (isDemoMode || !apiBase || !user) return;
    const [catalogRes, cfgRes, feedRes] = await Promise.allSettled([
      apiClient.requestJson<{ items: VulnerabilityCatalogItem[] }>(
        '/api/v1/vulnerabilities?limit=100',
        { method: 'GET' },
      ),
      apiClient.requestJson<TenantRiskScoringConfig>(
        '/api/v1/vulnerabilities/risk-scoring/config',
        { method: 'GET' },
      ),
      apiClient.requestJson<EnrichmentFeedState[]>(
        '/api/v1/vulnerabilities/enrichment/status',
        { method: 'GET' },
      ),
    ]);
    if (catalogRes.status === 'fulfilled') {
      setLiveVulnerabilities(catalogRes.value.items);
    }
    if (cfgRes.status === 'fulfilled') {
      setRiskScoringConfig(cfgRes.value);
    }
    if (feedRes.status === 'fulfilled') {
      setEnrichmentStatuses(feedRes.value);
    }
  }, [apiBase, apiClient, isDemoMode, user]);

  const loadVulnerabilityDetail = useCallback(
    async (vulnerabilityId: string): Promise<VulnerabilityDetail> => {
      if (!isDemoMode && apiBase) {
        return apiClient.requestJson<VulnerabilityDetail>(
          `/api/v1/vulnerabilities/${encodeURIComponent(vulnerabilityId)}`,
          { method: 'GET' },
        );
      }
      const seed = demoVulnerabilitySeeds.find((item) => item.id === vulnerabilityId);
      if (!seed) {
        throw new Error('Vulnerability record was not found.');
      }
      return buildDemoVulnerabilityDetail(seed);
    },
    [apiBase, apiClient, buildDemoVulnerabilityDetail, demoVulnerabilitySeeds, isDemoMode],
  );

  const updateRiskScoringConfig = useCallback(
    async (payload: TenantRiskScoringConfigUpdate): Promise<TenantRiskScoringConfig> => {
      if (!user) throw new Error('Authentication required.');
      if (user.role !== 'admin') {
        throw new Error('Only tenant administrators may modify risk scoring weights.');
      }
      const validationErr = validateRiskScoringConfig(payload);
      if (validationErr) {
        throw new Error(validationErr);
      }

      if (!isDemoMode && apiBase) {
        const updated = await apiClient.requestJson<TenantRiskScoringConfig>(
          '/api/v1/vulnerabilities/risk-scoring/config',
          {
            method: 'PUT',
            json: payload,
          },
        );
        setRiskScoringConfig(updated);
        await refreshVulnerabilities().catch(() => undefined);
        return updated;
      }

      const now = new Date().toISOString();
      const totalFindings = demoVulnerabilitySeeds.reduce(
        (acc, seed) => acc + seed.findings.length,
        0,
      );
      const updated: TenantRiskScoringConfig = {
        tenant_id: user.organization_id,
        ...payload,
        is_custom: true,
        updated_at: now,
        recomputed_findings_count: totalFindings,
      };
      setRiskScoringConfig(updated);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'risk_scoring.config_updated',
        target_type: 'tenant_risk_scoring_config',
        target_id: user.organization_id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: {
          cvss_weight: payload.cvss_weight,
          epss_weight: payload.epss_weight,
          kev_weight: payload.kev_weight,
          vendor_score_weight: payload.vendor_score_weight,
          asset_criticality_weight: payload.asset_criticality_weight,
          internet_exposure_weight: payload.internet_exposure_weight,
          recomputed_findings_count: totalFindings,
        },
      });
      return updated;
    },
    [apiBase, apiClient, appendAudit, demoVulnerabilitySeeds, isDemoMode, refreshVulnerabilities, user],
  );

  const triggerEnrichmentSync = useCallback(
    async (feeds?: EnrichmentFeed[]): Promise<EnrichmentSyncStepResult[]> => {
      if (!user) throw new Error('Authentication required.');
      if (user.role !== 'admin') {
        throw new Error('Only tenant administrators may trigger threat-intelligence enrichment.');
      }

      if (!isDemoMode && apiBase) {
        const results = await apiClient.requestJson<EnrichmentSyncStepResult[]>(
          '/api/v1/vulnerabilities/enrichment/sync',
          {
            method: 'POST',
            json: { feeds: feeds ?? null, force: true },
          },
        );
        await refreshVulnerabilities().catch(() => undefined);
        return results;
      }

      const now = new Date().toISOString();
      const selectedFeeds: EnrichmentFeed[] = feeds && feeds.length > 0 ? feeds : ['cisa_kev', 'epss', 'nvd'];
      const findingCount = demoVulnerabilitySeeds.reduce((acc, s) => acc + s.findings.length, 0);

      setEnrichmentStatuses((prev) =>
        prev.map((feed) =>
          selectedFeeds.includes(feed.feed_name)
            ? {
                ...feed,
                status: 'completed',
                last_sync_at: now,
                last_success_at: now,
                consecutive_failures: 0,
                last_error: null,
                findings_recomputed: findingCount,
              }
            : feed,
        ),
      );

      setDemoVulnerabilitySeeds((prev) =>
        prev.map((seed) => ({ ...seed, enriched_at: now, updated_at: now })),
      );

      const results: EnrichmentSyncStepResult[] = selectedFeeds.map((feedName) => ({
        feed_name: feedName,
        status: 'completed',
        skipped_locked: false,
        not_modified: false,
        cves_enriched: demoVulnerabilitySeeds.length,
        vulnerabilities_updated: demoVulnerabilitySeeds.length,
        findings_recomputed: findingCount,
        error_summary: null,
        last_sync_at: now,
      }));

      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'enrichment.sync_triggered',
        target_type: 'enrichment_feed',
        target_id: selectedFeeds.join(','),
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { feeds: selectedFeeds, findings_recomputed: findingCount },
      });
      return results;
    },
    [apiBase, apiClient, appendAudit, demoVulnerabilitySeeds, isDemoMode, refreshVulnerabilities, user],
  );

  const demoFindingsComputed = useMemo<{
    items: FindingListItem[];
    total: number;
    overdue_count: number;
    approaching_count: number;
    by_status: Record<string, number>;
  }>(() => {
    if (!isDemoMode || !user) {
      return { items: [], total: 0, overdue_count: 0, approaching_count: 0, by_status: {} };
    }
    const assetsById = new Map(assets.map((a) => [a.id, a]));
    const usersById = new Map(users.map((u) => [u.id, u]));
    const teamsById = new Map(teams.map((t) => [t.id, t]));
    const dedupById = new Map(deduplicatedFindings.map((d) => [d.id, d]));
    const canSeeAll = user.role === 'admin' || user.role === 'auditor';
    const userTeams = new Set(user.team_ids ?? []);

    const items: FindingListItem[] = [];
    const byStatus: Record<string, number> = {};
    let overdueCount = 0;
    let approachingCount = 0;

    for (const seed of demoVulnerabilitySeeds) {
      for (const f of seed.findings) {
        const asset = assetsById.get(f.asset_id);
        if (!asset || asset.deleted_at) continue;
        if (!canSeeAll && !userTeams.has(asset.owner_team_id)) continue;

        const override = demoWorkflowOverrides[f.finding_id];
        const status: FindingStatus = override?.status ?? f.status;
        const assignedUserId = override?.assigned_to_user_id ?? null;
        const assignedGroupId = override?.assigned_to_group_id ?? null;

        const breakdown = computeRiskScoreClient(
          {
            cvss_score: seed.cvss_score,
            epss_score: seed.epss_score,
            epss_percentile: seed.epss_percentile,
            is_kev: seed.is_kev,
            kev_due_date: seed.kev_due_date,
            vendor_scores: f.vendor_scores,
            asset_criticality: asset.criticality,
            internet_exposed: asset.internet_exposed,
          },
          riskScoringConfig,
        );
        const slaDue = computeSeveritySlaDueClient({
          severity: f.severity,
          first_seen_at: f.first_seen_at,
          status,
          policy: slaPolicy,
          is_kev: seed.is_kev,
          kev_due_date: seed.kev_due_date,
        });
        const slaEval = evaluateSlaStateClient({
          sla_due: slaDue,
          status,
          approaching_threshold_hours: slaPolicy.approaching_threshold_hours,
        });
        if (slaEval.sla_status === 'overdue') overdueCount += 1;
        if (slaEval.sla_status === 'approaching') approachingCount += 1;
        byStatus[status] = (byStatus[status] ?? 0) + 1;

        const commentsCount = demoFindingComments.filter((c) => c.finding_id === f.finding_id).length;
        const attachmentsCount = demoFindingAttachments.filter(
          (a) => a.finding_id === f.finding_id,
        ).length;
        const pendingExCount = demoFindingExceptions.filter(
          (e) => e.finding_id === f.finding_id && e.status === 'pending',
        ).length;

        const dedup = dedupById.get(f.finding_id);
        items.push({
          id: f.finding_id,
          tenant_id: user.organization_id,
          asset_id: asset.id,
          asset_name: asset.name,
          asset_environment: asset.environment,
          asset_criticality: asset.criticality,
          internet_exposed: asset.internet_exposed,
          owner_group_id: asset.owner_team_id,
          vulnerability_id: seed.id,
          external_id: seed.external_id,
          cve_id: seed.cve_id,
          title: seed.title,
          severity: f.severity,
          status,
          scanner: f.seen_sources[0] ?? 'tenable',
          seen_sources: dedup?.seen_sources ?? f.seen_sources,
          seen_by_label: dedup?.seen_by_label ?? f.seen_by_label,
          has_source_conflict: dedup?.has_source_conflict ?? f.has_source_conflict,
          conflict_summary: dedup?.conflict_summary ?? f.conflict_summary,
          risk_score: breakdown.score,
          risk_tier: breakdown.tier,
          sla_due: slaDue,
          sla_status: slaEval.sla_status,
          is_overdue: slaEval.is_overdue,
          hours_remaining: slaEval.hours_remaining,
          assigned_to_user_id: assignedUserId,
          assigned_to_email: assignedUserId ? (usersById.get(assignedUserId)?.email ?? null) : null,
          assigned_to_group_id: assignedGroupId,
          assigned_to_group_name: assignedGroupId ? (teamsById.get(assignedGroupId)?.name ?? null) : null,
          assigned_at: override?.assigned_at ?? null,
          fixed_at: override?.fixed_at ?? null,
          verified_at: override?.verified_at ?? null,
          first_seen_at: f.first_seen_at,
          last_seen_at: f.last_seen_at,
          reopened_count: override?.reopened_count ?? 0,
          port: null,
          protocol: null,
          location: asset.hostname ?? asset.ip,
          is_kev: seed.is_kev,
          epss_score: seed.epss_score,
          cvss_score: seed.cvss_score,
          comments_count: commentsCount,
          attachments_count: attachmentsCount,
          pending_exceptions_count: pendingExCount,
          allowed_transitions: allowedTransitionsForRole(user.role, status),
          created_at: f.first_seen_at,
          updated_at: override?.verified_at ?? override?.fixed_at ?? override?.assigned_at ?? f.last_seen_at,
        });
      }
    }
    items.sort((a, b) => Number(b.is_overdue) - Number(a.is_overdue) || b.risk_score - a.risk_score);
    return {
      items,
      total: items.length,
      overdue_count: overdueCount,
      approaching_count: approachingCount,
      by_status: byStatus,
    };
  }, [
    assets,
    deduplicatedFindings,
    demoFindingAttachments,
    demoFindingComments,
    demoFindingExceptions,
    demoVulnerabilitySeeds,
    demoWorkflowOverrides,
    isDemoMode,
    riskScoringConfig,
    slaPolicy,
    teams,
    user,
    users,
  ]);

  const findingsList = isDemoMode ? demoFindingsComputed.items : liveFindingsList;
  const findingsTotal = isDemoMode ? demoFindingsComputed.total : liveFindingsMeta.total;
  const findingsOverdueCount = isDemoMode
    ? demoFindingsComputed.overdue_count
    : liveFindingsMeta.overdue_count;
  const findingsApproachingCount = isDemoMode
    ? demoFindingsComputed.approaching_count
    : liveFindingsMeta.approaching_count;
  const findingsByStatus = isDemoMode
    ? demoFindingsComputed.by_status
    : liveFindingsMeta.by_status;

  const visibleInAppNotifications = useMemo(() => {
    if (!user) return [];
    if (!isDemoMode) return inAppNotifications;
    return inAppNotifications.filter((n) => !n.user_id || n.user_id === user.id || user.role === 'admin');
  }, [inAppNotifications, isDemoMode, user]);

  const unreadNotificationsCount = useMemo(
    () => visibleInAppNotifications.filter((n) => !n.read_at).length,
    [visibleInAppNotifications],
  );

  const visibleSavedFilters = useMemo(() => {
    if (!user) return [];
    if (!isDemoMode) return savedFilters;
    return savedFilters.filter((f) => f.is_shared || f.owner_user_id === user.id);
  }, [isDemoMode, savedFilters, user]);

  const refreshFindings = useCallback(async () => {
    if (isDemoMode || !apiBase || !user) return;
    const [listRes, slaRes, filtersRes] = await Promise.allSettled([
      apiClient.requestJson<FindingListResponse>('/api/v1/findings?limit=200', { method: 'GET' }),
      apiClient.requestJson<TenantSlaPolicy>('/api/v1/findings/sla-policy', { method: 'GET' }),
      apiClient.requestJson<{ items: FindingSavedFilter[] }>('/api/v1/findings/saved-filters', {
        method: 'GET',
      }),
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
    if (slaRes.status === 'fulfilled') {
      setSlaPolicy(slaRes.value);
    }
    if (filtersRes.status === 'fulfilled') {
      setSavedFilters(filtersRes.value.items);
    }
  }, [apiBase, apiClient, isDemoMode, user]);

  const buildDemoFindingDetail = useCallback(
    (findingId: string): FindingDetail => {
      if (!user) throw new Error('Authentication required.');
      const base = demoFindingsComputed.items.find((f) => f.id === findingId);
      if (!base) {
        throw new Error('Finding not found or outside your team scope.');
      }
      const seed = demoVulnerabilitySeeds.find((s) => s.id === base.vulnerability_id);
      const seedFinding = seed?.findings.find((sf) => sf.finding_id === findingId);
      const asset = assets.find((a) => a.id === base.asset_id);
      const dedup = deduplicatedFindings.find((d) => d.id === findingId);
      const breakdown =
        seed && seedFinding && asset
          ? computeRiskScoreClient(
              {
                cvss_score: seed.cvss_score,
                epss_score: seed.epss_score,
                epss_percentile: seed.epss_percentile,
                is_kev: seed.is_kev,
                kev_due_date: seed.kev_due_date,
                vendor_scores: seedFinding.vendor_scores,
                asset_criticality: asset.criticality,
                internet_exposed: asset.internet_exposed,
              },
              riskScoringConfig,
            )
          : null;

      return {
        ...base,
        vulnerability_description: seed?.description ?? null,
        cvss_vector: seed?.cvss_vector ?? null,
        cwe: seed?.cwe ?? null,
        references: seed?.references ?? [],
        kev_due_date: seed?.kev_due_date ?? null,
        evidence: seed?.remediation ?? null,
        risk_breakdown: breakdown,
        sources: (dedup?.sources ?? []).map((src) => ({
          id: src.id,
          source: src.source,
          source_finding_id: src.source_finding_id,
          state: src.state,
          severity: src.source_severity,
          scanner_status: null,
          source_score: src.source_score,
          first_seen_at: src.first_seen,
          last_seen_at: src.last_seen,
          verified_fix_at: src.verified_fix_at,
        })),
        comments: demoFindingComments.filter((c) => c.finding_id === findingId),
        attachments: demoFindingAttachments.filter((a) => a.finding_id === findingId),
        exceptions: demoFindingExceptions.filter((e) => e.finding_id === findingId),
        activities: [...demoFindingActivities]
          .filter((a) => a.finding_id === findingId)
          .sort((a, b) => b.created_at.localeCompare(a.created_at)),
        can_comment: canCommentOrAttach(user.role),
        can_assign: canAssignFindings(user.role),
        can_request_exception: canRequestException(user.role),
        can_decide_exception: user.role === 'admin' || user.role === 'analyst',
      };
    },
    [
      assets,
      deduplicatedFindings,
      demoFindingActivities,
      demoFindingAttachments,
      demoFindingComments,
      demoFindingExceptions,
      demoFindingsComputed.items,
      demoVulnerabilitySeeds,
      riskScoringConfig,
      user,
    ],
  );

  const loadFindingDetail = useCallback(
    async (findingId: string): Promise<FindingDetail> => {
      if (!isDemoMode && apiBase) {
        return apiClient.requestJson<FindingDetail>(
          `/api/v1/findings/${encodeURIComponent(findingId)}`,
          { method: 'GET' },
        );
      }
      return buildDemoFindingDetail(findingId);
    },
    [apiBase, apiClient, buildDemoFindingDetail, isDemoMode],
  );

  const transitionFinding = useCallback(
    async (findingId: string, status: FindingStatus, note?: string | null): Promise<FindingDetail> => {
      if (!user) throw new Error('Authentication required.');
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<FindingDetail>(
          `/api/v1/findings/${encodeURIComponent(findingId)}/transition`,
          { method: 'POST', json: { status, note: note ?? null } },
        );
        await refreshFindings().catch(() => undefined);
        return res;
      }

      const item = demoFindingsComputed.items.find((f) => f.id === findingId);
      if (!item) throw new Error('Finding not found.');
      const check = canRolePerformTransition(user.role, item.status, status);
      if (!check.allowed) {
        appendAudit({
          organization_id: user.organization_id,
          actor_user_id: user.id,
          actor_email: user.email,
          action: 'finding.transition.denied',
          target_type: 'finding',
          target_id: findingId,
          ip_address: '127.0.0.1',
          outcome: 'denied',
          details: { from_status: item.status, to_status: status, reason: check.reason },
        });
        throw new Error(check.reason ?? 'Transition denied.');
      }

      const now = new Date().toISOString();
      const prevStatus = item.status;
      setDemoWorkflowOverrides((prev) => {
        const existing = prev[findingId] ?? {
          finding_id: findingId,
          status: prevStatus,
          assigned_to_user_id: item.assigned_to_user_id,
          assigned_to_group_id: item.assigned_to_group_id,
          assigned_at: item.assigned_at,
          fixed_at: item.fixed_at,
          verified_at: item.verified_at,
          reopened_count: item.reopened_count,
        };
        return {
          ...prev,
          [findingId]: {
            ...existing,
            status,
            fixed_at: status === 'fixed' ? now : existing.fixed_at,
            verified_at: status === 'verified' ? now : existing.verified_at,
            reopened_count:
              status === 'reopened' || (CLOSED_REMEDIATION_STATUSES.has(prevStatus) && status === 'open')
                ? existing.reopened_count + 1
                : existing.reopened_count,
          },
        };
      });

      const act: FindingActivity = {
        id: `act-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
        tenant_id: user.organization_id,
        finding_id: findingId,
        actor_user_id: user.id,
        actor_email: user.email,
        event_type: 'status_changed',
        from_status: prevStatus,
        to_status: status,
        summary: note?.trim()
          ? `Changed status ${prevStatus} → ${status}: ${note.trim()}`
          : `Changed status ${prevStatus} → ${status}`,
        details: { note: note ?? null },
        created_at: now,
      };
      setDemoFindingActivities((prev) => [act, ...prev]);

      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'finding.status_changed',
        target_type: 'finding',
        target_id: findingId,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { from_status: prevStatus, to_status: status },
      });

      const detail = buildDemoFindingDetail(findingId);
      return {
        ...detail,
        status,
        allowed_transitions: allowedTransitionsForRole(user.role, status),
        activities: [act, ...detail.activities],
      };
    },
    [
      apiBase,
      apiClient,
      appendAudit,
      buildDemoFindingDetail,
      demoFindingsComputed.items,
      isDemoMode,
      refreshFindings,
      user,
    ],
  );

  const assignFinding = useCallback(
    async (
      findingId: string,
      payload: {
        assigned_to_user_id?: string | null;
        assigned_to_group_id?: string | null;
        note?: string | null;
      },
    ): Promise<FindingDetail> => {
      if (!user) throw new Error('Authentication required.');
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<FindingDetail>(
          `/api/v1/findings/${encodeURIComponent(findingId)}/assign`,
          { method: 'POST', json: payload },
        );
        await refreshFindings().catch(() => undefined);
        return res;
      }

      if (!canAssignFindings(user.role)) {
        throw new Error(`Role '${user.role}' cannot assign findings.`);
      }
      const item = demoFindingsComputed.items.find((f) => f.id === findingId);
      if (!item) throw new Error('Finding not found.');

      const now = new Date().toISOString();
      const targetUserId = payload.assigned_to_user_id ?? null;
      const targetGroupId = payload.assigned_to_group_id ?? null;
      const hasAssignee = Boolean(targetUserId || targetGroupId);
      const nextStatus: FindingStatus =
        hasAssignee && item.status === 'open'
          ? 'assigned'
          : !hasAssignee && item.status === 'assigned'
            ? 'open'
            : item.status;

      setDemoWorkflowOverrides((prev) => ({
        ...prev,
        [findingId]: {
          finding_id: findingId,
          status: nextStatus,
          assigned_to_user_id: targetUserId,
          assigned_to_group_id: targetGroupId,
          assigned_at: hasAssignee ? now : null,
          fixed_at: item.fixed_at,
          verified_at: item.verified_at,
          reopened_count: item.reopened_count,
        },
      }));

      const targetUser = users.find((u) => u.id === targetUserId);
      const targetGroup = teams.find((t) => t.id === targetGroupId);
      const targetLabel = [targetUser?.email, targetGroup?.name].filter(Boolean).join(' · ') || 'Unassigned';

      const act: FindingActivity = {
        id: `act-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
        tenant_id: user.organization_id,
        finding_id: findingId,
        actor_user_id: user.id,
        actor_email: user.email,
        event_type: 'assigned',
        from_status: item.status,
        to_status: nextStatus,
        summary: `Assigned finding to ${targetLabel}`,
        details: { assigned_to_user_id: targetUserId, assigned_to_group_id: targetGroupId },
        created_at: now,
      };
      setDemoFindingActivities((prev) => [act, ...prev]);

      if (targetUserId && notificationChannel.in_app_enabled && notificationChannel.notify_on_assignment) {
        const notif: InAppNotification = {
          id: `notif-${Date.now().toString(36)}`,
          tenant_id: user.organization_id,
          user_id: targetUserId,
          finding_id: findingId,
          event_type: 'finding_assigned',
          title: `Assigned finding ${item.cve_id ?? item.external_id} (${item.asset_name})`,
          body: `${user.email} assigned this ${item.severity} finding to you.`,
          severity: item.severity === 'critical' ? 'critical' : 'warning',
          read_at: null,
          details: { finding_id: findingId },
          created_at: now,
        };
        setInAppNotifications((prev) => [notif, ...prev]);
      }

      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'finding.assigned',
        target_type: 'finding',
        target_id: findingId,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { assigned_to_user_id: targetUserId, assigned_to_group_id: targetGroupId },
      });

      const detail = buildDemoFindingDetail(findingId);
      return {
        ...detail,
        status: nextStatus,
        assigned_to_user_id: targetUserId,
        assigned_to_email: targetUser?.email ?? null,
        assigned_to_group_id: targetGroupId,
        assigned_to_group_name: targetGroup?.name ?? null,
        activities: [act, ...detail.activities],
      };
    },
    [
      apiBase,
      apiClient,
      appendAudit,
      buildDemoFindingDetail,
      demoFindingsComputed.items,
      isDemoMode,
      notificationChannel.in_app_enabled,
      notificationChannel.notify_on_assignment,
      refreshFindings,
      teams,
      user,
      users,
    ],
  );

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
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'finding.comment_added',
        target_type: 'finding',
        target_id: findingId,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { comment_id: comment.id },
      });
      return comment;
    },
    [apiBase, apiClient, appendAudit, isDemoMode, refreshFindings, user],
  );

  const uploadFindingAttachment = useCallback(
    async (findingId: string, file: File): Promise<FindingAttachment> => {
      if (!user) throw new Error('Authentication required.');
      if (file.size <= 0) throw new Error('Uploaded file cannot be empty.');
      if (file.size > 2 * 1024 * 1024) {
        throw new Error('Attachment exceeds the 2 MiB maximum size limit.');
      }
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
      const allowedExt = new Set(['.txt', '.log', '.json', '.csv', '.pdf', '.png', '.jpg', '.jpeg', '.md']);
      const extMatch = file.name.toLowerCase().match(/\.[a-z0-9]+$/);
      if (!extMatch || !allowedExt.has(extMatch[0])) {
        throw new Error('Unsupported attachment extension. Allowed: txt, log, json, csv, pdf, png, jpg, md.');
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
      setDemoFindingActivities((prev) => [
        {
          id: `act-${Date.now().toString(36)}`,
          tenant_id: user.organization_id,
          finding_id: findingId,
          actor_user_id: user.id,
          actor_email: user.email,
          event_type: 'attachment_uploaded',
          from_status: null,
          to_status: null,
          summary: `Uploaded attachment '${file.name}' (${file.size} bytes)`,
          details: { attachment_id: id },
          created_at: now,
        },
        ...prev,
      ]);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'finding.attachment_uploaded',
        target_type: 'finding_attachment',
        target_id: id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { finding_id: findingId, filename: file.name, size_bytes: file.size },
      });
      return attachment;
    },
    [apiBase, apiClient, appendAudit, isDemoMode, refreshFindings, user],
  );

  const downloadFindingAttachment = useCallback(
    async (findingId: string, attachmentId: string, filename: string): Promise<void> => {
      if (!user) throw new Error('Authentication required.');
      let blob: Blob;
      if (!isDemoMode && apiBase) {
        const res = await apiClient.request(
          `/api/v1/findings/${encodeURIComponent(findingId)}/attachments/${encodeURIComponent(attachmentId)}/download`,
          { method: 'GET' },
        );
        if (!res.ok) {
          throw new Error(`Attachment download failed (${res.status}).`);
        }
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
      setDemoFindingActivities((prev) => [
        {
          id: `act-${Date.now().toString(36)}`,
          tenant_id: user.organization_id,
          finding_id: findingId,
          actor_user_id: user.id,
          actor_email: user.email,
          event_type: 'exception_requested',
          from_status: null,
          to_status: null,
          summary: `Requested ${payload.exception_type} exception until ${payload.expires_at.slice(0, 10)}`,
          details: { exception_id: ex.id, exception_type: payload.exception_type },
          created_at: now,
        },
        ...prev,
      ]);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'finding.exception_requested',
        target_type: 'finding_exception',
        target_id: ex.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { finding_id: findingId, exception_type: payload.exception_type },
      });
      return ex;
    },
    [apiBase, apiClient, appendAudit, isDemoMode, refreshFindings, user],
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
          { method: 'POST', json: payload },
        );
        await refreshFindings().catch(() => undefined);
        return decided;
      }

      const existing = demoFindingExceptions.find(
        (e) => e.id === exceptionId && e.finding_id === findingId,
      );
      if (!existing) throw new Error('Exception request was not found.');
      if (existing.status !== 'pending') {
        throw new Error('Exception has already been decided.');
      }
      const check = canDecideException(user.role, user.id, existing.requested_by_user_id);
      if (!check.allowed) {
        appendAudit({
          organization_id: user.organization_id,
          actor_user_id: user.id,
          actor_email: user.email,
          action: 'finding.exception_decision_denied',
          target_type: 'finding_exception',
          target_id: exceptionId,
          ip_address: '127.0.0.1',
          outcome: 'denied',
          details: { reason: check.reason },
        });
        throw new Error(check.reason ?? 'Forbidden.');
      }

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

      const currentItem = demoFindingsComputed.items.find((f) => f.id === findingId);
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
          },
        }));
      }

      setDemoFindingActivities((prev) => [
        {
          id: `act-${Date.now().toString(36)}`,
          tenant_id: user.organization_id,
          finding_id: findingId,
          actor_user_id: user.id,
          actor_email: user.email,
          event_type: payload.approve ? 'exception_approved' : 'exception_rejected',
          from_status: currentItem?.status ?? null,
          to_status: payload.approve ? existing.exception_type : (currentItem?.status ?? null),
          summary: `${payload.approve ? 'Approved' : 'Rejected'} ${existing.exception_type} exception request`,
          details: { exception_id: exceptionId, decision_note: updated.decision_note },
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
      demoFindingsComputed.items,
      isDemoMode,
      refreshFindings,
      user,
    ],
  );

  const bulkFindingAction = useCallback(
    async (payload: FindingBulkActionInput): Promise<FindingBulkActionResponse> => {
      if (!user) throw new Error('Authentication required.');
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<FindingBulkActionResponse>('/api/v1/findings/bulk', {
          method: 'POST',
          json: payload,
        });
        await refreshFindings().catch(() => undefined);
        return res;
      }

      const results: FindingBulkActionItemResult[] = [];
      for (const fid of payload.finding_ids) {
        try {
          if (payload.action === 'transition') {
            if (!payload.status) throw new Error('Target status required.');
            const detail = await transitionFinding(fid, payload.status, payload.note);
            results.push({ finding_id: fid, success: true, status: detail.status, error: null });
          } else {
            const detail = await assignFinding(fid, {
              assigned_to_user_id: payload.assigned_to_user_id,
              assigned_to_group_id: payload.assigned_to_group_id,
              note: payload.note,
            });
            results.push({ finding_id: fid, success: true, status: detail.status, error: null });
          }
        } catch (err) {
          results.push({
            finding_id: fid,
            success: false,
            status: null,
            error: err instanceof Error ? err.message : 'Action failed.',
          });
        }
      }
      const succeeded = results.filter((r) => r.success).length;
      return {
        action: payload.action,
        requested_count: payload.finding_ids.length,
        succeeded_count: succeeded,
        failed_count: results.length - succeeded,
        results,
      };
    },
    [apiBase, apiClient, assignFinding, isDemoMode, refreshFindings, transitionFinding, user],
  );

  const updateSlaPolicy = useCallback(
    async (payload: TenantSlaPolicyUpdate): Promise<TenantSlaPolicy> => {
      if (!user) throw new Error('Authentication required.');
      if (user.role !== 'admin') {
        throw new Error('Only tenant administrators may modify SLA policies.');
      }
      const errMsg = validateSlaPolicyUpdateClient(payload);
      if (errMsg) throw new Error(errMsg);

      if (!isDemoMode && apiBase) {
        const updated = await apiClient.requestJson<TenantSlaPolicy>('/api/v1/findings/sla-policy', {
          method: 'PUT',
          json: payload,
        });
        setSlaPolicy(updated);
        await refreshFindings().catch(() => undefined);
        return updated;
      }

      const now = new Date().toISOString();
      const updated: TenantSlaPolicy = {
        tenant_id: user.organization_id,
        ...payload,
        is_custom: true,
        updated_at: now,
      };
      setSlaPolicy(updated);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'sla_policy.updated',
        target_type: 'tenant_sla_policy',
        target_id: user.organization_id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { ...payload },
      });
      return updated;
    },
    [apiBase, apiClient, appendAudit, isDemoMode, refreshFindings, user],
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
      const canShare = user.role === 'admin' || user.role === 'analyst';
      const created: FindingSavedFilter = {
        id: `fsf-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        owner_user_id: user.id,
        name: trimmed,
        is_shared: payload.is_shared && canShare,
        filters: payload.filters,
        created_at: now,
        updated_at: now,
      };
      setSavedFilters((prev) => [created, ...prev]);
      return created;
    },
    [apiBase, apiClient, isDemoMode, user],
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
    [apiBase, apiClient, isDemoMode, savedFilters, user],
  );

  const refreshInAppNotifications = useCallback(async () => {
    if (isDemoMode || !apiBase || !user) return;
    const res = await apiClient.requestJson<InAppNotificationListResponse>(
      '/api/v1/notifications/in-app?limit=50',
      { method: 'GET' },
    );
    setInAppNotifications(res.items);
  }, [apiBase, apiClient, isDemoMode, user]);

  const markNotificationRead = useCallback(
    async (notificationId: string) => {
      if (!user) return;
      if (!isDemoMode && apiBase) {
        await apiClient.requestJson(
          `/api/v1/notifications/in-app/${encodeURIComponent(notificationId)}/read`,
          { method: 'POST' },
        );
        setInAppNotifications((prev) =>
          prev.map((n) => (n.id === notificationId ? { ...n, read_at: new Date().toISOString() } : n)),
        );
        return;
      }
      const now = new Date().toISOString();
      setInAppNotifications((prev) =>
        prev.map((n) => (n.id === notificationId ? { ...n, read_at: n.read_at ?? now } : n)),
      );
    },
    [apiBase, apiClient, isDemoMode, user],
  );

  const markAllNotificationsRead = useCallback(async () => {
    if (!user) return;
    if (!isDemoMode && apiBase) {
      await apiClient.requestJson('/api/v1/notifications/in-app/read-all', { method: 'POST' });
    }
    const now = new Date().toISOString();
    setInAppNotifications((prev) => prev.map((n) => ({ ...n, read_at: n.read_at ?? now })));
  }, [apiBase, apiClient, isDemoMode, user]);

  const refreshNotificationChannel = useCallback(async () => {
    if (isDemoMode || !apiBase || !user) return;
    const res = await apiClient.requestJson<TenantNotificationChannel>('/api/v1/notifications/channels', {
      method: 'GET',
    });
    setNotificationChannel(res);
  }, [apiBase, apiClient, isDemoMode, user]);

  const updateNotificationChannel = useCallback(
    async (payload: TenantNotificationChannelUpdate): Promise<TenantNotificationChannel> => {
      if (!user) throw new Error('Authentication required.');
      if (user.role !== 'admin') {
        throw new Error('Only tenant administrators may configure notification channels.');
      }
      if (payload.slack_webhook_url) {
        const slackErr = validateSlackWebhookClient(payload.slack_webhook_url);
        if (slackErr) throw new Error(slackErr);
      }
      if (!isDemoMode && apiBase) {
        const updated = await apiClient.requestJson<TenantNotificationChannel>(
          '/api/v1/notifications/channels',
          { method: 'PUT', json: payload },
        );
        setNotificationChannel(updated);
        return updated;
      }

      const now = new Date().toISOString();
      let masked = notificationChannel.slack_webhook_masked;
      let configured = notificationChannel.slack_webhook_configured;
      if (payload.clear_slack_webhook) {
        masked = null;
        configured = false;
      } else if (payload.slack_webhook_url) {
        const trimmed = payload.slack_webhook_url.trim();
        masked = `${trimmed.slice(0, 38)}...****${trimmed.slice(-4)}`;
        configured = true;
      }
      const updated: TenantNotificationChannel = {
        tenant_id: user.organization_id,
        in_app_enabled: payload.in_app_enabled,
        email_enabled: payload.email_enabled,
        slack_enabled: payload.slack_enabled,
        slack_webhook_configured: configured,
        slack_webhook_masked: masked,
        slack_channel_label: payload.slack_channel_label ?? null,
        notify_on_assignment: payload.notify_on_assignment,
        notify_on_sla_approaching: payload.notify_on_sla_approaching,
        notify_on_sla_breach: payload.notify_on_sla_breach,
        notify_on_exception_expiry: payload.notify_on_exception_expiry,
        updated_at: now,
      };
      setNotificationChannel(updated);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'notification_channel.updated',
        target_type: 'tenant_notification_channel',
        target_id: user.organization_id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: {
          slack_enabled: updated.slack_enabled,
          email_enabled: updated.email_enabled,
          in_app_enabled: updated.in_app_enabled,
        },
      });
      return updated;
    },
    [
      apiBase,
      apiClient,
      appendAudit,
      isDemoMode,
      notificationChannel.slack_webhook_configured,
      notificationChannel.slack_webhook_masked,
      user,
    ],
  );

  const testSlackWebhook = useCallback(
    async (
      webhookUrl?: string | null,
    ): Promise<{ ok: boolean; status_code: number | null; detail: string }> => {
      if (!user) throw new Error('Authentication required.');
      if (user.role !== 'admin') {
        throw new Error('Only tenant administrators may test Slack webhooks.');
      }
      if (webhookUrl) {
        const err = validateSlackWebhookClient(webhookUrl);
        if (err) throw new Error(err);
      }
      if (!isDemoMode && apiBase) {
        return apiClient.requestJson('/api/v1/notifications/channels/test-slack', {
          method: 'POST',
        });
      }
      if (!notificationChannel.slack_webhook_configured && !webhookUrl) {
        return {
          ok: false,
          status_code: null,
          detail: 'No Slack webhook is currently configured.',
        };
      }
      return {
        ok: true,
        status_code: 200,
        detail: `Delivered test Slack alert to ${notificationChannel.slack_channel_label || 'configured webhook'}.`,
      };
    },
    [apiBase, apiClient, isDemoMode, notificationChannel.slack_channel_label, notificationChannel.slack_webhook_configured, user],
  );

  const triggerRemediationSweep = useCallback(async (): Promise<RemediationSweepSummary> => {
    if (!user) throw new Error('Authentication required.');
    if (user.role !== 'admin') {
      throw new Error('Only tenant administrators may trigger an SLA/exception sweep.');
    }
    if (!isDemoMode && apiBase) {
      const summary = await apiClient.requestJson<RemediationSweepSummary>(
        '/api/v1/findings/sweep-sla-exceptions',
        { method: 'POST' },
      );
      await Promise.allSettled([refreshFindings(), refreshInAppNotifications()]);
      return summary;
    }

    const nowMs = Date.now();
    const now = new Date(nowMs).toISOString();
    let reopened = 0;
    const expiredMatches = demoFindingExceptions.filter(
      (ex) =>
        ex.status === 'approved' &&
        !ex.expired_reopened_at &&
        Number.isFinite(Date.parse(ex.expires_at)) &&
        Date.parse(ex.expires_at) <= nowMs,
    );

    if (expiredMatches.length > 0) {
      const expiredIds = new Set(expiredMatches.map((e) => e.id));
      setDemoFindingExceptions((prev) =>
        prev.map((e) =>
          expiredIds.has(e.id)
            ? { ...e, status: 'expired', expired_reopened_at: now, updated_at: now }
            : e,
        ),
      );
      setDemoWorkflowOverrides((prev) => {
        const next = { ...prev };
        for (const ex of expiredMatches) {
          const cur = demoFindingsComputed.items.find((f) => f.id === ex.finding_id);
          if (cur && (cur.status === 'risk_accepted' || cur.status === 'false_positive' || cur.status === 'accepted_risk')) {
            reopened += 1;
            next[ex.finding_id] = {
              finding_id: ex.finding_id,
              status: 'reopened',
              assigned_to_user_id: cur.assigned_to_user_id,
              assigned_to_group_id: cur.assigned_to_group_id,
              assigned_at: cur.assigned_at,
              fixed_at: cur.fixed_at,
              verified_at: cur.verified_at,
              reopened_count: cur.reopened_count + 1,
            };
          }
        }
        return next;
      });
      setDemoFindingActivities((prev) => [
        ...expiredMatches.map((ex) => ({
          id: `act-${Date.now().toString(36)}-${ex.id}`,
          tenant_id: user.organization_id,
          finding_id: ex.finding_id,
          actor_user_id: null,
          actor_email: 'system@kavach.local',
          event_type: 'exception_expired_reopened',
          from_status: ex.exception_type,
          to_status: 'reopened',
          summary: `Exception ${ex.exception_type} expired; finding automatically reopened`,
          details: { exception_id: ex.id },
          created_at: now,
        })),
        ...prev,
      ]);
      if (notificationChannel.in_app_enabled && notificationChannel.notify_on_exception_expiry) {
        setInAppNotifications((prev) => [
          ...expiredMatches.map((ex) => ({
            id: `notif-exp-${ex.id}-${Date.now().toString(36)}`,
            tenant_id: user.organization_id,
            user_id: null,
            finding_id: ex.finding_id,
            event_type: 'exception_expired',
            title: 'Exception expired — finding reopened',
            body: `Approved ${ex.exception_type} waiver expired and transitioned finding back to reopened.`,
            severity: 'warning',
            read_at: null,
            details: { exception_id: ex.id },
            created_at: now,
          })),
          ...prev,
        ]);
      }
    }

    const approachingCount = demoFindingsComputed.items.filter(
      (f) => f.sla_status === 'approaching',
    ).length;
    const overdueCount = demoFindingsComputed.items.filter((f) => f.sla_status === 'overdue').length;

    appendAudit({
      organization_id: user.organization_id,
      actor_user_id: user.id,
      actor_email: user.email,
      action: 'remediation.sweep_executed',
      target_type: 'tenant',
      target_id: user.organization_id,
      ip_address: '127.0.0.1',
      outcome: 'success',
      details: {
        expired_exceptions_reopened: reopened || expiredMatches.length,
        sla_approaching_notified: approachingCount,
        sla_breached_notified: overdueCount,
      },
    });

    return {
      tenants_swept: 1,
      expired_exceptions_reopened: reopened || expiredMatches.length,
      sla_approaching_notified: approachingCount,
      sla_breached_notified: overdueCount,
    };
  }, [
    apiBase,
    apiClient,
    appendAudit,
    demoFindingExceptions,
    demoFindingsComputed.items,
    isDemoMode,
    notificationChannel.in_app_enabled,
    notificationChannel.notify_on_exception_expiry,
    refreshFindings,
    refreshInAppNotifications,
    user,
  ]);

  const userNotificationPreferences = useMemo<NotificationPreferences | null>(() => {
    if (!user) return null;
    if (!isDemoMode) return liveNotificationPreferences;
    const existing = demoNotificationPrefsByUser[user.id];
    if (existing) return existing;
    return {
      id: `np-${user.id}`,
      tenant_id: user.organization_id,
      user_id: user.id,
      push_enabled: true,
      email_enabled: true,
      slack_enabled: false,
      slack_handle: null,
      slack_dm_enabled: false,
      critical_findings_enabled: true,
      high_findings_enabled: true,
      scan_completed_enabled: true,
      remediation_assigned_enabled: true,
      digest_frequency: 'realtime',
      quiet_hours_start: null,
      quiet_hours_end: null,
      timezone: 'UTC',
      updated_at: new Date().toISOString(),
    };
  }, [demoNotificationPrefsByUser, isDemoMode, liveNotificationPreferences, user]);

  const refreshUserNotificationPreferences =
    useCallback(async (): Promise<NotificationPreferences | null> => {
      if (!user) return null;
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<NotificationPreferences>(
          '/api/v1/notifications/preferences',
          { method: 'GET' },
        );
        setLiveNotificationPreferences(res);
        return res;
      }
      return userNotificationPreferences;
    }, [apiBase, apiClient, isDemoMode, user, userNotificationPreferences]);

  const updateUserNotificationPreferences = useCallback(
    async (payload: NotificationPreferencesUpdate): Promise<NotificationPreferences> => {
      if (!user) throw new Error('Authentication required.');
      if (!isDemoMode && apiBase) {
        const updated = await apiClient.requestJson<NotificationPreferences>(
          '/api/v1/notifications/preferences',
          { method: 'PATCH', json: payload },
        );
        setLiveNotificationPreferences(updated);
        return updated;
      }
      const base = userNotificationPreferences!;
      const cleanedHandle =
        payload.slack_handle === undefined
          ? base.slack_handle
          : payload.slack_handle?.trim() || null;
      const updated: NotificationPreferences = {
        ...base,
        ...payload,
        slack_handle: cleanedHandle,
        updated_at: new Date().toISOString(),
      };
      setDemoNotificationPrefsByUser((prev) => ({
        ...prev,
        [user.id]: updated,
      }));
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'notification.preferences_updated',
        target_type: 'notification_preference',
        target_id: updated.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: {
          email_enabled: updated.email_enabled,
          slack_enabled: updated.slack_enabled,
          slack_dm_enabled: updated.slack_dm_enabled,
        },
      });
      return updated;
    },
    [apiBase, apiClient, appendAudit, isDemoMode, user, userNotificationPreferences],
  );

  const refreshIntegrations = useCallback(async () => {
    if (isDemoMode || !apiBase || !user) return;
    const [tickRes, keyRes, hookRes] = await Promise.allSettled([
      apiClient.requestJson<{ items: TicketingIntegration[] }>('/api/v1/integrations/ticketing', {
        method: 'GET',
      }),
      apiClient.requestJson<{ items: ApiKeyRecord[] }>('/api/v1/integrations/api-keys', {
        method: 'GET',
      }),
      apiClient.requestJson<{ items: OutboundWebhook[] }>('/api/v1/integrations/webhooks', {
        method: 'GET',
      }),
    ]);
    if (tickRes.status === 'fulfilled') setTicketingIntegrations(tickRes.value.items);
    if (keyRes.status === 'fulfilled') setApiKeys(keyRes.value.items);
    if (hookRes.status === 'fulfilled') setOutboundWebhooks(hookRes.value.items);
  }, [apiBase, apiClient, isDemoMode, user]);

  const upsertTicketingIntegration = useCallback(
    async (
      provider: TicketingProvider,
      payload: TicketingIntegrationUpsert,
    ): Promise<TicketingIntegration> => {
      if (!user) throw new Error('Authentication required.');
      if (!canManageIntegrations(user.role)) {
        throw new Error('Only tenant administrators may configure ticketing integrations.');
      }
      const err = validateTicketingForm(provider, payload);
      if (err) throw new Error(err);

      if (!isDemoMode && apiBase) {
        const saved = await apiClient.requestJson<TicketingIntegration>(
          `/api/v1/integrations/ticketing/${provider}`,
          { method: 'PUT', json: payload },
        );
        setTicketingIntegrations((prev) => {
          const without = prev.filter((item) => item.provider !== provider);
          return [...without, saved];
        });
        return saved;
      }

      const now = new Date().toISOString();
      const existing = ticketingIntegrations.find((item) => item.provider === provider);
      const id = existing?.id ?? `tick-${provider}-${Date.now().toString(36)}`;
      let rotatedSecretOnce: string | null = null;
      let secretPrefix = existing?.webhook_secret_prefix ?? null;
      let secretConfigured = existing?.webhook_secret_configured ?? false;

      if (payload.rotate_webhook_secret || !existing) {
        rotatedSecretOnce = `whsec_${Math.random().toString(36).slice(2, 10)}${Math.random().toString(36).slice(2, 10)}`;
        secretPrefix = rotatedSecretOnce.slice(0, 8);
        secretConfigured = true;
      } else if (payload.webhook_secret?.trim()) {
        secretPrefix = payload.webhook_secret.trim().slice(0, 8);
        secretConfigured = true;
      }

      const credsConfigured = payload.clear_api_token
        ? false
        : Boolean(payload.api_token_or_password?.trim() || existing?.credentials_configured);

      const saved: TicketingIntegration = {
        id,
        tenant_id: user.organization_id,
        provider,
        name: payload.name.trim(),
        base_url: payload.base_url.trim().replace(/\/+$/, ''),
        project_or_table: payload.project_or_table.trim(),
        default_issue_type: payload.default_issue_type.trim(),
        is_enabled: payload.is_enabled,
        two_way_sync_enabled: payload.two_way_sync_enabled,
        auth_email_or_username: payload.auth_email_or_username?.trim() || null,
        credentials_configured: credsConfigured,
        webhook_secret_configured: secretConfigured,
        webhook_secret_prefix: secretPrefix,
        inbound_webhook_url: `/api/v1/webhooks/${provider}/${user.organization_id}/${id}`,
        inbound_status_map:
          Object.keys(payload.inbound_status_map).length > 0
            ? payload.inbound_status_map
            : provider === 'jira'
              ? DEFAULT_JIRA_INBOUND_MAP
              : DEFAULT_SERVICENOW_INBOUND_MAP,
        outbound_status_map:
          Object.keys(payload.outbound_status_map).length > 0
            ? payload.outbound_status_map
            : provider === 'jira'
              ? DEFAULT_JIRA_OUTBOUND_MAP
              : DEFAULT_SERVICENOW_OUTBOUND_MAP,
        last_sync_at: existing?.last_sync_at ?? null,
        last_error: null,
        created_at: existing?.created_at ?? now,
        updated_at: now,
        generated_webhook_secret_once: rotatedSecretOnce,
      };
      setTicketingIntegrations((prev) => [...prev.filter((item) => item.provider !== provider), saved]);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: existing ? 'integration.ticketing_updated' : 'integration.ticketing_configured',
        target_type: 'tenant_integration',
        target_id: saved.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { provider, is_enabled: saved.is_enabled, two_way_sync_enabled: saved.two_way_sync_enabled },
      });
      return saved;
    },
    [apiBase, apiClient, appendAudit, isDemoMode, ticketingIntegrations, user],
  );

  const deleteTicketingIntegration = useCallback(
    async (provider: TicketingProvider): Promise<void> => {
      if (!user) throw new Error('Authentication required.');
      if (!canManageIntegrations(user.role)) {
        throw new Error('Only tenant administrators may remove ticketing integrations.');
      }
      if (!isDemoMode && apiBase) {
        await apiClient.request(`/api/v1/integrations/ticketing/${provider}`, {
          method: 'DELETE',
        });
      }
      setTicketingIntegrations((prev) => prev.filter((item) => item.provider !== provider));
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'integration.ticketing_deleted',
        target_type: 'tenant_integration',
        target_id: provider,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { provider },
      });
    },
    [apiBase, apiClient, appendAudit, isDemoMode, user],
  );

  const listFindingTickets = useCallback(
    async (findingId: string): Promise<FindingTicket[]> => {
      if (!user) return [];
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<{ items: FindingTicket[] }>(
          `/api/v1/integrations/findings/${encodeURIComponent(findingId)}/tickets`,
          { method: 'GET' },
        );
        setFindingTickets((prev) => [
          ...prev.filter((t) => t.finding_id !== findingId),
          ...res.items,
        ]);
        return res.items;
      }
      return findingTickets.filter((t) => t.finding_id === findingId);
    },
    [apiBase, apiClient, findingTickets, isDemoMode, user],
  );

  const createFindingTicket = useCallback(
    async (findingId: string, payload: FindingTicketCreate): Promise<FindingTicket> => {
      if (!user) throw new Error('Authentication required.');
      if (!isDemoMode && apiBase) {
        const created = await apiClient.requestJson<FindingTicket>(
          `/api/v1/integrations/findings/${encodeURIComponent(findingId)}/tickets`,
          { method: 'POST', json: payload },
        );
        setFindingTickets((prev) => [
          created,
          ...prev.filter((t) => t.id !== created.id),
        ]);
        return created;
      }

      if (user.role === 'auditor' || user.role === 'executive') {
        throw new Error(`Role '${user.role}' cannot create external tickets.`);
      }
      const integration = ticketingIntegrations.find(
        (item) => item.provider === payload.provider && item.is_enabled,
      );
      if (!integration) {
        throw new Error(`No enabled ${payload.provider} integration configured.`);
      }
      const existing = findingTickets.find(
        (t) => t.finding_id === findingId && t.provider === payload.provider,
      );
      if (existing) {
        throw new Error(
          `Finding already has a ${payload.provider} ticket (${existing.external_ticket_key}).`,
        );
      }

      const finding = demoFindingsComputed.items.find((f) => f.id === findingId);
      const now = new Date().toISOString();
      const seq = Math.floor(100 + Math.random() * 899);
      const extKey =
        payload.provider === 'jira'
          ? `${integration.project_or_table}-${seq}`
          : `INC00${seq}92`;
      const extStatus =
        integration.outbound_status_map[finding?.status ?? 'open'] ??
        (payload.provider === 'jira' ? 'To Do' : 'New');
      const ticket: FindingTicket = {
        id: `ft-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        finding_id: findingId,
        integration_id: integration.id,
        provider: payload.provider,
        external_ticket_id: String(10000 + seq),
        external_ticket_key: extKey,
        external_url:
          payload.provider === 'jira'
            ? `${integration.base_url}/browse/${extKey}`
            : `${integration.base_url}/nav_to.do?uri=${integration.project_or_table}.do?number=${extKey}`,
        external_status: extStatus,
        kavach_status: finding?.status ?? 'open',
        sync_direction: 'outbound',
        last_synced_at: now,
        last_error: null,
        created_at: now,
        updated_at: now,
      };
      setFindingTickets((prev) => [ticket, ...prev]);
      setDemoFindingActivities((prev) => [
        {
          id: `act-${Date.now().toString(36)}`,
          tenant_id: user.organization_id,
          finding_id: findingId,
          actor_user_id: user.id,
          actor_email: user.email,
          event_type: 'ticket_created',
          from_status: null,
          to_status: null,
          summary: `Created ${payload.provider.toUpperCase()} ticket ${extKey}`,
          details: { provider: payload.provider, external_ticket_key: extKey },
          created_at: now,
        },
        ...prev,
      ]);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'ticket.created',
        target_type: 'finding_ticket',
        target_id: ticket.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { finding_id: findingId, provider: payload.provider, external_ticket_key: extKey },
      });
      return ticket;
    },
    [
      apiBase,
      apiClient,
      appendAudit,
      demoFindingsComputed.items,
      findingTickets,
      isDemoMode,
      ticketingIntegrations,
      user,
    ],
  );

  const createApiKey = useCallback(
    async (payload: ApiKeyCreateInput): Promise<ApiKeyCreatedResult> => {
      if (!user) throw new Error('Authentication required.');
      if (!canManageIntegrations(user.role)) {
        throw new Error('Only tenant administrators may issue automation API keys.');
      }
      const err = validateApiKeyCreate(payload);
      if (err) throw new Error(err);

      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<ApiKeyCreatedResult>('/api/v1/integrations/api-keys', {
          method: 'POST',
          json: payload,
        });
        setApiKeys((prev) => [res.api_key, ...prev]);
        return res;
      }

      const now = new Date().toISOString();
      const prefixRand = Math.random().toString(16).slice(2, 10).padEnd(8, '0');
      const secretRand = `${Math.random().toString(36).slice(2, 14)}${Math.random().toString(36).slice(2, 14)}`;
      const plaintext = `kvc_live_${prefixRand}_${secretRand}`;
      const record: ApiKeyRecord = {
        id: `ak-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        name: payload.name.trim(),
        description: payload.description?.trim() || null,
        key_prefix: `kvc_live_${prefixRand}`,
        role: payload.role,
        scopes: [...payload.scopes],
        created_by_user_id: user.id,
        expires_at:
          payload.expires_in_days !== null
            ? new Date(Date.now() + payload.expires_in_days * 86_400_000).toISOString()
            : null,
        revoked_at: null,
        is_active: true,
        last_used_at: null,
        last_used_ip: null,
        created_at: now,
        updated_at: now,
      };
      setApiKeys((prev) => [record, ...prev]);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'api_key.created',
        target_type: 'tenant_api_key',
        target_id: record.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { role: record.role, scopes: record.scopes, key_prefix: record.key_prefix },
      });
      return {
        api_key: record,
        plaintext_key: plaintext,
        notice: 'Store this API key securely now. It is SHA-256 hashed at rest and will not be shown again.',
      };
    },
    [apiBase, apiClient, appendAudit, isDemoMode, user],
  );

  const revokeApiKey = useCallback(
    async (keyId: string): Promise<ApiKeyRecord> => {
      if (!user) throw new Error('Authentication required.');
      if (!canManageIntegrations(user.role)) {
        throw new Error('Only tenant administrators may revoke API keys.');
      }
      if (!isDemoMode && apiBase) {
        const updated = await apiClient.requestJson<ApiKeyRecord>(
          `/api/v1/integrations/api-keys/${encodeURIComponent(keyId)}/revoke`,
          { method: 'POST' },
        );
        setApiKeys((prev) => prev.map((k) => (k.id === keyId ? updated : k)));
        return updated;
      }

      const target = apiKeys.find((k) => k.id === keyId);
      if (!target) throw new Error('API key not found.');
      const now = new Date().toISOString();
      const updated: ApiKeyRecord = {
        ...target,
        is_active: false,
        revoked_at: now,
        updated_at: now,
      };
      setApiKeys((prev) => prev.map((k) => (k.id === keyId ? updated : k)));
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'api_key.revoked',
        target_type: 'tenant_api_key',
        target_id: keyId,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { key_prefix: target.key_prefix },
      });
      return updated;
    },
    [apiBase, apiClient, apiKeys, appendAudit, isDemoMode, user],
  );

  const createOutboundWebhook = useCallback(
    async (payload: OutboundWebhookCreateInput): Promise<OutboundWebhookCreatedResult> => {
      if (!user) throw new Error('Authentication required.');
      if (!canManageIntegrations(user.role)) {
        throw new Error('Only tenant administrators may configure outbound webhooks.');
      }
      const err = validateOutboundWebhookCreate(payload);
      if (err) throw new Error(err);

      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<OutboundWebhookCreatedResult>(
          '/api/v1/integrations/webhooks',
          { method: 'POST', json: payload },
        );
        setOutboundWebhooks((prev) => [res.webhook, ...prev]);
        return res;
      }

      const now = new Date().toISOString();
      const secretOnce =
        payload.signing_secret?.trim() ||
        `whsec_${Math.random().toString(36).slice(2, 14)}${Math.random().toString(36).slice(2, 14)}`;
      const webhook: OutboundWebhook = {
        id: `wh-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        name: payload.name.trim(),
        target_url: payload.target_url.trim(),
        events: [...payload.events],
        secret_prefix: secretOnce.slice(0, 9),
        secret_configured: true,
        is_active: payload.is_active,
        max_retries: payload.max_retries,
        timeout_seconds: payload.timeout_seconds,
        last_delivered_at: null,
        last_status_code: null,
        last_error: null,
        created_at: now,
        updated_at: now,
      };
      setOutboundWebhooks((prev) => [webhook, ...prev]);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'outbound_webhook.created',
        target_type: 'outbound_webhook',
        target_id: webhook.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { target_url: webhook.target_url, events: webhook.events },
      });
      return {
        webhook,
        signing_secret_once: secretOnce,
        notice: 'Save this HMAC signing secret now to verify X-Kavach-Signature headers. It will not be shown again.',
      };
    },
    [apiBase, apiClient, appendAudit, isDemoMode, user],
  );

  const updateOutboundWebhook = useCallback(
    async (
      webhookId: string,
      payload: OutboundWebhookUpdateInput,
    ): Promise<OutboundWebhookCreatedResult | OutboundWebhook> => {
      if (!user) throw new Error('Authentication required.');
      if (!canManageIntegrations(user.role)) {
        throw new Error('Only tenant administrators may modify outbound webhooks.');
      }
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<OutboundWebhookCreatedResult | OutboundWebhook>(
          `/api/v1/integrations/webhooks/${encodeURIComponent(webhookId)}`,
          { method: 'PATCH', json: payload },
        );
        const hook = 'webhook' in res ? res.webhook : res;
        setOutboundWebhooks((prev) => prev.map((w) => (w.id === webhookId ? hook : w)));
        return res;
      }

      const existing = outboundWebhooks.find((w) => w.id === webhookId);
      if (!existing) throw new Error('Outbound webhook not found.');
      const now = new Date().toISOString();
      const newSecret = payload.rotate_secret
        ? `whsec_${Math.random().toString(36).slice(2, 14)}${Math.random().toString(36).slice(2, 14)}`
        : null;
      const updated: OutboundWebhook = {
        ...existing,
        name: payload.name ?? existing.name,
        target_url: payload.target_url ?? existing.target_url,
        events: payload.events ?? existing.events,
        is_active: payload.is_active ?? existing.is_active,
        max_retries: payload.max_retries ?? existing.max_retries,
        timeout_seconds: payload.timeout_seconds ?? existing.timeout_seconds,
        secret_prefix: newSecret ? newSecret.slice(0, 9) : existing.secret_prefix,
        updated_at: now,
      };
      setOutboundWebhooks((prev) => prev.map((w) => (w.id === webhookId ? updated : w)));
      if (newSecret) {
        return {
          webhook: updated,
          signing_secret_once: newSecret,
          notice: 'Signing secret rotated. Update your webhook receiver now.',
        };
      }
      return updated;
    },
    [apiBase, apiClient, isDemoMode, outboundWebhooks, user],
  );

  const deleteOutboundWebhook = useCallback(
    async (webhookId: string): Promise<void> => {
      if (!user) throw new Error('Authentication required.');
      if (!canManageIntegrations(user.role)) {
        throw new Error('Only tenant administrators may remove outbound webhooks.');
      }
      if (!isDemoMode && apiBase) {
        await apiClient.request(`/api/v1/integrations/webhooks/${encodeURIComponent(webhookId)}`, {
          method: 'DELETE',
        });
      }
      setOutboundWebhooks((prev) => prev.filter((w) => w.id !== webhookId));
    },
    [apiBase, apiClient, isDemoMode, user],
  );

  const listWebhookDeliveries = useCallback(
    async (webhookId: string): Promise<OutboundWebhookDelivery[]> => {
      if (!user) return [];
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<{ items: OutboundWebhookDelivery[] }>(
          `/api/v1/integrations/webhooks/${encodeURIComponent(webhookId)}/deliveries?limit=50`,
          { method: 'GET' },
        );
        setWebhookDeliveries((prev) => ({ ...prev, [webhookId]: res.items }));
        return res.items;
      }
      return webhookDeliveries[webhookId] ?? [];
    },
    [apiBase, apiClient, isDemoMode, user, webhookDeliveries],
  );

  const testOutboundWebhook = useCallback(
    async (webhookId: string): Promise<OutboundWebhookDelivery> => {
      if (!user) throw new Error('Authentication required.');
      if (!canManageIntegrations(user.role)) {
        throw new Error('Only tenant administrators may test outbound webhooks.');
      }
      if (!isDemoMode && apiBase) {
        const delivery = await apiClient.requestJson<OutboundWebhookDelivery>(
          `/api/v1/integrations/webhooks/${encodeURIComponent(webhookId)}/test`,
          { method: 'POST' },
        );
        setWebhookDeliveries((prev) => ({
          ...prev,
          [webhookId]: [delivery, ...(prev[webhookId] ?? [])],
        }));
        await refreshIntegrations().catch(() => undefined);
        return delivery;
      }
      const now = new Date().toISOString();
      const delivery: OutboundWebhookDelivery = {
        id: `del-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        webhook_id: webhookId,
        event_type: 'webhook.test',
        event_id: `evt-${Date.now().toString(36)}`,
        payload: { event: 'webhook.test', tenant_id: user.organization_id, sent_at: now },
        status: 'delivered',
        attempt_count: 1,
        max_attempts: 6,
        next_attempt_at: now,
        last_http_status: 200,
        last_error: null,
        delivered_at: now,
        created_at: now,
        updated_at: now,
      };
      setWebhookDeliveries((prev) => ({
        ...prev,
        [webhookId]: [delivery, ...(prev[webhookId] ?? [])],
      }));
      setOutboundWebhooks((prev) =>
        prev.map((w) =>
          w.id === webhookId
            ? { ...w, last_delivered_at: now, last_status_code: 200, last_error: null, updated_at: now }
            : w,
        ),
      );
      return delivery;
    },
    [apiBase, apiClient, isDemoMode, refreshIntegrations, user],
  );

  const retryWebhookDelivery = useCallback(
    async (webhookId: string, deliveryId: string): Promise<OutboundWebhookDelivery> => {
      if (!user) throw new Error('Authentication required.');
      if (!canManageIntegrations(user.role)) {
        throw new Error('Only tenant administrators may retry webhook deliveries.');
      }
      if (!isDemoMode && apiBase) {
        const delivery = await apiClient.requestJson<OutboundWebhookDelivery>(
          `/api/v1/integrations/webhooks/${encodeURIComponent(webhookId)}/deliveries/${encodeURIComponent(deliveryId)}/retry`,
          { method: 'POST' },
        );
        setWebhookDeliveries((prev) => ({
          ...prev,
          [webhookId]: (prev[webhookId] ?? []).map((d) => (d.id === deliveryId ? delivery : d)),
        }));
        return delivery;
      }
      const now = new Date().toISOString();
      const list = webhookDeliveries[webhookId] ?? [];
      const target = list.find((d) => d.id === deliveryId);
      if (!target) throw new Error('Delivery record not found.');
      const updated: OutboundWebhookDelivery = {
        ...target,
        status: 'delivered',
        attempt_count: target.attempt_count + 1,
        last_http_status: 200,
        last_error: null,
        delivered_at: now,
        updated_at: now,
      };
      setWebhookDeliveries((prev) => ({
        ...prev,
        [webhookId]: list.map((d) => (d.id === deliveryId ? updated : d)),
      }));
      setOutboundWebhooks((prev) =>
        prev.map((w) =>
          w.id === webhookId
            ? { ...w, last_delivered_at: now, last_status_code: 200, last_error: null, updated_at: now }
            : w,
        ),
      );
      return updated;
    },
    [apiBase, apiClient, isDemoMode, user, webhookDeliveries],
  );

  const triggerDownloadBlob = useCallback((blob: Blob, filename: string) => {
    if (typeof window === 'undefined' || typeof document === 'undefined') return;
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }, []);

  const demoDashboardMetrics = useMemo<DashboardMetricsResponse | null>(() => {
    if (!isDemoMode || !user) return null;
    const tenantWide =
      user.role === 'admin' || user.role === 'auditor' || user.role === 'executive';
    const allowedTeamSet = new Set(user.team_ids);
    const scopedAssets = tenantWide
      ? assets.filter((a) => a.organization_id === user.organization_id)
      : assets.filter(
          (a) =>
            a.organization_id === user.organization_id && allowedTeamSet.has(a.owner_team_id),
        );
    const scopedAssetIds = new Set(scopedAssets.map((a) => a.id));
    const scopedFindings = findingsList.filter((f) => scopedAssetIds.has(f.asset_id));
    const scopedGroups = tenantWide
      ? teams.filter((t) => t.organization_id === user.organization_id)
      : teams.filter((t) => t.organization_id === user.organization_id && allowedTeamSet.has(t.id));
    const scopedConnectors = tenantWide
      ? connectors
      : connectors.filter((c) => allowedTeamSet.has(c.owner_group_id));
    const scopedCollectors = tenantWide
      ? collectors
      : collectors.filter((c) => allowedTeamSet.has(c.owner_group_id));

    return computeDashboardMetricsClient({
      tenantId: user.organization_id,
      scopeKey: tenantWide ? 'tenant' : `groups:${user.team_ids.join(',')}`,
      groups: scopedGroups,
      assets: scopedAssets,
      findings: scopedFindings,
      connectors: scopedConnectors,
      connectorAlerts,
      collectors: scopedCollectors,
    });
  }, [
    assets,
    collectors,
    connectorAlerts,
    connectors,
    findingsList,
    isDemoMode,
    teams,
    user,
  ]);

  const dashboardMetrics = isDemoMode ? demoDashboardMetrics : liveDashboardMetrics;

  const reportExports = useMemo<ReportExportRecord[]>(() => {
    if (!user) return [];
    const source = isDemoMode ? demoReportExports : liveReportExports;
    return source.filter(
      (item) =>
        item.tenant_id === user.organization_id && item.requested_by_user_id === user.id,
    );
  }, [demoReportExports, isDemoMode, liveReportExports, user]);

  const refreshDashboardMetrics = useCallback(
    async (refresh = false): Promise<DashboardMetricsResponse | null> => {
      if (!user) return null;
      if (!isDemoMode && apiBase) {
        const suffix = refresh ? '?refresh=true' : '';
        const res = await apiClient.requestJson<DashboardMetricsResponse>(
          `/api/v1/dashboards/metrics${suffix}`,
          { method: 'GET' },
        );
        setLiveDashboardMetrics(res);
        return res;
      }
      return demoDashboardMetrics;
    },
    [apiBase, apiClient, demoDashboardMetrics, isDemoMode, user],
  );

  const refreshMyReports = useCallback(async (): Promise<ReportExportRecord[]> => {
    if (!user) return [];
    if (!isDemoMode && apiBase) {
      const res = await apiClient.requestJson<{ items: ReportExportRecord[]; total: number }>(
        '/api/v1/reports',
        { method: 'GET' },
      );
      setLiveReportExports(res.items);
      return res.items;
    }
    return reportExports;
  }, [apiBase, apiClient, isDemoMode, reportExports, user]);

  const generateReportExport = useCallback(
    async (input: ReportExportCreateInput): Promise<ReportExportRecord> => {
      if (!user) throw new Error('Authentication required.');
      if (!isDemoMode && apiBase) {
        const created = await apiClient.requestJson<ReportExportRecord>('/api/v1/reports', {
          method: 'POST',
          json: input,
        });
        setLiveReportExports((prev) => [created, ...prev.filter((r) => r.id !== created.id)]);
        return created;
      }
      const metrics = demoDashboardMetrics;
      if (!metrics) throw new Error('Dashboard metrics are not ready.');
      const now = new Date();
      const dateStamp = now.toISOString().slice(0, 10);
      const effectiveType = user.role === 'executive' ? 'executive' : input.report_type;
      const title =
        input.title?.trim() ||
        (effectiveType === 'executive'
          ? 'Kavach Executive Security Posture Report'
          : 'Kavach Analyst Risk & SLA Report');
      const payloadText =
        input.format === 'csv'
          ? buildDashboardCsvStringClient(metrics, effectiveType)
          : buildCompactSecurityPdfClient(metrics, effectiveType, title);
      const created: ReportExportRecord = {
        id: `rep-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
        tenant_id: user.organization_id,
        requested_by_user_id: user.id,
        report_type: effectiveType,
        format: input.format,
        title,
        filename: `kavach-${effectiveType}-report-${dateStamp}.${input.format}`,
        content_type:
          input.format === 'csv' ? 'text/csv; charset=utf-8' : 'application/pdf',
        size_bytes: new Blob([payloadText]).size,
        sha256: `demo-${Date.now().toString(16)}`,
        scope_key: metrics.scope_key,
        download_url: `/api/v1/reports/demo/download`,
        expires_at: new Date(now.getTime() + 7 * 86_400_000).toISOString(),
        created_at: now.toISOString(),
        demo_blob_text: payloadText,
      };
      setDemoReportExports((prev) => [created, ...prev]);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'report.generated',
        target_type: 'report_export',
        target_id: created.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: {
          report_type: created.report_type,
          format: created.format,
          size_bytes: created.size_bytes,
        },
      });
      return created;
    },
    [apiBase, apiClient, appendAudit, demoDashboardMetrics, isDemoMode, user],
  );

  const downloadReportExport = useCallback(
    async (reportId: string): Promise<void> => {
      if (!user) throw new Error('Authentication required.');
      if (!isDemoMode && apiBase) {
        const resp = await apiClient.request(
          `/api/v1/reports/${encodeURIComponent(reportId)}/download`,
          { method: 'GET' },
        );
        if (!resp.ok) {
          const data: unknown = await resp.json().catch(() => null);
          throw new Error(
            extractApiErrorMessage(data, resp.headers.get('X-Request-ID'), resp.status),
          );
        }
        const blob = await resp.blob();
        const disposition = resp.headers.get('Content-Disposition') ?? '';
        const match = /filename="([^"]+)"/i.exec(disposition);
        triggerDownloadBlob(blob, match?.[1] ?? `kavach-report-${reportId}`);
        return;
      }
      const record = demoReportExports.find((item) => item.id === reportId);
      if (!record || record.tenant_id !== user.organization_id) {
        throw new Error('Requested report export was not found.');
      }
      if (record.requested_by_user_id !== user.id) {
        appendAudit({
          organization_id: user.organization_id,
          actor_user_id: user.id,
          actor_email: user.email,
          action: 'permission.denied',
          target_type: 'report_export',
          target_id: reportId,
          ip_address: '127.0.0.1',
          outcome: 'denied',
          details: { reason: 'requester_only_report_access' },
        });
        throw new Error('Only the requester who generated this report may download it.');
      }
      const blob = new Blob([record.demo_blob_text ?? ''], { type: record.content_type });
      triggerDownloadBlob(blob, record.filename);
    },
    [apiBase, apiClient, appendAudit, demoReportExports, isDemoMode, triggerDownloadBlob, user],
  );

  const streamCsvReport = useCallback(
    async (reportType: ReportType): Promise<void> => {
      if (!user) throw new Error('Authentication required.');
      if (!isDemoMode && apiBase) {
        const resp = await apiClient.request(
          `/api/v1/reports/stream.csv?report_type=${encodeURIComponent(reportType)}`,
          { method: 'GET' },
        );
        if (!resp.ok) {
          const data: unknown = await resp.json().catch(() => null);
          throw new Error(
            extractApiErrorMessage(data, resp.headers.get('X-Request-ID'), resp.status),
          );
        }
        const blob = await resp.blob();
        const disposition = resp.headers.get('Content-Disposition') ?? '';
        const match = /filename="([^"]+)"/i.exec(disposition);
        triggerDownloadBlob(
          blob,
          match?.[1] ?? `kavach-${reportType}-report-${new Date().toISOString().slice(0, 10)}.csv`,
        );
        return;
      }
      if (!demoDashboardMetrics) throw new Error('Dashboard metrics are not ready.');
      const effectiveType = user.role === 'executive' ? 'executive' : reportType;
      const csvText = buildDashboardCsvStringClient(demoDashboardMetrics, effectiveType);
      const filename = `kavach-${effectiveType}-report-${new Date().toISOString().slice(0, 10)}.csv`;
      triggerDownloadBlob(new Blob([csvText], { type: 'text/csv; charset=utf-8' }), filename);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'report.csv_streamed',
        target_type: 'dashboard_report',
        target_id: demoDashboardMetrics.scope_key,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { report_type: reportType },
      });
    },
    [apiBase, apiClient, appendAudit, demoDashboardMetrics, isDemoMode, triggerDownloadBlob, user],
  );

  const recordPermissionDenial = useCallback(
    (routeId: string, requiredRoles: readonly Role[]) => {
      if (!user) return;
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'permission.denied',
        target_type: 'route',
        target_id: routeId,
        ip_address: '127.0.0.1',
        outcome: 'denied',
        details: { caller_role: user.role, required_roles: requiredRoles },
      });
    },
    [appendAudit, user],
  );

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      tenant,
      accessToken,
      pendingMfa,
      authMode,
      isAuthenticated: Boolean(user && accessToken),
      isBootstrapping,
      users,
      teams,
      assets,
      scans,
      findings,
      connectors,
      connectorAlerts,
      connectorDescriptors,
      mappingTemplates,
      syncRuns,
      collectors,
      collectorAlerts,
      assetIdentifiers,
      matchCandidates,
      mergeEvents,
      deduplicatedFindings,
      sourcePriority,
      vulnerabilities,
      riskScoringConfig,
      enrichmentStatuses,
      findingsList,
      findingsTotal,
      findingsOverdueCount,
      findingsApproachingCount,
      findingsByStatus,
      slaPolicy,
      savedFilters: visibleSavedFilters,
      inAppNotifications: visibleInAppNotifications,
      unreadNotificationsCount,
      notificationChannel,
      userNotificationPreferences,
      ticketingIntegrations,
      findingTickets,
      apiKeys,
      outboundWebhooks,
      webhookDeliveries,
      dashboardMetrics,
      reportExports,
      auditLogs,
      demoAccounts,
      login,
      verifyMfa,
      cancelMfa,
      logout,
      refreshAccessToken,
      enrollMfa,
      confirmMfaEnrollment,
      createUser,
      updateUserRole,
      updateUserStatus,
      createAsset,
      updateAsset,
      softDeleteAsset,
      importAssetsCsv,
      uploadAndIngestScan,
      refreshConnectors,
      refreshConnectorAlerts,
      acknowledgeConnectorAlert,
      refreshMappingTemplates,
      previewGenericMapping,
      createMappingTemplate,
      exportMappingTemplate,
      importMappingTemplate,
      deleteMappingTemplate,
      loadConnectorRuns,
      createConnector,
      updateConnector,
      testConnector,
      toggleConnectorStatus,
      triggerConnectorSync,
      refreshCollectors,
      createCollector,
      updateCollector,
      revokeCollector,
      refreshIdentityData,
      loadAssetIdentifiers,
      resolveMatchCandidate,
      mergeAssets,
      splitAsset,
      updateSourcePriority,
      refreshVulnerabilities,
      loadVulnerabilityDetail,
      updateRiskScoringConfig,
      triggerEnrichmentSync,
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
      refreshUserNotificationPreferences,
      updateUserNotificationPreferences,
      refreshIntegrations,
      upsertTicketingIntegration,
      deleteTicketingIntegration,
      listFindingTickets,
      createFindingTicket,
      createApiKey,
      revokeApiKey,
      createOutboundWebhook,
      updateOutboundWebhook,
      deleteOutboundWebhook,
      listWebhookDeliveries,
      testOutboundWebhook,
      retryWebhookDelivery,
      refreshDashboardMetrics,
      refreshMyReports,
      generateReportExport,
      downloadReportExport,
      streamCsvReport,
      recordPermissionDenial,
    }),
    [
      accessToken,
      acknowledgeConnectorAlert,
      addFindingComment,
      apiKeys,
      assetIdentifiers,
      assets,
      assignFinding,
      auditLogs,
      authMode,
      bulkFindingAction,
      cancelMfa,
      collectorAlerts,
      collectors,
      confirmMfaEnrollment,
      connectorAlerts,
      connectorDescriptors,
      connectors,
      createApiKey,
      dashboardMetrics,
      downloadReportExport,
      generateReportExport,
      refreshDashboardMetrics,
      refreshMyReports,
      reportExports,
      streamCsvReport,
      createAsset,
      createCollector,
      createConnector,
      createFindingTicket,
      createMappingTemplate,
      createOutboundWebhook,
      createSavedFilter,
      createUser,
      decideFindingException,
      deduplicatedFindings,
      deleteMappingTemplate,
      deleteOutboundWebhook,
      deleteSavedFilter,
      deleteTicketingIntegration,
      demoAccounts,
      downloadFindingAttachment,
      enrichmentStatuses,
      enrollMfa,
      exportMappingTemplate,
      findingTickets,
      findings,
      findingsApproachingCount,
      findingsByStatus,
      findingsList,
      findingsOverdueCount,
      findingsTotal,
      importAssetsCsv,
      importMappingTemplate,
      isBootstrapping,
      listFindingTickets,
      listWebhookDeliveries,
      loadAssetIdentifiers,
      loadConnectorRuns,
      loadFindingDetail,
      loadVulnerabilityDetail,
      login,
      logout,
      mappingTemplates,
      markAllNotificationsRead,
      markNotificationRead,
      matchCandidates,
      mergeAssets,
      mergeEvents,
      notificationChannel,
      outboundWebhooks,
      pendingMfa,
      previewGenericMapping,
      recordPermissionDenial,
      refreshAccessToken,
      refreshCollectors,
      refreshConnectorAlerts,
      refreshConnectors,
      refreshFindings,
      refreshIdentityData,
      refreshInAppNotifications,
      refreshIntegrations,
      refreshMappingTemplates,
      refreshNotificationChannel,
      refreshUserNotificationPreferences,
      refreshVulnerabilities,
      requestFindingException,
      resolveMatchCandidate,
      retryWebhookDelivery,
      revokeApiKey,
      revokeCollector,
      riskScoringConfig,
      scans,
      slaPolicy,
      softDeleteAsset,
      sourcePriority,
      splitAsset,
      syncRuns,
      teams,
      tenant,
      testConnector,
      testOutboundWebhook,
      testSlackWebhook,
      ticketingIntegrations,
      toggleConnectorStatus,
      transitionFinding,
      triggerConnectorSync,
      triggerEnrichmentSync,
      triggerRemediationSweep,
      unreadNotificationsCount,
      updateAsset,
      updateCollector,
      updateConnector,
      updateNotificationChannel,
      updateOutboundWebhook,
      updateRiskScoringConfig,
      updateSlaPolicy,
      updateSourcePriority,
      updateUserNotificationPreferences,
      updateUserRole,
      updateUserStatus,
      uploadAndIngestScan,
      uploadFindingAttachment,
      upsertTicketingIntegration,
      user,
      userNotificationPreferences,
      users,
      verifyMfa,
      visibleInAppNotifications,
      visibleSavedFilters,
      vulnerabilities,
      webhookDeliveries,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
