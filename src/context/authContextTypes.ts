import type { KavachApiClient } from '../api/client';
import type {
  AgentSummary,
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
  AuditLogListResponse,
  ChangePasswordResponse,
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
  DemoAccountSeed,
  DeviceSessionListResponse,
  DomainRecord,
  EnrichmentFeed,
  EnrichmentFeedState,
  EnrichmentSyncStepResult,
  ExceptionType,
  FindingBulkActionInput,
  FindingBulkActionResponse,
  FindingComment,
  FindingDetail,
  FindingException,
  FindingFilterCriteria,
  FindingListItem,
  FindingSavedFilter,
  FindingStatus,
  FindingTicket,
  FindingTicketCreate,
  FindingAttachment,
  GenericConnectorMode,
  GenericMappingPreviewResponse,
  GroupRecord,
  InAppNotification,
  IngestedFindingSummary,
  MappingTemplateExportPayload,
  MappingTemplateRecord,
  MfaEnrollResponse,
  NotificationPreferences,
  NotificationPreferencesUpdate,
  OrganizationStatusResponse,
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
  TenantInviteCreateInput,
  TenantInviteResponse,
  TenantNotificationChannel,
  TenantNotificationChannelUpdate,
  TenantResponse,
  TenantRiskScoringConfig,
  TenantRiskScoringConfigUpdate,
  TenantSettings,
  TenantSlaPolicy,
  TenantSlaPolicyUpdate,
  TenantSourcePriorityRecord,
  TicketingIntegration,
  TicketingIntegrationUpsert,
  TicketingProvider,
  UserSummary,
  VulnerabilityCatalogItem,
  VulnerabilityDetail,
} from '../types/api';

export interface PendingMfaChallenge {
  email: string;
  challengeToken: string;
  expiresIn: number;
  demoHintCode?: string;
}

export interface DemoRuntimeConfig {
  orgId: string;
  totpCode: string;
  recoveryCodes: readonly string[];
}

export type PreviewAccountSeed = DemoAccountSeed;

export interface AuditLogQueryOptions {
  action?: string;
  cursor?: string | null;
  limit?: number;
  append?: boolean;
}

export interface AuthContextValue {
  user: UserSummary | null;
  tenant: SessionTenantSummary | null;
  accessToken: string | null;
  pendingMfa: PendingMfaChallenge | null;
  apiClient: KavachApiClient;
  authMode: 'live' | 'demo';
  isAuthenticated: boolean;
  isBootstrapping: boolean;
  users: UserSummary[];
  teams: TeamRecord[];
  domains: DomainRecord[];
  groups: GroupRecord[];
  tenantSettings: TenantResponse | null;
  assets: AssetRecord[];
  scans: ScanRecord[];
  findings: IngestedFindingSummary[];
  connectors: ConnectorRecord[];
  connectorAlerts: ConnectorAlertRecord[];
  connectorDescriptors: readonly ConnectorDescriptor[];
  mappingTemplates: MappingTemplateRecord[];
  syncRuns: SyncRunRecord[];
  collectors: CollectorRecord[];
  agents: AgentSummary[];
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
  auditLogsTotal: number;
  auditLogsNextCursor: string | null;
  auditLogsHasMore: boolean;
  demoAccounts: readonly DemoAccountSeed[];
  login: (email: string, password: string) => Promise<{ mfaRequired: boolean }>;
  verifyMfa: (code: string) => Promise<void>;
  cancelMfa: () => void;
  logout: () => Promise<void>;
  refreshAccessToken: () => Promise<void>;
  enrollMfa: () => Promise<MfaEnrollResponse>;
  confirmMfaEnrollment: (code: string) => Promise<void>;
  changePassword: (currentPassword: string, newPassword: string) => Promise<ChangePasswordResponse>;
  listSessions: (activeOnly?: boolean) => Promise<DeviceSessionListResponse>;
  revokeSession: (sessionId: string) => Promise<void>;
  revokeOtherSessions: (keepSessionId?: string | null) => Promise<{ revoked_count: number }>;
  refreshUsers: () => Promise<UserSummary[]>;
  refreshTeams: () => Promise<TeamRecord[]>;
  createTeam: (input: {
    name: string;
    slug: string;
    description?: string;
    domainId?: string;
  }) => Promise<TeamRecord>;
  assignTeamMember: (teamId: string, userId: string, role: Role) => Promise<TeamRecord>;
  createTenantInvite: (input: TenantInviteCreateInput) => Promise<TenantInviteResponse>;
  refreshTenantSettings: () => Promise<TenantResponse | null>;
  updateTenantSettings: (payload: Partial<TenantSettings>) => Promise<TenantResponse>;
  refreshDomains: () => Promise<DomainRecord[]>;
  createDomain: (input: {
    name: string;
    slug: string;
    description?: string;
  }) => Promise<DomainRecord>;
  assignDomainMember: (domainId: string, userId: string, role: Role) => Promise<DomainRecord>;
  refreshGroups: (domainId?: string) => Promise<GroupRecord[]>;
  createGroup: (input: {
    name: string;
    slug: string;
    description?: string;
    domainId?: string;
  }) => Promise<GroupRecord>;
  assignGroupMember: (groupId: string, userId: string, role: Role) => Promise<GroupRecord>;
  refreshAuditLogs: (options?: AuditLogQueryOptions) => Promise<AuditLogListResponse>;
  fetchCurrentUserProfile: () => Promise<UserSummary | null>;
  fetchOrganizationStatus: (organizationId: string) => Promise<OrganizationStatusResponse | null>;
  createUser: (input: {
    email: string;
    fullName: string;
    password: string;
    role: Role;
    teamIds: string[];
  }) => Promise<UserSummary>;
  updateUserRole: (userId: string, newRole: Role) => Promise<void>;
  updateUserStatus: (userId: string, isActive: boolean) => Promise<void>;
  refreshAssets: () => Promise<AssetRecord[]>;
  getAssetDetail: (assetId: string) => Promise<AssetRecord>;
  createAsset: (values: AssetFormValues) => Promise<AssetRecord>;
  updateAsset: (assetId: string, values: AssetFormValues) => Promise<AssetRecord>;
  softDeleteAsset: (assetId: string) => Promise<void>;
  bulkDeleteAssets: (
    assetIds: string[],
  ) => Promise<{ deleted_count: number; skipped_ids: string[] }>;
  importAssetsCsv: (csvText: string, file?: File) => Promise<CsvImportResult>;
  refreshScans: () => Promise<ScanRecord[]>;
  listScanFindings: (scanId: string) => Promise<IngestedFindingSummary[]>;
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
  triggerFindingVerification: (findingId: string) => Promise<FindingDetail>;
  simulateFindingVerificationOutcome: (
    findingId: string,
    outcome: 'verified' | 'regressed',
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
  createFindingTicket: (findingId: string, payload: FindingTicketCreate) => Promise<FindingTicket>;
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
  retryWebhookDelivery: (webhookId: string, deliveryId: string) => Promise<OutboundWebhookDelivery>;
  refreshDashboardMetrics: (refresh?: boolean) => Promise<DashboardMetricsResponse | null>;
  refreshMyReports: () => Promise<ReportExportRecord[]>;
  generateReportExport: (input: ReportExportCreateInput) => Promise<ReportExportRecord>;
  downloadReportExport: (reportId: string) => Promise<void>;
  streamCsvReport: (reportType: ReportType) => Promise<void>;
  recordPermissionDenial: (routeId: string, requiredRoles: readonly Role[]) => void;
}
