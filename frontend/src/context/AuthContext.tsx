import { createContext, useCallback, useContext, type ReactNode } from 'react';
import type { AuditLogEntry } from '../types/api';
import type { AuthContextValue, PendingMfaChallenge, PreviewAccountSeed } from './authContextTypes';
import { useAssetActions } from './useAssetActions';
import { useAuthProviderState } from './useAuthProviderState';
import { useCollectorActions } from './useCollectorActions';
import { useConnectorSyncActions } from './useConnectorSyncActions';
import { useConnectorTemplateActions } from './useConnectorTemplateActions';
import { useCoreAuthActions } from './useCoreAuthActions';
import { useFindingCollaborationActions } from './useFindingCollaborationActions';
import { useFindingWorkflowActions } from './useFindingWorkflowActions';
import { useIamGovernanceActions } from './useIamGovernanceActions';
import { useIdentityActions } from './useIdentityActions';
import { useIntegrationActions } from './useIntegrationActions';
import { useNotificationActions } from './useNotificationActions';
import { usePlatformConsoleActions } from './usePlatformConsoleActions';
import { useReportingActions } from './useReportingActions';
import { useScanActions } from './useScanActions';
import { useSessionSecurityActions } from './useSessionSecurityActions';
import { useTenantGovernanceActions } from './useTenantGovernanceActions';
import { useVulnerabilityActions } from './useVulnerabilityActions';
import { useWebhookActions } from './useWebhookActions';

export type { AuthContextValue, PendingMfaChallenge, PreviewAccountSeed };

const AuthContext = createContext<AuthContextValue | null>(null);

function nextRequestId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `req-${Date.now().toString(36)}`;
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const s = useAuthProviderState();
  const authMode: 'live' | 'demo' = s.isDemoMode ? 'demo' : 'live';

  const appendAudit = useCallback(
    (entry: Omit<AuditLogEntry, 'id' | 'created_at' | 'request_id'>) => {
      const record: AuditLogEntry = {
        ...entry,
        id: `aud-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
        request_id: nextRequestId(),
        created_at: new Date().toISOString(),
      };
      s.setAuditLogs((prev) => [record, ...prev]);
    },
    [s],
  );

  const coreAuth = useCoreAuthActions({
    apiClient: s.apiClient,
    user: s.user,
    users: s.users,
    pendingMfa: s.pendingMfa,
    failedAttempts: s.failedAttempts,
    usedRecoveryCodes: s.usedRecoveryCodes,
    demoConfigRef: s.demoConfigRef,
    setUser: s.setUser,
    setTenant: s.setTenant,
    setAccessToken: s.setAccessToken,
    setPendingMfa: s.setPendingMfa,
    setActingSession: s.setActingSession,
    setUsers: s.setUsers,
    setFailedAttempts: s.setFailedAttempts,
    setUsedRecoveryCodes: s.setUsedRecoveryCodes,
    appendAudit,
  });

  const platformConsole = usePlatformConsoleActions({
    apiClient: s.apiClient,
    apiBase: s.apiBase,
    user: s.user,
    actingSession: s.actingSession,
    platformTenants: s.platformTenants,
    platformAuditLogs: s.platformAuditLogs,
    platformAlerts: s.platformAlerts,
    setActingSession: s.setActingSession,
    setPlatformTenants: s.setPlatformTenants,
    setPlatformAuditLogs: s.setPlatformAuditLogs,
    setPlatformAlerts: s.setPlatformAlerts,
  });

  const sessionSecurity = useSessionSecurityActions({
    apiClient: s.apiClient,
    user: s.user,
    demoConfigRef: s.demoConfigRef,
    setUser: s.setUser,
    setUsers: s.setUsers,
    appendAudit,
  });

  const iamGov = useIamGovernanceActions({
    apiClient: s.apiClient,
    apiBase: s.apiBase,
    user: s.user,
    users: s.users,
    teams: s.teams,
    auditLogs: s.auditLogs,
    setUsers: s.setUsers,
    setTeams: s.setTeams,
    setAuditLogs: s.setAuditLogs,
    setAuditLogsTotal: s.setAuditLogsTotal,
    setAuditLogsNextCursor: s.setAuditLogsNextCursor,
    setAuditLogsHasMore: s.setAuditLogsHasMore,
    setUser: s.setUser,
    appendAudit,
  });

  const tenantGov = useTenantGovernanceActions({
    apiClient: s.apiClient,
    apiBase: s.apiBase,
    user: s.user,
    tenantSettings: s.tenantSettings,
    domains: s.domains,
    groups: s.groups,
    setTenantSettings: s.setTenantSettings,
    setDomains: s.setDomains,
    setGroups: s.setGroups,
  });

  const assetActions = useAssetActions({
    apiClient: s.apiClient,
    apiBase: s.apiBase,
    user: s.user,
    teams: s.teams,
    assets: s.assets,
    setAssets: s.setAssets,
    appendAudit,
  });

  const scanActions = useScanActions({
    apiClient: s.apiClient,
    apiBase: s.apiBase,
    user: s.user,
    assets: s.assets,
    scans: s.scans,
    findings: s.findings,
    setAssets: s.setAssets,
    setScans: s.setScans,
    setFindings: s.setFindings,
    appendAudit,
  });

  const connectorTemplates = useConnectorTemplateActions({
    apiClient: s.apiClient,
    apiBase: s.apiBase,
    user: s.user,
    teams: s.teams,
    mappingTemplates: s.mappingTemplates,
    demoGenericPreviewRef: s.demoGenericPreviewRef,
    setTeams: s.setTeams,
    setConnectors: s.setConnectors,
    setConnectorAlerts: s.setConnectorAlerts,
    setConnectorDescriptors: s.setConnectorDescriptors,
    setMappingTemplates: s.setMappingTemplates,
  });

  const connectorSync = useConnectorSyncActions({
    apiClient: s.apiClient,
    apiBase: s.apiBase,
    user: s.user,
    connectors: s.connectors,
    syncRuns: s.syncRuns,
    demoConnectorCredsRef: s.demoConnectorCredsRef,
    setConnectors: s.setConnectors,
    setSyncRuns: s.setSyncRuns,
    refreshConnectors: connectorTemplates.refreshConnectors,
    appendAudit,
  });

  const collectorActions = useCollectorActions({
    apiClient: s.apiClient,
    user: s.user,
    collectors: s.collectors,
    setCollectors: s.setCollectors,
    setCollectorAlerts: s.setCollectorAlerts,
    appendAudit,
  });

  const identityActions = useIdentityActions({
    apiClient: s.apiClient,
    apiBase: s.apiBase,
    user: s.user,
    assets: s.assets,
    assetIdentifiers: s.assetIdentifiers,
    matchCandidates: s.matchCandidates,
    sourcePriority: s.sourcePriority,
    setAssets: s.setAssets,
    setAssetIdentifiers: s.setAssetIdentifiers,
    setMatchCandidates: s.setMatchCandidates,
    setMergeEvents: s.setMergeEvents,
    setDeduplicatedFindings: s.setDeduplicatedFindings,
    setSourcePriority: s.setSourcePriority,
    appendAudit,
  });

  const vulnActions = useVulnerabilityActions({
    apiClient: s.apiClient,
    apiBase: s.apiBase,
    user: s.user,
    assets: s.assets,
    liveVulnerabilities: s.liveVulnerabilities,
    demoVulnerabilitySeeds: s.demoVulnerabilitySeeds,
    riskScoringConfig: s.riskScoringConfig,
    setLiveVulnerabilities: s.setLiveVulnerabilities,
    setDemoVulnerabilitySeeds: s.setDemoVulnerabilitySeeds,
    setRiskScoringConfig: s.setRiskScoringConfig,
    setEnrichmentStatuses: s.setEnrichmentStatuses,
    appendAudit,
  });

  const findingWorkflow = useFindingWorkflowActions({
    apiClient: s.apiClient,
    apiBase: s.apiBase,
    user: s.user,
    users: s.users,
    teams: s.teams,
    assets: s.assets,
    deduplicatedFindings: s.deduplicatedFindings,
    demoVulnerabilitySeeds: s.demoVulnerabilitySeeds,
    riskScoringConfig: s.riskScoringConfig,
    slaPolicy: s.slaPolicy,
    liveFindingsList: s.liveFindingsList,
    liveFindingsMeta: s.liveFindingsMeta,
    demoWorkflowOverrides: s.demoWorkflowOverrides,
    demoFindingComments: s.demoFindingComments,
    demoFindingAttachments: s.demoFindingAttachments,
    demoFindingExceptions: s.demoFindingExceptions,
    demoFindingActivities: s.demoFindingActivities,
    demoFindingVerifications: s.demoFindingVerifications,
    agents: s.agents,
    savedFilters: s.savedFilters,
    setLiveFindingsList: s.setLiveFindingsList,
    setLiveFindingsMeta: s.setLiveFindingsMeta,
    setSlaPolicy: s.setSlaPolicy,
    setDemoWorkflowOverrides: s.setDemoWorkflowOverrides,
    setDemoFindingActivities: s.setDemoFindingActivities,
    setDemoFindingVerifications: s.setDemoFindingVerifications,
    setSavedFilters: s.setSavedFilters,
    appendAudit,
  });

  const findingCollab = useFindingCollaborationActions({
    apiClient: s.apiClient,
    apiBase: s.apiBase,
    user: s.user,
    demoFindingsItems: findingWorkflow.demoFindingsComputed.items,
    demoFindingExceptions: s.demoFindingExceptions,
    setDemoFindingComments: s.setDemoFindingComments,
    setDemoFindingAttachments: s.setDemoFindingAttachments,
    setDemoFindingExceptions: s.setDemoFindingExceptions,
    setDemoFindingActivities: s.setDemoFindingActivities,
    setDemoWorkflowOverrides: s.setDemoWorkflowOverrides,
    refreshFindings: findingWorkflow.refreshFindings,
    appendAudit,
  });

  const notifications = useNotificationActions({
    apiClient: s.apiClient,
    apiBase: s.apiBase,
    user: s.user,
    inAppNotifications: s.inAppNotifications,
    notificationChannel: s.notificationChannel,
    liveNotificationPreferences: s.liveNotificationPreferences,
    demoNotificationPrefsByUser: s.demoNotificationPrefsByUser,
    demoFindingsItems: findingWorkflow.demoFindingsComputed.items,
    demoFindingExceptions: s.demoFindingExceptions,
    setInAppNotifications: s.setInAppNotifications,
    setNotificationChannel: s.setNotificationChannel,
    setLiveNotificationPreferences: s.setLiveNotificationPreferences,
    setDemoNotificationPrefsByUser: s.setDemoNotificationPrefsByUser,
    setDemoFindingExceptions: s.setDemoFindingExceptions,
    setDemoWorkflowOverrides: s.setDemoWorkflowOverrides,
    setDemoFindingActivities: s.setDemoFindingActivities,
    refreshFindings: findingWorkflow.refreshFindings,
    appendAudit,
  });

  const integrations = useIntegrationActions({
    apiClient: s.apiClient,
    apiBase: s.apiBase,
    user: s.user,
    ticketingIntegrations: s.ticketingIntegrations,
    findingTickets: s.findingTickets,
    apiKeys: s.apiKeys,
    demoFindingsItems: findingWorkflow.demoFindingsComputed.items,
    setTicketingIntegrations: s.setTicketingIntegrations,
    setFindingTickets: s.setFindingTickets,
    setApiKeys: s.setApiKeys,
    setOutboundWebhooks: s.setOutboundWebhooks,
    appendAudit,
  });

  const webhooks = useWebhookActions({
    apiClient: s.apiClient,
    apiBase: s.apiBase,
    user: s.user,
    outboundWebhooks: s.outboundWebhooks,
    webhookDeliveries: s.webhookDeliveries,
    setOutboundWebhooks: s.setOutboundWebhooks,
    setWebhookDeliveries: s.setWebhookDeliveries,
    refreshIntegrations: integrations.refreshIntegrations,
    appendAudit,
  });

  const reporting = useReportingActions({
    apiClient: s.apiClient,
    apiBase: s.apiBase,
    user: s.user,
    teams: s.teams,
    assets: s.assets,
    findingsList: findingWorkflow.findingsList,
    connectors: s.connectors,
    connectorAlerts: s.connectorAlerts,
    collectors: s.collectors,
    agents: s.agents,
    liveDashboardMetrics: s.liveDashboardMetrics,
    liveReportExports: s.liveReportExports,
    demoReportExports: s.demoReportExports,
    setLiveDashboardMetrics: s.setLiveDashboardMetrics,
    setLiveReportExports: s.setLiveReportExports,
    setDemoReportExports: s.setDemoReportExports,
    appendAudit,
  });

  const value: AuthContextValue = {
    user: s.user,
    tenant: s.tenant,
    accessToken: s.accessToken,
    pendingMfa: s.pendingMfa,
    apiClient: s.apiClient,
    authMode,
    isAuthenticated: Boolean(s.user && s.accessToken),
    isBootstrapping: s.isBootstrapping,
    users: s.users,
    teams: s.teams,
    domains: s.domains,
    groups: s.groups,
    tenantSettings: s.tenantSettings,
    assets: s.assets,
    scans: s.scans,
    findings: s.findings,
    connectors: s.connectors,
    connectorAlerts: s.connectorAlerts,
    connectorDescriptors: s.connectorDescriptors,
    mappingTemplates: s.mappingTemplates,
    syncRuns: s.syncRuns,
    collectors: s.collectors,
    agents: s.agents,
    collectorAlerts: s.collectorAlerts,
    assetIdentifiers: s.assetIdentifiers,
    matchCandidates: s.matchCandidates,
    mergeEvents: s.mergeEvents,
    deduplicatedFindings: s.deduplicatedFindings,
    sourcePriority: s.sourcePriority,
    riskScoringConfig: s.riskScoringConfig,
    enrichmentStatuses: s.enrichmentStatuses,
    slaPolicy: s.slaPolicy,
    notificationChannel: s.notificationChannel,
    ticketingIntegrations: s.ticketingIntegrations,
    findingTickets: s.findingTickets,
    apiKeys: s.apiKeys,
    outboundWebhooks: s.outboundWebhooks,
    webhookDeliveries: s.webhookDeliveries,
    auditLogs: s.auditLogs,
    auditLogsTotal: s.auditLogsTotal,
    auditLogsNextCursor: s.auditLogsNextCursor,
    auditLogsHasMore: s.auditLogsHasMore,
    demoAccounts: s.demoAccounts,
    actingSession: s.actingSession,
    platformTenants: s.platformTenants,
    platformAuditLogs: s.platformAuditLogs,
    platformAlerts: s.platformAlerts,
    ...coreAuth,
    ...platformConsole,
    ...sessionSecurity,
    ...iamGov,
    ...tenantGov,
    ...assetActions,
    ...scanActions,
    ...connectorTemplates,
    ...connectorSync,
    ...collectorActions,
    ...identityActions,
    ...vulnActions,
    ...findingWorkflow,
    savedFilters: findingWorkflow.visibleSavedFilters,
    ...findingCollab,
    ...notifications,
    inAppNotifications: notifications.visibleInAppNotifications,
    ...integrations,
    ...webhooks,
    ...reporting,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
