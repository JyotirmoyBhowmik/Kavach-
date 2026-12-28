import type { Dispatch, RefObject, SetStateAction } from 'react';
import { computeOfflineCollectorAlerts } from '../lib/collectorDomain';
import { DEFAULT_CONNECTOR_DESCRIPTORS } from '../lib/connectorDomain';
import type {
  AgentSummary,
  ApiKeyRecord,
  AssetIdentifierItem,
  AssetMatchCandidateRecord,
  AssetMergeEventRecord,
  AssetRecord,
  AuditLogEntry,
  CollectorOfflineAlert,
  CollectorRecord,
  ConnectorDescriptor,
  ConnectorRecord,
  DeduplicatedFindingRecord,
  DemoAccountSeed,
  DemoFindingWorkflowStateSeed,
  DemoVulnerabilitySeed,
  EnrichmentFeedState,
  FindingActivity,
  FindingAttachment,
  FindingComment,
  FindingException,
  FindingSavedFilter,
  FindingTicket,
  FindingVerification,
  GenericMappingPreviewResponse,
  InAppNotification,
  IngestedFindingSummary,
  MappingTemplateRecord,
  NotificationPreferences,
  OutboundWebhook,
  OutboundWebhookDelivery,
  PlatformAlertEntry,
  PlatformAuditLogEntry,
  PlatformTenantCounts,
  ScanRecord,
  SyncRunRecord,
  TeamRecord,
  TenantNotificationChannel,
  TenantRiskScoringConfig,
  TenantSlaPolicy,
  TenantSourcePriorityRecord,
  TicketingIntegration,
  UserSummary,
} from '../types/api';
import type { DemoRuntimeConfig } from './authContextTypes';

export interface DemoHydrationSetters {
  demoConfigRef: RefObject<DemoRuntimeConfig | null>;
  demoGenericPreviewRef: RefObject<
    | ((input: {
        mapping: Record<string, unknown>;
        sample_payload: unknown;
        payload_format: 'json' | 'csv';
        csv_delimiter?: string;
      }) => GenericMappingPreviewResponse)
    | null
  >;
  setTeams: Dispatch<SetStateAction<TeamRecord[]>>;
  setUsers: Dispatch<SetStateAction<UserSummary[]>>;
  setAssets: Dispatch<SetStateAction<AssetRecord[]>>;
  setScans: Dispatch<SetStateAction<ScanRecord[]>>;
  setFindings: Dispatch<SetStateAction<IngestedFindingSummary[]>>;
  setConnectors: Dispatch<SetStateAction<ConnectorRecord[]>>;
  setMappingTemplates: Dispatch<SetStateAction<MappingTemplateRecord[]>>;
  setSyncRuns: Dispatch<SetStateAction<SyncRunRecord[]>>;
  setCollectors: Dispatch<SetStateAction<CollectorRecord[]>>;
  setAgents: Dispatch<SetStateAction<AgentSummary[]>>;
  setCollectorAlerts: Dispatch<SetStateAction<CollectorOfflineAlert[]>>;
  setAssetIdentifiers: Dispatch<SetStateAction<AssetIdentifierItem[]>>;
  setMatchCandidates: Dispatch<SetStateAction<AssetMatchCandidateRecord[]>>;
  setMergeEvents: Dispatch<SetStateAction<AssetMergeEventRecord[]>>;
  setDeduplicatedFindings: Dispatch<SetStateAction<DeduplicatedFindingRecord[]>>;
  setSourcePriority: Dispatch<SetStateAction<TenantSourcePriorityRecord>>;
  setDemoVulnerabilitySeeds: Dispatch<SetStateAction<DemoVulnerabilitySeed[]>>;
  setRiskScoringConfig: Dispatch<SetStateAction<TenantRiskScoringConfig>>;
  setEnrichmentStatuses: Dispatch<SetStateAction<EnrichmentFeedState[]>>;
  setSlaPolicy: Dispatch<SetStateAction<TenantSlaPolicy>>;
  setDemoWorkflowOverrides: Dispatch<SetStateAction<Record<string, DemoFindingWorkflowStateSeed>>>;
  setDemoFindingComments: Dispatch<SetStateAction<FindingComment[]>>;
  setDemoFindingAttachments: Dispatch<SetStateAction<FindingAttachment[]>>;
  setDemoFindingExceptions: Dispatch<SetStateAction<FindingException[]>>;
  setDemoFindingActivities: Dispatch<SetStateAction<FindingActivity[]>>;
  setDemoFindingVerifications: Dispatch<SetStateAction<FindingVerification[]>>;
  setSavedFilters: Dispatch<SetStateAction<FindingSavedFilter[]>>;
  setInAppNotifications: Dispatch<SetStateAction<InAppNotification[]>>;
  setNotificationChannel: Dispatch<SetStateAction<TenantNotificationChannel>>;
  setDemoNotificationPrefsByUser: Dispatch<SetStateAction<Record<string, NotificationPreferences>>>;
  setTicketingIntegrations: Dispatch<SetStateAction<TicketingIntegration[]>>;
  setFindingTickets: Dispatch<SetStateAction<FindingTicket[]>>;
  setApiKeys: Dispatch<SetStateAction<ApiKeyRecord[]>>;
  setOutboundWebhooks: Dispatch<SetStateAction<OutboundWebhook[]>>;
  setWebhookDeliveries: Dispatch<SetStateAction<Record<string, OutboundWebhookDelivery[]>>>;
  setAuditLogs: Dispatch<SetStateAction<AuditLogEntry[]>>;
  setDemoAccounts: Dispatch<SetStateAction<readonly DemoAccountSeed[]>>;
  setConnectorDescriptors: Dispatch<SetStateAction<readonly ConnectorDescriptor[]>>;
  setPlatformTenants: Dispatch<SetStateAction<PlatformTenantCounts[]>>;
  setPlatformAuditLogs: Dispatch<SetStateAction<PlatformAuditLogEntry[]>>;
  setPlatformAlerts: Dispatch<SetStateAction<PlatformAlertEntry[]>>;
}

export async function loadDemoFixturesIntoState(
  setters: DemoHydrationSetters,
  isCancelled: () => boolean,
): Promise<void> {
  if (import.meta.env.VITE_DEMO_MODE !== 'true') {
    return;
  }
  const mod = await import('../lib/demoFixtures');
  if (isCancelled()) {
    return;
  }
  setters.demoConfigRef.current = {
    orgId: mod.DEMO_ORG_ID,
    totpCode: mod.DEMO_TOTP_CODE,
    recoveryCodes: mod.DEMO_RECOVERY_CODES,
  };
  setters.setTeams(mod.DEMO_TEAMS);
  setters.setUsers(mod.DEMO_USERS);
  setters.setAssets(mod.DEMO_ASSETS);
  setters.setScans(mod.DEMO_SCANS);
  setters.setFindings(mod.DEMO_FINDINGS);
  setters.setConnectors(mod.DEMO_CONNECTORS);
  setters.setMappingTemplates(mod.DEMO_MAPPING_TEMPLATES);
  setters.setSyncRuns(mod.DEMO_SYNC_RUNS);
  setters.setCollectors(mod.DEMO_COLLECTORS);
  setters.setAgents(mod.DEMO_AGENTS);
  setters.setCollectorAlerts(computeOfflineCollectorAlerts(mod.DEMO_COLLECTORS));
  setters.setAssetIdentifiers(mod.DEMO_ASSET_IDENTIFIERS);
  setters.setMatchCandidates(mod.DEMO_MATCH_CANDIDATES);
  setters.setMergeEvents(mod.DEMO_MERGE_EVENTS);
  setters.setDeduplicatedFindings(mod.DEMO_DEDUPLICATED_FINDINGS);
  setters.setSourcePriority(mod.DEMO_SOURCE_PRIORITY);
  setters.setDemoVulnerabilitySeeds(mod.DEMO_VULNERABILITY_SEEDS);
  setters.setRiskScoringConfig(mod.DEMO_RISK_SCORING_CONFIG);
  setters.setEnrichmentStatuses(mod.DEMO_ENRICHMENT_STATES);
  setters.setSlaPolicy(mod.DEMO_TENANT_SLA_POLICY);
  setters.setDemoWorkflowOverrides(mod.DEMO_FINDING_WORKFLOW_OVERRIDES);
  setters.setDemoFindingComments(mod.DEMO_FINDING_COMMENTS);
  setters.setDemoFindingAttachments(mod.DEMO_FINDING_ATTACHMENTS);
  setters.setDemoFindingExceptions(mod.DEMO_FINDING_EXCEPTIONS);
  setters.setDemoFindingActivities(mod.DEMO_FINDING_ACTIVITIES);
  setters.setDemoFindingVerifications(mod.DEMO_FINDING_VERIFICATIONS);
  setters.setSavedFilters(mod.DEMO_SAVED_FILTERS);
  setters.setInAppNotifications(mod.DEMO_IN_APP_NOTIFICATIONS);
  setters.setNotificationChannel(mod.DEMO_NOTIFICATION_CHANNEL);
  setters.setDemoNotificationPrefsByUser(mod.DEMO_NOTIFICATION_PREFERENCES_BY_USER);
  setters.setTicketingIntegrations(mod.DEMO_TICKETING_INTEGRATIONS);
  setters.setFindingTickets(mod.DEMO_FINDING_TICKETS);
  setters.setApiKeys(mod.DEMO_API_KEYS);
  setters.setOutboundWebhooks(mod.DEMO_OUTBOUND_WEBHOOKS);
  setters.setWebhookDeliveries(mod.DEMO_WEBHOOK_DELIVERIES);
  setters.setAuditLogs(mod.DEMO_AUDIT_LOGS);
  setters.setDemoAccounts(mod.DEMO_ACCOUNTS);
  setters.setConnectorDescriptors([
    mod.FAKE_CONNECTOR_DESCRIPTOR,
    ...DEFAULT_CONNECTOR_DESCRIPTORS,
  ]);
  setters.setPlatformTenants(mod.DEMO_PLATFORM_TENANTS);
  setters.setPlatformAuditLogs(mod.DEMO_PLATFORM_AUDIT_LOGS);
  setters.setPlatformAlerts(mod.DEMO_PLATFORM_ALERTS);
  setters.demoGenericPreviewRef.current = mod.runLocalDemoGenericPreview;
}
