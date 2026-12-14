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
import type { DemoAccountSeed, DemoVulnerabilitySeed } from '../lib/demoFixtures';
import type {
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
  DeduplicatedFindingRecord,
  EnrichmentFeed,
  EnrichmentFeedState,
  EnrichmentSyncStepResult,
  GenericConnectorMode,
  GenericMappingPreviewResponse,
  IngestedFindingSummary,
  LoginResponse,
  MappingTemplateExportPayload,
  MappingTemplateRecord,
  MfaEnrollResponse,
  Role,
  ScannerType,
  ScanRecord,
  ScanType,
  SessionTenantSummary,
  SyncRunRecord,
  TeamRecord,
  TenantRiskScoringConfig,
  TenantRiskScoringConfigUpdate,
  TenantSourcePriorityRecord,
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
            setUser(tokens.user);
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
          setUser(session.user);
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
        setUser(parsed.user);
        setPendingMfa(null);
        void apiClient
          .fetchSession()
          .then((session) => {
            setUser(session.user);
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
        setUser(parsed.user);
        setPendingMfa(null);
        void apiClient
          .fetchSession()
          .then((session) => {
            setUser(session.user);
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
      setUser(parsed.user);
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
        const created = await apiClient.requestJson<UserSummary>('/api/v1/users', {
          method: 'POST',
          json: {
            email: normalized,
            full_name: input.fullName.trim(),
            password: input.password,
            role: input.role,
            team_ids: input.teamIds,
          },
        });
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
      const maxScore = affectedFindings.length > 0 ? affectedFindings[0].risk_score : 0;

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
      recordPermissionDenial,
    }),
    [
      accessToken,
      acknowledgeConnectorAlert,
      assetIdentifiers,
      assets,
      auditLogs,
      authMode,
      cancelMfa,
      collectorAlerts,
      collectors,
      confirmMfaEnrollment,
      connectorAlerts,
      connectorDescriptors,
      connectors,
      createAsset,
      createCollector,
      createConnector,
      createMappingTemplate,
      createUser,
      deduplicatedFindings,
      deleteMappingTemplate,
      demoAccounts,
      enrichmentStatuses,
      enrollMfa,
      exportMappingTemplate,
      findings,
      importAssetsCsv,
      importMappingTemplate,
      isBootstrapping,
      loadAssetIdentifiers,
      loadConnectorRuns,
      loadVulnerabilityDetail,
      login,
      logout,
      mappingTemplates,
      matchCandidates,
      mergeAssets,
      mergeEvents,
      pendingMfa,
      previewGenericMapping,
      recordPermissionDenial,
      refreshAccessToken,
      refreshCollectors,
      refreshConnectorAlerts,
      refreshConnectors,
      refreshIdentityData,
      refreshMappingTemplates,
      refreshVulnerabilities,
      resolveMatchCandidate,
      revokeCollector,
      riskScoringConfig,
      scans,
      softDeleteAsset,
      sourcePriority,
      splitAsset,
      syncRuns,
      teams,
      tenant,
      testConnector,
      toggleConnectorStatus,
      triggerConnectorSync,
      triggerEnrichmentSync,
      updateAsset,
      updateCollector,
      updateConnector,
      updateRiskScoringConfig,
      updateSourcePriority,
      updateUserRole,
      updateUserStatus,
      uploadAndIngestScan,
      user,
      users,
      verifyMfa,
      vulnerabilities,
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
