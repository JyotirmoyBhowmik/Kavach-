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
  validateConnectorForm,
} from '../lib/connectorDomain';
import type { DemoAccountSeed } from '../lib/demoFixtures';
import type {
  AssetEnvironment,
  AssetFormValues,
  AssetRecord,
  AuditLogEntry,
  ConnectorDescriptor,
  ConnectorFormValues,
  ConnectorRecord,
  ConnectorTestResult,
  CsvImportResult,
  IngestedFindingSummary,
  LoginResponse,
  MfaEnrollResponse,
  Role,
  ScannerType,
  ScanRecord,
  ScanType,
  SessionTenantSummary,
  SyncRunRecord,
  TeamRecord,
  UserSummary,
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
  connectorDescriptors: readonly ConnectorDescriptor[];
  syncRuns: SyncRunRecord[];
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
  loadConnectorRuns: (connectorId: string) => Promise<SyncRunRecord[]>;
  createConnector: (values: ConnectorFormValues) => Promise<ConnectorRecord>;
  updateConnector: (connectorId: string, values: ConnectorFormValues) => Promise<ConnectorRecord>;
  testConnector: (connectorId: string) => Promise<ConnectorTestResult>;
  toggleConnectorStatus: (connectorId: string, disable: boolean) => Promise<ConnectorRecord>;
  triggerConnectorSync: (
    connectorId: string,
    options?: { resumeRunId?: string; sources?: string[] },
  ) => Promise<SyncRunRecord>;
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
  const [connectorDescriptors, setConnectorDescriptors] = useState<readonly ConnectorDescriptor[]>(
    DEFAULT_CONNECTOR_DESCRIPTORS,
  );
  const [syncRuns, setSyncRuns] = useState<SyncRunRecord[]>([]);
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
      setSyncRuns(mod.DEMO_SYNC_RUNS);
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
    const [listResp, typesResp] = await Promise.all([
      apiClient.requestJson<{ items: ConnectorRecord[] }>('/api/v1/connectors?limit=100'),
      apiClient
        .requestJson<ConnectorDescriptor[]>('/api/v1/connectors/types')
        .catch(() => [...DEFAULT_CONNECTOR_DESCRIPTORS]),
    ]);
    setConnectors(listResp.items);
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
      let ok = true;
      let checkedHost = 'fake.connector.invalid';
      let message = 'Read-only credentials validated successfully.';
      if (isMicrosoftDefender) {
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
      connectorDescriptors,
      syncRuns,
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
      loadConnectorRuns,
      createConnector,
      updateConnector,
      testConnector,
      toggleConnectorStatus,
      triggerConnectorSync,
      recordPermissionDenial,
    }),
    [
      accessToken,
      assets,
      auditLogs,
      authMode,
      cancelMfa,
      confirmMfaEnrollment,
      connectorDescriptors,
      connectors,
      createAsset,
      createConnector,
      createUser,
      demoAccounts,
      enrollMfa,
      findings,
      importAssetsCsv,
      isBootstrapping,
      loadConnectorRuns,
      login,
      logout,
      pendingMfa,
      recordPermissionDenial,
      refreshAccessToken,
      refreshConnectors,
      scans,
      softDeleteAsset,
      syncRuns,
      teams,
      tenant,
      testConnector,
      toggleConnectorStatus,
      triggerConnectorSync,
      updateAsset,
      updateConnector,
      updateUserRole,
      updateUserStatus,
      uploadAndIngestScan,
      user,
      users,
      verifyMfa,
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
