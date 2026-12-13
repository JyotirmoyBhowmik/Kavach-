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
import { getConfiguredApiBaseUrl } from '../lib/apiClient';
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
import type { DemoAccountSeed } from '../lib/demoFixtures';
import type {
  AssetEnvironment,
  AssetFormValues,
  AssetRecord,
  AuditLogEntry,
  CsvImportResult,
  IngestedFindingSummary,
  LoginResponse,
  MfaEnrollResponse,
  Role,
  ScannerType,
  ScanRecord,
  ScanType,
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
  accessToken: string | null;
  pendingMfa: PendingMfaChallenge | null;
  authMode: 'live' | 'demo';
  isAuthenticated: boolean;
  users: UserSummary[];
  teams: TeamRecord[];
  assets: AssetRecord[];
  scans: ScanRecord[];
  findings: IngestedFindingSummary[];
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
  recordPermissionDenial: (routeId: string, requiredRoles: readonly Role[]) => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function nextRequestId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `req-${Date.now().toString(36)}`;
}

async function safeFetch(input: string, init: RequestInit): Promise<Response> {
  try {
    return await fetch(input, init);
  } catch {
    throw new Error(
      'Unable to reach the authentication server. Check your network connection and API configuration.',
    );
  }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const apiBase = getConfiguredApiBaseUrl();
  // Demo mode is ONLY enabled when VITE_DEMO_MODE === "true" (development only; never set in production).
  const isDemoMode = import.meta.env.VITE_DEMO_MODE === 'true';
  const authMode: 'live' | 'demo' = isDemoMode ? 'demo' : 'live';

  // Access token is stored strictly in React memory (never localStorage or sessionStorage).
  const [accessToken, setAccessToken] = useState<string | null>(null);
  const [user, setUser] = useState<UserSummary | null>(null);
  const [pendingMfa, setPendingMfa] = useState<PendingMfaChallenge | null>(null);

  const [users, setUsers] = useState<UserSummary[]>([]);
  const [teams, setTeams] = useState<TeamRecord[]>([]);
  const [assets, setAssets] = useState<AssetRecord[]>([]);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [findings, setFindings] = useState<IngestedFindingSummary[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [demoAccounts, setDemoAccounts] = useState<readonly DemoAccountSeed[]>([]);
  const [failedAttempts, setFailedAttempts] = useState<Record<string, number>>({});
  const [usedRecoveryCodes, setUsedRecoveryCodes] = useState<string[]>([]);
  const demoConfigRef = useRef<DemoRuntimeConfig | null>(null);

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
        const resp = await safeFetch(`${apiBase}/api/v1/auth/login`, {
          method: 'POST',
          credentials: 'include',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json',
            'X-Request-ID': nextRequestId(),
          },
          body: JSON.stringify({ email: normalized, password }),
        });
        const data: unknown = await resp.json().catch(() => null);
        if (!resp.ok) {
          const message = extractApiErrorMessage(
            data,
            resp.headers.get('X-Request-ID'),
            resp.status,
            '/api/v1/auth/login',
          );
          throw new Error(message);
        }
        const parsed = data as LoginResponse;
        if (parsed.mfa_required && parsed.mfa_challenge_token) {
          setPendingMfa({
            email: normalized,
            challengeToken: parsed.mfa_challenge_token,
            expiresIn: parsed.expires_in,
          });
          return { mfaRequired: true };
        }
        setAccessToken(parsed.access_token);
        setUser(parsed.user);
        setPendingMfa(null);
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
    [apiBase, appendAudit, failedAttempts, users],
  );

  const verifyMfa = useCallback(
    async (code: string): Promise<void> => {
      if (!pendingMfa) {
        throw new Error('No active MFA challenge.');
      }
      const cleaned = code.trim().toUpperCase();

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const resp = await safeFetch(`${apiBase}/api/v1/auth/mfa/verify`, {
          method: 'POST',
          credentials: 'include',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json',
            'X-Request-ID': nextRequestId(),
          },
          body: JSON.stringify({
            mfa_challenge_token: pendingMfa.challengeToken,
            code: cleaned,
          }),
        });
        const data: unknown = await resp.json().catch(() => null);
        if (!resp.ok) {
          throw new Error(
            extractApiErrorMessage(
              data,
              resp.headers.get('X-Request-ID'),
              resp.status,
              '/api/v1/auth/mfa/verify',
            ),
          );
        }
        const parsed = data as LoginResponse;
        setAccessToken(parsed.access_token);
        setUser(parsed.user);
        setPendingMfa(null);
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
    [apiBase, appendAudit, pendingMfa, usedRecoveryCodes, users],
  );

  const cancelMfa = useCallback(() => {
    setPendingMfa(null);
  }, []);

  const logout = useCallback(async () => {
    const current = user;
    if (import.meta.env.VITE_DEMO_MODE !== 'true') {
      await fetch(`${apiBase}/api/v1/auth/logout`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'X-Requested-With': 'XMLHttpRequest',
          'X-Request-ID': nextRequestId(),
        },
      }).catch(() => undefined);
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
    setPendingMfa(null);
  }, [apiBase, appendAudit, user]);

  const refreshAccessToken = useCallback(async () => {
    if (import.meta.env.VITE_DEMO_MODE !== 'true') {
      const resp = await safeFetch(`${apiBase}/api/v1/auth/refresh`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'X-Requested-With': 'XMLHttpRequest',
          'X-Request-ID': nextRequestId(),
        },
      });
      const data: unknown = await resp.json().catch(() => null);
      if (!resp.ok) {
        setAccessToken(null);
        setUser(null);
        throw new Error(
          extractApiErrorMessage(
            data,
            resp.headers.get('X-Request-ID'),
            resp.status,
            '/api/v1/auth/refresh',
          ),
        );
      }
      const parsed = data as { access_token: string; user: UserSummary };
      setAccessToken(parsed.access_token);
      setUser(parsed.user);
      return;
    }

    if (user) {
      setAccessToken(`demo.jwt.rotated.${user.role}.${Date.now()}`);
    }
  }, [apiBase, user]);

  const enrollMfa = useCallback(async (): Promise<MfaEnrollResponse> => {
    if (!user) throw new Error('Authentication required.');

    if (import.meta.env.VITE_DEMO_MODE !== 'true') {
      const resp = await safeFetch(`${apiBase}/api/v1/auth/mfa/enroll`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${accessToken ?? ''}`,
          'X-Request-ID': nextRequestId(),
        },
      });
      const data: unknown = await resp.json().catch(() => null);
      if (!resp.ok) {
        throw new Error(
          extractApiErrorMessage(
            data,
            resp.headers.get('X-Request-ID'),
            resp.status,
            '/api/v1/auth/mfa/enroll',
          ),
        );
      }
      return data as MfaEnrollResponse;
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
  }, [accessToken, apiBase, appendAudit, user]);

  const confirmMfaEnrollment = useCallback(
    async (code: string): Promise<void> => {
      if (!user) throw new Error('Authentication required.');

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const resp = await safeFetch(`${apiBase}/api/v1/auth/mfa/confirm`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${accessToken ?? ''}`,
            'Content-Type': 'application/json',
            'X-Request-ID': nextRequestId(),
          },
          body: JSON.stringify({ code }),
        });
        const data: unknown = await resp.json().catch(() => null);
        if (!resp.ok) {
          throw new Error(
            extractApiErrorMessage(
              data,
              resp.headers.get('X-Request-ID'),
              resp.status,
              '/api/v1/auth/mfa/confirm',
            ),
          );
        }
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
    [accessToken, apiBase, appendAudit, user],
  );

  const createUser = useCallback(
    async (input: {
      email: string;
      fullName: string;
      password: string;
      role: Role;
      teamIds: string[];
    }): Promise<UserSummary> => {
      if (!user || user.role !== 'admin') {
        throw new Error('Only administrators can create users.');
      }
      const normalized = input.email.trim().toLowerCase();

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const resp = await safeFetch(`${apiBase}/api/v1/users`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${accessToken ?? ''}`,
            'Content-Type': 'application/json',
            'X-Request-ID': nextRequestId(),
          },
          body: JSON.stringify({
            email: normalized,
            full_name: input.fullName.trim(),
            password: input.password,
            role: input.role,
            team_ids: input.teamIds,
          }),
        });
        const data: unknown = await resp.json().catch(() => null);
        if (!resp.ok) {
          throw new Error(
            extractApiErrorMessage(data, resp.headers.get('X-Request-ID'), resp.status, '/api/v1/users'),
          );
        }
        const created = data as UserSummary;
        setUsers((prev) => [created, ...prev]);
        return created;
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
    [accessToken, apiBase, appendAudit, user, users],
  );

  const updateUserRole = useCallback(
    async (userId: string, newRole: Role): Promise<void> => {
      if (!user || user.role !== 'admin') {
        throw new Error('Only administrators can modify roles.');
      }

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const resp = await safeFetch(`${apiBase}/api/v1/users/${userId}/role`, {
          method: 'PATCH',
          headers: {
            Authorization: `Bearer ${accessToken ?? ''}`,
            'Content-Type': 'application/json',
            'X-Request-ID': nextRequestId(),
          },
          body: JSON.stringify({ role: newRole }),
        });
        const data: unknown = await resp.json().catch(() => null);
        if (!resp.ok) {
          throw new Error(
            extractApiErrorMessage(data, resp.headers.get('X-Request-ID'), resp.status),
          );
        }
        setUsers((prev) => prev.map((u) => (u.id === userId ? { ...u, role: newRole } : u)));
        return;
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
    [accessToken, apiBase, appendAudit, user, users],
  );

  const updateUserStatus = useCallback(
    async (userId: string, isActive: boolean): Promise<void> => {
      if (!user || user.role !== 'admin') {
        throw new Error('Only administrators can change account status.');
      }
      if (userId === user.id && !isActive) {
        throw new Error('Administrators cannot deactivate their own account.');
      }

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const resp = await safeFetch(`${apiBase}/api/v1/users/${userId}/status`, {
          method: 'PATCH',
          headers: {
            Authorization: `Bearer ${accessToken ?? ''}`,
            'Content-Type': 'application/json',
            'X-Request-ID': nextRequestId(),
          },
          body: JSON.stringify({ is_active: isActive }),
        });
        const data: unknown = await resp.json().catch(() => null);
        if (!resp.ok) {
          throw new Error(
            extractApiErrorMessage(data, resp.headers.get('X-Request-ID'), resp.status),
          );
        }
        setUsers((prev) => prev.map((u) => (u.id === userId ? { ...u, is_active: isActive } : u)));
        return;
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
    [accessToken, apiBase, appendAudit, user, users],
  );

  const createAsset = useCallback(
    async (values: AssetFormValues): Promise<AssetRecord> => {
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

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const resp = await safeFetch(`${apiBase}/api/v1/assets`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${accessToken ?? ''}`,
            'Content-Type': 'application/json',
            'X-Request-ID': nextRequestId(),
          },
          body: JSON.stringify(payload),
        });
        const data: unknown = await resp.json().catch(() => null);
        if (!resp.ok) {
          throw new Error(
            extractApiErrorMessage(data, resp.headers.get('X-Request-ID'), resp.status, '/api/v1/assets'),
          );
        }
        const created = data as AssetRecord;
        setAssets((prev) => [created, ...prev]);
        return created;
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
    [accessToken, apiBase, appendAudit, assets, user],
  );

  const updateAsset = useCallback(
    async (assetId: string, values: AssetFormValues): Promise<AssetRecord> => {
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

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const resp = await safeFetch(`${apiBase}/api/v1/assets/${assetId}`, {
          method: 'PATCH',
          headers: {
            Authorization: `Bearer ${accessToken ?? ''}`,
            'Content-Type': 'application/json',
            'X-Request-ID': nextRequestId(),
          },
          body: JSON.stringify(payload),
        });
        const data: unknown = await resp.json().catch(() => null);
        if (!resp.ok) {
          throw new Error(
            extractApiErrorMessage(data, resp.headers.get('X-Request-ID'), resp.status),
          );
        }
        const updated = data as AssetRecord;
        setAssets((prev) => prev.map((a) => (a.id === assetId ? updated : a)));
        return updated;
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
    [accessToken, apiBase, appendAudit, assets, user],
  );

  const softDeleteAsset = useCallback(
    async (assetId: string): Promise<void> => {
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

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const resp = await safeFetch(`${apiBase}/api/v1/assets/${assetId}`, {
          method: 'DELETE',
          headers: {
            Authorization: `Bearer ${accessToken ?? ''}`,
            'X-Request-ID': nextRequestId(),
          },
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
    [accessToken, apiBase, appendAudit, assets, user],
  );

  const importAssetsCsv = useCallback(
    async (csvText: string, file?: File): Promise<CsvImportResult> => {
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

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const formData = new FormData();
        const upload =
          file ?? new File([csvText], 'assets-import.csv', { type: 'text/csv;charset=utf-8' });
        formData.append('file', upload);
        const resp = await safeFetch(`${apiBase}/api/v1/assets/import`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${accessToken ?? ''}`,
            'X-Request-ID': nextRequestId(),
          },
          body: formData,
        });
        const data: unknown = await resp.json().catch(() => null);
        if (!resp.ok) {
          throw new Error(
            extractApiErrorMessage(data, resp.headers.get('X-Request-ID'), resp.status),
          );
        }
        return data as CsvImportResult;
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
    [accessToken, apiBase, appendAudit, assets, teams, user],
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

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        onProgress?.({ percent: 20, stage: 'Uploading scan file to isolated storage' });
        const formData = new FormData();
        const upload =
          input.file ?? new File([input.content], input.filename, { type: 'text/plain;charset=utf-8' });
        formData.append('file', upload);
        formData.append('scanner', input.scanner);
        formData.append('owner_team_id', input.ownerTeamId);
        formData.append('scan_type', input.scanType);
        formData.append('default_environment', input.defaultEnvironment);

        const uploadResp = await safeFetch(`${apiBase}/api/v1/scans/upload`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${accessToken ?? ''}`,
            'X-Request-ID': nextRequestId(),
          },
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
        setScans((prev) => [currentScan, ...prev]);

        onProgress?.({ percent: 55, stage: 'Queued in Celery ingestion worker' });
        for (let attempt = 0; attempt < 20; attempt += 1) {
          if (currentScan.status !== 'queued' && currentScan.status !== 'processing') {
            break;
          }
          await new Promise((resolve) => setTimeout(resolve, 600));
          const pollResp = await fetch(`${apiBase}/api/v1/scans/${currentScan.id}`, {
            headers: {
              Authorization: `Bearer ${accessToken ?? ''}`,
              'X-Request-ID': nextRequestId(),
            },
          });
          if (pollResp.ok) {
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
        return currentScan;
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
    [accessToken, apiBase, appendAudit, assets, findings, user],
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
      accessToken,
      pendingMfa,
      authMode,
      isAuthenticated: Boolean(user && accessToken),
      users,
      teams,
      assets,
      scans,
      findings,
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
      recordPermissionDenial,
    }),
    [
      accessToken,
      assets,
      auditLogs,
      authMode,
      cancelMfa,
      confirmMfaEnrollment,
      createAsset,
      createUser,
      demoAccounts,
      enrollMfa,
      findings,
      importAssetsCsv,
      login,
      logout,
      pendingMfa,
      recordPermissionDenial,
      refreshAccessToken,
      scans,
      softDeleteAsset,
      teams,
      updateAsset,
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
