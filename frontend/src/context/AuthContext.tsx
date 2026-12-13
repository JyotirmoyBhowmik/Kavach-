import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react';
import { getConfiguredApiBaseUrl } from '../lib/apiClient';
import { parseErrorEnvelope } from '../lib/kavachDomain';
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
  previewHintCode?: string;
}

export interface PreviewAccountSeed {
  email: string;
  fullName: string;
  role: Role;
  mfaEnabled: boolean;
  teamNames: string[];
}

interface AuthContextValue {
  user: UserSummary | null;
  accessToken: string | null;
  pendingMfa: PendingMfaChallenge | null;
  authMode: 'live' | 'preview';
  isAuthenticated: boolean;
  users: UserSummary[];
  teams: TeamRecord[];
  assets: AssetRecord[];
  scans: ScanRecord[];
  findings: IngestedFindingSummary[];
  auditLogs: AuditLogEntry[];
  previewAccounts: readonly PreviewAccountSeed[];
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

const PREVIEW_ORG_ID = '11111111-1111-4111-8111-111111111111';
const TEAM_PLATFORM_ID = '22222222-2222-4222-8222-222222222201';
const TEAM_PAYMENTS_ID = '22222222-2222-4222-8222-222222222202';
const TEAM_CLOUD_ID = '22222222-2222-4222-8222-222222222203';

const INITIAL_TEAMS: TeamRecord[] = [
  {
    id: TEAM_PLATFORM_ID,
    organization_id: PREVIEW_ORG_ID,
    name: 'Platform Security',
    slug: 'platform-security',
    description: 'Core identity, Kubernetes ingress, and edge infrastructure.',
    member_ids: ['u-admin', 'u-analyst', 'u-rem-platform'],
    created_at: '2026-11-15T09:00:00Z',
  },
  {
    id: TEAM_PAYMENTS_ID,
    organization_id: PREVIEW_ORG_ID,
    name: 'Payments Engineering',
    slug: 'payments-engineering',
    description: 'Cardholder boundary services and settlement APIs.',
    member_ids: ['u-rem-payments'],
    created_at: '2026-11-16T10:30:00Z',
  },
  {
    id: TEAM_CLOUD_ID,
    organization_id: PREVIEW_ORG_ID,
    name: 'Cloud Infrastructure',
    slug: 'cloud-infrastructure',
    description: 'Production IAM, VPC peering, and container registries.',
    member_ids: ['u-analyst'],
    created_at: '2026-11-18T14:15:00Z',
  },
];

const INITIAL_USERS: UserSummary[] = [
  {
    id: 'u-admin',
    organization_id: PREVIEW_ORG_ID,
    email: 'admin@acme.sec',
    full_name: 'Ananya Rao',
    role: 'admin',
    team_ids: [TEAM_PLATFORM_ID],
    mfa_enabled: true,
    is_active: true,
    auth_provider: 'local',
    last_login_at: '2026-12-13T08:12:00Z',
  },
  {
    id: 'u-analyst',
    organization_id: PREVIEW_ORG_ID,
    email: 'analyst@acme.sec',
    full_name: 'Karan Verma',
    role: 'analyst',
    team_ids: [TEAM_PLATFORM_ID, TEAM_CLOUD_ID],
    mfa_enabled: false,
    is_active: true,
    auth_provider: 'local',
    last_login_at: '2026-12-13T07:45:00Z',
  },
  {
    id: 'u-rem-platform',
    organization_id: PREVIEW_ORG_ID,
    email: 'remediator@acme.sec',
    full_name: 'Dev Patel',
    role: 'remediator',
    team_ids: [TEAM_PLATFORM_ID],
    mfa_enabled: false,
    is_active: true,
    auth_provider: 'local',
    last_login_at: '2026-12-12T19:20:00Z',
  },
  {
    id: 'u-rem-payments',
    organization_id: PREVIEW_ORG_ID,
    email: 'payments.eng@acme.sec',
    full_name: 'Maya Chen',
    role: 'remediator',
    team_ids: [TEAM_PAYMENTS_ID],
    mfa_enabled: true,
    is_active: true,
    auth_provider: 'local',
    last_login_at: '2026-12-12T16:10:00Z',
  },
  {
    id: 'u-auditor',
    organization_id: PREVIEW_ORG_ID,
    email: 'auditor@acme.sec',
    full_name: 'Neha Singh',
    role: 'auditor',
    team_ids: [],
    mfa_enabled: true,
    is_active: true,
    auth_provider: 'local',
    last_login_at: '2026-12-13T06:30:00Z',
  },
  {
    id: 'u-executive',
    organization_id: PREVIEW_ORG_ID,
    email: 'executive@acme.sec',
    full_name: 'Rohan Mehta',
    role: 'executive',
    team_ids: [],
    mfa_enabled: false,
    is_active: true,
    auth_provider: 'local',
    last_login_at: '2026-12-11T15:00:00Z',
  },
];

const INITIAL_AUDIT_LOGS: AuditLogEntry[] = [
  {
    id: 'aud-101',
    organization_id: PREVIEW_ORG_ID,
    actor_user_id: 'u-admin',
    actor_email: 'admin@acme.sec',
    action: 'auth.login.succeeded',
    target_type: 'user',
    target_id: 'u-admin',
    request_id: 'req-init-001',
    ip_address: '10.24.8.14',
    outcome: 'success',
    details: { mfa_method: 'totp' },
    created_at: '2026-12-13T08:12:00Z',
  },
  {
    id: 'aud-102',
    organization_id: PREVIEW_ORG_ID,
    actor_user_id: 'u-admin',
    actor_email: 'admin@acme.sec',
    action: 'user.role.changed',
    target_type: 'user',
    target_id: 'u-analyst',
    request_id: 'req-init-002',
    ip_address: '10.24.8.14',
    outcome: 'success',
    details: { target_email: 'analyst@acme.sec', previous_role: 'remediator', new_role: 'analyst' },
    created_at: '2026-12-13T07:50:00Z',
  },
  {
    id: 'aud-103',
    organization_id: PREVIEW_ORG_ID,
    actor_user_id: 'u-rem-platform',
    actor_email: 'remediator@acme.sec',
    action: 'permission.denied',
    target_type: 'team',
    target_id: TEAM_PAYMENTS_ID,
    request_id: 'req-init-003',
    ip_address: '10.24.12.9',
    outcome: 'denied',
    details: { reason: 'cross_team_idor', caller_role: 'remediator' },
    created_at: '2026-12-13T07:15:00Z',
  },
];

const INITIAL_ASSETS: AssetRecord[] = [
  {
    id: '33333333-3333-4333-8333-333333333301',
    organization_id: PREVIEW_ORG_ID,
    owner_team_id: TEAM_PLATFORM_ID,
    name: 'edge-api-gateway-01',
    type: 'host',
    hostname: 'gw-01.acme.sec',
    ip: '203.0.113.10',
    environment: 'prod',
    criticality: 5,
    internet_exposed: true,
    tags: { tier: 'edge', region: 'ap-south-1', compliance: 'pci-dss' },
    created_at: '2026-11-20T09:15:00Z',
    updated_at: '2026-12-12T14:30:00Z',
    deleted_at: null,
  },
  {
    id: '33333333-3333-4333-8333-333333333302',
    organization_id: PREVIEW_ORG_ID,
    owner_team_id: TEAM_PLATFORM_ID,
    name: 'sso-identity-portal',
    type: 'application',
    hostname: 'id.acme.sec',
    ip: '203.0.113.14',
    environment: 'prod',
    criticality: 5,
    internet_exposed: true,
    tags: { service: 'iam', auth: 'oidc', owner: 'secops' },
    created_at: '2026-11-21T11:00:00Z',
    updated_at: '2026-12-11T16:45:00Z',
    deleted_at: null,
  },
  {
    id: '33333333-3333-4333-8333-333333333303',
    organization_id: PREVIEW_ORG_ID,
    owner_team_id: TEAM_PAYMENTS_ID,
    name: 'card-settlement-api',
    type: 'application',
    hostname: 'settlement.payments.internal',
    ip: '10.24.40.12',
    environment: 'prod',
    criticality: 5,
    internet_exposed: false,
    tags: { pci_scope: 'cde', runtime: 'python', tier: 'core' },
    created_at: '2026-11-22T08:40:00Z',
    updated_at: '2026-12-12T09:10:00Z',
    deleted_at: null,
  },
  {
    id: '33333333-3333-4333-8333-333333333304',
    organization_id: PREVIEW_ORG_ID,
    owner_team_id: TEAM_PAYMENTS_ID,
    name: 'ledger-reconciler-job',
    type: 'container',
    hostname: 'reconciler.staging.internal',
    ip: '10.24.42.88',
    environment: 'staging',
    criticality: 3,
    internet_exposed: false,
    tags: { orchestrator: 'eks', namespace: 'payments-stg' },
    created_at: '2026-11-25T13:20:00Z',
    updated_at: '2026-12-10T18:05:00Z',
    deleted_at: null,
  },
  {
    id: '33333333-3333-4333-8333-333333333305',
    organization_id: PREVIEW_ORG_ID,
    owner_team_id: TEAM_CLOUD_ID,
    name: 'prod-eks-control-plane',
    type: 'cloud_resource',
    hostname: 'eks-prod.ap-south-1.acme.internal',
    ip: '10.24.1.5',
    environment: 'prod',
    criticality: 4,
    internet_exposed: false,
    tags: { cloud: 'aws', account: 'prod-core', compliance: 'soc2' },
    created_at: '2026-11-27T10:00:00Z',
    updated_at: '2026-12-13T06:20:00Z',
    deleted_at: null,
  },
  {
    id: '33333333-3333-4333-8333-333333333306',
    organization_id: PREVIEW_ORG_ID,
    owner_team_id: TEAM_CLOUD_ID,
    name: 'dev-artifact-registry',
    type: 'cloud_resource',
    hostname: 'registry.dev.internal',
    ip: '10.24.99.20',
    environment: 'dev',
    criticality: 2,
    internet_exposed: false,
    tags: { cloud: 'aws', lifecycle: 'ephemeral' },
    created_at: '2026-12-01T15:30:00Z',
    updated_at: '2026-12-09T11:50:00Z',
    deleted_at: null,
  },
];

const INITIAL_SCANS: ScanRecord[] = [
  {
    id: '44444444-4444-4444-8444-444444444401',
    organization_id: PREVIEW_ORG_ID,
    owner_team_id: TEAM_PLATFORM_ID,
    uploaded_by_user_id: 'u-admin',
    scanner: 'nessus',
    scan_type: 'full',
    default_environment: 'prod',
    status: 'completed',
    original_filename: 'weekly-perimeter-baseline.nessus',
    file_sha256: 'a94a8fe5ccb19ba61c4c0873d391e987982fbbd3f4e0c8a1b5f9d7e3a2c1b001',
    file_size_bytes: 48240,
    total_records: 2,
    new_count: 2,
    updated_count: 0,
    reopened_count: 0,
    possibly_fixed_count: 0,
    failed_count: 0,
    assets_created_count: 0,
    error_log: [],
    celery_task_id: 'celery-44444401',
    started_at: '2026-12-10T04:00:05Z',
    completed_at: '2026-12-10T04:00:19Z',
    created_at: '2026-12-10T04:00:00Z',
    updated_at: '2026-12-10T04:00:19Z',
  },
  {
    id: '44444444-4444-4444-8444-444444444402',
    organization_id: PREVIEW_ORG_ID,
    owner_team_id: TEAM_PAYMENTS_ID,
    uploaded_by_user_id: 'u-admin',
    scanner: 'sarif',
    scan_type: 'full',
    default_environment: 'prod',
    status: 'completed',
    original_filename: 'semgrep-settlement-baseline.sarif',
    file_sha256: 'c2e6f1907a1488d21b9a0245e78c1d4a7b3290e5c8f2b713d4a96c1f2e40b002',
    file_size_bytes: 19412,
    total_records: 1,
    new_count: 1,
    updated_count: 0,
    reopened_count: 0,
    possibly_fixed_count: 0,
    failed_count: 0,
    assets_created_count: 0,
    error_log: [],
    celery_task_id: 'celery-44444402',
    started_at: '2026-12-11T11:15:02Z',
    completed_at: '2026-12-11T11:15:09Z',
    created_at: '2026-12-11T11:15:00Z',
    updated_at: '2026-12-11T11:15:09Z',
  },
  {
    id: '44444444-4444-4444-8444-444444444403',
    organization_id: PREVIEW_ORG_ID,
    owner_team_id: TEAM_CLOUD_ID,
    uploaded_by_user_id: 'u-analyst',
    scanner: 'trivy',
    scan_type: 'incremental',
    default_environment: 'prod',
    status: 'completed_with_errors',
    original_filename: 'eks-runtime-trivy.json',
    file_sha256: 'e7d8b41c2390af654e98c1032b4f78d1c2e390a45b6f7812c9d0e1f2a3b4c003',
    file_size_bytes: 31820,
    total_records: 2,
    new_count: 1,
    updated_count: 0,
    reopened_count: 0,
    possibly_fixed_count: 0,
    failed_count: 1,
    assets_created_count: 0,
    error_log: [
      {
        record_index: 2,
        message: 'Trivy vulnerability missing VulnerabilityID.',
        context: 'prod-eks-control-plane (kube-proxy)',
      },
    ],
    celery_task_id: 'celery-44444403',
    started_at: '2026-12-12T17:40:04Z',
    completed_at: '2026-12-12T17:40:14Z',
    created_at: '2026-12-12T17:40:00Z',
    updated_at: '2026-12-12T17:40:14Z',
  },
];

const INITIAL_FINDINGS: IngestedFindingSummary[] = [
  {
    id: '55555555-5555-4555-8555-555555555501',
    organization_id: PREVIEW_ORG_ID,
    asset_id: '33333333-3333-4333-8333-333333333301',
    asset_name: 'edge-api-gateway-01',
    vulnerability_external_id: 'CVE-2023-4863',
    title: 'TLS 1.0 / 1.1 Deprecated Protocol Enabled',
    scanner: 'nessus',
    status: 'fixed',
    severity: 'high',
    port: 443,
    protocol: 'tcp',
    location: 'https:443/tcp',
    evidence: 'Remediated in change ticket CHG-4418',
    first_seen_at: '2026-12-01T04:00:00Z',
    last_seen_at: '2026-12-10T04:00:19Z',
    last_scan_id: '44444444-4444-4444-8444-444444444401',
    reopened_count: 0,
  },
  {
    id: '55555555-5555-4555-8555-555555555502',
    organization_id: PREVIEW_ORG_ID,
    asset_id: '33333333-3333-4333-8333-333333333301',
    asset_name: 'edge-api-gateway-01',
    vulnerability_external_id: 'NESSUS-70658',
    title: 'SSH Server CBC Mode Ciphers Enabled',
    scanner: 'nessus',
    status: 'open',
    severity: 'medium',
    port: 22,
    protocol: 'tcp',
    location: 'ssh:22/tcp',
    evidence: 'aes128-cbc accepted during key exchange',
    first_seen_at: '2026-12-10T04:00:19Z',
    last_seen_at: '2026-12-10T04:00:19Z',
    last_scan_id: '44444444-4444-4444-8444-444444444401',
    reopened_count: 0,
  },
  {
    id: '55555555-5555-4555-8555-555555555503',
    organization_id: PREVIEW_ORG_ID,
    asset_id: '33333333-3333-4333-8333-333333333303',
    asset_name: 'card-settlement-api',
    vulnerability_external_id: 'SARIF-python.sqlalchemy.security.raw-sql-format',
    title: 'Potential SQL Injection via formatted SQL query',
    scanner: 'sarif',
    status: 'open',
    severity: 'high',
    port: null,
    protocol: null,
    location: 'app/repositories/ledger.py:74',
    evidence: 'Formatted SQL query detected in ledger lookup endpoint.',
    first_seen_at: '2026-12-11T11:15:09Z',
    last_seen_at: '2026-12-11T11:15:09Z',
    last_scan_id: '44444444-4444-4444-8444-444444444402',
    reopened_count: 0,
  },
  {
    id: '55555555-5555-4555-8555-555555555504',
    organization_id: PREVIEW_ORG_ID,
    asset_id: '33333333-3333-4333-8333-333333333305',
    asset_name: 'prod-eks-control-plane',
    vulnerability_external_id: 'CVE-2024-21626',
    title: 'runc container breakout via leaked file descriptor',
    scanner: 'trivy',
    status: 'in_progress',
    severity: 'critical',
    port: null,
    protocol: null,
    location: 'prod-eks-control-plane (runc@1.1.9)',
    evidence: 'Installed: 1.1.9; Fixed: 1.1.12',
    first_seen_at: '2026-12-12T17:40:14Z',
    last_seen_at: '2026-12-12T17:40:14Z',
    last_scan_id: '44444444-4444-4444-8444-444444444403',
    reopened_count: 0,
  },
];

export const PREVIEW_ACCOUNTS: readonly PreviewAccountSeed[] = [
  {
    email: 'admin@acme.sec',
    fullName: 'Ananya Rao',
    role: 'admin',
    mfaEnabled: true,
    teamNames: ['Platform Security'],
  },
  {
    email: 'analyst@acme.sec',
    fullName: 'Karan Verma',
    role: 'analyst',
    mfaEnabled: false,
    teamNames: ['Platform Security', 'Cloud Infrastructure'],
  },
  {
    email: 'remediator@acme.sec',
    fullName: 'Dev Patel',
    role: 'remediator',
    mfaEnabled: false,
    teamNames: ['Platform Security'],
  },
  {
    email: 'auditor@acme.sec',
    fullName: 'Neha Singh',
    role: 'auditor',
    mfaEnabled: true,
    teamNames: ['Org-wide Read-Only'],
  },
  {
    email: 'executive@acme.sec',
    fullName: 'Rohan Mehta',
    role: 'executive',
    mfaEnabled: false,
    teamNames: ['Dashboards Only'],
  },
];

const PREVIEW_TOTP_CODE = '482910';
const INITIAL_RECOVERY_CODES = [
  'K7M2-P9Q4',
  'R4T8-W2X6',
  'N5V3-Z8B2',
  'H6J9-C4D7',
  'F3G8-L5M9',
  'Q2W6-Y8K3',
  'T9X4-V7N2',
  'B8C5-P3R6',
];

function nextRequestId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `req-${Date.now().toString(36)}`;
}

function shouldAutostartAdmin(): boolean {
  if (typeof window === 'undefined') return false;
  return new URLSearchParams(window.location.search).get('autostart') === '1';
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const apiBase = getConfiguredApiBaseUrl();
  const authMode: 'live' | 'preview' = apiBase ? 'live' : 'preview';

  // Access token is stored strictly in React memory (never localStorage or sessionStorage).
  const [accessToken, setAccessToken] = useState<string | null>(() =>
    shouldAutostartAdmin() ? 'preview.jwt.autostart' : null,
  );
  const [user, setUser] = useState<UserSummary | null>(() =>
    shouldAutostartAdmin() ? INITIAL_USERS[0]! : null,
  );
  const [pendingMfa, setPendingMfa] = useState<PendingMfaChallenge | null>(null);

  const [users, setUsers] = useState<UserSummary[]>(INITIAL_USERS);
  const [teams] = useState<TeamRecord[]>(INITIAL_TEAMS);
  const [assets, setAssets] = useState<AssetRecord[]>(INITIAL_ASSETS);
  const [scans, setScans] = useState<ScanRecord[]>(INITIAL_SCANS);
  const [findings, setFindings] = useState<IngestedFindingSummary[]>(INITIAL_FINDINGS);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>(INITIAL_AUDIT_LOGS);
  const [failedAttempts, setFailedAttempts] = useState<Record<string, number>>({});
  const [usedRecoveryCodes, setUsedRecoveryCodes] = useState<string[]>([]);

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

      if (authMode === 'live') {
        const resp = await fetch(`${apiBase}/api/v1/auth/login`, {
          method: 'POST',
          credentials: 'include',
          headers: {
            'Content-Type': 'application/json',
            'X-Request-ID': nextRequestId(),
          },
          body: JSON.stringify({ email: normalized, password }),
        });
        const data: unknown = await resp.json().catch(() => null);
        if (!resp.ok) {
          const envelope = parseErrorEnvelope(data, resp.headers.get('X-Request-ID'));
          throw new Error(envelope.error.message);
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

      // Deterministic preview mode with lockout, MFA challenge, and audit logging
      const target = users.find((u) => u.email === normalized);
      const currentFails = failedAttempts[normalized] ?? 0;

      if (currentFails >= 5) {
        appendAudit({
          organization_id: target?.organization_id ?? PREVIEW_ORG_ID,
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
          organization_id: target?.organization_id ?? PREVIEW_ORG_ID,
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
          previewHintCode: PREVIEW_TOTP_CODE,
        });
        return { mfaRequired: true };
      }

      const now = new Date().toISOString();
      const updatedUser: UserSummary = { ...target, last_login_at: now };
      setUsers((prev) => prev.map((u) => (u.id === target.id ? updatedUser : u)));
      setAccessToken(`preview.jwt.${target.role}.${Date.now()}`);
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
    [apiBase, appendAudit, authMode, failedAttempts, users],
  );

  const verifyMfa = useCallback(
    async (code: string): Promise<void> => {
      if (!pendingMfa) {
        throw new Error('No active MFA challenge.');
      }
      const cleaned = code.trim().toUpperCase();

      if (authMode === 'live') {
        const resp = await fetch(`${apiBase}/api/v1/auth/mfa/verify`, {
          method: 'POST',
          credentials: 'include',
          headers: {
            'Content-Type': 'application/json',
            'X-Request-ID': nextRequestId(),
          },
          body: JSON.stringify({
            mfa_challenge_token: pendingMfa.challengeToken,
            code: cleaned,
          }),
        });
        const data: unknown = await resp.json().catch(() => null);
        if (!resp.ok) {
          const envelope = parseErrorEnvelope(data, resp.headers.get('X-Request-ID'));
          throw new Error(envelope.error.message);
        }
        const parsed = data as LoginResponse;
        setAccessToken(parsed.access_token);
        setUser(parsed.user);
        setPendingMfa(null);
        return;
      }

      const target = users.find((u) => u.email === pendingMfa.email);
      if (!target) {
        throw new Error('MFA verification could not be completed.');
      }

      const isTotp = cleaned === PREVIEW_TOTP_CODE;
      const isRecovery =
        INITIAL_RECOVERY_CODES.includes(cleaned) && !usedRecoveryCodes.includes(cleaned);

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
      setAccessToken(`preview.jwt.mfa.${target.role}.${Date.now()}`);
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
    [apiBase, appendAudit, authMode, pendingMfa, usedRecoveryCodes, users],
  );

  const cancelMfa = useCallback(() => {
    setPendingMfa(null);
  }, []);

  const logout = useCallback(async () => {
    const current = user;
    if (authMode === 'live') {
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
  }, [apiBase, appendAudit, authMode, user]);

  const refreshAccessToken = useCallback(async () => {
    if (authMode === 'live') {
      const resp = await fetch(`${apiBase}/api/v1/auth/refresh`, {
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
        const envelope = parseErrorEnvelope(data, resp.headers.get('X-Request-ID'));
        throw new Error(envelope.error.message);
      }
      const parsed = data as { access_token: string; user: UserSummary };
      setAccessToken(parsed.access_token);
      setUser(parsed.user);
      return;
    }

    if (user) {
      setAccessToken(`preview.jwt.rotated.${user.role}.${Date.now()}`);
    }
  }, [apiBase, authMode, user]);

  const enrollMfa = useCallback(async (): Promise<MfaEnrollResponse> => {
    if (!user) throw new Error('Authentication required.');

    if (authMode === 'live' && accessToken) {
      const resp = await fetch(`${apiBase}/api/v1/auth/mfa/enroll`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'X-Request-ID': nextRequestId(),
        },
      });
      const data: unknown = await resp.json().catch(() => null);
      if (!resp.ok) {
        const envelope = parseErrorEnvelope(data, resp.headers.get('X-Request-ID'));
        throw new Error(envelope.error.message);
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
      recovery_codes: [...INITIAL_RECOVERY_CODES],
    };
  }, [accessToken, apiBase, appendAudit, authMode, user]);

  const confirmMfaEnrollment = useCallback(
    async (code: string): Promise<void> => {
      if (!user) throw new Error('Authentication required.');

      if (authMode === 'live' && accessToken) {
        const resp = await fetch(`${apiBase}/api/v1/auth/mfa/confirm`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${accessToken}`,
            'Content-Type': 'application/json',
            'X-Request-ID': nextRequestId(),
          },
          body: JSON.stringify({ code }),
        });
        const data: unknown = await resp.json().catch(() => null);
        if (!resp.ok) {
          const envelope = parseErrorEnvelope(data, resp.headers.get('X-Request-ID'));
          throw new Error(envelope.error.message);
        }
        setUser({ ...user, mfa_enabled: true });
        return;
      }

      if (code.trim() !== PREVIEW_TOTP_CODE) {
        throw new Error('Invalid 6-digit TOTP code. Use 482910 in preview mode.');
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
    [accessToken, apiBase, appendAudit, authMode, user],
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
    [appendAudit, user, users],
  );

  const updateUserRole = useCallback(
    async (userId: string, newRole: Role): Promise<void> => {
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
    [appendAudit, user, users],
  );

  const updateUserStatus = useCallback(
    async (userId: string, isActive: boolean): Promise<void> => {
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
    [appendAudit, user, users],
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

      if (authMode === 'live' && accessToken) {
        const resp = await fetch(`${apiBase}/api/v1/assets`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${accessToken}`,
            'Content-Type': 'application/json',
            'X-Request-ID': nextRequestId(),
          },
          body: JSON.stringify(payload),
        });
        const data: unknown = await resp.json().catch(() => null);
        if (!resp.ok) {
          const envelope = parseErrorEnvelope(data, resp.headers.get('X-Request-ID'));
          throw new Error(envelope.error.message);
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
    [accessToken, apiBase, appendAudit, assets, authMode, user],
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

      if (authMode === 'live' && accessToken) {
        const resp = await fetch(`${apiBase}/api/v1/assets/${assetId}`, {
          method: 'PATCH',
          headers: {
            Authorization: `Bearer ${accessToken}`,
            'Content-Type': 'application/json',
            'X-Request-ID': nextRequestId(),
          },
          body: JSON.stringify(payload),
        });
        const data: unknown = await resp.json().catch(() => null);
        if (!resp.ok) {
          const envelope = parseErrorEnvelope(data, resp.headers.get('X-Request-ID'));
          throw new Error(envelope.error.message);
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
    [accessToken, apiBase, appendAudit, assets, authMode, user],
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

      if (authMode === 'live' && accessToken) {
        const resp = await fetch(`${apiBase}/api/v1/assets/${assetId}`, {
          method: 'DELETE',
          headers: {
            Authorization: `Bearer ${accessToken}`,
            'X-Request-ID': nextRequestId(),
          },
        });
        const data: unknown = await resp.json().catch(() => null);
        if (!resp.ok) {
          const envelope = parseErrorEnvelope(data, resp.headers.get('X-Request-ID'));
          throw new Error(envelope.error.message);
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
    [accessToken, apiBase, appendAudit, assets, authMode, user],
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

      if (authMode === 'live' && accessToken) {
        const formData = new FormData();
        const upload =
          file ?? new File([csvText], 'assets-import.csv', { type: 'text/csv;charset=utf-8' });
        formData.append('file', upload);
        const resp = await fetch(`${apiBase}/api/v1/assets/import`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${accessToken}`,
            'X-Request-ID': nextRequestId(),
          },
          body: formData,
        });
        const data: unknown = await resp.json().catch(() => null);
        if (!resp.ok) {
          const envelope = parseErrorEnvelope(data, resp.headers.get('X-Request-ID'));
          throw new Error(envelope.error.message);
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
    [accessToken, apiBase, appendAudit, assets, authMode, teams, user],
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

      if (authMode === 'live' && accessToken) {
        onProgress?.({ percent: 20, stage: 'Uploading scan file to isolated storage' });
        const formData = new FormData();
        const upload =
          input.file ?? new File([input.content], input.filename, { type: 'text/plain;charset=utf-8' });
        formData.append('file', upload);
        formData.append('scanner', input.scanner);
        formData.append('owner_team_id', input.ownerTeamId);
        formData.append('scan_type', input.scanType);
        formData.append('default_environment', input.defaultEnvironment);

        const uploadResp = await fetch(`${apiBase}/api/v1/scans/upload`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${accessToken}`,
            'X-Request-ID': nextRequestId(),
          },
          body: formData,
        });
        const uploadData: unknown = await uploadResp.json().catch(() => null);
        if (!uploadResp.ok) {
          const envelope = parseErrorEnvelope(uploadData, uploadResp.headers.get('X-Request-ID'));
          throw new Error(envelope.error.message);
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
              Authorization: `Bearer ${accessToken}`,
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
    [accessToken, apiBase, appendAudit, assets, authMode, findings, user],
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
      previewAccounts: PREVIEW_ACCOUNTS,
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
