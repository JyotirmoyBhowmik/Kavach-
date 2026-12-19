import type { KavachApiClient } from './client';
import type {
  AgentlessEngine,
  ScanControlStatus,
  ScanJobRecord,
  ScanJobTriggerPayload,
  ScanScheduleCreatePayload,
  ScanScheduleRecord,
  ScanScopeApprovePayload,
  ScanScopeCreatePayload,
  ScanScopeRecord,
} from '../types/api';
import { ALWAYS_FORBIDDEN_CIDR_DEFAULTS } from '../lib/agentlessDomain';

export async function getAgentlessControlsApi(
  client: KavachApiClient,
): Promise<ScanControlStatus> {
  return client.requestJson<ScanControlStatus>('/api/v1/agentless/controls', { method: 'GET' });
}

export async function toggleTenantKillSwitchApi(
  client: KavachApiClient,
  payload: { active: boolean; reason?: string },
): Promise<ScanControlStatus> {
  return client.requestJson<ScanControlStatus>('/api/v1/agentless/controls/tenant-kill-switch', {
    method: 'POST',
    json: payload,
  });
}

export async function toggleGlobalKillSwitchApi(
  client: KavachApiClient,
  payload: { active: boolean; reason?: string },
): Promise<ScanControlStatus> {
  return client.requestJson<ScanControlStatus>('/api/v1/agentless/controls/global-kill-switch', {
    method: 'POST',
    json: payload,
  });
}

export async function updateTenantDenylistApi(
  client: KavachApiClient,
  payload: { default_denylist_cidrs: string[]; default_denylist_hostnames: string[] },
): Promise<ScanControlStatus> {
  return client.requestJson<ScanControlStatus>('/api/v1/agentless/controls/denylist', {
    method: 'PUT',
    json: payload,
  });
}

export async function listScanScopesApi(
  client: KavachApiClient,
): Promise<{ items: ScanScopeRecord[]; total: number }> {
  return client.requestJson<{ items: ScanScopeRecord[]; total: number }>(
    '/api/v1/agentless/scopes',
    { method: 'GET' },
  );
}

export async function createScanScopeApi(
  client: KavachApiClient,
  payload: ScanScopeCreatePayload,
): Promise<ScanScopeRecord> {
  return client.requestJson<ScanScopeRecord>('/api/v1/agentless/scopes', {
    method: 'POST',
    json: payload,
  });
}

export async function approveScanScopeApi(
  client: KavachApiClient,
  scopeId: string,
  payload: ScanScopeApprovePayload,
): Promise<ScanScopeRecord> {
  return client.requestJson<ScanScopeRecord>(
    `/api/v1/agentless/scopes/${encodeURIComponent(scopeId)}/approve`,
    { method: 'POST', json: payload },
  );
}

export async function rejectScanScopeApi(
  client: KavachApiClient,
  scopeId: string,
  reason: string,
): Promise<ScanScopeRecord> {
  return client.requestJson<ScanScopeRecord>(
    `/api/v1/agentless/scopes/${encodeURIComponent(scopeId)}/reject`,
    { method: 'POST', json: { reason } },
  );
}

export async function revokeScanScopeApi(
  client: KavachApiClient,
  scopeId: string,
  reason: string,
): Promise<ScanScopeRecord> {
  return client.requestJson<ScanScopeRecord>(
    `/api/v1/agentless/scopes/${encodeURIComponent(scopeId)}/revoke`,
    { method: 'POST', json: { reason } },
  );
}

export async function listScanSchedulesApi(
  client: KavachApiClient,
): Promise<{ items: ScanScheduleRecord[]; total: number }> {
  return client.requestJson<{ items: ScanScheduleRecord[]; total: number }>(
    '/api/v1/agentless/schedules',
    { method: 'GET' },
  );
}

export async function createScanScheduleApi(
  client: KavachApiClient,
  payload: ScanScheduleCreatePayload,
): Promise<ScanScheduleRecord> {
  return client.requestJson<ScanScheduleRecord>('/api/v1/agentless/schedules', {
    method: 'POST',
    json: payload,
  });
}

export async function toggleScanScheduleApi(
  client: KavachApiClient,
  scheduleId: string,
  enabled: boolean,
): Promise<ScanScheduleRecord> {
  return client.requestJson<ScanScheduleRecord>(
    `/api/v1/agentless/schedules/${encodeURIComponent(scheduleId)}/toggle`,
    { method: 'POST', json: { enabled } },
  );
}

export async function listScanJobsApi(
  client: KavachApiClient,
): Promise<{ items: ScanJobRecord[]; total: number }> {
  return client.requestJson<{ items: ScanJobRecord[]; total: number }>(
    '/api/v1/agentless/jobs',
    { method: 'GET' },
  );
}

export async function triggerScanJobApi(
  client: KavachApiClient,
  payload: ScanJobTriggerPayload,
): Promise<ScanJobRecord> {
  return client.requestJson<ScanJobRecord>('/api/v1/agentless/jobs', {
    method: 'POST',
    json: payload,
  });
}

export interface PreviewAgentlessDataset {
  controls: ScanControlStatus;
  scopes: ScanScopeRecord[];
  schedules: ScanScheduleRecord[];
  jobs: ScanJobRecord[];
}

export function createInitialPreviewAgentlessState(
  tenantId: string,
  groupId: string,
  collectorId: string,
  actorEmail: string,
): PreviewAgentlessDataset {
  const now = new Date().toISOString();
  const expiresAt = new Date(Date.now() + 2 * 3_600_000).toISOString();
  const scopeId1 = 'sc-prod-internal-subnet';
  const scopeId2 = 'sc-container-registry';
  const defaultEngines: AgentlessEngine[] = ['nmap', 'nuclei'];

  return {
    controls: {
      tenant_id: tenantId,
      global_kill_switch: false,
      global_kill_switch_reason: null,
      global_kill_switch_activated_at: null,
      tenant_kill_switch: false,
      tenant_kill_switch_reason: null,
      tenant_kill_switch_activated_at: null,
      effective_kill_switch: false,
      default_denylist_cidrs: ['10.20.99.0/24'],
      default_denylist_hostnames: ['vault-core.internal'],
      always_forbidden_cidrs: [...ALWAYS_FORBIDDEN_CIDR_DEFAULTS],
    },
    scopes: [
      {
        id: scopeId1,
        tenant_id: tenantId,
        owner_group_id: groupId,
        name: 'Production Internal VPC Subnet',
        description: 'RFC1918 application & database tiers inside Northstar primary VPC.',
        cidrs: ['10.20.0.0/24'],
        hostnames: ['app-prod-01.internal', 'api-gw-01.internal'],
        container_images: [],
        filesystem_paths: [],
        allowlist_cidrs: [],
        denylist_cidrs: ['10.20.250.0/24'],
        allowlist_hostnames: [],
        denylist_hostnames: [],
        allow_public_targets: false,
        public_ownership_attestation: null,
        allowed_engines: defaultEngines,
        allow_intrusive_nuclei: false,
        max_rate_limit_rps: 25,
        max_concurrency: 5,
        scan_window: {
          always_open: false,
          allowed_days: [0, 1, 2, 3, 4, 5, 6],
          start_utc_hhmm: '01:00',
          end_utc_hhmm: '05:00',
        },
        status: 'approved',
        authorization_statement:
          'Authorized by Tenant Security Governance under Change Control CHG-4418 for weekly non-intrusive discovery.',
        created_by_email: actorEmail,
        approved_by_email: actorEmail,
        approved_at: now,
        rejection_reason: null,
        revoked_at: null,
        created_at: now,
        updated_at: now,
      },
      {
        id: scopeId2,
        tenant_id: tenantId,
        owner_group_id: groupId,
        name: 'Internal Container Images',
        description: 'Private registry container image scans via Trivy Apache-2.0 engine.',
        cidrs: [],
        hostnames: [],
        container_images: ['ghcr.io/northstar/settlement-worker'],
        filesystem_paths: ['/opt/kavach/images'],
        allowlist_cidrs: [],
        denylist_cidrs: [],
        allowlist_hostnames: [],
        denylist_hostnames: [],
        allow_public_targets: false,
        public_ownership_attestation: null,
        allowed_engines: ['trivy'],
        allow_intrusive_nuclei: false,
        max_rate_limit_rps: 10,
        max_concurrency: 2,
        scan_window: {
          always_open: true,
          allowed_days: [0, 1, 2, 3, 4, 5, 6],
          start_utc_hhmm: '00:00',
          end_utc_hhmm: '23:59',
        },
        status: 'pending_approval',
        authorization_statement: null,
        created_by_email: actorEmail,
        approved_by_email: null,
        approved_at: null,
        rejection_reason: null,
        revoked_at: null,
        created_at: now,
        updated_at: now,
      },
    ],
    schedules: [
      {
        id: 'sch-nightly-nmap',
        tenant_id: tenantId,
        scope_id: scopeId1,
        collector_id: collectorId,
        name: 'Nightly Nmap Service Discovery',
        engine: 'nmap',
        targets: {
          cidrs: ['10.20.0.0/24'],
          hostnames: ['app-prod-01.internal'],
          container_images: [],
          filesystem_paths: [],
        },
        options: { ports: '22,80,443,5432' },
        allow_intrusive: false,
        interval_minutes: 1440,
        rate_limit_rps: 20,
        concurrency: 4,
        enabled: true,
        next_run_at: expiresAt,
        last_run_at: now,
        created_at: now,
        updated_at: now,
      },
    ],
    jobs: [
      {
        id: 'job-nmap-001',
        tenant_id: tenantId,
        scope_id: scopeId1,
        collector_id: collectorId,
        schedule_id: 'sch-nightly-nmap',
        engine: 'nmap',
        targets: {
          cidrs: ['10.20.0.0/24'],
          hostnames: ['app-prod-01.internal'],
          container_images: [],
          filesystem_paths: [],
        },
        options: { ports: '22,80,443,5432' },
        allow_intrusive: false,
        rate_limit_rps: 20,
        concurrency: 4,
        status: 'completed',
        job_nonce: 'job_hmac_7b4f91e0a3c12',
        issued_at: now,
        expires_at: expiresAt,
        signed_envelope: { algorithm: 'hmac-sha256' },
        dispatched_at: now,
        started_at: now,
        completed_at: now,
        rejection_reason: null,
        error_message: null,
        findings_count: 3,
        scan_id: 'scan-nmap-001',
        requested_by_email: actorEmail,
        created_at: now,
        updated_at: now,
      },
      {
        id: 'job-nuclei-002',
        tenant_id: tenantId,
        scope_id: scopeId1,
        collector_id: collectorId,
        schedule_id: null,
        engine: 'nuclei',
        targets: {
          cidrs: [],
          hostnames: ['app-prod-01.internal'],
          container_images: [],
          filesystem_paths: [],
        },
        options: { exclude_tags: 'intrusive,dos,fuzz,bruteforce,exploit,rce' },
        allow_intrusive: false,
        rate_limit_rps: 15,
        concurrency: 3,
        status: 'completed',
        job_nonce: 'job_hmac_9c82d14e6b0a',
        issued_at: now,
        expires_at: expiresAt,
        signed_envelope: { algorithm: 'hmac-sha256' },
        dispatched_at: now,
        started_at: now,
        completed_at: now,
        rejection_reason: null,
        error_message: null,
        findings_count: 2,
        scan_id: 'scan-nuclei-002',
        requested_by_email: actorEmail,
        created_at: now,
        updated_at: now,
      },
    ],
  };
}
