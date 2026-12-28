import type { KavachApiClient } from './client';
import type {
  ActAsStartInput,
  ActingSessionState,
  PlatformAlertAckResponse,
  PlatformAlertListResponse,
  PlatformAuditLogListResponse,
  PlatformTenantCounts,
  PlatformTenantHealth,
  PlatformTenantListResponse,
  TenantFirstAdminInput,
  TenantInviteListResponse,
  TenantInviteResponse,
  TenantOnboardInput,
  TenantOnboardResult,
  TenantResponse,
  TenantSoftDeleteResult,
  TenantUpdateInput,
  UserSummary,
} from '../types/api';

export async function listPlatformTenants(
  apiClient: KavachApiClient,
): Promise<PlatformTenantListResponse> {
  return apiClient.requestJson<PlatformTenantListResponse>('/api/v1/platform/tenants');
}

export async function onboardPlatformTenant(
  apiClient: KavachApiClient,
  payload: TenantOnboardInput,
): Promise<TenantOnboardResult> {
  return apiClient.requestJson<TenantOnboardResult>('/api/v1/tenants', {
    method: 'POST',
    json: {
      name: payload.name.trim(),
      slug: payload.slug.trim().toLowerCase(),
      admin_email: payload.admin_email.trim().toLowerCase(),
      admin_full_name: payload.admin_full_name.trim(),
    },
  });
}

export async function updatePlatformTenant(
  apiClient: KavachApiClient,
  tenantId: string,
  payload: TenantUpdateInput,
): Promise<TenantResponse> {
  return apiClient.requestJson<TenantResponse>(`/api/v1/tenants/${encodeURIComponent(tenantId)}`, {
    method: 'PATCH',
    json: {
      ...(payload.name !== undefined ? { name: payload.name.trim() } : {}),
      ...(payload.slug !== undefined ? { slug: payload.slug.trim().toLowerCase() } : {}),
      ...(payload.status !== undefined ? { status: payload.status } : {}),
      ...(payload.reason?.trim() ? { reason: payload.reason.trim() } : {}),
    },
  });
}

export async function softDeletePlatformTenant(
  apiClient: KavachApiClient,
  tenantId: string,
  reason: string,
): Promise<TenantSoftDeleteResult> {
  return apiClient.requestJson<TenantSoftDeleteResult>(
    `/api/v1/tenants/${encodeURIComponent(tenantId)}`,
    {
      method: 'DELETE',
      json: { reason: reason.trim() },
    },
  );
}

export async function restorePlatformTenant(
  apiClient: KavachApiClient,
  tenantId: string,
  reason?: string,
): Promise<TenantResponse> {
  return apiClient.requestJson<TenantResponse>(
    `/api/v1/tenants/${encodeURIComponent(tenantId)}/restore`,
    {
      method: 'POST',
      json: reason?.trim() ? { reason: reason.trim() } : {},
    },
  );
}

export async function getPlatformTenantHealth(
  apiClient: KavachApiClient,
  tenantId: string,
): Promise<PlatformTenantHealth> {
  return apiClient.requestJson<PlatformTenantHealth>(
    `/api/v1/platform/tenants/${encodeURIComponent(tenantId)}/health`,
  );
}

export async function createTenantFirstAdmin(
  apiClient: KavachApiClient,
  tenantId: string,
  payload: TenantFirstAdminInput,
): Promise<UserSummary> {
  return apiClient.requestJson<UserSummary>(
    `/api/v1/tenants/${encodeURIComponent(tenantId)}/first-admin`,
    {
      method: 'POST',
      json: {
        email: payload.email.trim().toLowerCase(),
        full_name: payload.full_name.trim(),
        password: payload.password,
        must_change_password: payload.must_change_password,
      },
    },
  );
}

export async function listPlatformTenantInvites(
  apiClient: KavachApiClient,
  tenantId: string,
): Promise<TenantInviteListResponse> {
  return apiClient.requestJson<TenantInviteListResponse>(
    `/api/v1/tenants/${encodeURIComponent(tenantId)}/invites`,
  );
}

export async function resendPlatformTenantInvite(
  apiClient: KavachApiClient,
  tenantId: string,
  inviteId: string,
): Promise<TenantInviteResponse> {
  return apiClient.requestJson<TenantInviteResponse>(
    `/api/v1/tenants/${encodeURIComponent(tenantId)}/invites/${encodeURIComponent(inviteId)}/resend`,
    { method: 'POST' },
  );
}

export async function suspendPlatformTenant(
  apiClient: KavachApiClient,
  tenantId: string,
  reason: string,
): Promise<PlatformTenantCounts> {
  return apiClient.requestJson<PlatformTenantCounts>(
    `/api/v1/platform/tenants/${encodeURIComponent(tenantId)}/suspend`,
    {
      method: 'POST',
      json: { reason: reason.trim() },
    },
  );
}

export async function reactivatePlatformTenant(
  apiClient: KavachApiClient,
  tenantId: string,
  reason?: string,
): Promise<PlatformTenantCounts> {
  return apiClient.requestJson<PlatformTenantCounts>(
    `/api/v1/platform/tenants/${encodeURIComponent(tenantId)}/reactivate`,
    {
      method: 'POST',
      json: reason?.trim() ? { reason: reason.trim() } : {},
    },
  );
}

export async function startPlatformActingSession(
  apiClient: KavachApiClient,
  payload: ActAsStartInput,
): Promise<ActingSessionState> {
  return apiClient.requestJson<ActingSessionState>('/api/v1/platform/act-as', {
    method: 'POST',
    json: {
      tenant_id: payload.tenant_id,
      reason: payload.reason.trim(),
      read_only: payload.read_only,
    },
  });
}

export async function exitPlatformActingSession(
  apiClient: KavachApiClient,
  actingSessionId?: string | null,
): Promise<{ ended: boolean; acting_session_id: string | null }> {
  const qs = actingSessionId
    ? `?acting_session_id=${encodeURIComponent(actingSessionId)}`
    : '';
  return apiClient.requestJson<{ ended: boolean; acting_session_id: string | null }>(
    `/api/v1/platform/act-as/exit${qs}`,
    { method: 'POST' },
  );
}

export async function listPlatformAuditLogs(
  apiClient: KavachApiClient,
  params?: { targetTenantId?: string; action?: string; limit?: number; offset?: number },
): Promise<PlatformAuditLogListResponse> {
  const search = new URLSearchParams();
  if (params?.targetTenantId) search.set('target_tenant_id', params.targetTenantId);
  if (params?.action) search.set('action', params.action);
  if (params?.limit) search.set('limit', String(params.limit));
  if (params?.offset) search.set('offset', String(params.offset));
  const qs = search.toString();
  return apiClient.requestJson<PlatformAuditLogListResponse>(
    `/api/v1/platform/audit-logs${qs ? `?${qs}` : ''}`,
  );
}

export async function listPlatformAlerts(
  apiClient: KavachApiClient,
  unacknowledgedOnly = false,
): Promise<PlatformAlertListResponse> {
  const qs = unacknowledgedOnly ? '?unacknowledged_only=true' : '';
  return apiClient.requestJson<PlatformAlertListResponse>(`/api/v1/platform/alerts${qs}`);
}

export async function acknowledgePlatformAlert(
  apiClient: KavachApiClient,
  alertId: string,
): Promise<PlatformAlertAckResponse> {
  return apiClient.requestJson<PlatformAlertAckResponse>(
    `/api/v1/platform/alerts/${encodeURIComponent(alertId)}/acknowledge`,
    { method: 'POST' },
  );
}
