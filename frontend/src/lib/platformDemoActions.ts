import type {
  ActAsStartInput,
  ActingSessionState,
  PlatformAlertEntry,
  PlatformAuditLogEntry,
  PlatformTenantCounts,
  PlatformTenantHealth,
  TenantOnboardInput,
  TenantOnboardResult,
  TenantSoftDeleteResult,
  TenantUpdateInput,
  UserSummary,
} from '../types/api';

export function buildDemoOnboardState(input: TenantOnboardInput, user: UserSummary) {
  const now = new Date().toISOString();
  const newTenantId = `tenant-${Date.now().toString(36)}`;
  const slug = input.slug.trim().toLowerCase();
  const createdTenant: PlatformTenantCounts = {
    id: newTenantId,
    name: input.name.trim(),
    slug,
    is_active: true,
    status: 'active',
    suspended_at: null,
    suspended_reason: null,
    user_count: 1,
    asset_count: 0,
    agent_count: 0,
    open_finding_count: 0,
    created_at: now,
    updated_at: now,
  };
  const auditEntry: PlatformAuditLogEntry = {
    id: `paud-${Date.now().toString(36)}`,
    actor_user_id: user.id,
    actor_email: user.email,
    target_tenant_id: newTenantId,
    acting_session_id: null,
    action: 'tenant.onboarded',
    target_type: 'tenant',
    target_id: newTenantId,
    reason: null,
    read_only: null,
    http_method: 'POST',
    http_path: '/api/v1/tenants',
    request_id: null,
    ip_address: '127.0.0.1',
    outcome: 'success',
    details: { slug },
    created_at: now,
  };
  const onboardResult: TenantOnboardResult = {
    tenant: {
      id: newTenantId,
      name: createdTenant.name,
      slug,
      is_active: true,
      status: 'active',
      settings: {},
      created_at: now,
      updated_at: now,
    },
    default_domain_id: `dom-${newTenantId}`,
    default_group_id: `grp-${newTenantId}`,
    invite: {
      id: `inv-${Date.now().toString(36)}`,
      tenant_id: newTenantId,
      email: input.admin_email.trim().toLowerCase(),
      full_name: input.admin_full_name.trim(),
      role: 'admin',
      invite_url: `${window.location.origin}/accept-invite?token=demo-invite-${newTenantId}`,
      expires_at: new Date(Date.now() + 72 * 3600_000).toISOString(),
      accepted_at: null,
      created_at: now,
    },
  };
  return { createdTenant, auditEntry, onboardResult };
}

export function buildDemoSuspendState(
  existing: PlatformTenantCounts,
  reason: string,
  user: UserSummary,
  actingSessionId: string | null,
) {
  const now = new Date().toISOString();
  const cleanReason = reason.trim();
  const updated: PlatformTenantCounts = {
    ...existing,
    is_active: false,
    status: 'suspended',
    suspended_at: now,
    suspended_reason: cleanReason,
    updated_at: now,
  };
  const alert: PlatformAlertEntry = {
    id: `palert-${Date.now().toString(36)}`,
    alert_type: 'tenant.suspended',
    severity: 'high',
    title: `Tenant suspended: ${updated.name}`,
    detail: `${user.email} suspended ${updated.slug}. Reason: ${cleanReason}`,
    actor_user_id: user.id,
    actor_email: user.email,
    target_tenant_id: existing.id,
    acting_session_id: null,
    acknowledged_at: null,
    acknowledged_by_user_id: null,
    created_at: now,
  };
  const auditEntry: PlatformAuditLogEntry = {
    id: `paud-${Date.now().toString(36)}`,
    actor_user_id: user.id,
    actor_email: user.email,
    target_tenant_id: existing.id,
    acting_session_id: actingSessionId,
    action: 'tenant.suspended',
    target_type: 'tenant',
    target_id: existing.id,
    reason: cleanReason,
    read_only: null,
    http_method: 'POST',
    http_path: `/api/v1/platform/tenants/${existing.id}/suspend`,
    request_id: null,
    ip_address: '127.0.0.1',
    outcome: 'success',
    details: { tenant_slug: updated.slug },
    created_at: now,
  };
  return { updated, alert, auditEntry };
}

export function buildDemoReactivateState(
  existing: PlatformTenantCounts,
  reason: string | undefined,
  user: UserSummary,
  actingSessionId: string | null,
) {
  const now = new Date().toISOString();
  const updated: PlatformTenantCounts = {
    ...existing,
    is_active: true,
    status: 'active',
    suspended_at: null,
    suspended_reason: null,
    updated_at: now,
  };
  const auditEntry: PlatformAuditLogEntry = {
    id: `paud-${Date.now().toString(36)}`,
    actor_user_id: user.id,
    actor_email: user.email,
    target_tenant_id: existing.id,
    acting_session_id: actingSessionId,
    action: 'tenant.reactivated',
    target_type: 'tenant',
    target_id: existing.id,
    reason: (reason ?? 'Operator reactivation').trim(),
    read_only: null,
    http_method: 'POST',
    http_path: `/api/v1/platform/tenants/${existing.id}/reactivate`,
    request_id: null,
    ip_address: '127.0.0.1',
    outcome: 'success',
    details: { tenant_slug: updated.slug },
    created_at: now,
  };
  return { updated, auditEntry };
}

export function buildDemoActingStartState(
  target: PlatformTenantCounts,
  input: ActAsStartInput,
  user: UserSummary,
) {
  const now = new Date();
  const expiresAt = new Date(now.getTime() + 30 * 60_000).toISOString();
  const sessionState: ActingSessionState = {
    acting_session_id: `act-${Date.now().toString(36)}`,
    acting_token: `demo.acting.${target.slug}.${String(Date.now())}`,
    target_tenant_id: target.id,
    target_tenant_name: target.name,
    target_tenant_slug: target.slug,
    reason: input.reason.trim(),
    read_only: input.read_only,
    expires_at: expiresAt,
    expires_in: 1800,
    actor_user_id: user.id,
    actor_email: user.email,
  };
  const alert: PlatformAlertEntry = {
    id: `palert-${Date.now().toString(36)}`,
    alert_type: 'platform.act_as.started',
    severity: input.read_only ? 'medium' : 'high',
    title: `Acting session started on ${target.name} (${input.read_only ? 'read-only' : 'read-write'})`,
    detail: `${user.email} entered ${target.slug}. Reason: ${input.reason.trim()}`,
    actor_user_id: user.id,
    actor_email: user.email,
    target_tenant_id: target.id,
    acting_session_id: sessionState.acting_session_id,
    acknowledged_at: null,
    acknowledged_by_user_id: null,
    created_at: now.toISOString(),
  };
  const auditEntry: PlatformAuditLogEntry = {
    id: `paud-${Date.now().toString(36)}`,
    actor_user_id: user.id,
    actor_email: user.email,
    target_tenant_id: target.id,
    acting_session_id: sessionState.acting_session_id,
    action: 'platform.act_as.started',
    target_type: 'acting_session',
    target_id: sessionState.acting_session_id,
    reason: input.reason.trim(),
    read_only: input.read_only,
    http_method: 'POST',
    http_path: '/api/v1/platform/act-as',
    request_id: null,
    ip_address: '127.0.0.1',
    outcome: 'success',
    details: { target_tenant_slug: target.slug },
    created_at: now.toISOString(),
  };
  return { sessionState, alert, auditEntry };
}

export function buildDemoTenantUpdateState(
  existing: PlatformTenantCounts,
  payload: TenantUpdateInput,
  user: UserSummary,
) {
  const now = new Date().toISOString();
  const nextStatus = payload.status ?? existing.status;
  const updated: PlatformTenantCounts = {
    ...existing,
    name: payload.name?.trim() || existing.name,
    slug: payload.slug?.trim().toLowerCase() || existing.slug,
    status: nextStatus,
    is_active: nextStatus === 'active',
    suspended_at: nextStatus === 'suspended' ? (existing.suspended_at ?? now) : null,
    suspended_reason:
      nextStatus === 'suspended' ? payload.reason?.trim() || existing.suspended_reason : null,
    updated_at: now,
  };
  const auditEntry: PlatformAuditLogEntry = {
    id: `paud-${Date.now().toString(36)}`,
    actor_user_id: user.id,
    actor_email: user.email,
    target_tenant_id: existing.id,
    acting_session_id: null,
    action: 'tenant.updated',
    target_type: 'tenant',
    target_id: existing.id,
    reason: payload.reason?.trim() ?? null,
    read_only: null,
    http_method: 'PATCH',
    http_path: `/api/v1/tenants/${existing.id}`,
    request_id: null,
    ip_address: '127.0.0.1',
    outcome: 'success',
    details: { name: updated.name, slug: updated.slug, status: updated.status },
    created_at: now,
  };
  return { updated, auditEntry };
}

export function buildDemoSoftDeleteState(
  existing: PlatformTenantCounts,
  reason: string,
  user: UserSummary,
) {
  const now = new Date();
  const purge = new Date(now.getTime() + 30 * 86_400_000);
  const nowIso = now.toISOString();
  const purgeIso = purge.toISOString();
  const updated: PlatformTenantCounts = {
    ...existing,
    is_active: false,
    status: 'pending_delete',
    deleted_at: nowIso,
    purge_after: purgeIso,
    updated_at: nowIso,
  };
  const result: TenantSoftDeleteResult = {
    id: existing.id,
    status: 'pending_delete',
    deleted_at: nowIso,
    purge_after: purgeIso,
    grace_period_days: 30,
  };
  const auditEntry: PlatformAuditLogEntry = {
    id: `paud-${Date.now().toString(36)}`,
    actor_user_id: user.id,
    actor_email: user.email,
    target_tenant_id: existing.id,
    acting_session_id: null,
    action: 'tenant.soft_deleted',
    target_type: 'tenant',
    target_id: existing.id,
    reason: reason.trim(),
    read_only: null,
    http_method: 'DELETE',
    http_path: `/api/v1/tenants/${existing.id}`,
    request_id: null,
    ip_address: '127.0.0.1',
    outcome: 'success',
    details: { purge_after: purgeIso },
    created_at: nowIso,
  };
  return { updated, result, auditEntry };
}

export function buildDemoRestoreState(
  existing: PlatformTenantCounts,
  reason: string | undefined,
  user: UserSummary,
) {
  const nowIso = new Date().toISOString();
  const updated: PlatformTenantCounts = {
    ...existing,
    is_active: true,
    status: 'active',
    deleted_at: null,
    purge_after: null,
    suspended_at: null,
    suspended_reason: null,
    updated_at: nowIso,
  };
  const auditEntry: PlatformAuditLogEntry = {
    id: `paud-${Date.now().toString(36)}`,
    actor_user_id: user.id,
    actor_email: user.email,
    target_tenant_id: existing.id,
    acting_session_id: null,
    action: 'tenant.restored',
    target_type: 'tenant',
    target_id: existing.id,
    reason: reason?.trim() || 'Restored during grace period',
    read_only: null,
    http_method: 'POST',
    http_path: `/api/v1/tenants/${existing.id}/restore`,
    request_id: null,
    ip_address: '127.0.0.1',
    outcome: 'success',
    details: {},
    created_at: nowIso,
  };
  return { updated, auditEntry };
}

export function buildDemoTenantHealth(tenant: PlatformTenantCounts): PlatformTenantHealth {
  const nowIso = new Date().toISOString();
  const mfaEnrolled = Math.max(0, tenant.user_count - 1);
  return {
    tenant_id: tenant.id,
    tenant_name: tenant.name,
    tenant_slug: tenant.slug,
    status: tenant.status,
    is_active: tenant.is_active,
    deleted_at: tenant.deleted_at ?? null,
    purge_after: tenant.purge_after ?? null,
    total_users: tenant.user_count,
    active_users: tenant.user_count,
    mfa_enrolled_users: mfaEnrolled,
    mfa_coverage_percent:
      tenant.user_count > 0 ? Math.round((mfaEnrolled / tenant.user_count) * 1000) / 10 : 0,
    total_assets: tenant.asset_count,
    active_agents: tenant.agent_count,
    offline_agents: 0,
    revoked_agents: 0,
    connectors_total: 1,
    connectors_error: 0,
    open_findings: tenant.open_finding_count,
    critical_high_findings: Math.floor(tenant.open_finding_count / 2),
    kev_findings: tenant.open_finding_count > 0 ? 1 : 0,
    last_agent_checkin_at: tenant.agent_count > 0 ? nowIso : null,
    last_connector_sync_at: nowIso,
    last_export_at: nowIso,
    has_recent_export: true,
    evaluated_at: nowIso,
  };
}
