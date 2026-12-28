import type { Role } from './common';

export interface UserSummary {
  id: string;
  tenant_id?: string;
  organization_id: string;
  email: string;
  full_name: string;
  role: Role;
  is_platform_admin?: boolean;
  team_ids: string[];
  domain_ids?: string[];
  group_ids?: string[];
  mfa_enabled: boolean;
  mfa_enrollment_required?: boolean;
  must_change_password?: boolean;
  is_active: boolean;
  auth_provider: 'local' | 'oidc';
  last_login_at: string | null;
}

export interface SessionTenantSummary {
  id: string;
  name: string;
  slug: string;
  is_active: boolean;
  status?: string;
}

export interface AuthSessionResponse {
  authenticated: true;
  user: UserSummary;
  tenant: SessionTenantSummary;
  role: Role;
  roles: Role[];
  domain_roles: Record<string, Role>;
  group_roles: Record<string, Role>;
  mfa_enabled: boolean;
  mfa_enrollment_required: boolean;
  must_change_password: boolean;
}

export interface TokenResponse {
  access_token: string;
  refresh_token?: string | null;
  session_id?: string | null;
  token_type: 'bearer';
  expires_in: number;
  user: UserSummary;
}

export interface LoginResponse {
  mfa_required: boolean;
  mfa_enrollment_required?: boolean;
  must_change_password?: boolean;
  mfa_challenge_token: string | null;
  access_token: string | null;
  token_type: 'bearer';
  expires_in: number;
  user: UserSummary | null;
}

export interface MfaEnrollResponse {
  secret: string;
  provisioning_uri: string;
  recovery_codes: string[];
}

export interface ChangePasswordResponse {
  must_change_password: boolean;
}

export interface TeamRecord {
  id: string;
  organization_id: string;
  tenant_id?: string;
  domain_id?: string;
  name: string;
  slug: string;
  description: string | null;
  member_ids: string[];
  members?: MembershipRoleEntry[];
  created_at: string;
}

export interface AuditLogEntry {
  id: string;
  organization_id: string | null;
  tenant_id?: string;
  actor_user_id: string | null;
  actor_email: string | null;
  action: string;
  target_type: string;
  target_id: string | null;
  request_id: string | null;
  ip_address: string | null;
  outcome: 'success' | 'failure' | 'denied';
  details: Record<string, unknown>;
  created_at: string;
}

export interface AuditLogListResponse {
  items: AuditLogEntry[];
  total: number;
  limit: number;
  next_cursor: string | null;
  has_more: boolean;
}

export interface DeviceSessionResponse {
  id: string;
  tenant_id: string;
  user_id: string;
  client_type: 'web' | 'mobile';
  device_name: string | null;
  device_os: string | null;
  app_version: string | null;
  user_agent: string | null;
  ip_address: string | null;
  is_active: boolean;
  last_seen_at: string;
  created_at: string;
  revoked_at: string | null;
  revoked_reason: string | null;
}

export interface DeviceSessionListResponse {
  items: DeviceSessionResponse[];
  total: number;
  limit: number;
  next_cursor: string | null;
  has_more: boolean;
}

export interface RevokeSessionResponse {
  id: string;
  revoked: boolean;
  revoked_at: string;
}

export interface RevokeOtherSessionsResponse {
  revoked_count: number;
  revoked_session_ids: string[];
}

export interface TenantSettings {
  mfa_required_for_admins: boolean;
  session_timeout_minutes: number;
  rate_limit_requests_per_minute: number;
  allowed_email_domains: string[];
  default_environment: 'prod' | 'staging' | 'dev';
}

export interface TenantResponse {
  id: string;
  name: string;
  slug: string;
  is_active: boolean;
  status?: string;
  suspended_at?: string | null;
  suspended_reason?: string | null;
  deleted_at?: string | null;
  purge_after?: string | null;
  settings: Partial<TenantSettings> & Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface TenantUpdateInput {
  name?: string;
  slug?: string;
  status?: 'active' | 'suspended';
  reason?: string;
}

export interface TenantSoftDeleteResult {
  id: string;
  status: string;
  deleted_at: string;
  purge_after: string;
  grace_period_days: number;
}

export interface TenantFirstAdminInput {
  email: string;
  full_name: string;
  password: string;
  must_change_password: boolean;
}

export interface TenantInviteCreateInput {
  email: string;
  full_name: string;
  role: Role;
}

export interface TenantInviteResponse {
  id: string;
  tenant_id: string;
  email: string;
  full_name: string;
  role: Role;
  invite_url: string | null;
  expires_at: string;
  accepted_at: string | null;
  created_at: string;
}

export interface TenantInviteListResponse {
  items: TenantInviteResponse[];
  total: number;
}

export interface UserSecurityActionResult {
  user_id: string;
  action: string;
  revoked_sessions: number;
  mfa_enabled: boolean | null;
  mfa_enrollment_required: boolean | null;
  must_change_password: boolean | null;
  executed_at: string;
}

export interface OrgEntityDeleteResult {
  id: string;
  deleted: boolean;
  deleted_at: string;
  reassigned_to_domain_id?: string | null;
  reassigned_to_group_id?: string | null;
  reassigned_to_team_id?: string | null;
}

export interface MembershipRoleEntry {
  user_id: string;
  role: Role;
}

export interface DomainRecord {
  id: string;
  tenant_id: string;
  name: string;
  slug: string;
  description: string | null;
  members: MembershipRoleEntry[];
  group_ids: string[];
  created_at: string;
}

export interface DomainListResponse {
  items: DomainRecord[];
  total: number;
}

export interface GroupRecord {
  id: string;
  tenant_id: string;
  domain_id: string;
  name: string;
  slug: string;
  description: string | null;
  members: MembershipRoleEntry[];
  member_ids: string[];
  created_at: string;
}

export interface GroupListResponse {
  items: GroupRecord[];
  total: number;
}

export interface DemoAccountSeed {
  email: string;
  fullName: string;
  role: Role;
  mfaEnabled: boolean;
  teamNames: string[];
}

export interface PlatformTenantCounts {
  id: string;
  name: string;
  slug: string;
  is_active: boolean;
  status: string;
  suspended_at: string | null;
  suspended_reason: string | null;
  deleted_at?: string | null;
  purge_after?: string | null;
  user_count: number;
  asset_count: number;
  agent_count: number;
  open_finding_count: number;
  created_at: string;
  updated_at: string;
}

export interface PlatformTenantHealth {
  tenant_id: string;
  tenant_name: string;
  tenant_slug: string;
  status: string;
  is_active: boolean;
  deleted_at: string | null;
  purge_after: string | null;
  total_users: number;
  active_users: number;
  mfa_enrolled_users: number;
  mfa_coverage_percent: number;
  total_assets: number;
  active_agents: number;
  offline_agents: number;
  revoked_agents: number;
  connectors_total: number;
  connectors_error: number;
  open_findings: number;
  critical_high_findings: number;
  kev_findings: number;
  last_agent_checkin_at: string | null;
  last_connector_sync_at: string | null;
  last_export_at: string | null;
  has_recent_export: boolean;
  evaluated_at: string;
}

export interface PlatformTenantListResponse {
  items: PlatformTenantCounts[];
  total: number;
}

export interface TenantOnboardInput {
  name: string;
  slug: string;
  admin_email: string;
  admin_full_name: string;
}

export interface TenantOnboardResult {
  tenant: TenantResponse;
  default_domain_id: string;
  default_group_id: string;
  invite: TenantInviteResponse;
}

export interface ActAsStartInput {
  tenant_id: string;
  reason: string;
  read_only: boolean;
}

export interface ActingSessionState {
  acting_session_id: string;
  acting_token: string;
  target_tenant_id: string;
  target_tenant_name: string;
  target_tenant_slug: string;
  reason: string;
  read_only: boolean;
  expires_at: string;
  expires_in: number;
  actor_user_id: string;
  actor_email: string;
}

export interface PlatformAuditLogEntry {
  id: string;
  actor_user_id: string | null;
  actor_email: string | null;
  target_tenant_id: string | null;
  acting_session_id: string | null;
  action: string;
  target_type: string;
  target_id: string | null;
  reason: string | null;
  read_only: boolean | null;
  http_method: string | null;
  http_path: string | null;
  request_id: string | null;
  ip_address: string | null;
  outcome: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface PlatformAuditLogListResponse {
  items: PlatformAuditLogEntry[];
  total: number;
}

export interface PlatformAlertEntry {
  id: string;
  alert_type: string;
  severity: string;
  title: string;
  detail: string;
  actor_user_id: string | null;
  actor_email: string | null;
  target_tenant_id: string | null;
  acting_session_id: string | null;
  acknowledged_at: string | null;
  acknowledged_by_user_id: string | null;
  created_at: string;
}

export interface PlatformAlertListResponse {
  items: PlatformAlertEntry[];
  total: number;
}

export interface PlatformAlertAckResponse {
  id: string;
  acknowledged_at: string;
  acknowledged_by_user_id: string;
}
