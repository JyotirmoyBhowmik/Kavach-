import type { Role } from './common';

export interface UserSummary {
  id: string;
  tenant_id?: string;
  organization_id: string;
  email: string;
  full_name: string;
  role: Role;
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
  settings: Partial<TenantSettings> & Record<string, unknown>;
  created_at: string;
  updated_at: string;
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
