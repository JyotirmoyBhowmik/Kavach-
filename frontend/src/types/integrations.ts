export interface InAppNotification {
  id: string;
  tenant_id: string;
  user_id: string | null;
  finding_id: string | null;
  event_type: string;
  title: string;
  body: string;
  severity: string;
  read_at: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export interface InAppNotificationListResponse {
  items: InAppNotification[];
  total: number;
  unread_count: number;
}

export interface TenantNotificationChannel {
  tenant_id: string;
  in_app_enabled: boolean;
  email_enabled: boolean;
  slack_enabled: boolean;
  slack_webhook_configured: boolean;
  slack_webhook_masked: string | null;
  slack_channel_label: string | null;
  notify_on_assignment: boolean;
  notify_on_sla_approaching: boolean;
  notify_on_sla_breach: boolean;
  notify_on_exception_expiry: boolean;
  updated_at: string | null;
}

export interface TenantNotificationChannelUpdate {
  in_app_enabled: boolean;
  email_enabled: boolean;
  slack_enabled: boolean;
  slack_webhook_url?: string | null;
  clear_slack_webhook?: boolean;
  slack_channel_label?: string | null;
  notify_on_assignment: boolean;
  notify_on_sla_approaching: boolean;
  notify_on_sla_breach: boolean;
  notify_on_exception_expiry: boolean;
}

export interface RemediationSweepSummary {
  tenants_swept: number;
  expired_exceptions_reopened: number;
  sla_approaching_notified: number;
  sla_breached_notified: number;
}

export type DigestFrequency = 'realtime' | 'daily' | 'weekly' | 'off';

export interface NotificationPreferences {
  id: string;
  tenant_id: string;
  user_id: string;
  push_enabled: boolean;
  email_enabled: boolean;
  slack_enabled: boolean;
  slack_handle: string | null;
  slack_dm_enabled: boolean;
  critical_findings_enabled: boolean;
  high_findings_enabled: boolean;
  scan_completed_enabled: boolean;
  remediation_assigned_enabled: boolean;
  digest_frequency: DigestFrequency;
  quiet_hours_start: string | null;
  quiet_hours_end: string | null;
  timezone: string;
  updated_at: string;
}

export interface NotificationPreferencesUpdate {
  push_enabled?: boolean;
  email_enabled?: boolean;
  slack_enabled?: boolean;
  slack_handle?: string | null;
  slack_dm_enabled?: boolean;
  critical_findings_enabled?: boolean;
  high_findings_enabled?: boolean;
  scan_completed_enabled?: boolean;
  remediation_assigned_enabled?: boolean;
  digest_frequency?: DigestFrequency;
  quiet_hours_start?: string | null;
  quiet_hours_end?: string | null;
  timezone?: string;
}

export type TicketingProvider = 'jira' | 'servicenow';

export interface TicketingIntegration {
  id: string;
  tenant_id: string;
  provider: TicketingProvider;
  name: string;
  base_url: string;
  project_or_table: string;
  default_issue_type: string;
  is_enabled: boolean;
  two_way_sync_enabled: boolean;
  auth_email_or_username: string | null;
  credentials_configured: boolean;
  webhook_secret_configured: boolean;
  webhook_secret_prefix: string | null;
  inbound_webhook_url: string;
  inbound_status_map: Record<string, string>;
  outbound_status_map: Record<string, string>;
  last_sync_at: string | null;
  last_error: string | null;
  created_at: string;
  updated_at: string;
  generated_webhook_secret_once?: string | null;
}

export interface TicketingIntegrationUpsert {
  name: string;
  base_url: string;
  project_or_table: string;
  default_issue_type: string;
  is_enabled: boolean;
  two_way_sync_enabled: boolean;
  auth_email_or_username?: string | null;
  api_token_or_password?: string | null;
  clear_api_token?: boolean;
  webhook_secret?: string | null;
  rotate_webhook_secret?: boolean;
  inbound_status_map: Record<string, string>;
  outbound_status_map: Record<string, string>;
}

export interface FindingTicket {
  id: string;
  tenant_id: string;
  finding_id: string;
  integration_id: string;
  provider: TicketingProvider;
  external_ticket_id: string;
  external_ticket_key: string;
  external_url: string | null;
  external_status: string;
  kavach_status: string;
  sync_direction: string;
  last_synced_at: string;
  last_error: string | null;
  created_at: string;
  updated_at: string;
}

export interface FindingTicketCreate {
  provider: TicketingProvider;
  summary_override?: string | null;
  issue_type_override?: string | null;
  priority?: string | null;
}

export type ApiKeyRole = 'tenant_admin' | 'analyst' | 'remediator' | 'auditor';

export interface ApiKeyRecord {
  id: string;
  tenant_id: string;
  name: string;
  description: string | null;
  key_prefix: string;
  role: ApiKeyRole | (string & {});
  scopes: string[];
  created_by_user_id: string | null;
  expires_at: string | null;
  revoked_at: string | null;
  is_active: boolean;
  last_used_at: string | null;
  last_used_ip: string | null;
  created_at: string;
  updated_at: string;
}

export interface ApiKeyCreateInput {
  name: string;
  description?: string | null;
  role: ApiKeyRole;
  scopes: string[];
  expires_in_days: number | null;
}

export interface ApiKeyUpdateInput {
  name?: string;
  description?: string | null;
  role?: ApiKeyRole;
  scopes?: string[];
}

export interface ApiKeyCreatedResult {
  api_key: ApiKeyRecord;
  plaintext_key: string;
  notice: string;
}

export type WebhookDeliveryStatus = 'pending' | 'retrying' | 'delivered' | 'dead_letter';

export interface OutboundWebhook {
  id: string;
  tenant_id: string;
  name: string;
  target_url: string;
  events: string[];
  secret_prefix: string;
  secret_configured: boolean;
  is_active: boolean;
  max_retries: number;
  timeout_seconds: number;
  last_delivered_at: string | null;
  last_status_code: number | null;
  last_error: string | null;
  created_at: string;
  updated_at: string;
}

export interface OutboundWebhookCreateInput {
  name: string;
  target_url: string;
  events: string[];
  signing_secret?: string | null;
  is_active: boolean;
  max_retries: number;
  timeout_seconds: number;
}

export interface OutboundWebhookUpdateInput {
  name?: string;
  target_url?: string;
  events?: string[];
  is_active?: boolean;
  max_retries?: number;
  timeout_seconds?: number;
  rotate_secret?: boolean;
}

export interface OutboundWebhookCreatedResult {
  webhook: OutboundWebhook;
  signing_secret_once: string;
  notice: string;
}

export interface OutboundWebhookDelivery {
  id: string;
  tenant_id: string;
  webhook_id: string;
  event_type: string;
  event_id: string;
  payload: Record<string, unknown>;
  status: WebhookDeliveryStatus;
  attempt_count: number;
  max_attempts: number;
  next_attempt_at: string;
  last_http_status: number | null;
  last_error: string | null;
  delivered_at: string | null;
  created_at: string;
  updated_at: string;
}
