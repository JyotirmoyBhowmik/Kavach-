import type {
  ApiKeyCreateInput,
  OutboundWebhookCreateInput,
  Role,
  TicketingIntegration,
  TicketingIntegrationUpsert,
  TicketingProvider,
} from '../types/api';

export const ALLOWED_API_KEY_SCOPES: readonly string[] = [
  'findings:read',
  'findings:write',
  'assets:read',
  'assets:write',
  'scans:read',
  'scans:write',
  'tickets:write',
  'integrations:read',
  'integrations:write',
  'dashboards:read',
  'reports:read',
];

export const API_KEY_SCOPE_LABELS: Record<string, string> = {
  'findings:read': 'Read findings & SLA state',
  'findings:write': 'Update findings, comments & exceptions',
  'assets:read': 'Read asset inventory',
  'assets:write': 'Create & modify assets',
  'scans:read': 'Read scan history',
  'scans:write': 'Upload scan reports',
  'tickets:write': 'Create Jira & ServiceNow tickets',
  'integrations:read': 'Read integration configuration',
  'integrations:write': 'Manage integrations, API keys & webhooks',
  'dashboards:read': 'Read executive & analyst dashboard metrics',
  'reports:read': 'Export & download compliance reports',
};

export const ALLOWED_WEBHOOK_EVENTS: readonly string[] = [
  'finding.created',
  'finding.status_changed',
  'finding.assigned',
  'finding.sla_approaching',
  'finding.sla_breached',
  'finding.exception_expired',
  'ticket.created',
  'ticket.synced',
];

export const WEBHOOK_EVENT_LABELS: Record<string, string> = {
  'finding.created': 'Finding Created',
  'finding.status_changed': 'Finding Status Changed',
  'finding.assigned': 'Finding Assigned',
  'finding.sla_approaching': 'SLA Approaching',
  'finding.sla_breached': 'SLA Breached',
  'finding.exception_expired': 'Exception Expired & Reopened',
  'ticket.created': 'Ticket Created',
  'ticket.synced': 'Ticket Status Synced',
};

export const DEFAULT_JIRA_INBOUND_MAP: Record<string, string> = {
  'to do': 'open',
  backlog: 'open',
  open: 'open',
  'in progress': 'in_progress',
  'in review': 'in_progress',
  done: 'fixed',
  resolved: 'fixed',
  closed: 'verified',
  reopened: 'reopened',
};

export const DEFAULT_JIRA_OUTBOUND_MAP: Record<string, string> = {
  open: 'To Do',
  assigned: 'To Do',
  in_progress: 'In Progress',
  fixed: 'Done',
  verified: 'Closed',
  reopened: 'Reopened',
  risk_accepted: 'Done',
  false_positive: 'Closed',
};

export const DEFAULT_SERVICENOW_INBOUND_MAP: Record<string, string> = {
  '1': 'open',
  new: 'open',
  '2': 'in_progress',
  'in progress': 'in_progress',
  '3': 'in_progress',
  'on hold': 'in_progress',
  '6': 'fixed',
  resolved: 'fixed',
  '7': 'verified',
  closed: 'verified',
  reopened: 'reopened',
};

export const DEFAULT_SERVICENOW_OUTBOUND_MAP: Record<string, string> = {
  open: '1',
  assigned: '2',
  in_progress: '2',
  fixed: '6',
  verified: '7',
  reopened: '2',
  risk_accepted: '6',
  false_positive: '7',
};

export function canManageIntegrations(role: Role): boolean {
  return role === 'admin';
}

function isBlockedPrivateIpv4(host: string): boolean {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!match) return false;
  const octets = match.slice(1).map((v) => Number.parseInt(v, 10));
  if (octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = octets;
  if (a === undefined || b === undefined) return true;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

export function validateHttpsTargetUrl(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return 'HTTPS URL is required.';
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return 'Enter a valid URL starting with https://.';
  }
  if (parsed.protocol !== 'https:') {
    return 'Target URL must use https://.';
  }
  if (parsed.username || parsed.password) {
    return 'Target URL must not embed credentials.';
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) {
    return 'Target URL must include a valid public hostname.';
  }
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === 'metadata.google.internal'
  ) {
    return `Host '${host}' is not allowed for outbound integrations.`;
  }
  if (
    host === '::1' ||
    host.startsWith('fe80:') ||
    host.startsWith('fc') ||
    host.startsWith('fd')
  ) {
    return 'Private or link-local IPv6 targets are not allowed.';
  }
  if (isBlockedPrivateIpv4(host)) {
    return 'Private, loopback, or link-local IPv4 addresses are not allowed.';
  }
  return null;
}

export function validateTicketingForm(
  provider: TicketingProvider,
  payload: TicketingIntegrationUpsert,
): string | null {
  if (!payload.name.trim() || payload.name.trim().length < 2) {
    return `Provide a display name for ${provider === 'jira' ? 'Jira' : 'ServiceNow'}.`;
  }
  const urlErr = validateHttpsTargetUrl(payload.base_url);
  if (urlErr) return urlErr;
  if (!payload.project_or_table.trim()) {
    return provider === 'jira'
      ? 'Jira project key is required (e.g., SEC).'
      : 'ServiceNow table name is required (e.g., incident).';
  }
  if (!payload.default_issue_type.trim()) {
    return 'Default issue or ticket type is required.';
  }
  return null;
}

export function validateApiKeyCreate(input: ApiKeyCreateInput): string | null {
  if (!input.name.trim() || input.name.trim().length < 2) {
    return 'API key name must be at least 2 characters.';
  }
  if (input.scopes.length === 0) {
    return 'Select at least one permission scope for the API key.';
  }
  const invalid = input.scopes.filter((s) => !ALLOWED_API_KEY_SCOPES.includes(s));
  if (invalid.length > 0) {
    return `Unsupported API key scope: ${invalid.join(', ')}`;
  }
  if (
    input.expires_in_days !== null &&
    (input.expires_in_days < 1 || input.expires_in_days > 365)
  ) {
    return 'API key expiry must be between 1 and 365 days.';
  }
  return null;
}

export function validateOutboundWebhookCreate(input: OutboundWebhookCreateInput): string | null {
  if (!input.name.trim() || input.name.trim().length < 2) {
    return 'Webhook name must be at least 2 characters.';
  }
  const urlErr = validateHttpsTargetUrl(input.target_url);
  if (urlErr) return urlErr;
  if (input.events.length === 0) {
    return 'Subscribe to at least one event.';
  }
  const invalid = input.events.filter((e) => !ALLOWED_WEBHOOK_EVENTS.includes(e));
  if (invalid.length > 0) {
    return `Unsupported webhook event: ${invalid.join(', ')}`;
  }
  if (input.signing_secret && input.signing_secret.trim().length < 16) {
    return 'Custom signing secret must be at least 16 characters.';
  }
  if (input.max_retries < 0 || input.max_retries > 10) {
    return 'Max retries must be between 0 and 10.';
  }
  if (input.timeout_seconds < 1 || input.timeout_seconds > 30) {
    return 'Timeout must be between 1 and 30 seconds.';
  }
  return null;
}

export function formatApiKeyScopeLabel(scope: string): string {
  return API_KEY_SCOPE_LABELS[scope] ?? scope;
}

export function formatWebhookEventLabel(eventType: string): string {
  return WEBHOOK_EVENT_LABELS[eventType] ?? eventType;
}

export function getApiKeyStatusLabel(key: {
  is_active: boolean;
  revoked_at: string | null;
  expires_at: string | null;
}): 'Active' | 'Revoked' | 'Expired' {
  if (key.revoked_at) return 'Revoked';
  if (!key.is_active) return 'Expired';
  if (key.expires_at && Date.parse(key.expires_at) <= Date.now()) return 'Expired';
  return 'Active';
}

export function buildTicketingProviderDraft(
  provider: TicketingProvider,
  existing?: TicketingIntegration,
): TicketingIntegrationUpsert {
  if (existing) {
    return {
      name: existing.name,
      base_url: existing.base_url,
      project_or_table: existing.project_or_table,
      default_issue_type: existing.default_issue_type,
      is_enabled: existing.is_enabled,
      two_way_sync_enabled: existing.two_way_sync_enabled,
      auth_email_or_username: existing.auth_email_or_username ?? '',
      api_token_or_password: '',
      clear_api_token: false,
      webhook_secret: '',
      rotate_webhook_secret: false,
      inbound_status_map: existing.inbound_status_map,
      outbound_status_map: existing.outbound_status_map,
    };
  }
  return provider === 'jira'
    ? {
        name: 'Jira Cloud Security',
        base_url: 'https://your-org.atlassian.net',
        project_or_table: 'SEC',
        default_issue_type: 'Security Bug',
        is_enabled: true,
        two_way_sync_enabled: true,
        auth_email_or_username: '',
        api_token_or_password: '',
        clear_api_token: false,
        webhook_secret: '',
        rotate_webhook_secret: false,
        inbound_status_map: { ...DEFAULT_JIRA_INBOUND_MAP },
        outbound_status_map: { ...DEFAULT_JIRA_OUTBOUND_MAP },
      }
    : {
        name: 'ServiceNow SecOps',
        base_url: 'https://your-instance.service-now.com',
        project_or_table: 'incident',
        default_issue_type: 'Security Vulnerability',
        is_enabled: true,
        two_way_sync_enabled: true,
        auth_email_or_username: '',
        api_token_or_password: '',
        clear_api_token: false,
        webhook_secret: '',
        rotate_webhook_secret: false,
        inbound_status_map: { ...DEFAULT_SERVICENOW_INBOUND_MAP },
        outbound_status_map: { ...DEFAULT_SERVICENOW_OUTBOUND_MAP },
      };
}
