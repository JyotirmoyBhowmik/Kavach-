import assert from 'node:assert/strict';
import { test } from 'vitest';

import { getNavRoutesForRole, isRoleAllowedOnRoute } from '../src/lib/authDomain';
import {
  ALLOWED_API_KEY_SCOPES,
  ALLOWED_WEBHOOK_EVENTS,
  canManageIntegrations,
  DEFAULT_JIRA_INBOUND_MAP,
  DEFAULT_JIRA_OUTBOUND_MAP,
  DEFAULT_SERVICENOW_INBOUND_MAP,
  DEFAULT_SERVICENOW_OUTBOUND_MAP,
  getApiKeyStatusLabel,
  validateApiKeyCreate,
  validateHttpsTargetUrl,
  validateOutboundWebhookCreate,
  validateTicketingForm,
} from '../src/lib/integrationDomain';

test('validateHttpsTargetUrl blocks HTTP, loopback, private IPs, and internal hosts', () => {
  assert.equal(validateHttpsTargetUrl('https://hooks.example.com/kavach'), null);
  assert.equal(validateHttpsTargetUrl('https://acme.atlassian.net'), null);

  assert.ok(validateHttpsTargetUrl('http://hooks.example.com/kavach'));
  assert.ok(validateHttpsTargetUrl('https://localhost/hook'));
  assert.ok(validateHttpsTargetUrl('https://127.0.0.1/hook'));
  assert.ok(validateHttpsTargetUrl('https://169.254.169.254/latest'));
  assert.ok(validateHttpsTargetUrl('https://10.0.0.12/hook'));
  assert.ok(validateHttpsTargetUrl('https://service.internal/hook'));
  assert.ok(validateHttpsTargetUrl('https://user:pass@hooks.example.com/hook'));
});

test('validateTicketingForm enforces Jira project key and ServiceNow table', () => {
  const validJira = validateTicketingForm('jira', {
    name: 'Jira Security',
    base_url: 'https://acme.atlassian.net',
    project_or_table: 'SEC',
    default_issue_type: 'Security Bug',
    is_enabled: true,
    two_way_sync_enabled: true,
    inbound_status_map: DEFAULT_JIRA_INBOUND_MAP,
    outbound_status_map: DEFAULT_JIRA_OUTBOUND_MAP,
  });
  assert.equal(validJira, null);

  const missingProject = validateTicketingForm('jira', {
    name: 'Jira Security',
    base_url: 'https://acme.atlassian.net',
    project_or_table: '   ',
    default_issue_type: 'Security Bug',
    is_enabled: true,
    two_way_sync_enabled: true,
    inbound_status_map: DEFAULT_JIRA_INBOUND_MAP,
    outbound_status_map: DEFAULT_JIRA_OUTBOUND_MAP,
  });
  assert.ok(missingProject?.includes('project key'));

  const validServiceNow = validateTicketingForm('servicenow', {
    name: 'ServiceNow SecOps',
    base_url: 'https://acme.service-now.com',
    project_or_table: 'sn_vul_vulnerable_item',
    default_issue_type: 'Security Vulnerability',
    is_enabled: true,
    two_way_sync_enabled: true,
    inbound_status_map: DEFAULT_SERVICENOW_INBOUND_MAP,
    outbound_status_map: DEFAULT_SERVICENOW_OUTBOUND_MAP,
  });
  assert.equal(validServiceNow, null);

  const missingTable = validateTicketingForm('servicenow', {
    name: 'ServiceNow SecOps',
    base_url: 'https://acme.service-now.com',
    project_or_table: '  ',
    default_issue_type: 'Security Vulnerability',
    is_enabled: true,
    two_way_sync_enabled: true,
    inbound_status_map: DEFAULT_SERVICENOW_INBOUND_MAP,
    outbound_status_map: DEFAULT_SERVICENOW_OUTBOUND_MAP,
  });
  assert.ok(missingTable?.includes('table name'));
});

test('validateApiKeyCreate validates scopes including dashboards/reports and expiry window', () => {
  assert.equal(
    validateApiKeyCreate({
      name: 'CI Automation',
      role: 'analyst',
      scopes: [ALLOWED_API_KEY_SCOPES[0], 'dashboards:read', 'reports:read'],
      expires_in_days: 90,
    }),
    null,
  );
  assert.ok(
    validateApiKeyCreate({
      name: 'CI Automation',
      role: 'analyst',
      scopes: [],
      expires_in_days: 90,
    }),
  );
  assert.ok(
    validateApiKeyCreate({
      name: 'CI Automation',
      role: 'analyst',
      scopes: ['findings:read'],
      expires_in_days: 999,
    }),
  );
});

test('getApiKeyStatusLabel distinguishes Active, Revoked, and Expired keys', () => {
  assert.equal(
    getApiKeyStatusLabel({
      is_active: true,
      revoked_at: null,
      expires_at: new Date(Date.now() + 86_400_000).toISOString(),
    }),
    'Active',
  );
  assert.equal(
    getApiKeyStatusLabel({
      is_active: false,
      revoked_at: '2026-12-01T12:00:00Z',
      expires_at: null,
    }),
    'Revoked',
  );
  assert.equal(
    getApiKeyStatusLabel({
      is_active: false,
      revoked_at: null,
      expires_at: '2025-01-01T00:00:00Z',
    }),
    'Expired',
  );
  assert.equal(
    getApiKeyStatusLabel({
      is_active: true,
      revoked_at: null,
      expires_at: '2020-01-01T00:00:00Z',
    }),
    'Expired',
  );
});

test('validateOutboundWebhookCreate enforces events, retries, and timeouts', () => {
  assert.equal(
    validateOutboundWebhookCreate({
      name: 'SIEM Sink',
      target_url: 'https://siem.example.com/ingest',
      events: [ALLOWED_WEBHOOK_EVENTS[0]],
      is_active: true,
      max_retries: 5,
      timeout_seconds: 10,
    }),
    null,
  );
  assert.ok(
    validateOutboundWebhookCreate({
      name: 'SIEM Sink',
      target_url: 'https://siem.example.com/ingest',
      events: [],
      is_active: true,
      max_retries: 5,
      timeout_seconds: 10,
    }),
  );
});

test('RBAC restricts integrations workspace to admin and auditor and mutation to admin only', () => {
  assert.equal(isRoleAllowedOnRoute('admin', 'integrations'), true);
  assert.equal(isRoleAllowedOnRoute('auditor', 'integrations'), true);
  assert.equal(isRoleAllowedOnRoute('analyst', 'integrations'), false);
  assert.equal(isRoleAllowedOnRoute('remediator', 'integrations'), false);
  assert.equal(isRoleAllowedOnRoute('executive', 'integrations'), false);

  assert.equal(canManageIntegrations('admin'), true);
  assert.equal(canManageIntegrations('auditor'), false);
  assert.ok(getNavRoutesForRole('admin').some((r) => r.id === 'integrations'));
});
