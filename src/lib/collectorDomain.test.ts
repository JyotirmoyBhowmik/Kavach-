import test from 'node:test';
import assert from 'node:assert/strict';

import {
  DEFAULT_COLLECTOR_CONFIG,
  buildCollectorDockerCommand,
  computeOfflineCollectorAlerts,
  formatCollectorHeartbeatAge,
  normalizeMtlsFingerprint,
  validateCollectorForm,
} from './collectorDomain';
import type { CollectorFormValues, CollectorRecord } from '../types/api';

function validCollectorForm(overrides: Partial<CollectorFormValues> = {}): CollectorFormValues {
  return {
    name: 'prod-dc-eu-collector-01',
    owner_group_id: 'group-platform',
    rate_limit_per_minute: 60,
    mtls_cert_sha256: 'AA:BB:CC:DD'.repeat(8).slice(0, 95),
    watch_enabled: true,
    watch_poll_interval_seconds: 15,
    allowed_scanners: ['nessus', 'trivy'],
    local_connectors_json: JSON.stringify([
      {
        job_id: 'lan-nessus',
        base_url: 'https://scanner.corp.local',
      },
    ]),
    ...overrides,
  };
}

test('collector mTLS fingerprint normalization and form validation', () => {
  assert.equal(
    normalizeMtlsFingerprint(' AA:BB:cc:11 '),
    'aabbcc11',
  );

  const valid = validCollectorForm({
    mtls_cert_sha256: 'a3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
  });
  assert.equal(validateCollectorForm(valid), null);

  assert.ok(validateCollectorForm(validCollectorForm({ name: 'a' }))?.includes('at least 2'));
  assert.ok(
    validateCollectorForm(validCollectorForm({ rate_limit_per_minute: 5000 }))?.includes('1,000'),
  );
  assert.ok(
    validateCollectorForm(validCollectorForm({ mtls_cert_sha256: 'not-hex' }))?.includes(
      '64-character SHA-256',
    ),
  );
  assert.ok(
    validateCollectorForm(
      validCollectorForm({ watch_enabled: true, allowed_scanners: [] }),
    )?.includes('at least one scan format'),
  );
  assert.ok(
    validateCollectorForm(
      validCollectorForm({ local_connectors_json: '[{"job_id":"bad id","base_url":"ftp://x"}]' }),
    )?.includes('job_id'),
  );
});

test('collector Docker command builder, heartbeat age formatting, and offline alerts', () => {
  const cmdWithMtls = buildCollectorDockerCommand({
    serverUrl: 'https://kavach.example.com/',
    enrollmentToken: 'kvc_enroll_token123',
    collectorName: 'DMZ Scanner 01',
    includeMtls: true,
  });
  assert.ok(cmdWithMtls.includes('kavach-dmz-scanner-01'));
  assert.ok(cmdWithMtls.includes('KAVACH_MTLS_CERT_PATH'));
  assert.ok(cmdWithMtls.includes('KAVACH_ENROLLMENT_TOKEN="kvc_enroll_token123"'));

  const nowMs = Date.parse('2026-12-20T10:00:00Z');
  assert.equal(formatCollectorHeartbeatAge(null, nowMs), 'Never reported');
  assert.equal(formatCollectorHeartbeatAge('2026-12-20T09:59:30Z', nowMs), '30s ago');
  assert.equal(formatCollectorHeartbeatAge('2026-12-20T09:46:00Z', nowMs), '14m ago');
  assert.equal(formatCollectorHeartbeatAge('2026-12-20T07:30:00Z', nowMs), '2h 30m ago');

  const collectors: CollectorRecord[] = [
    {
      id: 'col-online',
      tenant_id: 't-1',
      owner_group_id: 'g-1',
      name: 'online-collector',
      status: 'active',
      version: '0.1.0',
      last_heartbeat: '2026-12-20T09:59:00Z',
      host_info: {},
      queue_depth: 0,
      config: DEFAULT_COLLECTOR_CONFIG,
      config_version: 1,
      credential_id: 'c-1',
      credential_expires_at: null,
      enrollment_token_expires_at: null,
      mtls_required: false,
      mtls_cert_sha256: null,
      rate_limit_per_minute: 60,
      is_offline: false,
      offline_since: null,
      offline_alerted_at: null,
      revoked_at: null,
      created_by_user_id: 'u-1',
      created_at: '2026-12-01T00:00:00Z',
      updated_at: '2026-12-20T09:59:00Z',
    },
    {
      id: 'col-offline',
      tenant_id: 't-1',
      owner_group_id: 'g-1',
      name: 'offline-collector',
      status: 'active',
      version: '0.1.0',
      last_heartbeat: '2026-12-20T09:50:00Z',
      host_info: {},
      queue_depth: 4,
      config: DEFAULT_COLLECTOR_CONFIG,
      config_version: 1,
      credential_id: 'c-2',
      credential_expires_at: null,
      enrollment_token_expires_at: null,
      mtls_required: false,
      mtls_cert_sha256: null,
      rate_limit_per_minute: 60,
      is_offline: false,
      offline_since: null,
      offline_alerted_at: null,
      revoked_at: null,
      created_by_user_id: 'u-1',
      created_at: '2026-12-01T00:00:00Z',
      updated_at: '2026-12-20T09:50:00Z',
    },
    {
      id: 'col-revoked',
      tenant_id: 't-1',
      owner_group_id: 'g-1',
      name: 'revoked-collector',
      status: 'revoked',
      version: '0.1.0',
      last_heartbeat: '2026-12-19T00:00:00Z',
      host_info: {},
      queue_depth: 0,
      config: DEFAULT_COLLECTOR_CONFIG,
      config_version: 1,
      credential_id: null,
      credential_expires_at: null,
      enrollment_token_expires_at: null,
      mtls_required: false,
      mtls_cert_sha256: null,
      rate_limit_per_minute: 60,
      is_offline: true,
      offline_since: null,
      offline_alerted_at: null,
      revoked_at: '2026-12-19T01:00:00Z',
      created_by_user_id: 'u-1',
      created_at: '2026-12-01T00:00:00Z',
      updated_at: '2026-12-19T01:00:00Z',
    },
  ];
  const alerts = computeOfflineCollectorAlerts(collectors, 180, nowMs);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0]?.collector_id, 'col-offline');
  assert.equal(alerts[0]?.offline_seconds, 600);
});
