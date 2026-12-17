import assert from 'node:assert/strict';
import { test } from 'vitest';
import {
  buildCollectorDockerCommand,
  computeOfflineCollectorAlerts,
  DEFAULT_COLLECTOR_CONFIG,
  formatCollectorHeartbeatAge,
  normalizeMtlsFingerprint,
  validateCollectorForm,
} from '../src/lib/collectorDomain';
import type { CollectorFormValues, CollectorRecord } from '../src/types/api';

function makeValidForm(overrides: Partial<CollectorFormValues> = {}): CollectorFormValues {
  return {
    name: 'dc-eu-collector-01',
    owner_group_id: '22222222-2222-4222-8222-222222222201',
    rate_limit_per_minute: 60,
    mtls_cert_sha256: '',
    watch_enabled: true,
    watch_poll_interval_seconds: 15,
    allowed_scanners: ['nessus', 'trivy', 'nuclei', 'sarif', 'csv'],
    local_connectors_json: '[]',
    ...overrides,
  };
}

test('validateCollectorForm accepts valid collector settings and optional colon-separated mTLS pin', () => {
  assert.equal(validateCollectorForm(makeValidForm()), null);
  const colonPin = Array.from({ length: 32 }, () => 'ab').join(':');
  assert.equal(normalizeMtlsFingerprint(colonPin), 'ab'.repeat(32));
  assert.equal(validateCollectorForm(makeValidForm({ mtls_cert_sha256: colonPin })), null);
});

test('validateCollectorForm rejects invalid mTLS pins, rate limits, and malformed local connector JSON', () => {
  assert.match(
    validateCollectorForm(makeValidForm({ mtls_cert_sha256: 'not-a-sha256' })) ?? '',
    /64-character SHA-256/,
  );
  assert.match(
    validateCollectorForm(makeValidForm({ rate_limit_per_minute: 5000 })) ?? '',
    /between 1 and 1,000/,
  );
  assert.match(
    validateCollectorForm(makeValidForm({ local_connectors_json: '{bad' })) ?? '',
    /valid JSON/,
  );
  assert.match(
    validateCollectorForm(makeValidForm({ watch_enabled: true, allowed_scanners: [] })) ?? '',
    /at least one scan format/,
  );
});

test('buildCollectorDockerCommand omits inbound ports and toggles optional mTLS env vars', () => {
  const standardCmd = buildCollectorDockerCommand({
    serverUrl: 'https://api.kavach.example.com/',
    enrollmentToken: 'kvc_enroll_test1234',
    collectorName: 'DC EU 01',
    includeMtls: false,
  });
  assert.ok(!standardCmd.includes(' -p '), 'Docker run must never expose inbound ports');
  assert.ok(standardCmd.includes('KAVACH_SERVER_URL="https://api.kavach.example.com"'));
  assert.ok(!standardCmd.includes('KAVACH_MTLS_CERT_PATH'));

  const mtlsCmd = buildCollectorDockerCommand({
    serverUrl: 'https://api.kavach.example.com',
    enrollmentToken: 'kvc_enroll_test1234',
    collectorName: 'DC EU 01',
    includeMtls: true,
  });
  assert.ok(mtlsCmd.includes('KAVACH_MTLS_CERT_PATH="/certs/client.crt"'));
  assert.ok(mtlsCmd.includes('KAVACH_MTLS_KEY_PATH="/certs/client.key"'));
});

test('computeOfflineCollectorAlerts flags stale heartbeats while ignoring pending and revoked collectors', () => {
  const now = Date.parse('2026-12-14T10:00:00Z');
  const base: CollectorRecord = {
    id: 'c-1',
    tenant_id: 't-1',
    owner_group_id: 'g-1',
    name: 'online-collector',
    status: 'active',
    version: '0.1.0',
    last_heartbeat: '2026-12-14T09:59:10Z',
    host_info: {},
    queue_depth: 0,
    config: DEFAULT_COLLECTOR_CONFIG,
    config_version: 1,
    credential_id: 'cred_1',
    credential_expires_at: null,
    enrollment_token_expires_at: null,
    mtls_required: false,
    mtls_cert_sha256: null,
    rate_limit_per_minute: 60,
    is_offline: false,
    offline_since: null,
    offline_alerted_at: null,
    revoked_at: null,
    created_by_user_id: null,
    created_at: '2026-12-10T00:00:00Z',
    updated_at: '2026-12-14T09:59:10Z',
  };

  const alerts = computeOfflineCollectorAlerts(
    [
      base,
      {
        ...base,
        id: 'c-2',
        name: 'stale-collector',
        last_heartbeat: '2026-12-14T09:50:00Z',
        queue_depth: 7,
      },
      {
        ...base,
        id: 'c-3',
        name: 'revoked-collector',
        status: 'revoked',
        last_heartbeat: '2026-12-14T09:00:00Z',
      },
    ],
    180,
    now,
  );

  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].collector_id, 'c-2');
  assert.equal(alerts[0].offline_seconds, 600);
  assert.equal(formatCollectorHeartbeatAge('2026-12-14T09:50:00Z', now), '10m ago');
  assert.equal(formatCollectorHeartbeatAge(null, now), 'Never reported');
});
