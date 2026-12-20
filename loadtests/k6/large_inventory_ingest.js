import http from 'k6/http';
import { check } from 'k6';
import { Rate, Trend } from 'k6/metrics';
import exec from 'k6/execution';
import { sha256 } from 'k6/crypto';
import { BASE_URL } from './config.js';

/**
 * Simulates large full-snapshot endpoint inventory ingestion (500-2,500 packages per host)
 * conforming strictly to AgentInventorySnapshotPayload (schema_version "1.0").
 */
const PACKAGE_COUNT = parseInt(__ENV.PACKAGE_COUNT || '1000', 10);
const LOAD_MODE = (__ENV.K6_MODE || 'full').toLowerCase();
const PROXY_SECRET = __ENV.KAVACH_PROXY_SECRET || '';

const ingestLatency = new Trend('kavach_inventory_ingest_ms', true);
const ingestErrors = new Rate('kavach_inventory_error_rate');

let agentCreds = [];
if (__ENV.AGENT_CREDENTIALS_JSON) {
  try {
    agentCreds = JSON.parse(__ENV.AGENT_CREDENTIALS_JSON);
  } catch (err) {
    throw new Error(`Invalid AGENT_CREDENTIALS_JSON: ${err.message}`);
  }
}

export const options = {
  scenarios:
    LOAD_MODE === 'smoke'
      ? {
          large_inventory_smoke: {
            executor: 'constant-vus',
            vus: 2,
            duration: '30s',
          },
        }
      : {
          large_inventory_burst: {
            executor: 'ramping-vus',
            startVUs: 2,
            stages: [
              { duration: '20s', target: 15 },
              { duration: '60s', target: 30 },
              { duration: '20s', target: 0 },
            ],
          },
        },
  thresholds: {
    http_req_failed: ['rate<0.01'],
    kavach_inventory_error_rate: ['rate<0.01'],
    kavach_inventory_ingest_ms: ['p(95)<1500', 'p(99)<3000'],
    checks: ['rate>0.99'],
  },
  summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max'],
};

function syntheticUuid(prefix, index) {
  const hex = index.toString(16).padStart(12, '0');
  return `${prefix}-0000-4000-8000-${hex}`;
}

function generatePackages(count, hostIndex) {
  const pkgs = [];
  for (let i = 0; i < count; i += 1) {
    pkgs.push({
      ecosystem: 'deb',
      name: `libkavach-load-pkg-${i}`,
      version: `2.${(hostIndex + i) % 10}.${i % 25}-1ubuntu1`,
      architecture: i % 5 === 0 ? 'all' : 'amd64',
      source: `kavach-load-src-${i % 200}`,
      purl: `pkg:deb/ubuntu/libkavach-load-pkg-${i}@2.${(hostIndex + i) % 10}.${i % 25}-1ubuntu1?arch=amd64`,
    });
  }
  return pkgs;
}

const BASE_PACKAGES = generatePackages(PACKAGE_COUNT, 0);

function buildHeaders(iterId, hostIndex) {
  const cred = agentCreds.length > 0 ? agentCreds[hostIndex % agentCreds.length] : null;
  const headers = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
    'X-Kavach-Agent-Id': cred?.agent_id || syntheticUuid('11111111', hostIndex),
    'Idempotency-Key': `k6-inv-${iterId}-${hostIndex}`,
    'X-Request-ID': `k6-inv-req-${iterId}`,
  };
  if (cred?.cert_sha256) {
    headers['X-Client-Cert-SHA256'] = cred.cert_sha256;
  } else if (__ENV.KAVACH_CLIENT_CERT_SHA256) {
    headers['X-Client-Cert-SHA256'] = __ENV.KAVACH_CLIENT_CERT_SHA256;
  }
  if (cred?.bearer) {
    headers['Authorization'] = `Bearer ${cred.bearer}`;
  } else if (__ENV.KAVACH_AGENT_BEARER_TOKEN) {
    headers['Authorization'] = `Bearer ${__ENV.KAVACH_AGENT_BEARER_TOKEN}`;
  }
  if (PROXY_SECRET) {
    headers['X-Kavach-Proxy-Secret'] = PROXY_SECRET;
  }
  return headers;
}

export default function () {
  const iterId = exec.scenario.iterationInTest + 1;
  const hostIndex = iterId % 1000;
  const digest = sha256(`snapshot-${iterId}-${PACKAGE_COUNT}`, 'hex');
  const machineHash = sha256(`machine-${hostIndex}`, 'hex');

  const payload = JSON.stringify({
    schema_version: '1.0',
    mode: 'full',
    snapshot_id: syntheticUuid('22222222', iterId),
    sequence: iterId,
    collected_at: new Date().toISOString(),
    identity_signals: {
      hostname: `load-host-${hostIndex}.internal`,
      fqdn: `load-host-${hostIndex}.internal.kavach.test`,
      machine_id_sha256: machineHash,
      boot_id: `boot-${hostIndex}`,
      mac_addresses: ['02:42:ac:11:00:02'],
      primary_ips: [`10.99.${Math.floor(hostIndex / 250)}.${(hostIndex % 250) + 1}`],
    },
    os: {
      family: 'linux',
      name: 'Ubuntu',
      version: '22.04',
      codename: 'jammy',
      arch: 'amd64',
    },
    kernel_build: {
      release: '6.5.0-28-generic',
      version: '#29~22.04.1-Ubuntu SMP',
    },
    packages: BASE_PACKAGES,
    listening_ports: [
      { protocol: 'tcp', bind_address: '0.0.0.0', port: 22, process_name: 'sshd', loopback_only: false },
      { protocol: 'tcp', bind_address: '0.0.0.0', port: 443, process_name: 'nginx', loopback_only: false },
    ],
    services: [
      { name: 'sshd', status: 'running', start_mode: 'auto' },
      { name: 'nginx', status: 'running', start_mode: 'auto' },
    ],
    configuration_checks: [
      {
        check_id: 'CIS-5.2.10',
        benchmark: 'cis_level_1',
        title: 'Ensure SSH root login is disabled',
        status: 'pass',
      },
    ],
    state_digest_sha256: digest,
  });

  const res = http.post(`${BASE_URL}/agent/v1/inventory`, payload, {
    headers: buildHeaders(iterId, hostIndex),
    tags: { name: 'agent_large_inventory_ingest' },
    timeout: '30s',
  });

  ingestLatency.add(res.timings.duration);
  const ok = check(res, {
    'inventory status is 202': (r) => r.status === 202,
    'inventory returns snapshot_id': (r) => {
      try {
        return Boolean(r.json('snapshot_id'));
      } catch (_e) {
        return false;
      }
    },
  });
  ingestErrors.add(!ok);
}
