import http from 'k6/http';
import { check } from 'k6';
import { Rate, Trend } from 'k6/metrics';
import exec from 'k6/execution';
import { BASE_URL } from './config.js';

/**
 * Simulates 10,000 Kavach endpoint agents checking in with staggered heartbeats.
 *
 * Math:
 *   10,000 agents checking in once per 60s window => ~167 heartbeats/sec sustained.
 *   Use AGENT_CREDENTIALS_JSON (optional JSON array of { agent_id, cert_sha256, bearer })
 *   for authenticated staging runs with pre-enrolled load-test agents.
 *
 * Safety:
 *   Never run against production unless explicitly authorized.
 */
const AGENT_COUNT = parseInt(__ENV.AGENT_COUNT || '10000', 10);
const DURATION_SECONDS = parseInt(__ENV.DURATION_SECONDS || '60', 10);
const TARGET_RPS = parseInt(
  __ENV.TARGET_RPS || String(Math.max(1, Math.ceil(AGENT_COUNT / DURATION_SECONDS))),
  10,
);
const PROXY_SECRET = __ENV.KAVACH_PROXY_SECRET || '';
const LOAD_MODE = (__ENV.K6_MODE || 'full').toLowerCase();

const heartbeatLatency = new Trend('kavach_heartbeat_latency_ms', true);
const heartbeatErrors = new Rate('kavach_heartbeat_error_rate');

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
          smoke_checkin: {
            executor: 'constant-arrival-rate',
            rate: 10,
            timeUnit: '1s',
            duration: '20s',
            preAllocatedVUs: 20,
            maxVUs: 50,
          },
        }
      : {
          ten_thousand_agents_checkin: {
            executor: 'ramping-arrival-rate',
            startRate: Math.max(10, Math.floor(TARGET_RPS * 0.25)),
            timeUnit: '1s',
            preAllocatedVUs: Math.min(500, Math.max(50, TARGET_RPS * 2)),
            maxVUs: Math.min(2000, Math.max(200, TARGET_RPS * 6)),
            stages: [
              { duration: '15s', target: TARGET_RPS },
              { duration: `${DURATION_SECONDS}s`, target: TARGET_RPS },
              { duration: '15s', target: 0 },
            ],
          },
        },
  thresholds: {
    http_req_failed: ['rate<0.01'],
    kavach_heartbeat_error_rate: ['rate<0.01'],
    kavach_heartbeat_latency_ms: ['p(95)<250', 'p(99)<600'],
    checks: ['rate>0.99'],
  },
  summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max'],
};

function syntheticUuid(index) {
  const hex = index.toString(16).padStart(12, '0');
  return `00000000-0000-4000-8000-${hex}`;
}

function syntheticSha256(index) {
  return index.toString(16).padStart(64, '0');
}

function buildHeartbeatHeaders(agentIndex) {
  const cred = agentCreds.length > 0 ? agentCreds[agentIndex % agentCreds.length] : null;
  const headers = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
    'X-Kavach-Agent-Id': cred?.agent_id || syntheticUuid(agentIndex),
    'X-Request-ID': `k6-hb-${exec.scenario.iterationInTest}-${agentIndex}`,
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
  const agentIndex = exec.scenario.iterationInTest % AGENT_COUNT;
  const payload = JSON.stringify({
    schema_version: '1.0',
    sent_at: new Date().toISOString(),
    agent_version: '1.2.0',
    uptime_seconds: 86400 + (agentIndex % 36000),
    config_version: 1,
    last_inventory_sequence: 1,
    last_snapshot_sha256: syntheticSha256(agentIndex + 1),
    resource_use: {
      cpu_percent_avg: 1.4,
      memory_rss_bytes: 42 * 1024 * 1024,
      spool_queue_depth: 0,
      spool_bytes_used: 0,
      dropped_items_count: 0,
      last_collection_duration_ms: 180,
    },
    health: {
      status: 'healthy',
      collector_errors: [],
    },
  });

  const res = http.post(`${BASE_URL}/agent/v1/heartbeat`, payload, {
    headers: buildHeartbeatHeaders(agentIndex),
    tags: { name: 'agent_heartbeat_10k' },
    timeout: '10s',
  });

  heartbeatLatency.add(res.timings.duration);
  const ok = check(res, {
    'heartbeat status is 200': (r) => r.status === 200,
    'heartbeat returns request id': (r) => Boolean(r.headers['X-Request-Id'] || r.headers['X-Request-ID']),
  });
  heartbeatErrors.add(!ok);
}
