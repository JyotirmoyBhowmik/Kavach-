import http from 'k6/http';
import { check, group, sleep } from 'k6';
import { Rate, Trend } from 'k6/metrics';
import { BASE_URL, buildAuthHeaders, getActiveTarget } from './config.js';

const target = getActiveTarget();

// Per-endpoint latency trends so regressions on any single list query fail the gate
const findingsListTrend = new Trend('list_findings_duration', true);
const findingsFilteredTrend = new Trend('list_findings_filtered_duration', true);
const findingsSearchTrend = new Trend('list_findings_search_duration', true);
const assetsListTrend = new Trend('list_assets_duration', true);
const scansListTrend = new Trend('list_scans_duration', true);
const auditLogsListTrend = new Trend('list_audit_logs_duration', true);
const dashboardMetricsTrend = new Trend('dashboard_metrics_duration', true);
const listErrorRate = new Rate('list_endpoint_errors');

const SEARCH_TERMS = ['OpenSSL', 'CVE-2024', 'runc', 'nginx', 'postgres', 'kernel'];
const SEVERITIES = ['critical', 'high', 'medium'];
const SCANNERS = ['tenable', 'trivy', 'aws_inspector', 'defender', 'crowdstrike'];

export const options = {
  scenarios: {
    // Warmup + sustained multi-tenant list traffic sized for free-tier Neon + Vercel + Upstash
    free_tier_list_load: {
      executor: 'ramping-vus',
      startVUs: 2,
      stages: [
        { duration: '30s', target: Math.min(8, target.maxVus) }, // warm serverless & Postgres shared_buffers
        { duration: '2m', target: target.maxVus }, // steady-state load across 100k findings
        { duration: '30s', target: 0 }, // graceful ramp down
      ],
      gracefulRampDown: '15s',
    },
  },
  thresholds: {
    http_req_failed: [`rate<${target.errorRate}`],
    list_endpoint_errors: [`rate<${target.errorRate}`],
    // Core requirement: API p95 < 300 ms for list endpoints on the free-tier setup
    list_findings_duration: [`p(95)<${target.listP95Ms}`, 'p(50)<120'],
    list_findings_filtered_duration: [`p(95)<${target.listP95Ms}`],
    list_findings_search_duration: [`p(95)<${target.searchP95Ms}`],
    list_assets_duration: [`p(95)<${target.listP95Ms}`],
    list_scans_duration: [`p(95)<${target.listP95Ms}`],
    list_audit_logs_duration: [`p(95)<${target.listP95Ms}`],
    dashboard_metrics_duration: [`p(95)<${target.dashboardP95Ms}`],
  },
};

export function setup() {
  // Pre-build auth headers for up to 4 tenants (round-robined by VU id)
  return {
    tenantHeaders: [0, 1, 2, 3].map((idx) => buildAuthHeaders(idx)),
  };
}

export default function (data) {
  const headers = data.tenantHeaders[(__VU - 1) % data.tenantHeaders.length];
  const iter = __ITER;

  group('GET /api/v1/findings (default risk-sorted page)', () => {
    const offset = (iter % 5) * 50;
    const res = http.get(`${BASE_URL}/api/v1/findings?limit=50&offset=${offset}`, {
      headers,
      tags: { endpoint: 'list_findings' },
    });
    findingsListTrend.add(res.timings.duration);
    const ok = check(res, {
      'findings 200': (r) => r.status === 200,
      'findings has items array': (r) => Array.isArray(r.json('items')),
    });
    listErrorRate.add(!ok);
  });

  group('GET /api/v1/findings (filtered: overdue + severity + KEV)', () => {
    const sev = SEVERITIES[iter % SEVERITIES.length];
    const scanner = SCANNERS[iter % SCANNERS.length];
    const url =
      iter % 2 === 0
        ? `${BASE_URL}/api/v1/findings?status=open&severity=${sev}&overdue_only=true&limit=50`
        : `${BASE_URL}/api/v1/findings?scanner=${scanner}&is_kev=true&limit=50`;
    const res = http.get(url, {
      headers,
      tags: { endpoint: 'list_findings_filtered' },
    });
    findingsFilteredTrend.add(res.timings.duration);
    const ok = check(res, {
      'filtered findings 200': (r) => r.status === 200,
    });
    listErrorRate.add(!ok);
  });

  group('GET /api/v1/findings (trigram ILIKE search)', () => {
    const term = SEARCH_TERMS[iter % SEARCH_TERMS.length];
    const res = http.get(
      `${BASE_URL}/api/v1/findings?search=${encodeURIComponent(term)}&limit=25`,
      {
        headers,
        tags: { endpoint: 'list_findings_search' },
      },
    );
    findingsSearchTrend.add(res.timings.duration);
    const ok = check(res, {
      'search findings 200': (r) => r.status === 200,
    });
    listErrorRate.add(!ok);
  });

  group('GET /api/v1/assets (paginated asset inventory)', () => {
    const res = http.get(`${BASE_URL}/api/v1/assets?environment=prod&limit=50`, {
      headers,
      tags: { endpoint: 'list_assets' },
    });
    assetsListTrend.add(res.timings.duration);
    const ok = check(res, {
      'assets 200': (r) => r.status === 200,
    });
    listErrorRate.add(!ok);
  });

  group('GET /api/v1/scans & /api/v1/audit-logs', () => {
    const scanRes = http.get(`${BASE_URL}/api/v1/scans?limit=25`, {
      headers,
      tags: { endpoint: 'list_scans' },
    });
    scansListTrend.add(scanRes.timings.duration);
    listErrorRate.add(
      !check(scanRes, {
        'scans 200': (r) => r.status === 200,
      }),
    );

    const auditRes = http.get(`${BASE_URL}/api/v1/audit-logs?limit=50`, {
      headers,
      tags: { endpoint: 'list_audit_logs' },
    });
    auditLogsListTrend.add(auditRes.timings.duration);
    listErrorRate.add(
      !check(auditRes, {
        'audit logs 200': (r) => r.status === 200 || r.status === 403,
      }),
    );
  });

  group('GET /api/v1/dashboards/metrics (Redis-cached executive/analyst summary)', () => {
    const res = http.get(`${BASE_URL}/api/v1/dashboards/metrics`, {
      headers,
      tags: { endpoint: 'dashboard_metrics' },
    });
    dashboardMetricsTrend.add(res.timings.duration);
    const ok = check(res, {
      'dashboard metrics 200': (r) => r.status === 200,
    });
    listErrorRate.add(!ok);
  });

  // Realistic analyst think time between list refreshes
  sleep(0.5);
}
