import http from 'k6/http';
import { check, sleep } from 'k6';
import { Rate, Trend } from 'k6/metrics';
import { BASE_URL, buildAuthHeaders, getActiveTarget } from './config.js';

const target = getActiveTarget();

const readListTrend = new Trend('mixed_read_list_duration', true);
const detailReadTrend = new Trend('mixed_detail_read_duration', true);
const reportCsvTrend = new Trend('mixed_report_csv_duration', true);
const workloadErrors = new Rate('mixed_workload_errors');

/**
 * Mixed analyst + executive + burst spike test:
 *  - 80% list/filter/dashboard reads
 *  - 15% finding detail reads (comments + attachments + activities + sources)
 *  -  5% streaming CSV export checks
 */
export const options = {
  scenarios: {
    mixed_analyst_traffic: {
      executor: 'ramping-arrival-rate',
      startRate: 5,
      timeUnit: '1s',
      preAllocatedVUs: 10,
      maxVUs: Math.max(25, target.maxVus),
      stages: [
        { duration: '30s', target: 15 },
        { duration: '1m30s', target: 30 }, // steady free-tier RPS
        { duration: '20s', target: 45 }, // brief burst spike
        { duration: '30s', target: 15 }, // recovery
      ],
    },
  },
  thresholds: {
    http_req_failed: [`rate<${target.errorRate}`],
    mixed_workload_errors: [`rate<${target.errorRate}`],
    mixed_read_list_duration: [`p(95)<${target.listP95Ms}`],
    mixed_detail_read_duration: [`p(95)<${target.writeP95Ms}`],
    mixed_report_csv_duration: ['p(95)<2500'],
  },
};

export function setup() {
  const headers = buildAuthHeaders(0);
  const res = http.get(`${BASE_URL}/api/v1/findings?limit=20`, { headers });
  const items = (res.status === 200 && res.json('items')) || [];
  const findingIds = items.map((item) => item.id).filter(Boolean);
  return { headers, findingIds };
}

export default function (data) {
  const headers = data.headers;
  const roll = Math.random();

  if (roll < 0.80) {
    const res = http.get(`${BASE_URL}/api/v1/findings?limit=50&severity=critical,high`, {
      headers,
      tags: { endpoint: 'mixed_list_findings' },
    });
    readListTrend.add(res.timings.duration);
    workloadErrors.add(!check(res, { 'mixed list 200': (r) => r.status === 200 }));
  } else if (roll < 0.95 && data.findingIds.length > 0) {
    const id = data.findingIds[__ITER % data.findingIds.length];
    const res = http.get(`${BASE_URL}/api/v1/findings/${id}`, {
      headers,
      tags: { endpoint: 'mixed_finding_detail' },
    });
    detailReadTrend.add(res.timings.duration);
    workloadErrors.add(!check(res, { 'finding detail 200': (r) => r.status === 200 }));
  } else {
    const res = http.get(`${BASE_URL}/api/v1/reports/findings.csv?severity=critical&limit=250`, {
      headers,
      tags: { endpoint: 'mixed_report_csv' },
    });
    reportCsvTrend.add(res.timings.duration);
    workloadErrors.add(
      !check(res, {
        'csv export 200': (r) => r.status === 200,
        'csv content-type': (r) => String(r.headers['Content-Type'] || '').includes('text/csv'),
      }),
    );
  }

  sleep(0.25);
}
