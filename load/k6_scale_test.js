import http from 'k6/http';
import { check, sleep } from 'k6';

// Scale model: 100k agents (periodic jittered check-ins), 5M findings queries, 1,000 concurrent UI users.
const BASE_URL = __ENV.KAVACH_BASE_URL || 'http://127.0.0.1:8000';

export const options = {
  scenarios: {
    concurrent_users: {
      executor: 'ramping-vus',
      startVUs: 0,
      stages: [
        { duration: '1m', target: 100 },
        { duration: '3m', target: 1000 },
        { duration: '1m', target: 0 },
      ],
      exec: 'healthProbe',
    },
  },
  thresholds: {
    http_req_failed: ['rate<0.001'],
    http_req_duration: ['p(95)<500', 'p(99)<1200'],
  },
};

export function healthProbe() {
  const res = http.get(`${BASE_URL}/healthz`);
  check(res, {
    'status is 200': (r) => r.status === 200,
  });
  sleep(1);
}
