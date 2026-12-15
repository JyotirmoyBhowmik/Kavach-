import http from 'k6/http';
import { check } from 'k6';

/**
 * Shared k6 configuration and documented realistic targets for Kavach VMS.
 *
 * Free-tier target (Vercel Hobby Serverless + Neon Free PostgreSQL 0.25-1 vCPU + Upstash Free Redis):
 *   - Dataset: 100,000 findings across 4 tenants (seeded via backend/scripts/seed_load_data.py)
 *   - Concurrency: 15-20 concurrent virtual users (~30-45 req/s sustained)
 *   - List endpoints p95 latency: < 300 ms (p50 < 95 ms, p99 < 650 ms warm)
 *   - Cached dashboard metrics p95 latency: < 180 ms (Redis hit) / < 750 ms (cold recompute)
 *   - Error rate: < 1% (excluding expected 429s only if rate-limit soak is toggled)
 *
 * Production dedicated target (2+ API replicas, 4 vCPU Postgres, dedicated Redis):
 *   - Concurrency: 100+ VUs (~250+ req/s sustained)
 *   - List endpoints p95 latency: < 150 ms
 *   - Error rate: < 0.1%
 */
export const BASE_URL = (__ENV.KAVACH_API_BASE_URL || 'http://127.0.0.1:8000').replace(/\/+$/, '');

export const PROFILE = (__ENV.K6_PROFILE || 'free_tier').toLowerCase();

export const TARGET_THRESHOLDS = {
  free_tier: {
    listP95Ms: 300,
    searchP95Ms: 300,
    dashboardP95Ms: 300,
    writeP95Ms: 450,
    errorRate: 0.01,
    maxVus: 20,
  },
  production: {
    listP95Ms: 150,
    searchP95Ms: 220,
    dashboardP95Ms: 150,
    writeP95Ms: 250,
    errorRate: 0.001,
    maxVus: 100,
  },
};

export function getActiveTarget() {
  return TARGET_THRESHOLDS[PROFILE] || TARGET_THRESHOLDS.free_tier;
}

/**
 * Build auth headers using either a scoped automation API key (recommended for k6)
 * or a pre-issued bearer JWT token.
 */
export function buildAuthHeaders(tenantIndex = 0) {
  const apiKeys = (__ENV.KAVACH_API_KEYS || __ENV.KAVACH_API_KEY || '')
    .split(',')
    .map((v) => v.trim())
    .filter(Boolean);

  if (apiKeys.length > 0) {
    const key = apiKeys[tenantIndex % apiKeys.length];
    return {
      Authorization: `Bearer ${key}`,
      'X-API-Key': key,
      Accept: 'application/json',
    };
  }

  const tokens = (__ENV.KAVACH_BEARER_TOKENS || __ENV.KAVACH_BEARER_TOKEN || '')
    .split(',')
    .map((v) => v.trim())
    .filter(Boolean);

  if (tokens.length > 0) {
    const token = tokens[tenantIndex % tokens.length];
    return {
      Authorization: `Bearer ${token}`,
      Accept: 'application/json',
    };
  }

  // Optional password login fallback (for local test accounts without MFA enabled)
  const email = __ENV.KAVACH_EMAIL;
  const password = __ENV.KAVACH_PASSWORD;
  if (email && password) {
    const loginRes = http.post(
      `${BASE_URL}/api/v1/auth/login`,
      JSON.stringify({ email, password }),
      { headers: { 'Content-Type': 'application/json' } },
    );
    check(loginRes, {
      'setup login returned 200': (r) => r.status === 200,
    });
    const body = loginRes.json();
    if (body && body.access_token) {
      return {
        Authorization: `Bearer ${body.access_token}`,
        Accept: 'application/json',
      };
    }
  }

  throw new Error(
    'Provide KAVACH_API_KEY (or KAVACH_API_KEYS), KAVACH_BEARER_TOKEN, or KAVACH_EMAIL + KAVACH_PASSWORD',
  );
}
