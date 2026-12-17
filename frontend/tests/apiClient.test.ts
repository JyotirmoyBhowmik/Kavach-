import assert from 'node:assert/strict';
import { describe, it } from 'vitest';
import {
  createKavachApiClient,
  isAuthRoutePath,
  resolveApiUrl,
} from '../src/api/client';

function jsonResponse(
  body: unknown,
  status = 200,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      ...headers,
    },
  });
}

const SAMPLE_USER = {
  id: '00000000-0000-0000-0000-000000000001',
  tenant_id: '00000000-0000-0000-0000-000000000010',
  organization_id: '00000000-0000-0000-0000-000000000010',
  email: 'analyst@kavach.jyotirmoyb.com',
  full_name: 'Kavach Analyst',
  role: 'analyst' as const,
  team_ids: [],
  mfa_enabled: true,
  is_active: true,
  auth_provider: 'local' as const,
  last_login_at: null,
};

const SAMPLE_TENANT = {
  id: '00000000-0000-0000-0000-000000000010',
  name: 'Kavach Prod Tenant',
  slug: 'kavach-prod',
  is_active: true,
};

describe('Kavach API client web/API trust contract', () => {
  it('normalizes VITE_API_BASE_URL to origin only and prepends /api/v1 exactly once', () => {
    const cases: Array<[string, string, string]> = [
      ['https://api.kavach.test', '/assets', 'https://api.kavach.test/api/v1/assets'],
      ['https://api.kavach.test/', '/assets', 'https://api.kavach.test/api/v1/assets'],
      ['https://api.kavach.test/api/v1', '/assets', 'https://api.kavach.test/api/v1/assets'],
      [
        'https://api.kavach.test/api/v1',
        '/api/v1/auth/session',
        'https://api.kavach.test/api/v1/auth/session',
      ],
      [
        'https://api.kavach.test/api/v1/',
        '/api/v1/auth/refresh',
        'https://api.kavach.test/api/v1/auth/refresh',
      ],
      [
        'https://api.kavach.test/api/v1',
        '/api/v1/api/v1/assets?limit=25',
        'https://api.kavach.test/api/v1/assets?limit=25',
      ],
      ['', '/assets', '/api/v1/assets'],
      ['', '/api/v1/assets', '/api/v1/assets'],
      ['https://api.kavach.test/api/v1', '/health', 'https://api.kavach.test/health'],
      ['https://api.kavach.test/api/v1', '/live', 'https://api.kavach.test/live'],
      ['https://api.kavach.test/api/v1', '/ready', 'https://api.kavach.test/ready'],
    ];

    for (const [base, path, expected] of cases) {
      const resolved = resolveApiUrl(base, path);
      assert.equal(resolved, expected);
      assert.equal(
        /\/api\/v1\/api\/v1/i.test(resolved),
        false,
        `Doubled /api/v1 path produced for ${base} + ${path}: ${resolved}`,
      );
    }

    assert.equal(isAuthRoutePath('/api/v1/auth/login'), true);
    assert.equal(isAuthRoutePath('/api/v1/auth/session'), true);
    assert.equal(isAuthRoutePath('/auth/login'), true);
    assert.equal(isAuthRoutePath('/api/v1/assets'), false);
  });

  it('always sends credentials: "include" on auth routes and stores access token in memory only', async () => {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const client = createKavachApiClient({
      baseUrl: 'https://api.kavach.jyotirmoyb.com/api/v1',
      fetchImpl: async (input, init) => {
        calls.push({ url: String(input), init: init ?? {} });
        return jsonResponse({
          authenticated: true,
          user: SAMPLE_USER,
          tenant: SAMPLE_TENANT,
          role: 'analyst',
          roles: ['analyst'],
          domain_roles: {},
          group_roles: {},
          mfa_enabled: true,
          mfa_enrollment_required: false,
          must_change_password: false,
        });
      },
    });

    client.setAccessToken('mem-access-token-1');
    assert.equal(client.getAccessToken(), 'mem-access-token-1');
    assert.equal(typeof (globalThis as Record<string, unknown>).localStorage, 'undefined');

    const session = await client.fetchSession();
    assert.equal(session.tenant.slug, 'kavach-prod');
    assert.equal(calls.length, 1);
    assert.equal(calls[0]?.url, 'https://api.kavach.jyotirmoyb.com/api/v1/auth/session');
    assert.equal(calls[0]?.init.credentials, 'include');
    assert.equal(
      (calls[0]?.init.headers as Record<string, string>).Authorization,
      'Bearer mem-access-token-1',
    );
  });

  it('refreshes once on 401 with credentials: "include" and retries the original request once', async () => {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    let assetAttempts = 0;
    let refreshedCallbackCount = 0;
    let authFailureCount = 0;

    const client = createKavachApiClient({
      baseUrl: 'https://api.kavach.jyotirmoyb.com/api/v1',
      onTokenRefreshed: () => {
        refreshedCallbackCount += 1;
      },
      onAuthFailure: () => {
        authFailureCount += 1;
      },
      fetchImpl: async (input, init) => {
        const url = String(input);
        calls.push({ url, init: init ?? {} });

        if (url.endsWith('/api/v1/assets')) {
          assetAttempts += 1;
          if (assetAttempts === 1) {
            return jsonResponse(
              { error: { code: 'UNAUTHORIZED', message: 'Token expired', details: [] } },
              401,
            );
          }
          return jsonResponse({ items: [{ id: 'asset-1' }] }, 200);
        }

        if (url.endsWith('/api/v1/auth/refresh')) {
          return jsonResponse({
            access_token: 'rotated-access-token-2',
            token_type: 'bearer',
            expires_in: 900,
            user: SAMPLE_USER,
          });
        }

        throw new Error(`Unexpected URL: ${url}`);
      },
    });

    client.setAccessToken('expired-access-token-1');
    const result = await client.requestJson<{ items: Array<{ id: string }> }>('/api/v1/assets');

    assert.deepEqual(result, { items: [{ id: 'asset-1' }] });
    assert.equal(client.getAccessToken(), 'rotated-access-token-2');
    assert.equal(refreshedCallbackCount, 1);
    assert.equal(authFailureCount, 0);
    assert.equal(calls.length, 3);

    const refreshCall = calls[1];
    assert.equal(refreshCall?.url, 'https://api.kavach.jyotirmoyb.com/api/v1/auth/refresh');
    assert.equal(refreshCall?.init.method, 'POST');
    assert.equal(refreshCall?.init.credentials, 'include');
    assert.equal(
      (refreshCall?.init.headers as Record<string, string>)['X-Requested-With'],
      'XMLHttpRequest',
    );

    const retryCall = calls[2];
    assert.equal(
      (retryCall?.init.headers as Record<string, string>).Authorization,
      'Bearer rotated-access-token-2',
    );
  });

  it('deduplicates concurrent 401 refreshes into a single POST /api/v1/auth/refresh call', async () => {
    let refreshCalls = 0;

    const client = createKavachApiClient({
      baseUrl: 'https://api.kavach.jyotirmoyb.com/api/v1',
      fetchImpl: async (input, init) => {
        const url = String(input);
        const authHeader = (init?.headers as Record<string, string> | undefined)?.Authorization;

        if (url.endsWith('/api/v1/auth/refresh')) {
          refreshCalls += 1;
          await new Promise((resolve) => setTimeout(resolve, 15));
          return jsonResponse({
            access_token: 'fresh-single-flight-token',
            token_type: 'bearer',
            expires_in: 900,
            user: SAMPLE_USER,
          });
        }

        if (authHeader !== 'Bearer fresh-single-flight-token') {
          return jsonResponse(
            { error: { code: 'UNAUTHORIZED', message: 'Expired', details: [] } },
            401,
          );
        }
        return jsonResponse({ ok: true, url });
      },
    });

    client.setAccessToken('stale-token');
    const [r1, r2] = await Promise.all([
      client.requestJson<{ ok: boolean }>('/api/v1/assets'),
      client.requestJson<{ ok: boolean }>('/api/v1/scans'),
    ]);

    assert.equal(r1.ok, true);
    assert.equal(r2.ok, true);
    assert.equal(refreshCalls, 1);
  });

  it('clears in-memory token and triggers onAuthFailure (go to login) when refresh fails', async () => {
    let refreshCalls = 0;
    let authFailures = 0;

    const client = createKavachApiClient({
      baseUrl: 'https://api.kavach.jyotirmoyb.com/api/v1',
      onAuthFailure: () => {
        authFailures += 1;
      },
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.endsWith('/api/v1/auth/refresh')) {
          refreshCalls += 1;
          return jsonResponse(
            { error: { code: 'TOKEN_REUSE_DETECTED', message: 'Session revoked', details: [] } },
            401,
          );
        }
        return jsonResponse(
          { error: { code: 'UNAUTHORIZED', message: 'Unauthorized', details: [] } },
          401,
        );
      },
    });

    client.setAccessToken('expired-token');
    const resp = await client.request('/api/v1/assets');

    assert.equal(resp.status, 401);
    assert.equal(refreshCalls, 1);
    assert.equal(authFailures, 1);
    assert.equal(client.getAccessToken(), null);
  });

  it('bootstraps session on page load via cookie refresh followed by GET /api/v1/auth/session', async () => {
    const visited: string[] = [];
    const client = createKavachApiClient({
      baseUrl: 'https://api.kavach.jyotirmoyb.com/api/v1',
      fetchImpl: async (input, init) => {
        const url = String(input);
        visited.push(url);
        assert.equal(init?.credentials, 'include');

        if (url.endsWith('/api/v1/auth/refresh')) {
          return jsonResponse({
            access_token: 'bootstrapped-token',
            token_type: 'bearer',
            expires_in: 900,
            user: SAMPLE_USER,
          });
        }
        if (url.endsWith('/api/v1/auth/session')) {
          return jsonResponse({
            authenticated: true,
            user: SAMPLE_USER,
            tenant: SAMPLE_TENANT,
            role: 'analyst',
            roles: ['analyst'],
            domain_roles: {},
            group_roles: {},
            mfa_enabled: true,
            mfa_enrollment_required: false,
            must_change_password: false,
          });
        }
        throw new Error(`Unexpected URL: ${url}`);
      },
    });

    const session = await client.bootstrapSession();
    assert.ok(session);
    if (!session) throw new Error('Expected session payload');
    assert.equal(session.authenticated, true);
    assert.equal(session.user.email, SAMPLE_USER.email);
    assert.equal(session.tenant.slug, 'kavach-prod');
    assert.equal(client.getAccessToken(), 'bootstrapped-token');
    assert.deepEqual(visited, [
      'https://api.kavach.jyotirmoyb.com/api/v1/auth/refresh',
      'https://api.kavach.jyotirmoyb.com/api/v1/auth/session',
    ]);
  });
});
