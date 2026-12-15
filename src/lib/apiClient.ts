import type {
  AuthSessionResponse,
  HealthResponse,
  ProbeSnapshot,
  ReadinessResponse,
  TokenResponse,
} from '../types/api';
import { extractApiErrorMessage, normalizeApiBaseUrl, parseErrorEnvelope } from './kavachDomain';

export const API_VERSION_HEADER = 'X-API-Version';

const NON_REFRESHABLE_AUTH_PATHS: readonly string[] = [
  '/api/v1/auth/login',
  '/api/v1/auth/refresh',
  '/api/v1/auth/logout',
  '/api/v1/auth/mfa/verify',
  '/api/v1/auth/invites/accept',
  '/api/v1/auth/oidc/pkce/start',
  '/api/v1/auth/oidc/pkce/exchange',
];

export interface ConditionalFetchResult<T> {
  status: 'ok' | 'not_modified';
  data: T | null;
  etag: string | null;
  apiVersion: string | null;
  requestId: string;
}

export interface CursorPageParams {
  cursor?: string | null;
  limit?: number;
}

export interface KavachApiClientOptions {
  baseUrl: string;
  fetchImpl?: typeof fetch;
  onTokenRefreshed?: (tokens: TokenResponse) => void;
  onAuthFailure?: () => void;
}

export interface ApiRequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: BodyInit | null;
  json?: unknown;
  headers?: Record<string, string>;
  signal?: AbortSignal;
  /** Skip automatic 401 refresh-and-retry (used internally for login/refresh/logout). */
  skipAuthRefresh?: boolean;
  /** Explicit credentials override; auth routes always force credentials: 'include'. */
  credentials?: RequestCredentials;
}

export interface KavachApiClient {
  readonly baseUrl: string;
  getAccessToken: () => string | null;
  setAccessToken: (token: string | null) => void;
  clearSession: () => void;
  request: (path: string, options?: ApiRequestOptions) => Promise<Response>;
  requestJson: <T>(path: string, options?: ApiRequestOptions) => Promise<T>;
  refreshSession: () => Promise<TokenResponse>;
  fetchSession: () => Promise<AuthSessionResponse>;
  bootstrapSession: () => Promise<AuthSessionResponse | null>;
}

export function getConfiguredApiBaseUrl(): string {
  const env = (import.meta as unknown as { env?: Record<string, string | undefined> }).env;
  const raw = env?.VITE_API_BASE_URL;
  return raw ? normalizeApiBaseUrl(raw) : '';
}

export function isAuthRoutePath(path: string): boolean {
  const clean = path.split('?')[0] ?? path;
  return clean === '/api/v1/auth' || clean.startsWith('/api/v1/auth/');
}

export function isNonRefreshableAuthPath(path: string): boolean {
  const clean = (path.split('?')[0] ?? path).replace(/\/+$/, '');
  return NON_REFRESHABLE_AUTH_PATHS.includes(clean);
}

export function resolveApiUrl(baseUrl: string, path: string): string {
  const normalizedBase = normalizeApiBaseUrl(baseUrl);
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  return `${normalizedBase}${normalizedPath}`;
}

function generateRequestId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `req-${Date.now().toString(36)}`;
}

/**
 * Create a Kavach API client with strict web/API trust guarantees:
 * - Base URL comes strictly from VITE_API_BASE_URL (supports with or without /api/v1 suffix).
 * - Access token lives in JS memory only (never written to localStorage or sessionStorage).
 * - Auth routes always send `credentials: "include"` so the host-only HttpOnly refresh cookie
 *   flows securely between https://kavach.jyotirmoyb.com and https://api.kavach.jyotirmoyb.com.
 * - On 401 from protected endpoints, performs a single-flight POST /api/v1/auth/refresh ONCE,
 *   retries the original request ONCE with the rotated access token, and transitions to login
 *   via `onAuthFailure` if refresh or retry fails.
 */
export function createKavachApiClient(options: KavachApiClientOptions): KavachApiClient {
  const normalizedBase = normalizeApiBaseUrl(options.baseUrl);
  const fetchFn: typeof fetch = options.fetchImpl ?? ((input, init) => fetch(input, init));

  // Access token is kept strictly in closure memory — never localStorage or sessionStorage.
  let memoryAccessToken: string | null = null;
  let inFlightRefresh: Promise<TokenResponse> | null = null;

  const getAccessToken = (): string | null => memoryAccessToken;

  const setAccessToken = (token: string | null): void => {
    memoryAccessToken = token && token.trim() ? token : null;
  };

  const clearSession = (): void => {
    memoryAccessToken = null;
  };

  const executeFetch = async (url: string, init: RequestInit): Promise<Response> => {
    try {
      return await fetchFn(url, init);
    } catch {
      throw new Error(
        'Unable to reach the Kavach API server. Check your network connection and VITE_API_BASE_URL configuration.',
      );
    }
  };

  const readCsrfToken = (): string | null => {
    if (typeof document === 'undefined' || typeof document.cookie !== 'string') {
      return null;
    }
    const pairs = document.cookie.split(';');
    for (const pair of pairs) {
      const idx = pair.indexOf('=');
      if (idx === -1) continue;
      const key = pair.slice(0, idx).trim();
      if (key === 'kavach_csrf_token') {
        const val = decodeURIComponent(pair.slice(idx + 1).trim());
        return val || null;
      }
    }
    return null;
  };

  const refreshSession = async (): Promise<TokenResponse> => {
    if (inFlightRefresh) {
      return inFlightRefresh;
    }

    const refreshPromise = (async (): Promise<TokenResponse> => {
      const requestId = generateRequestId();
      const csrfToken = readCsrfToken();
      const refreshHeaders: Record<string, string> = {
        Accept: 'application/json',
        'X-Client-Type': 'web',
        'X-Requested-With': 'XMLHttpRequest',
        'X-Request-ID': requestId,
      };
      if (csrfToken) {
        refreshHeaders['X-CSRF-Token'] = csrfToken;
      }
      const response = await executeFetch(resolveApiUrl(normalizedBase, '/api/v1/auth/refresh'), {
        method: 'POST',
        credentials: 'include',
        headers: refreshHeaders,
      });

      const payload: unknown = await response.json().catch(() => null);
      if (!response.ok) {
        clearSession();
        options.onAuthFailure?.();
        throw new Error(
          extractApiErrorMessage(
            payload,
            response.headers.get('X-Request-ID') ?? requestId,
            response.status,
            '/api/v1/auth/refresh',
          ),
        );
      }

      const tokens = payload as TokenResponse;
      if (!tokens || typeof tokens.access_token !== 'string' || !tokens.access_token) {
        clearSession();
        options.onAuthFailure?.();
        throw new Error('Refresh response did not include a valid access token.');
      }

      setAccessToken(tokens.access_token);
      options.onTokenRefreshed?.(tokens);
      return tokens;
    })();

    inFlightRefresh = refreshPromise;
    try {
      return await refreshPromise;
    } finally {
      if (inFlightRefresh === refreshPromise) {
        inFlightRefresh = null;
      }
    }
  };

  const buildRequestInit = (
    path: string,
    reqOptions: ApiRequestOptions,
    tokenOverride?: string | null,
  ): RequestInit => {
    const method = reqOptions.method ?? 'GET';
    const isAuth = isAuthRoutePath(path);
    const headers: Record<string, string> = {
      Accept: 'application/json',
      'X-Client-Type': 'web',
      'X-Request-ID': generateRequestId(),
      ...(reqOptions.headers ?? {}),
    };

    if (isAuth && method !== 'GET') {
      headers['X-Requested-With'] = headers['X-Requested-With'] ?? 'XMLHttpRequest';
      const csrfToken = readCsrfToken();
      if (csrfToken && !headers['X-CSRF-Token']) {
        headers['X-CSRF-Token'] = csrfToken;
      }
    }

    const effectiveToken = tokenOverride !== undefined ? tokenOverride : memoryAccessToken;
    if (effectiveToken && !headers.Authorization) {
      headers.Authorization = `Bearer ${effectiveToken}`;
    }

    let body: BodyInit | null | undefined = reqOptions.body;
    if (reqOptions.json !== undefined) {
      headers['Content-Type'] = headers['Content-Type'] ?? 'application/json';
      body = JSON.stringify(reqOptions.json);
    }

    return {
      method,
      // Always include credentials on auth routes so the HttpOnly refresh cookie is sent/received.
      credentials: isAuth ? 'include' : (reqOptions.credentials ?? 'same-origin'),
      headers,
      body,
      signal: reqOptions.signal,
    };
  };

  const request = async (path: string, reqOptions: ApiRequestOptions = {}): Promise<Response> => {
    const url = resolveApiUrl(normalizedBase, path);
    const firstResponse = await executeFetch(url, buildRequestInit(path, reqOptions));

    const shouldAttemptRefresh =
      firstResponse.status === 401 &&
      !reqOptions.skipAuthRefresh &&
      !isNonRefreshableAuthPath(path);

    if (!shouldAttemptRefresh) {
      return firstResponse;
    }

    let refreshed: TokenResponse;
    try {
      refreshed = await refreshSession();
    } catch {
      // refreshSession already cleared memory token and invoked onAuthFailure()
      return firstResponse;
    }

    // Retry the original request exactly once with the newly rotated access token.
    const retryResponse = await executeFetch(
      url,
      buildRequestInit(path, reqOptions, refreshed.access_token),
    );
    if (retryResponse.status === 401) {
      clearSession();
      options.onAuthFailure?.();
    }
    return retryResponse;
  };

  const requestJson = async <T>(path: string, reqOptions: ApiRequestOptions = {}): Promise<T> => {
    const response = await request(path, reqOptions);
    const payload: unknown = await response.json().catch(() => null);
    if (!response.ok) {
      throw new Error(
        extractApiErrorMessage(
          payload,
          response.headers.get('X-Request-ID'),
          response.status,
          path,
        ),
      );
    }
    return payload as T;
  };

  const fetchSession = async (): Promise<AuthSessionResponse> => {
    return requestJson<AuthSessionResponse>('/api/v1/auth/session', {
      method: 'GET',
      credentials: 'include',
    });
  };

  const bootstrapSession = async (): Promise<AuthSessionResponse | null> => {
    try {
      if (!memoryAccessToken) {
        await refreshSession();
      }
      return await fetchSession();
    } catch {
      clearSession();
      return null;
    }
  };

  return {
    baseUrl: normalizedBase,
    getAccessToken,
    setAccessToken,
    clearSession,
    request,
    requestJson,
    refreshSession,
    fetchSession,
    bootstrapSession,
  };
}

/**
 * Thin HTTP client helper for mobile-ready Kavach API endpoints.
 * Delegates all authorization, validation, and pagination rules to the API,
 * while supporting ETag/If-None-Match (304 Not Modified) and X-API-Version.
 */
export async function fetchApiResource<T>(
  path: string,
  options: {
    accessToken?: string | null;
    etag?: string | null;
    cursorParams?: CursorPageParams;
    signal?: AbortSignal;
    apiClient?: KavachApiClient;
  } = {},
): Promise<ConditionalFetchResult<T>> {
  const base = options.apiClient?.baseUrl ?? getConfiguredApiBaseUrl();
  const requestId = generateRequestId();
  const originFallback =
    typeof window !== 'undefined' && window.location?.origin
      ? window.location.origin
      : 'https://kavach.jyotirmoyb.com';
  const url = new URL(resolveApiUrl(base, path), originFallback);
  if (options.cursorParams?.cursor) {
    url.searchParams.set('cursor', options.cursorParams.cursor);
  }
  if (typeof options.cursorParams?.limit === 'number') {
    url.searchParams.set('limit', String(options.cursorParams.limit));
  }

  const headers: Record<string, string> = {
    Accept: 'application/json',
    'X-Request-ID': requestId,
    'X-Client-Type': 'web',
  };
  if (options.accessToken) {
    headers.Authorization = `Bearer ${options.accessToken}`;
  }
  if (options.etag) {
    headers['If-None-Match'] = options.etag;
  }

  const response = options.apiClient
    ? await options.apiClient.request(`${url.pathname}${url.search}`, {
        method: 'GET',
        headers,
        signal: options.signal,
      })
    : await fetch(url.toString(), {
        method: 'GET',
        credentials: isAuthRoutePath(path) ? 'include' : 'same-origin',
        headers,
        signal: options.signal,
      });

  const apiVersion = response.headers.get(API_VERSION_HEADER);
  const responseEtag = response.headers.get('ETag');
  const resolvedRequestId = response.headers.get('X-Request-ID') ?? requestId;

  if (response.status === 304) {
    return {
      status: 'not_modified',
      data: null,
      etag: responseEtag ?? options.etag ?? null,
      apiVersion,
      requestId: resolvedRequestId,
    };
  }

  const payload: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    const envelope = parseErrorEnvelope(payload, resolvedRequestId);
    throw new Error(`${envelope.error.code}: ${envelope.error.message}`);
  }

  return {
    status: 'ok',
    data: payload as T,
    etag: responseEtag,
    apiVersion,
    requestId: resolvedRequestId,
  };
}

async function fetchJsonWithTimeout<T>(url: string, requestId: string, timeoutMs = 4000): Promise<T> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        'X-Request-ID': requestId,
      },
      signal: controller.signal,
    });
    const payload: unknown = await response.json().catch(() => null);
    if (!response.ok) {
      const envelope = parseErrorEnvelope(payload, response.headers.get('X-Request-ID') ?? requestId);
      throw new Error(`${envelope.error.code}: ${envelope.error.message}`);
    }
    return payload as T;
  } finally {
    window.clearTimeout(timer);
  }
}

export function buildPreviewProbeSnapshot(targetBaseUrl: string): ProbeSnapshot {
  const now = new Date().toISOString();
  const requestId = generateRequestId();
  return {
    mode: 'preview',
    targetBaseUrl: targetBaseUrl || 'http://localhost:8000',
    requestId,
    health: {
      status: 'ok',
      service: 'Kavach',
      version: '0.1.0',
      environment: 'development',
      timestamp: now,
    },
    readiness: {
      status: 'ready',
      checks: {
        postgres: { status: 'ok', latency_ms: 1.6, detail: null },
        redis: { status: 'ok', latency_ms: 0.7, detail: null },
      },
      timestamp: now,
    },
    errorMessage: null,
    checkedAt: now,
  };
}

export async function runSystemProbe(options: {
  baseUrl: string;
  forceLive: boolean;
}): Promise<ProbeSnapshot> {
  const normalizedBase = normalizeApiBaseUrl(options.baseUrl);
  if (!options.forceLive && !normalizedBase) {
    return buildPreviewProbeSnapshot('http://localhost:8000');
  }

  const target = normalizedBase || 'http://localhost:8000';
  const requestId = generateRequestId();
  const checkedAt = new Date().toISOString();

  try {
    const [health, readiness] = await Promise.all([
      fetchJsonWithTimeout<HealthResponse>(`${target}/health`, requestId),
      fetchJsonWithTimeout<ReadinessResponse>(`${target}/ready`, requestId),
    ]);

    return {
      mode: 'live',
      targetBaseUrl: target,
      requestId,
      health,
      readiness,
      errorMessage: null,
      checkedAt,
    };
  } catch (err) {
    const message =
      err instanceof Error
        ? err.message
        : 'Unable to reach Kavach API. Start services with "make up" and retry.';
    return {
      mode: 'live',
      targetBaseUrl: target,
      requestId,
      health: null,
      readiness: null,
      errorMessage: message,
      checkedAt,
    };
  }
}
