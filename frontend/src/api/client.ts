import createClient from 'openapi-fetch';
import type { paths } from './schema';
import { getConfiguredApiBaseUrl, normalizeApiBaseUrl, resolveApiUrl } from '../lib/apiOrigin';

export { getConfiguredApiBaseUrl, normalizeApiBaseUrl, resolveApiUrl };

export const API_VERSION_HEADER = 'X-API-Version';
export const ACTING_TOKEN_HEADER = 'X-Kavach-Acting-Token';
export const ACTING_TENANT_HEADER = 'X-Kavach-Acting-Tenant';

const NON_REFRESHABLE_AUTH_PATHS: readonly string[] = [
  '/api/v1/auth/login',
  '/api/v1/auth/refresh',
  '/api/v1/auth/logout',
  '/api/v1/auth/mfa/verify',
  '/api/v1/auth/invites/accept',
  '/api/v1/auth/oidc/pkce/start',
  '/api/v1/auth/oidc/pkce/exchange',
];

export interface ProblemFieldError {
  field: string;
  loc: string[];
  message: string;
  code: string;
  [key: string]: unknown;
}

export interface ProblemDetails {
  type: string;
  title: string;
  status: number;
  detail: string;
  instance?: string | null;
  code: string;
  request_id?: string | null;
  errors?: ProblemFieldError[];
}

export class KavachProblemError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string | null;
  readonly errors: ProblemFieldError[];
  readonly problem: ProblemDetails | null;

  constructor(
    problem: ProblemDetails | null,
    fallbackMessage: string,
    status: number,
    requestId: string | null,
  ) {
    const detailMsg = problem?.detail || fallbackMessage;
    const fieldSummary =
      problem?.errors && problem.errors.length > 0
        ? ` (${problem.errors.map((e) => `${e.field}: ${e.message}`).join(', ')})`
        : '';
    super(`${problem?.code ?? 'ERROR'}: ${detailMsg}${fieldSummary}`);
    this.name = 'KavachProblemError';
    this.status = problem?.status ?? status;
    this.code = problem?.code ?? 'SERVER_ERROR';
    this.requestId = problem?.request_id ?? requestId;
    this.errors = problem?.errors ?? [];
    this.problem = problem;
  }
}

export interface TokenResultPayload {
  access_token: string;
  token_type?: string;
  expires_in?: number;
  user?: unknown;
  [key: string]: unknown;
}

export interface KavachApiClientOptions {
  baseUrl: string;
  fetchImpl?: typeof fetch;
  onTokenRefreshed?: (tokens: TokenResultPayload) => void;
  onAuthFailure?: () => void;
}

export interface ApiRequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: BodyInit | null;
  json?: unknown;
  headers?: Record<string, string>;
  signal?: AbortSignal;
  skipAuthRefresh?: boolean;
  credentials?: RequestCredentials;
}

function generateRequestId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `req-${Date.now().toString(36)}`;
}

export function isAuthRoutePath(path: string): boolean {
  const clean = (path.split('?')[0] ?? path).replace(/^(?:\/api\/v1)+(?=\/|$)/i, '');
  return clean === '/auth' || clean.startsWith('/auth/');
}

export function isNonRefreshableAuthPath(path: string): boolean {
  const clean = (path.split('?')[0] ?? path).replace(/\/+$/, '');
  const normalized = clean.startsWith('/api/v1')
    ? clean
    : `/api/v1${clean.startsWith('/') ? clean : `/${clean}`}`;
  return NON_REFRESHABLE_AUTH_PATHS.includes(normalized);
}

export function shouldAttachActingHeaders(path: string): boolean {
  const clean = (path.split('?')[0] ?? path).replace(/\/+$/, '');
  const normalized = clean.startsWith('/api/v1')
    ? clean
    : `/api/v1${clean.startsWith('/') ? clean : `/${clean}`}`;
  if (NON_REFRESHABLE_AUTH_PATHS.includes(normalized) || normalized === '/api/v1/auth/logout') {
    return false;
  }
  // Keep Platform Console management accessible even if a local acting session just expired,
  // while still forwarding acting headers to /api/v1/platform/act-as/exit.
  if (
    normalized.startsWith('/api/v1/platform/') &&
    !normalized.startsWith('/api/v1/platform/act-as/exit')
  ) {
    return false;
  }
  return true;
}

function readCsrfToken(): string | null {
  if (typeof document === 'undefined' || typeof document.cookie !== 'string') {
    return null;
  }
  for (const pair of document.cookie.split(';')) {
    const idx = pair.indexOf('=');
    if (idx === -1) continue;
    if (pair.slice(0, idx).trim() === 'kavach_csrf_token') {
      return decodeURIComponent(pair.slice(idx + 1).trim()) || null;
    }
  }
  return null;
}

function isProblemDetails(value: unknown): value is ProblemDetails {
  return (
    typeof value === 'object' &&
    value !== null &&
    'code' in value &&
    'detail' in value &&
    'status' in value
  );
}

export interface ActingClientContext {
  actingToken: string;
  targetTenantId: string;
}

export function createKavachApiClient(options: KavachApiClientOptions) {
  const normalizedBase = normalizeApiBaseUrl(options.baseUrl);
  const fetchFn: typeof fetch = options.fetchImpl ?? ((input, init) => fetch(input, init));

  let memoryAccessToken: string | null = null;
  let memoryActingContext: ActingClientContext | null = null;
  let inFlightRefresh: Promise<TokenResultPayload> | null = null;

  const getAccessToken = (): string | null => memoryAccessToken;
  const setAccessToken = (token: string | null): void => {
    memoryAccessToken = token && token.trim() ? token : null;
  };
  const getActingContext = (): ActingClientContext | null => memoryActingContext;
  const setActingContext = (ctx: ActingClientContext | null): void => {
    memoryActingContext =
      ctx && ctx.actingToken.trim() && ctx.targetTenantId.trim()
        ? { actingToken: ctx.actingToken, targetTenantId: ctx.targetTenantId }
        : null;
  };
  const clearActingContext = (): void => {
    memoryActingContext = null;
  };
  const clearSession = (): void => {
    memoryAccessToken = null;
    memoryActingContext = null;
  };

  const underlyingClient = createClient<paths>({
    baseUrl: normalizedBase,
    fetch: fetchFn,
  });

  const executeFetch = async (url: string, init: RequestInit): Promise<Response> => {
    try {
      return await fetchFn(url, init);
    } catch {
      throw new Error(
        'Unable to reach the Kavach API server. Check your network connection and VITE_API_BASE_URL configuration.',
      );
    }
  };

  const refreshSession = async (): Promise<TokenResultPayload> => {
    if (inFlightRefresh) return inFlightRefresh;

    const refreshPromise = (async (): Promise<TokenResultPayload> => {
      const requestId = generateRequestId();
      const csrf = readCsrfToken();
      const headers: Record<string, string> = {
        Accept: 'application/problem+json, application/json',
        'X-Client-Type': 'web',
        'X-Requested-With': 'XMLHttpRequest',
        'X-Request-ID': requestId,
      };
      if (csrf) headers['X-CSRF-Token'] = csrf;

      const response = await executeFetch(resolveApiUrl(normalizedBase, '/api/v1/auth/refresh'), {
        method: 'POST',
        credentials: 'include',
        headers,
      });

      const payload: unknown = await response.json().catch(() => null);
      const resReqId = response.headers.get('X-Request-ID') ?? requestId;

      if (!response.ok) {
        clearSession();
        options.onAuthFailure?.();
        const prob = isProblemDetails(payload) ? payload : null;
        throw new KavachProblemError(prob, 'Session refresh failed.', response.status, resReqId);
      }

      const tokens = payload as TokenResultPayload;
      if (typeof tokens.access_token !== 'string' || !tokens.access_token) {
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
      Accept: 'application/problem+json, application/json',
      'X-Client-Type': 'web',
      'X-Request-ID': generateRequestId(),
      ...(reqOptions.headers ?? {}),
    };

    if (isAuth && method !== 'GET') {
      headers['X-Requested-With'] = 'XMLHttpRequest';
      const csrf = readCsrfToken();
      if (csrf && !headers['X-CSRF-Token']) headers['X-CSRF-Token'] = csrf;
    }

    const token = tokenOverride !== undefined ? tokenOverride : memoryAccessToken;
    if (token && !headers.Authorization) {
      headers.Authorization = `Bearer ${token}`;
    }
    if (memoryActingContext && shouldAttachActingHeaders(path)) {
      if (!headers[ACTING_TOKEN_HEADER]) {
        headers[ACTING_TOKEN_HEADER] = memoryActingContext.actingToken;
      }
      if (!headers[ACTING_TENANT_HEADER]) {
        headers[ACTING_TENANT_HEADER] = memoryActingContext.targetTenantId;
      }
    }

    let body = reqOptions.body;
    if (reqOptions.json !== undefined) {
      if (!(body instanceof FormData)) {
        headers['Content-Type'] = headers['Content-Type'] ?? 'application/json';
        body = JSON.stringify(reqOptions.json);
      }
    }

    return {
      method,
      credentials: isAuth ? 'include' : (reqOptions.credentials ?? 'same-origin'),
      headers,
      body,
      signal: reqOptions.signal,
    };
  };

  const request = async (path: string, reqOptions: ApiRequestOptions = {}): Promise<Response> => {
    const url = resolveApiUrl(normalizedBase, path);
    const firstResponse = await executeFetch(url, buildRequestInit(path, reqOptions));

    const shouldRefresh =
      firstResponse.status === 401 &&
      !reqOptions.skipAuthRefresh &&
      !isNonRefreshableAuthPath(path);

    if (!shouldRefresh) return firstResponse;

    let refreshed: TokenResultPayload;
    try {
      refreshed = await refreshSession();
    } catch {
      return firstResponse;
    }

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
    const reqId = response.headers.get('X-Request-ID');
    if (!response.ok) {
      const prob = isProblemDetails(payload) ? payload : null;
      throw new KavachProblemError(
        prob,
        `API request failed (${String(response.status)})`,
        response.status,
        reqId,
      );
    }
    return payload as T;
  };

  const fetchSession = async (): Promise<unknown> => {
    return requestJson<unknown>('/api/v1/auth/session', {
      method: 'GET',
      credentials: 'include',
    });
  };

  const bootstrapSession = async (): Promise<unknown> => {
    try {
      if (!memoryAccessToken) await refreshSession();
      return await fetchSession();
    } catch {
      clearSession();
      return null;
    }
  };

  underlyingClient.use({
    onRequest: ({ request: req }: { request: Request }): Request => {
      const pathUrl = new URL(req.url);
      const pathname = pathUrl.pathname + pathUrl.search;
      const resolvedPath = pathname.startsWith('/api/v1') ? pathname : `/api/v1${pathname}`;
      const isAuth = isAuthRoutePath(resolvedPath);

      req.headers.set('Accept', 'application/problem+json, application/json');
      req.headers.set('X-Client-Type', 'web');
      req.headers.set('X-Request-ID', generateRequestId());

      if (memoryAccessToken && !req.headers.has('Authorization')) {
        req.headers.set('Authorization', `Bearer ${memoryAccessToken}`);
      }
      if (memoryActingContext && shouldAttachActingHeaders(resolvedPath)) {
        if (!req.headers.has(ACTING_TOKEN_HEADER)) {
          req.headers.set(ACTING_TOKEN_HEADER, memoryActingContext.actingToken);
        }
        if (!req.headers.has(ACTING_TENANT_HEADER)) {
          req.headers.set(ACTING_TENANT_HEADER, memoryActingContext.targetTenantId);
        }
      }
      if (isAuth && req.method !== 'GET') {
        req.headers.set('X-Requested-With', 'XMLHttpRequest');
        const csrf = readCsrfToken();
        if (csrf && !req.headers.has('X-CSRF-Token')) {
          req.headers.set('X-CSRF-Token', csrf);
        }
      }
      return req;
    },
    onResponse: async ({
      response,
      request: req,
    }: {
      response: Response;
      request: Request;
    }): Promise<Response> => {
      if (response.status === 401) {
        const pathUrl = new URL(req.url);
        const pathname = pathUrl.pathname;
        if (!isNonRefreshableAuthPath(pathname)) {
          try {
            await refreshSession();
          } catch {
            clearSession();
            options.onAuthFailure?.();
          }
        }
      }
      return response;
    },
  });

  return {
    ...underlyingClient,
    baseUrl: normalizedBase,
    getAccessToken,
    setAccessToken,
    getActingContext,
    setActingContext,
    clearActingContext,
    clearSession,
    request,
    requestJson,
    refreshSession,
    fetchSession,
    bootstrapSession,
  };
}

export type KavachApiClient = ReturnType<typeof createKavachApiClient>;
