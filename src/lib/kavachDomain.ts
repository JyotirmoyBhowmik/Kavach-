import type { ReadinessResponse } from '../types/api';
import { KavachProblemError, type ProblemDetails } from '../api/client';

export { normalizeApiBaseUrl, validateApiBaseUrl } from './apiOrigin';
export {
  evaluateObjectAccess,
  filterCapabilities,
  RBAC_CAPABILITIES,
  ROLES,
  type AccessEvaluation,
  type RoleCapability,
} from './rbacPolicyDomain';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

export function parseErrorEnvelope(
  raw: unknown,
  fallbackRequestId: string | null,
): { error: { code: string; message: string; request_id: string | null; details: unknown[] } } {
  if (raw instanceof KavachProblemError) {
    return {
      error: {
        code: raw.code,
        message: raw.message,
        request_id: raw.requestId ?? fallbackRequestId,
        details: raw.errors,
      },
    };
  }

  if (isRecord(raw) && typeof raw.code === 'string' && typeof raw.detail === 'string') {
    const prob = raw as unknown as ProblemDetails;
    const firstErr = prob.errors?.[0];
    const baseMsg = prob.detail;
    const msg =
      prob.code === 'VALIDATION_ERROR' && firstErr
        ? `${firstErr.field}: ${firstErr.message}`
        : baseMsg;
    return {
      error: {
        code: prob.code,
        message: msg,
        request_id: prob.request_id ?? fallbackRequestId,
        details: prob.errors ?? [],
      },
    };
  }

  if (isRecord(raw) && isRecord(raw.error)) {
    const cand = raw.error;
    return {
      error: {
        code: typeof cand.code === 'string' ? cand.code : 'UNKNOWN_ERROR',
        message: typeof cand.message === 'string' ? cand.message : 'Unexpected error response.',
        request_id: typeof cand.request_id === 'string' ? cand.request_id : fallbackRequestId,
        details: Array.isArray(cand.details) ? cand.details : [],
      },
    };
  }

  if (isRecord(raw) && 'detail' in raw) {
    const detail = raw.detail;
    if (typeof detail === 'string' && detail.trim()) {
      return {
        error: {
          code: 'SERVER_ERROR',
          message: detail.trim(),
          request_id: fallbackRequestId,
          details: [],
        },
      };
    }
  }

  return {
    error: {
      code: 'CLIENT_ERROR',
      message: 'Unable to parse error response from server.',
      request_id: fallbackRequestId,
      details: [],
    },
  };
}

export function extractApiErrorMessage(
  raw: unknown,
  fallbackRequestId: string | null = null,
  httpStatus?: number,
  endpointPath?: string,
): string {
  if (raw instanceof KavachProblemError || raw instanceof Error) {
    return raw.message.trim() || 'Unexpected error response from server.';
  }
  if (typeof raw === 'string' && raw.trim()) {
    return raw.trim();
  }
  const env = parseErrorEnvelope(raw, fallbackRequestId);
  const msg = env.error.message;

  if (
    httpStatus === 404 &&
    (env.error.code === 'CLIENT_ERROR' || msg.toLowerCase() === 'not found')
  ) {
    const target = endpointPath ? ` (${endpointPath})` : '';
    return `API endpoint${target} was not found. Verify backend server configuration.`;
  }

  if (httpStatus) {
    if (httpStatus === 401) return 'Authentication failed or session expired.';
    if (httpStatus === 403) return 'You do not have permission to perform this action.';
    if (httpStatus === 423)
      return 'Account is temporarily locked due to repeated failed login attempts.';
    if (httpStatus === 429) return 'Too many requests. Please wait a moment and try again.';
    if (httpStatus >= 500) return 'The server encountered an error. Please try again shortly.';
  }

  return msg;
}

export function summarizeReadiness(readiness: ReadinessResponse | null): {
  label: string;
  passingCount: number;
  totalCount: number;
} {
  if (!readiness) {
    return { label: 'Unreachable', passingCount: 0, totalCount: 2 };
  }
  const entries = Object.values(readiness.checks);
  const passingCount = entries.filter((entry) => entry.status === 'ok').length;
  return {
    label: readiness.status === 'ready' ? 'Ready' : 'Degraded',
    passingCount,
    totalCount: entries.length,
  };
}
