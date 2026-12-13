import type {
  ErrorEnvelope,
  PrincipalContext,
  ReadinessResponse,
  Role,
  ScopedResourceContext,
} from '../types/api';

export interface RoleCapability {
  id: string;
  role: Role;
  roleLabel: string;
  scope: string;
  capabilities: string;
  objectLevelGuard: string;
  writeAccess: boolean;
}

export interface AccessEvaluation {
  allowed: boolean;
  reason: string;
}

export interface ArchitectureEntry {
  id: string;
  layer: 'backend' | 'frontend' | 'infrastructure' | 'ci';
  path: string;
  responsibility: string;
  keyControls: string;
}

export const ROLES: readonly Role[] = [
  'admin',
  'analyst',
  'remediator',
  'auditor',
  'executive',
] as const;

export const RBAC_CAPABILITIES: readonly RoleCapability[] = [
  {
    id: 'cap-admin',
    role: 'admin',
    roleLabel: 'Administrator',
    scope: 'Organization-wide',
    capabilities:
      'Manage organization settings, users, roles, scanner connectors, SLAs, and audit retention.',
    objectLevelGuard: 'Strict tenant isolation on organization_id across every repository query.',
    writeAccess: true,
  },
  {
    id: 'cap-analyst',
    role: 'analyst',
    roleLabel: 'Security Analyst',
    scope: 'Organization-wide findings & assets',
    capabilities:
      'Triage vulnerabilities, validate exploitability, assign remediation owners, and request exceptions.',
    objectLevelGuard: 'Tenant-scoped to organization_id; cannot mutate IAM or tenant configuration.',
    writeAccess: true,
  },
  {
    id: 'cap-remediator',
    role: 'remediator',
    roleLabel: 'Remediator',
    scope: 'Assigned teams only',
    capabilities:
      'View assigned vulnerabilities, submit patch evidence, and request re-verification scans.',
    objectLevelGuard:
      'Enforces organization_id AND owner_team_id membership to block cross-team IDOR.',
    writeAccess: true,
  },
  {
    id: 'cap-auditor',
    role: 'auditor',
    roleLabel: 'Auditor',
    scope: 'Read-only organization-wide',
    capabilities:
      'Inspect findings, remediation trails, system readiness status, and immutable audit logs.',
    objectLevelGuard:
      'Strictly read-only HTTP GET enforcement scoped to organization_id; all mutations denied.',
    writeAccess: false,
  },
  {
    id: 'cap-executive',
    role: 'executive',
    roleLabel: 'Executive',
    scope: 'Aggregated dashboards only',
    capabilities:
      'View risk posture trends, SLA compliance rollups, and business-unit exposure summaries.',
    objectLevelGuard:
      'Restricted to executive dashboard endpoints scoped to organization_id; raw host data denied.',
    writeAccess: false,
  },
];

export const ARCHITECTURE_ENTRIES: readonly ArchitectureEntry[] = [
  {
    id: 'be-api',
    layer: 'backend',
    path: 'backend/app/api/health.py & api/v1/router.py',
    responsibility: 'Versioned OpenAPI routers (/health, /ready, /api/v1/*) with RBAC dependencies.',
    keyControls: 'Strict Pydantic v2 response models, 401/403/422/503 error contracts.',
  },
  {
    id: 'be-core',
    layer: 'backend',
    path: 'backend/app/core/{config,logging,middleware,errors,security}.py',
    responsibility: 'Env settings, JSON logging with X-Request-ID, security headers, and RBAC/IDOR guards.',
    keyControls: 'Sanitized X-Request-ID regex, explicit CORS allowlist, zero hardcoded secrets.',
  },
  {
    id: 'be-layers',
    layer: 'backend',
    path: 'backend/app/{services,repositories,models,schemas}/',
    responsibility: 'Layered modular monolith (router -> service -> repository -> SQLAlchemy 2.0 model).',
    keyControls: 'Parameterized ORM queries, naming-convention MetaData, UUID & timestamp mixins.',
  },
  {
    id: 'be-alembic',
    layer: 'backend',
    path: 'backend/alembic/env.py & versions/0001_initial_baseline.py',
    responsibility: 'Async SQLAlchemy 2.0 migration pipeline loading DATABASE_URL dynamically.',
    keyControls: 'Zero credentials in alembic.ini; type & server-default drift comparison enabled.',
  },
  {
    id: 'be-workers',
    layer: 'backend',
    path: 'backend/app/workers/celery_app.py',
    responsibility: 'Redis-backed Celery worker configuration for asynchronous scans and notifications.',
    keyControls: 'JSON-only serialization (pickle disabled), late acks, single prefetch.',
  },
  {
    id: 'be-tests',
    layer: 'backend',
    path: 'backend/app/tests/{conftest,test_health}.py',
    responsibility: 'Async pytest suite covering happy paths, auth failures, IDOR, validation, and logs.',
    keyControls: 'Deterministic repository doubles, 401/403/422/503 assertions, log JSON verification.',
  },
  {
    id: 'fe-app',
    layer: 'frontend',
    path: 'frontend/src/{App,main}.tsx & components/',
    responsibility: 'Accessible WCAG 2.2 AA React 19 + TypeScript strict mode workspace shell.',
    keyControls: 'Keyboard navigation, semantic landmarks, aria-live regions, 4.5:1 contrast.',
  },
  {
    id: 'fe-query',
    layer: 'frontend',
    path: 'frontend/src/lib/{apiClient,kavachDomain}.ts',
    responsibility: 'TanStack Query data hooks, X-Request-ID propagation, and typed ErrorEnvelope parsing.',
    keyControls: 'Strict URL scheme validation, abort timeouts, zero secrets in VITE_* variables.',
  },
  {
    id: 'fe-quality',
    layer: 'frontend',
    path: 'frontend/{eslint.config.js,.prettierrc,tsconfig.json,nginx.conf}',
    responsibility: 'Strict TS checks, eslint-plugin-jsx-a11y, Prettier formatting, and unprivileged Nginx.',
    keyControls: 'CSP + nosniff headers, non-root port 8080 container, strictTypeChecked rules.',
  },
  {
    id: 'infra-compose',
    layer: 'infrastructure',
    path: 'docker-compose.yml & Makefile',
    responsibility: '5-service orchestration (api, worker, postgres, redis, frontend) and developer targets.',
    keyControls: 'Internal Docker network isolation, required env password assertions, healthchecks.',
  },
  {
    id: 'infra-docker',
    layer: 'infrastructure',
    path: 'backend/Dockerfile & frontend/Dockerfile',
    responsibility: 'Multi-stage container builds with minimal runtime footprints.',
    keyControls: 'Non-root UID 10001 / nginx-unprivileged, no-new-privileges runtime option.',
  },
  {
    id: 'ci-hooks',
    layer: 'ci',
    path: '.pre-commit-config.yaml & .github/workflows/ci.yml',
    responsibility: 'Local pre-commit gates and GitHub Actions CI security pipeline.',
    keyControls: 'ruff, black, mypy, eslint, prettier, pytest, pip-audit, npm audit, Trivy SARIF scan.',
  },
];

export function filterCapabilities(
  roleFilter: Role | 'all',
  searchQuery: string,
): RoleCapability[] {
  const normalizedQuery = searchQuery.trim().toLowerCase();
  return RBAC_CAPABILITIES.filter((item) => {
    const matchesRole = roleFilter === 'all' || item.role === roleFilter;
    if (!matchesRole) {
      return false;
    }
    if (!normalizedQuery) {
      return true;
    }
    const haystack = [
      item.role,
      item.roleLabel,
      item.scope,
      item.capabilities,
      item.objectLevelGuard,
    ]
      .join(' ')
      .toLowerCase();
    return haystack.includes(normalizedQuery);
  });
}

export function evaluateObjectAccess(
  principal: PrincipalContext,
  resource: ScopedResourceContext,
  action: 'read' | 'write' | 'dashboard',
): AccessEvaluation {
  if (principal.organizationId !== resource.organizationId) {
    return {
      allowed: false,
      reason: 'Denied (403): Resource belongs to a different organization (cross-tenant IDOR blocked).',
    };
  }

  if (principal.role === 'executive' && action !== 'dashboard') {
    return {
      allowed: false,
      reason: 'Denied (403): Executive role is restricted to aggregated dashboard endpoints only.',
    };
  }

  if (principal.role === 'auditor' && action === 'write') {
    return {
      allowed: false,
      reason: 'Denied (403): Auditor role is strictly read-only.',
    };
  }

  if (
    principal.role === 'remediator' &&
    resource.ownerTeamId !== null &&
    !principal.teamIds.includes(resource.ownerTeamId)
  ) {
    return {
      allowed: false,
      reason: 'Denied (403): Remediator is not a member of the resource owner team (team IDOR blocked).',
    };
  }

  return {
    allowed: true,
    reason: `Allowed (200): ${principal.role} authorized for ${action} within organization ${principal.organizationId}.`,
  };
}

export function normalizeApiBaseUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim().replace(/\/+$/, '');
  if (!trimmed) {
    return '';
  }
  return trimmed.replace(/\/api\/v1$/i, '');
}

export function validateApiBaseUrl(rawUrl: string): { valid: boolean; normalized: string; error: string | null } {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return {
      valid: false,
      normalized: '',
      error: 'Enter a valid http:// or https:// API origin (for example, http://localhost:8000).',
    };
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return {
        valid: false,
        normalized: '',
        error: 'Only http:// and https:// origins are permitted.',
      };
    }
    return {
      valid: true,
      normalized: parsed.origin,
      error: null,
    };
  } catch {
    return {
      valid: false,
      normalized: '',
      error: 'Malformed URL. Use the format http://localhost:8000.',
    };
  }
}

export function parseErrorEnvelope(raw: unknown, fallbackRequestId: string | null): ErrorEnvelope {
  if (
    typeof raw === 'object' &&
    raw !== null &&
    'error' in raw &&
    typeof (raw as { error: unknown }).error === 'object' &&
    (raw as { error: unknown }).error !== null
  ) {
    const candidate = (raw as { error: Record<string, unknown> }).error;
    const details = Array.isArray(candidate.details) ? candidate.details : [];
    const baseMessage =
      typeof candidate.message === 'string' && candidate.message.trim()
        ? candidate.message.trim()
        : 'Unexpected error response from API.';
    const firstDetailMsg =
      details.length > 0 &&
      typeof details[0] === 'object' &&
      details[0] !== null &&
      typeof (details[0] as { message?: unknown }).message === 'string'
        ? ((details[0] as { message: string }).message).trim()
        : null;
    const message =
      candidate.code === 'VALIDATION_ERROR' && firstDetailMsg ? firstDetailMsg : baseMessage;

    return {
      error: {
        code: typeof candidate.code === 'string' ? candidate.code : 'UNKNOWN_ERROR',
        message,
        request_id:
          typeof candidate.request_id === 'string' ? candidate.request_id : fallbackRequestId,
        details,
      },
    };
  }

  // FastAPI default HTTPException / RequestValidationError format: { detail: string | Array<{ msg }> }
  if (typeof raw === 'object' && raw !== null && 'detail' in raw) {
    const detail = (raw as { detail: unknown }).detail;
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
    if (Array.isArray(detail) && detail.length > 0) {
      const messages = detail
        .map((item) => {
          if (typeof item === 'string') return item.trim();
          if (typeof item === 'object' && item !== null) {
            const rec = item as Record<string, unknown>;
            if (typeof rec.msg === 'string') return rec.msg.trim();
            if (typeof rec.message === 'string') return rec.message.trim();
          }
          return '';
        })
        .filter(Boolean);
      if (messages.length > 0) {
        return {
          error: {
            code: 'VALIDATION_ERROR',
            message: messages.join('; '),
            request_id: fallbackRequestId,
            details: [],
          },
        };
      }
    }
  }

  // Generic JSON { message: string }
  if (
    typeof raw === 'object' &&
    raw !== null &&
    'message' in raw &&
    typeof (raw as { message: unknown }).message === 'string' &&
    (raw as { message: string }).message.trim()
  ) {
    return {
      error: {
        code: 'SERVER_ERROR',
        message: (raw as { message: string }).message.trim(),
        request_id: fallbackRequestId,
        details: [],
      },
    };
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
  fallbackRequestId: string | null,
  httpStatus?: number,
  endpointPath?: string,
): string {
  const envelope = parseErrorEnvelope(raw, fallbackRequestId);
  const parsedMessage = envelope.error.message;

  const isGenericNotFound =
    httpStatus === 404 &&
    (envelope.error.code === 'CLIENT_ERROR' ||
      parsedMessage.toLowerCase() === 'not found' ||
      parsedMessage.toLowerCase() === '404 not found');

  if (isGenericNotFound) {
    const target = endpointPath ? ` (${endpointPath})` : '';
    return `Authentication API endpoint${target} is unreachable. Verify the backend server and VITE_API_BASE_URL configuration.`;
  }

  if (envelope.error.code === 'CLIENT_ERROR' && httpStatus) {
    if (httpStatus === 401) return 'Invalid email or password.';
    if (httpStatus === 403) return 'You do not have permission to perform this action.';
    if (httpStatus === 423) {
      return 'Account is temporarily locked due to repeated failed login attempts.';
    }
    if (httpStatus === 429) return 'Too many requests. Please wait a moment and try again.';
    if (httpStatus >= 500) return 'The server encountered an error. Please try again shortly.';
  }

  return parsedMessage;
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
