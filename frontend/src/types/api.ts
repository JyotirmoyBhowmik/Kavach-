export type Role = 'admin' | 'analyst' | 'remediator' | 'auditor' | 'executive';

export interface HealthResponse {
  status: 'ok';
  service: string;
  version: string;
  environment: string;
  timestamp: string;
}

export interface DependencyCheck {
  status: 'ok' | 'error';
  latency_ms: number;
  detail: string | null;
}

export interface ReadinessResponse {
  status: 'ready' | 'degraded';
  checks: Record<string, DependencyCheck>;
  timestamp: string;
}

export interface ErrorDetail {
  loc?: string[];
  message?: string;
  type?: string;
  dependency?: string;
  detail?: string | null;
}

export interface ErrorEnvelope {
  error: {
    code: string;
    message: string;
    request_id: string | null;
    details: ErrorDetail[];
  };
}

export interface ProbeSnapshot {
  mode: 'live' | 'preview';
  targetBaseUrl: string;
  requestId: string;
  health: HealthResponse | null;
  readiness: ReadinessResponse | null;
  errorMessage: string | null;
  checkedAt: string;
}

export interface PrincipalContext {
  role: Role;
  organizationId: string;
  teamIds: readonly string[];
}

export interface ScopedResourceContext {
  organizationId: string;
  ownerTeamId: string | null;
}
