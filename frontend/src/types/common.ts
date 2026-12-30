export type Role = 'admin' | 'analyst' | 'remediator' | 'auditor' | 'executive';

export type AppRouteId =
  | 'platform-console'
  | 'overview'
  | 'onboarding'
  | 'executive'
  | 'analyst-dashboard'
  | 'assets'
  | 'scans'
  | 'findings'
  | 'vulnerabilities'
  | 'assessments'
  | 'fix-first'
  | 'accuracy'
  | 'compliance'
  | 'exposure'
  | 'exposure-graph'
  | 'connectors'
  | 'collectors'
  | 'agentless'
  | 'agents'
  | 'integrations'
  | 'users-teams'
  | 'audit-logs'
  | 'access-control'
  | 'mfa-security'
  | 'developer-portal'
  | 'assistant'
  | 'architecture';

export type AssetType = 'host' | 'application' | 'container' | 'cloud_resource';

export type AssetEnvironment = 'prod' | 'staging' | 'dev';

export type AssetSortField =
  | 'name'
  | 'type'
  | 'environment'
  | 'criticality'
  | 'internet_exposed'
  | 'created_at'
  | 'updated_at';

export type SortDirection = 'asc' | 'desc';

export type ScannerType = 'csv' | 'nessus' | 'trivy' | 'nuclei' | 'sarif' | 'nmap';

export type ScanType = 'full' | 'incremental';

export type ScanStatus = 'queued' | 'processing' | 'completed' | 'completed_with_errors' | 'failed';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type FindingStatus =
  | 'open'
  | 'assigned'
  | 'in_progress'
  | 'fixed'
  | 'verified'
  | 'reopened'
  | 'possibly_fixed'
  | 'stale'
  | 'risk_accepted'
  | 'accepted_risk'
  | 'false_positive';

export interface DependencyCheck {
  status: 'ok' | 'error';
  latency_ms: number;
  detail: string | null;
}

export interface LivenessResponse {
  status: 'alive' | 'ok';
  service?: string;
  version?: string;
  release?: string;
  environment?: string;
  uptime_seconds?: number;
  timestamp?: string;
}

export interface HealthResponse {
  status: 'ok';
  service: string;
  version: string;
  release?: string | null;
  environment: string;
  database?: DependencyCheck;
  timestamp: string;
}

export interface ReadinessResponse {
  status: 'ready' | 'degraded';
  checks: Record<string, DependencyCheck>;
  release?: string | null;
  timestamp: string;
}

export interface OrganizationStatusResponse {
  organization_id: string;
  environment: string;
  version: string;
  readiness: ReadinessResponse;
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
  mode: 'live' | 'unconfigured';
  targetBaseUrl: string;
  requestId: string;
  liveness: LivenessResponse | null;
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
