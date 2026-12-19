export type AgentlessEngine = 'nmap' | 'nuclei' | 'trivy';

export type ScanScopeStatus = 'pending_approval' | 'approved' | 'rejected' | 'revoked';

export type ScanJobStatus =
  | 'queued'
  | 'dispatched'
  | 'running'
  | 'completed'
  | 'failed'
  | 'rejected'
  | 'cancelled'
  | 'expired';

export interface ScanWindowConfig {
  always_open: boolean;
  allowed_days: number[];
  start_utc_hhmm: string;
  end_utc_hhmm: string;
}

export interface ScanTargetsPayload {
  cidrs: string[];
  hostnames: string[];
  container_images: string[];
  filesystem_paths: string[];
}

export interface ScanScopeRecord {
  id: string;
  tenant_id: string;
  owner_group_id: string;
  name: string;
  description: string | null;
  cidrs: string[];
  hostnames: string[];
  container_images: string[];
  filesystem_paths: string[];
  allowlist_cidrs: string[];
  denylist_cidrs: string[];
  allowlist_hostnames: string[];
  denylist_hostnames: string[];
  allow_public_targets: boolean;
  public_ownership_attestation: string | null;
  allowed_engines: AgentlessEngine[];
  allow_intrusive_nuclei: boolean;
  max_rate_limit_rps: number;
  max_concurrency: number;
  scan_window: ScanWindowConfig;
  status: ScanScopeStatus;
  authorization_statement: string | null;
  created_by_email: string | null;
  approved_by_email: string | null;
  approved_at: string | null;
  rejection_reason: string | null;
  revoked_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface ScanScopeCreatePayload {
  name: string;
  owner_group_id: string;
  description?: string | null;
  cidrs: string[];
  hostnames: string[];
  container_images: string[];
  filesystem_paths: string[];
  allowlist_cidrs: string[];
  denylist_cidrs: string[];
  allowlist_hostnames: string[];
  denylist_hostnames: string[];
  allow_public_targets: boolean;
  public_ownership_attestation?: string | null;
  allowed_engines: AgentlessEngine[];
  allow_intrusive_nuclei: boolean;
  max_rate_limit_rps: number;
  max_concurrency: number;
  scan_window: ScanWindowConfig;
}

export interface ScanScopeApprovePayload {
  authorization_statement: string;
  allow_intrusive_nuclei?: boolean | null;
}

export interface ScanControlStatus {
  tenant_id: string;
  global_kill_switch: boolean;
  global_kill_switch_reason: string | null;
  global_kill_switch_activated_at: string | null;
  tenant_kill_switch: boolean;
  tenant_kill_switch_reason: string | null;
  tenant_kill_switch_activated_at: string | null;
  effective_kill_switch: boolean;
  default_denylist_cidrs: string[];
  default_denylist_hostnames: string[];
  always_forbidden_cidrs: string[];
}

export interface ScanScheduleRecord {
  id: string;
  tenant_id: string;
  scope_id: string;
  collector_id: string;
  name: string;
  engine: AgentlessEngine;
  targets: ScanTargetsPayload;
  options: Record<string, unknown>;
  allow_intrusive: boolean;
  interval_minutes: number;
  rate_limit_rps: number;
  concurrency: number;
  enabled: boolean;
  next_run_at: string | null;
  last_run_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface ScanScheduleCreatePayload {
  name: string;
  scope_id: string;
  collector_id: string;
  engine: AgentlessEngine;
  targets: ScanTargetsPayload;
  options?: Record<string, unknown>;
  allow_intrusive: boolean;
  interval_minutes: number;
  rate_limit_rps: number;
  concurrency: number;
  enabled: boolean;
}

export interface ScanJobRecord {
  id: string;
  tenant_id: string;
  scope_id: string;
  collector_id: string;
  schedule_id: string | null;
  engine: AgentlessEngine;
  targets: ScanTargetsPayload;
  options: Record<string, unknown>;
  allow_intrusive: boolean;
  rate_limit_rps: number;
  concurrency: number;
  status: ScanJobStatus;
  job_nonce: string;
  issued_at: string;
  expires_at: string;
  signed_envelope: Record<string, unknown>;
  dispatched_at: string | null;
  started_at: string | null;
  completed_at: string | null;
  rejection_reason: string | null;
  error_message: string | null;
  findings_count: number;
  scan_id: string | null;
  requested_by_email: string | null;
  created_at: string;
  updated_at: string;
}

export interface ScanJobTriggerPayload {
  scope_id: string;
  collector_id: string;
  engine: AgentlessEngine;
  targets: ScanTargetsPayload;
  options?: Record<string, unknown>;
  allow_intrusive: boolean;
  rate_limit_rps: number;
  concurrency: number;
}

export interface EngineLicenseEntry {
  engine: string;
  role: string;
  license: string;
  deploymentModel: string;
  defaultSafetyMode: string;
  complianceNotes: string;
}
