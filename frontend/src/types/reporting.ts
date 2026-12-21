import type { RatingGrade, RatingTrendPoint, ScopeRatingItem } from './ratings';

export interface SeverityCountItem {
  severity: string;
  count: number;
}

export interface OpenFindingsBySeverityResponse {
  total_open: number;
  items: SeverityCountItem[];
  cache_hit: boolean;
  generated_at: string;
}

export interface MttrSeverityItem {
  severity: string;
  resolved_count: number;
  avg_mttr_hours: number | null;
  avg_mttr_days: number | null;
}

export interface MttrBySeverityResponse {
  overall_resolved_count: number;
  overall_avg_mttr_hours: number | null;
  overall_avg_mttr_days: number | null;
  items: MttrSeverityItem[];
  cache_hit: boolean;
  generated_at: string;
}

export interface SlaComplianceResponse {
  total_evaluated: number;
  compliant_count: number;
  overdue_count: number;
  approaching_count: number;
  compliance_pct: number;
  cache_hit: boolean;
  generated_at: string;
}

export interface RiskyAssetItem {
  asset_id: string;
  asset_name: string;
  environment: string;
  criticality: number;
  internet_exposed: boolean;
  owner_group_id: string;
  owner_group_name: string;
  open_count: number;
  critical_high_count: number;
  kev_count: number;
  max_risk_score: number;
  avg_risk_score: number;
  aggregate_risk_score: number;
  rating_score?: number | null;
  rating_grade?: RatingGrade | null;
}

export interface TrendPoint {
  date: string;
  new_count: number;
  closed_count: number;
}

export interface Trend90dResponse {
  days: number;
  total_new: number;
  total_closed: number;
  items: TrendPoint[];
  cache_hit: boolean;
  generated_at: string;
}

export interface OpenKevItem {
  finding_id: string;
  asset_id: string;
  asset_name: string;
  cve_id: string | null;
  title: string;
  severity: string;
  status: string;
  risk_score: number;
  sla_due: string | null;
  is_overdue: boolean;
  kev_due_date: string | null;
}

export interface OpenKevResponse {
  total_open_kev: number;
  overdue_kev_count: number;
  items: OpenKevItem[];
  cache_hit: boolean;
  generated_at: string;
}

export interface GroupFindingsItem {
  group_id: string;
  group_name: string;
  open_count: number;
  critical_high_count: number;
  overdue_count: number;
  kev_count: number;
  avg_risk_score: number;
  rating_score?: number | null;
  rating_grade?: RatingGrade | null;
}

export interface SourceCoverageItem {
  source: string;
  findings_count: number;
  open_count: number;
  assets_count: number;
}

export interface SourceCoverageResponse {
  total_assets: number;
  covered_assets: number;
  items: SourceCoverageItem[];
  cache_hit: boolean;
  generated_at: string;
}

export interface ConnectorHealthItem {
  connector_id: string;
  name: string;
  type: string;
  status: string;
  schedule: string;
  consecutive_failures: number;
  last_success_at: string | null;
  last_error: string | null;
  open_alerts_count: number;
}

export interface CollectorHealthItem {
  collector_id: string;
  name: string;
  status: string;
  last_heartbeat: string | null;
  queue_depth: number;
}

export interface ConnectorHealthResponse {
  connectors_total: number;
  healthy_count: number;
  error_count: number;
  disabled_count: number;
  open_alerts_count: number;
  collectors_total: number;
  collectors_online: number;
  collectors_offline: number;
  connectors: ConnectorHealthItem[];
  collectors: CollectorHealthItem[];
  cache_hit: boolean;
  generated_at: string;
}

export interface ReopenRateResponse {
  ever_resolved_count: number;
  reopened_findings_count: number;
  total_reopened_events: number;
  reopen_rate_pct: number;
  cache_hit: boolean;
  generated_at: string;
}

export interface AgentCoverageResponse {
  total_assets: number;
  assets_with_agent: number;
  assets_without_agent: number;
  active_agents: number;
  offline_agents: number;
  coverage_pct: number;
  cache_hit: boolean;
  generated_at: string;
}

export interface DashboardMetricsResponse {
  tenant_id: string;
  scope_key: string;
  generated_at: string;
  cache_hit: boolean;
  open_findings_by_severity: OpenFindingsBySeverityResponse;
  mttr_by_severity: MttrBySeverityResponse;
  sla_compliance: SlaComplianceResponse;
  top_risky_assets: RiskyAssetItem[];
  trend_90d: Trend90dResponse;
  open_kev_findings: OpenKevResponse;
  findings_by_group: GroupFindingsItem[];
  coverage_by_source: SourceCoverageResponse;
  connector_health: ConnectorHealthResponse;
  reopen_metrics: ReopenRateResponse;
  agent_coverage: AgentCoverageResponse;
  security_rating?: ScopeRatingItem | null;
  rating_trend_90d?: RatingTrendPoint[];
}

export type ReportFormat = 'csv' | 'pdf';
export type ReportType = 'executive' | 'analyst';

export interface ReportExportCreateInput {
  report_type: ReportType;
  format: ReportFormat;
  title?: string | null;
}

export interface ReportExportRecord {
  id: string;
  tenant_id: string;
  requested_by_user_id: string;
  report_type: ReportType | (string & {});
  format: ReportFormat | (string & {});
  title: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
  scope_key: string;
  download_url: string;
  expires_at: string;
  created_at: string;
  demo_blob_text?: string;
}
