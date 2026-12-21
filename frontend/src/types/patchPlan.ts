export type FixStatus = 'fix_available' | 'no_fix_available' | 'wont_fix';

export type FleetPatchSortKey =
  | 'risk_reduction'
  | 'cves_resolved'
  | 'hosts_affected'
  | 'highest_cvss';

export interface PatchPlanItem {
  package_name: string;
  ecosystem: string;
  installed_versions: string[];
  target_version: string | null;
  suggested_command: string;
  package_manager: string;
  command_disclaimer: string;
  reboot_required: boolean;
  reboot_reason: string | null;
  cves_resolved: string[];
  cves_remaining_unfixed: string[];
  highest_cvss: number | null;
  total_risk_reduction: number;
  has_kev: boolean;
  finding_ids: string[];
  kb_article_ids: string[];
}

export interface UnfixableFindingAction {
  finding_id: string;
  asset_id: string;
  asset_name: string;
  cve_or_id: string;
  title: string;
  fix_status: FixStatus;
  package_name: string | null;
  ecosystem: string | null;
  installed_version: string | null;
  severity: string;
  cvss_score: number | null;
  risk_score: number;
  is_kev: boolean;
  mitigation_guidance: string;
}

export interface AssetPatchPlanResponse {
  asset_id: string;
  asset_name: string;
  os_label: string;
  total_fixable_cves: number;
  total_unfixable_findings: number;
  total_risk_reduction: number;
  reboot_required: boolean;
  command_disclaimer: string;
  items: PatchPlanItem[];
  unfixable_items: UnfixableFindingAction[];
}

export interface FleetPatchAction {
  package_name: string;
  ecosystem: string;
  summary: string;
  hosts_affected: number;
  asset_ids: string[];
  asset_names: string[];
  target_versions: string[];
  cves_resolved_count: number;
  cves_resolved: string[];
  highest_cvss: number | null;
  total_risk_reduction: number;
  has_kev: boolean;
  reboot_required: boolean;
  suggested_command: string;
  command_disclaimer: string;
}

export interface FleetPatchPlanResponse {
  total_hosts_with_actions: number;
  total_unique_cves_fixable: number;
  total_risk_reduction: number;
  total_no_fix_available: number;
  total_wont_fix: number;
  sort_by: FleetPatchSortKey;
  command_disclaimer: string;
  actions: FleetPatchAction[];
  unfixable_items: UnfixableFindingAction[];
}
