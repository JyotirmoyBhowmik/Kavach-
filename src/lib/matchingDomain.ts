import type {
  MatchAffectedPackageEvidence,
  MatchConfidence,
  MatchEvidence,
  MatchRunSummary,
  VexJustification,
  VexState,
} from '../types/findings';

export const VEX_STATE_LABELS: Record<VexState, string> = {
  not_affected: 'Not Affected',
  fixed: 'Fixed',
  affected: 'Affected',
  under_investigation: 'Under Investigation',
};

export const VEX_JUSTIFICATION_OPTIONS: readonly { value: VexJustification; label: string }[] = [
  { value: 'component_not_present', label: 'Component not present' },
  { value: 'vulnerable_code_not_present', label: 'Vulnerable code not present' },
  {
    value: 'vulnerable_code_not_in_execute_path',
    label: 'Vulnerable code not in execute path',
  },
  {
    value: 'vulnerable_code_cannot_be_controlled_by_adversary',
    label: 'Vulnerable code cannot be controlled by adversary',
  },
  { value: 'inline_mitigations_already_exist', label: 'Inline mitigations already exist' },
  { value: 'wont_fix', label: "Won't fix (accepted / risk mitigated)" },
] as const;

export function formatConfidenceLabel(confidence: MatchConfidence | null): string {
  if (confidence === 'high') return 'High confidence';
  if (confidence === 'medium') return 'Medium confidence';
  if (confidence === 'low') return 'Low confidence (upstream fallback)';
  return 'Confidence unspecified';
}

export function formatVexStateLabel(state: VexState): string {
  return VEX_STATE_LABELS[state] ?? state;
}

export function formatVexJustificationLabel(justification: string | null): string {
  if (!justification) return 'No justification recorded';
  const match = VEX_JUSTIFICATION_OPTIONS.find((opt) => opt.value === justification);
  if (match) return match.label;
  return justification.replace(/_/g, ' ');
}

export function formatMatchedOnLabel(matchedOn: string | null | undefined): string {
  if (matchedOn === 'binary_package') return 'Binary package';
  if (matchedOn === 'source_package') return 'Source package';
  if (matchedOn === 'windows_build') return 'Windows OS build + UBR';
  if (matchedOn === 'wua_missing') return 'Windows Update Agent (missing KB)';
  return matchedOn ? matchedOn.replace(/_/g, ' ') : 'Package inventory';
}

export function isDormantKernelMatch(evidence: MatchEvidence | null): boolean {
  return Boolean(evidence?.is_kernel_package && evidence.is_running_kernel === false);
}

export function isUpstreamFallbackMatch(
  evidence: MatchEvidence | null,
  confidence: MatchConfidence | null,
): boolean {
  if (evidence?.distro_authoritative === false) return true;
  return confidence === 'low';
}

export function extractPackageRowsFromEvidence(
  evidence: MatchEvidence | null,
): MatchAffectedPackageEvidence[] {
  if (!evidence?.affected_packages || evidence.affected_packages.length === 0) {
    return [];
  }
  return evidence.affected_packages;
}

export function formatMatchRunSummary(summary: MatchRunSummary): string {
  const parts = [
    `Evaluated ${String(summary.assets_evaluated)} asset${summary.assets_evaluated === 1 ? '' : 's'}`,
    `${String(summary.findings_created)} created`,
    `${String(summary.findings_updated)} updated`,
    `${String(summary.findings_closed)} resolved`,
  ];
  if (summary.findings_suppressed > 0) {
    parts.push(`${String(summary.findings_suppressed)} VEX-suppressed`);
  }
  if (summary.has_more_work) {
    parts.push('more assets queued for next pass');
  }
  return `${parts.join(' · ')}.`;
}

export function validateVexForm(input: {
  cveOrAdvisoryId: string;
  state: VexState;
  justification: string;
  impactStatement: string;
  expiresAt: string;
}): string | null {
  const cleanId = input.cveOrAdvisoryId.trim();
  if (cleanId.length < 3 || cleanId.length > 96) {
    return 'CVE or advisory identifier must be between 3 and 96 characters.';
  }
  if (input.state === 'not_affected' && !input.justification.trim()) {
    return 'Select a CSAF/OpenVEX justification when marking Not Affected.';
  }
  if (input.impactStatement.length > 4000) {
    return 'Impact statement cannot exceed 4,000 characters.';
  }
  if (input.expiresAt.trim()) {
    const parsed = Date.parse(input.expiresAt);
    if (!Number.isFinite(parsed)) {
      return 'Expiration timestamp must be a valid date/time.';
    }
  }
  return null;
}
