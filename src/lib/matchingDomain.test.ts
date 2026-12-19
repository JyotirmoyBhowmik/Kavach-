import test from 'node:test';
import assert from 'node:assert/strict';
import {
  extractPackageRowsFromEvidence,
  formatConfidenceLabel,
  formatMatchedOnLabel,
  formatMatchRunSummary,
  formatVexJustificationLabel,
  formatVexStateLabel,
  isDormantKernelMatch,
  isUpstreamFallbackMatch,
  validateVexForm,
} from './matchingDomain';

test('matchingDomain formats confidence and provenance labels', () => {
  assert.equal(formatConfidenceLabel('high'), 'High confidence');
  assert.equal(formatConfidenceLabel('medium'), 'Medium confidence');
  assert.equal(formatConfidenceLabel('low'), 'Low confidence (upstream fallback)');
  assert.equal(formatConfidenceLabel(null), 'Confidence unspecified');
  assert.equal(formatMatchedOnLabel('source_package'), 'Source package');
  assert.equal(formatMatchedOnLabel('windows_build'), 'Windows OS build + UBR');
});

test('matchingDomain detects dormant kernel and upstream fallback flags', () => {
  assert.equal(
    isDormantKernelMatch({ is_kernel_package: true, is_running_kernel: false }),
    true,
  );
  assert.equal(
    isDormantKernelMatch({ is_kernel_package: true, is_running_kernel: true }),
    false,
  );
  assert.equal(isUpstreamFallbackMatch({ distro_authoritative: false }, 'low'), true);
  assert.equal(isUpstreamFallbackMatch({ distro_authoritative: true }, 'high'), false);
});

test('matchingDomain formats run summary and validates VEX inputs', () => {
  const summaryText = formatMatchRunSummary({
    tenant_id: 't1',
    status: 'completed',
    trigger_type: 'manual',
    assets_evaluated: 4,
    findings_created: 2,
    findings_updated: 1,
    findings_closed: 0,
    findings_suppressed: 1,
    has_more_work: false,
    elapsed_seconds: 0.42,
  });
  assert.equal(
    summaryText,
    'Evaluated 4 assets · 2 created · 1 updated · 0 resolved · 1 VEX-suppressed.',
  );

  assert.equal(
    validateVexForm({
      cveOrAdvisoryId: 'CVE-2024-3094',
      state: 'not_affected',
      justification: '',
      impactStatement: '',
      expiresAt: '',
    }),
    'Select a CSAF/OpenVEX justification when marking Not Affected.',
  );
  assert.equal(
    validateVexForm({
      cveOrAdvisoryId: 'CVE-2024-3094',
      state: 'not_affected',
      justification: 'vulnerable_code_not_in_execute_path',
      impactStatement: 'Only systemd builds are exposed.',
      expiresAt: '2027-01-01T00:00:00Z',
    }),
    null,
  );

  assert.equal(formatVexStateLabel('under_investigation'), 'Under Investigation');
  assert.equal(
    formatVexJustificationLabel('inline_mitigations_already_exist'),
    'Inline mitigations already exist',
  );
  const rows = extractPackageRowsFromEvidence({
    affected_packages: [
      {
        advisory_id: 'DSA-5700-1',
        advisory_source: 'debian',
        package_name: 'libssl3',
        ecosystem: 'deb:debian:12',
        installed_version: '3.0.11-1~deb12u1',
        introduced_version: '0',
        fixed_version: '3.0.13-1~deb12u1',
        last_affected_version: null,
        range_type: 'ECOSYSTEM',
        status_from_source: 'affected',
        matched_on: 'binary_package',
        kb_article_ids: [],
        is_kernel_package: false,
        is_running_kernel: null,
      },
    ],
  });
  assert.equal(rows.length, 1);
});
