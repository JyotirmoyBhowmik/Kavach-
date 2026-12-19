import assert from 'node:assert/strict';
import { describe, it } from 'vitest';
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
} from '../src/lib/matchingDomain';

describe('matchingDomain', () => {
  it('formats confidence and match provenance labels clearly', () => {
    assert.equal(formatConfidenceLabel('high'), 'High confidence');
    assert.equal(formatConfidenceLabel('medium'), 'Medium confidence');
    assert.equal(formatConfidenceLabel('low'), 'Low confidence (upstream fallback)');
    assert.equal(formatConfidenceLabel(null), 'Confidence unspecified');
    assert.equal(formatMatchedOnLabel('source_package'), 'Source package');
    assert.equal(formatMatchedOnLabel('windows_build'), 'Windows OS build + UBR');
  });

  it('detects dormant kernel and upstream fallback matches', () => {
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

  it('formats matching run summary counts accurately', () => {
    const text = formatMatchRunSummary({
      tenant_id: 't1',
      status: 'partial',
      trigger_type: 'manual',
      assets_evaluated: 12,
      findings_created: 3,
      findings_updated: 5,
      findings_closed: 1,
      findings_suppressed: 2,
      has_more_work: true,
      elapsed_seconds: 1.4,
    });
    assert.equal(
      text,
      'Evaluated 12 assets · 3 created · 5 updated · 1 resolved · 2 VEX-suppressed · more assets queued for next pass.',
    );
  });

  it('validates VEX suppression submission payloads', () => {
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
        impactStatement: 'Only systemd builds are exposed; disabled in container.',
        expiresAt: '2027-01-01T00:00:00Z',
      }),
      null,
    );
    assert.equal(
      validateVexForm({
        cveOrAdvisoryId: 'x',
        state: 'fixed',
        justification: '',
        impactStatement: '',
        expiresAt: '',
      }),
      'CVE or advisory identifier must be between 3 and 96 characters.',
    );
  });

  it('formats VEX labels and extracts sub-package evidence rows', () => {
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
    assert.equal(rows[0].package_name, 'libssl3');
  });
});
