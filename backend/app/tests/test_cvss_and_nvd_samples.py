"""Unit tests for authoritative CVSS selection, v3.1 calculation, distro separation, and seed bundle."""

from __future__ import annotations

import sys
import unittest
from datetime import UTC, datetime
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[2]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

# Ensure cvss, kb parsers, and risk_scoring import cleanly even in offline stdlib-only envs.
from app.services.cvss import (  # noqa: E402
    CVSS_PENDING_LABEL,
    CVSS_REJECTED_LABEL,
    build_cvss_breakdown,
    calculate_cvss_v31_base_score,
    format_cvss_display,
    select_authoritative_nvd_cvss,
    should_replace_cvss,
    validate_cvss_v31_vector,
)
from app.services.kb.parsers.alpine import parse_alpine_secdb_payload  # noqa: E402
from app.services.kb.parsers.debian import parse_debian_tracker_payload  # noqa: E402
from app.services.kb.parsers.nvd_kev_epss import parse_nvd_cve_20_payload  # noqa: E402
from app.services.kb.parsers.ubuntu import parse_ubuntu_usn_json  # noqa: E402
from app.services.kb.seed_bundle import load_default_seed_bundle, parse_seed_bundle  # noqa: E402
from app.services.risk_scoring import RiskScoreInputs, compute_finding_risk_score  # noqa: E402

SAMPLE_TS = datetime(2026, 12, 21, 0, 0, 0, tzinfo=UTC)


class CvssCalculatorAndAuthorityTests(unittest.TestCase):
    def test_v31_calculator_matches_real_nvd_vectors(self) -> None:
        cases = [
            # CVE-2021-44228 Log4Shell
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
            # CVE-2023-44487 HTTP/2 Rapid Reset
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),
            # CVE-2024-0727 OpenSSL PKCS12 DoS
            ("CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H", 5.5),
            # CVE-2024-6387 OpenSSH regreSSHion
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1),
            # Scope Changed + PR:L + UI:R (classic XSS vector)
            ("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4),
            # Zero-impact vector
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ]
        for vector, expected in cases:
            with self.subTest(vector=vector):
                ok, _metrics, err = validate_cvss_v31_vector(vector)
                self.assertTrue(ok, msg=err)
                self.assertEqual(calculate_cvss_v31_base_score(vector), expected)

    def test_invalid_vector_rejected_and_breakdown_generated(self) -> None:
        ok, metrics, err = validate_cvss_v31_vector("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertFalse(ok)
        self.assertIsNone(metrics)
        self.assertIn("AV", err or "")

        breakdown = build_cvss_breakdown("CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H")
        by_key = {item["metric"]: item for item in breakdown}
        self.assertEqual(by_key["AV"]["value"], "Local")
        self.assertEqual(by_key["UI"]["value"], "Required")
        self.assertEqual(by_key["A"]["value"], "High")

    def test_nvd_v31_plus_v40_prefers_nvd_v31_and_preserves_v40(self) -> None:
        cve = {
            "id": "CVE-2024-99999",
            "vulnStatus": "Analyzed",
            "metrics": {
                "cvssMetricV31": [
                    {
                        "source": "security@example.org",
                        "type": "Secondary",
                        "cvssData": {
                            "version": "3.1",
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            "baseScore": 9.8,
                            "baseSeverity": "CRITICAL",
                        },
                    },
                    {
                        "source": "nvd@nist.gov",
                        "type": "Primary",
                        "cvssData": {
                            "version": "3.1",
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                            "baseScore": 8.8,
                            "baseSeverity": "HIGH",
                        },
                    },
                ],
                "cvssMetricV40": [
                    {
                        "source": "nvd@nist.gov",
                        "type": "Primary",
                        "cvssData": {
                            "version": "4.0",
                            "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                            "baseScore": 8.7,
                            "baseSeverity": "HIGH",
                        },
                    }
                ],
            },
        }
        meta = select_authoritative_nvd_cvss(cve, retrieved_at=SAMPLE_TS)
        self.assertEqual(meta.status, "scored")
        self.assertEqual(meta.source, "nvd")
        self.assertEqual(meta.version, "3.1")
        self.assertEqual(meta.base_score, 8.8)
        self.assertEqual(meta.calculated_score, 8.8)
        self.assertFalse(meta.mismatch)
        self.assertEqual(meta.v4_score, 8.7)
        self.assertIn("CVSS:4.0/", meta.v4_vector or "")

    def test_nvd_v40_only_record_is_accepted_without_inventing_v31(self) -> None:
        cve = {
            "id": "CVE-2025-10001",
            "vulnStatus": "Analyzed",
            "metrics": {
                "cvssMetricV40": [
                    {
                        "source": "nvd@nist.gov",
                        "type": "Primary",
                        "cvssData": {
                            "version": "4.0",
                            "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                            "baseScore": 9.3,
                            "baseSeverity": "CRITICAL",
                        },
                    }
                ]
            },
        }
        meta = select_authoritative_nvd_cvss(cve, retrieved_at=SAMPLE_TS)
        self.assertEqual(meta.status, "scored")
        self.assertEqual(meta.version, "4.0")
        self.assertEqual(meta.source, "nvd")
        self.assertEqual(meta.base_score, 9.3)
        self.assertFalse(meta.mismatch)
        self.assertEqual(meta.calculated_score, 9.3)

    def test_awaiting_analysis_cna_fallback_and_pending(self) -> None:
        awaiting_no_score = {
            "id": "CVE-2025-20001",
            "vulnStatus": "Awaiting Analysis",
            "metrics": {},
        }
        meta_pending = select_authoritative_nvd_cvss(awaiting_no_score, retrieved_at=SAMPLE_TS)
        self.assertEqual(meta_pending.status, "pending")
        self.assertIsNone(meta_pending.base_score)
        self.assertEqual(
            format_cvss_display(meta_pending.base_score, meta_pending.status), CVSS_PENDING_LABEL
        )

        awaiting_with_cna = {
            "id": "CVE-2025-20002",
            "vulnStatus": "Awaiting Analysis",
            "metrics": {
                "cvssMetricV31": [
                    {
                        "source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
                        "type": "Secondary",
                        "cvssData": {
                            "version": "3.1",
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                            "baseScore": 7.5,
                            "baseSeverity": "HIGH",
                        },
                    }
                ]
            },
        }
        meta_cna = select_authoritative_nvd_cvss(awaiting_with_cna, retrieved_at=SAMPLE_TS)
        self.assertEqual(meta_cna.status, "scored")
        self.assertTrue((meta_cna.source or "").startswith("cna:"))
        self.assertEqual(meta_cna.base_score, 7.5)

    def test_rejected_cve_and_mismatch_detection(self) -> None:
        rejected = {
            "id": "CVE-2025-30001",
            "vulnStatus": "Rejected",
            "metrics": {
                "cvssMetricV31": [
                    {
                        "source": "nvd@nist.gov",
                        "type": "Primary",
                        "cvssData": {
                            "version": "3.1",
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            "baseScore": 9.8,
                        },
                    }
                ]
            },
        }
        meta_rej = select_authoritative_nvd_cvss(rejected, retrieved_at=SAMPLE_TS)
        self.assertEqual(meta_rej.status, "rejected")
        self.assertIsNone(meta_rej.base_score)
        self.assertEqual(
            format_cvss_display(meta_rej.base_score, meta_rej.status), CVSS_REJECTED_LABEL
        )

        tampered = {
            "id": "CVE-2025-30002",
            "vulnStatus": "Analyzed",
            "metrics": {
                "cvssMetricV31": [
                    {
                        "source": "nvd@nist.gov",
                        "type": "Primary",
                        "cvssData": {
                            "version": "3.1",
                            "vectorString": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H",
                            "baseScore": 9.1,  # True score is 5.5
                        },
                    }
                ]
            },
        }
        meta_bad = select_authoritative_nvd_cvss(tampered, retrieved_at=SAMPLE_TS)
        self.assertTrue(meta_bad.mismatch)
        self.assertEqual(meta_bad.base_score, 9.1)
        self.assertEqual(meta_bad.calculated_score, 5.5)

    def test_authority_merge_rule_never_downgrades_nvd(self) -> None:
        self.assertFalse(
            should_replace_cvss(
                existing_source="nvd",
                existing_score=5.5,
                existing_status="scored",
                new_source="cna:vulncheck",
                new_score=9.8,
                new_status="scored",
            )
        )
        self.assertTrue(
            should_replace_cvss(
                existing_source="cna:vulncheck",
                existing_score=9.8,
                existing_status="scored",
                new_source="nvd",
                new_score=5.5,
                new_status="scored",
            )
        )
        self.assertTrue(
            should_replace_cvss(
                existing_source=None,
                existing_score=None,
                existing_status="pending",
                new_source="vendor:redhat",
                new_score=7.5,
                new_status="scored",
            )
        )

    def test_distro_parsers_keep_severity_separate_and_never_invent_cvss(self) -> None:
        deb = parse_debian_tracker_payload(
            {
                "openssl": {
                    "CVE-2024-0727": {
                        "description": "OpenSSL PKCS12 DoS",
                        "releases": {
                            "bookworm": {"status": "open", "urgency": "not yet assigned"},
                        },
                    }
                }
            },
            allowed_codenames=frozenset({"bookworm"}),
            fetched_at=SAMPLE_TS,
        )
        self.assertEqual(len(deb.advisories), 1)
        self.assertIsNone(deb.advisories[0].cvss_score)
        self.assertEqual(deb.advisories[0].cvss_status, "pending")
        self.assertEqual(deb.advisories[0].distro_severity, "not yet assigned")
        self.assertEqual(deb.advisories[0].distro_severity_source, "debian_urgency")

        alp = parse_alpine_secdb_payload(
            {
                "distroversion": "v3.20",
                "reponame": "main",
                "packages": [
                    {"pkg": {"name": "openssl", "secfixes": {"3.3.1-r0": ["CVE-2024-0727"]}}}
                ],
            },
            fetched_at=SAMPLE_TS,
        )
        self.assertEqual(len(alp.advisories), 1)
        self.assertIsNone(alp.advisories[0].cvss_score)
        self.assertEqual(alp.advisories[0].cvss_status, "pending")

        ubu = parse_ubuntu_usn_json(
            {
                "notices": [
                    {
                        "id": "USN-6600-1",
                        "title": "OpenSSL vulnerabilities",
                        "priority": "medium",
                        "cves": ["CVE-2024-0727"],
                        "releases": {
                            "jammy": {"sources": {"openssl": {"version": "3.0.2-0ubuntu1.14"}}}
                        },
                    }
                ]
            },
            allowed_codenames=frozenset({"jammy"}),
            fetched_at=SAMPLE_TS,
        )
        self.assertEqual(len(ubu.advisories), 1)
        self.assertIsNone(ubu.advisories[0].cvss_score)
        self.assertEqual(ubu.advisories[0].cvss_status, "pending")
        self.assertEqual(ubu.advisories[0].distro_severity, "medium")
        self.assertEqual(ubu.advisories[0].distro_severity_source, "ubuntu_priority")

    def test_nvd_parser_delegates_to_single_authority_rule(self) -> None:
        batch = parse_nvd_cve_20_payload(
            {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2024-0727",
                            "vulnStatus": "Analyzed",
                            "descriptions": [{"lang": "en", "value": "OpenSSL DoS"}],
                            "metrics": {
                                "cvssMetricV31": [
                                    {
                                        "source": "nvd@nist.gov",
                                        "type": "Primary",
                                        "cvssData": {
                                            "version": "3.1",
                                            "vectorString": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H",
                                            "baseScore": 5.5,
                                            "baseSeverity": "MEDIUM",
                                        },
                                    }
                                ]
                            },
                        }
                    }
                ]
            },
            fetched_at=SAMPLE_TS,
        )
        adv = batch.advisories[0]
        self.assertEqual(adv.cvss_source, "nvd")
        self.assertEqual(adv.cvss_version, "3.1")
        self.assertEqual(adv.cvss_score, 5.5)
        self.assertEqual(adv.cvss_status, "scored")
        self.assertFalse(adv.cvss_mismatch)

    def test_risk_scoring_explicitly_excludes_missing_cvss(self) -> None:
        res = compute_finding_risk_score(
            RiskScoreInputs(
                cvss_score=None,
                cvss_status="pending",
                epss_score=0.5,
                is_kev=True,
                asset_criticality=5,
                internet_exposed=True,
            )
        )
        by_factor = {f.factor: f for f in res.factors}
        cvss_f = by_factor["cvss"]
        self.assertTrue(cvss_f.excluded)
        self.assertFalse(cvss_f.available)
        self.assertEqual(cvss_f.raw_value, "CVSS pending")
        self.assertEqual(cvss_f.effective_weight_pct, 0.0)
        self.assertEqual(cvss_f.contribution, 0.0)

        non_excluded_sum = sum(f.effective_weight_pct for f in res.factors if not f.excluded)
        self.assertAlmostEqual(non_excluded_sum, 100.0, delta=0.2)

    def test_default_seed_bundle_parses_cleanly_with_no_mismatches(self) -> None:
        bundle = load_default_seed_bundle()
        version, advisories, epss_scores, malformed = parse_seed_bundle(
            bundle, fetched_at=SAMPLE_TS
        )
        self.assertTrue(version)
        self.assertEqual(malformed, 0)
        self.assertGreaterEqual(len(advisories), 4)
        self.assertGreaterEqual(len(epss_scores), 4)
        for adv in advisories:
            self.assertFalse(adv.cvss_mismatch, msg=f"Mismatch on {adv.advisory_id}")


if __name__ == "__main__":
    unittest.main()
