"""Pure stdlib unit tests for the Kavach Docker lab fixture bundle and runner helpers."""

from __future__ import annotations

from typing import Any

import importlib.util
import json
import sys
import unittest
from datetime import UTC, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.kb.seed_bundle import parse_seed_bundle  # noqa: E402

LAB_DIR = REPO_ROOT / "lab"
BUNDLE_PATH = LAB_DIR / "fixtures" / "lab_seed_bundle.json"
RUN_LAB_PATH = LAB_DIR / "run_lab.py"


def _load_run_lab_module() -> Any:
    spec = importlib.util.spec_from_file_location("kavach_run_lab", RUN_LAB_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class LabFixturesAndRunnerTests(unittest.TestCase):
    def test_lab_seed_bundle_parses_all_four_distros_with_zero_cvss_mismatches(self) -> None:
        bundle = json.loads(BUNDLE_PATH.read_text(encoding="utf-8"))
        version, advisories, epss_scores, malformed = parse_seed_bundle(
            bundle,
            fetched_at=datetime(2026, 12, 1, 0, 0, tzinfo=UTC),
        )
        self.assertEqual(version, "lab-2026.12.1")
        self.assertEqual(malformed, 0, f"Expected 0 malformed records, got {malformed}")

        mismatches = [a.advisory_id for a in advisories if a.cvss_mismatch]
        self.assertEqual(mismatches, [], f"CVSS vector/score mismatches found: {mismatches}")

        ecosystems = {rng.ecosystem for a in advisories for rng in a.affected_ranges}
        self.assertIn("deb:debian:12", ecosystems)
        self.assertIn("deb:ubuntu:22.04", ecosystems)
        self.assertIn("rpm:rocky:9", ecosystems)
        self.assertIn("apk:alpine:3.18", ecosystems)

        cves = {c for a in advisories for c in (a.advisory_id, *a.aliases) if c.startswith("CVE-")}
        self.assertTrue(
            {
                "CVE-2024-0727",
                "CVE-2023-6129",
                "CVE-2023-38545",
                "CVE-2023-45853",
                "CVE-2023-5363",
            }.issubset(cves)
        )
        self.assertIn("CVE-2023-38545", epss_scores)

        # Ensure CVE-2023-5363 has no NVD CVSS score so the lab demonstrates "CVSS pending".
        nvd_5363 = [a for a in advisories if a.source == "nvd" and a.advisory_id == "CVE-2023-5363"]
        self.assertEqual(nvd_5363, [])

    def test_run_lab_summary_and_totp(self) -> None:
        mod = _load_run_lab_module()
        # RFC 6238 sanity: deterministic 6-digit numeric output.
        code = mod.generate_totp("JBSWY3DPEHPK3PXP", timestamp=1700000000)
        self.assertEqual(len(code), 6)
        self.assertTrue(code.isdigit())

        sample_findings = [
            {
                "asset_name": "lab-debian-12",
                "cve_id": "CVE-2023-45853",
                "severity": "critical",
                "cvss_score": 9.8,
                "cvss_display": "9.8",
                "cvss_source": "nvd",
                "distro_severity": "high",
                "is_kev": False,
                "match_evidence": {"package_name": "zlib1g", "fixed_version": None},
                "fix_status": "no_fix_available",
            },
            {
                "asset_name": "lab-debian-12",
                "cve_id": "CVE-2023-5363",
                "severity": "medium",
                "cvss_score": None,
                "cvss_display": "CVSS pending",
                "cvss_source": None,
                "distro_severity": "medium",
                "is_kev": False,
                "match_evidence": {"package_name": "openssl", "fixed_version": "3.0.11-1~deb12u1"},
                "fix_status": "fix_available",
            },
        ]
        summary = mod.format_findings_summary(sample_findings)
        self.assertIn("Total: 2", summary)
        self.assertIn("CVSS scored: 1", summary)
        self.assertIn("CVSS pending: 1", summary)
        self.assertIn("lab-debian-12", summary)
        self.assertIn("CVSS pending", summary)
        self.assertIn("Distro severity is displayed separately", summary)


if __name__ == "__main__":
    unittest.main()
