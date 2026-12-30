"""Pure stdlib unit tests for patch planning, OS command suggestions, mitigations, and before/after verification."""

from __future__ import annotations

import sys
import unittest
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.services.matching.comparators import compare_ecosystem_version
from app.services.patch_plan import (
    COMMAND_DISCLAIMER,
    PatchFindingInput,
    build_asset_patch_plan,
    build_fleet_patch_plan,
    build_mitigation_guidance,
    build_os_upgrade_command,
    classify_fix_status,
    detect_reboot_required,
)
from app.services.remediation_loop import (
    VerificationStatus,
    evaluate_inventory_verification_transition,
)


def _compare_for_eco(installed: str, target: str, ecosystem: str) -> int:
    eco = ecosystem.lower()
    rtype = (
        "DPKG"
        if eco.startswith("deb")
        else "RPM" if eco.startswith("rpm") else "APK" if eco.startswith("apk") else "SEMVER"
    )
    return compare_ecosystem_version(rtype, ecosystem, installed, target)


class PatchPlanTests(unittest.TestCase):
    def test_single_target_version_fixes_most_cves_and_groups_per_package(self) -> None:
        findings = [
            PatchFindingInput(
                finding_id="f1",
                asset_id="a1",
                asset_name="web-01",
                cve_or_id="CVE-2024-0001",
                title="OpenSSL DoS",
                severity="high",
                risk_score=72.0,
                cvss_score=7.5,
                match_evidence={
                    "package_name": "openssl",
                    "ecosystem": "deb:debian:12",
                    "installed_version": "3.0.11-1~deb12u1",
                    "fixed_version": "3.0.11-1~deb12u2",
                },
            ),
            PatchFindingInput(
                finding_id="f2",
                asset_id="a1",
                asset_name="web-01",
                cve_or_id="CVE-2024-0002",
                title="OpenSSL Memory Corruption",
                severity="critical",
                risk_score=91.5,
                cvss_score=9.8,
                is_kev=True,
                match_evidence={
                    "package_name": "openssl",
                    "ecosystem": "deb:debian:12",
                    "installed_version": "3.0.11-1~deb12u1",
                    "fixed_version": "3.0.14-1~deb12u1",
                },
            ),
            PatchFindingInput(
                finding_id="f3",
                asset_id="a1",
                asset_name="web-01",
                cve_or_id="CVE-2024-0003",
                title="Linux Kernel Privilege Escalation",
                severity="critical",
                risk_score=88.0,
                cvss_score=8.8,
                match_evidence={
                    "package_name": "linux-image-6.1.0-18-amd64",
                    "ecosystem": "deb:debian:12",
                    "installed_version": "6.1.76-1",
                    "fixed_version": "6.1.99-1",
                },
            ),
        ]
        plan = build_asset_patch_plan(
            asset_id="a1",
            asset_name="web-01",
            findings=findings,
            os_name="Debian",
            os_version="12",
        )
        self.assertEqual(plan.total_fixable_cves, 3)
        self.assertTrue(plan.reboot_required)
        self.assertEqual(plan.command_disclaimer, COMMAND_DISCLAIMER)
        self.assertEqual(len(plan.items), 2)

        openssl = next(i for i in plan.items if i.package_name == "openssl")
        self.assertEqual(openssl.target_version, "3.0.14-1~deb12u1")
        self.assertEqual(sorted(openssl.cves_resolved), ["CVE-2024-0001", "CVE-2024-0002"])
        self.assertEqual(openssl.highest_cvss, 9.8)
        self.assertEqual(openssl.total_risk_reduction, 163.5)
        self.assertTrue(openssl.has_kev)
        self.assertFalse(openssl.reboot_required)
        self.assertIn("apt-get install openssl=3.0.14-1~deb12u1", openssl.suggested_command)

        kernel = next(i for i in plan.items if i.package_name.startswith("linux-image"))
        self.assertTrue(kernel.reboot_required)
        self.assertIn("reboot", (kernel.reboot_reason or "").lower())

    def test_os_specific_commands_and_reboot_detection(self) -> None:
        deb = build_os_upgrade_command(
            ecosystem="deb:debian:12", package_name="curl", target_version="7.88.1-10+deb12u6"
        )
        self.assertEqual(deb.command, "apt-get update && apt-get install curl=7.88.1-10+deb12u6")
        self.assertIn("Suggestion", deb.disclaimer)

        rpm = build_os_upgrade_command(
            ecosystem="rpm:rocky:9", package_name="openssl", target_version="3.0.7-27.el9"
        )
        self.assertEqual(rpm.command, "dnf upgrade openssl-3.0.7-27.el9")

        apk = build_os_upgrade_command(
            ecosystem="apk:alpine:3.19", package_name="musl", target_version="1.2.4_git20230717-r4"
        )
        self.assertEqual(apk.command, "apk update && apk upgrade musl")

        win = build_os_upgrade_command(
            ecosystem="windows:server:2022",
            package_name="windows-os",
            target_version=None,
            missing_kbs=["KB5034129"],
        )
        self.assertTrue(win.requires_kb_update)
        self.assertIn("KB5034129", win.command)
        self.assertIn("Windows Update", win.command)

        reboot_win, _ = detect_reboot_required(
            package_name="windows-os", ecosystem="windows:server:2022", kb_article_ids=["KB5034129"]
        )
        self.assertTrue(reboot_win)
        reboot_curl, _ = detect_reboot_required(package_name="curl", ecosystem="deb:debian:12")
        self.assertFalse(reboot_curl)

    def test_fleet_plan_summary_and_risk_reduction_sort(self) -> None:
        findings = [
            PatchFindingInput(
                finding_id="f-o1",
                asset_id="h1",
                asset_name="web-1",
                cve_or_id="CVE-2024-1001",
                title="OpenSSL 1",
                severity="critical",
                risk_score=85.0,
                cvss_score=9.8,
                is_kev=True,
                match_evidence={
                    "package_name": "openssl",
                    "ecosystem": "deb:debian:12",
                    "fixed_version": "3.0.14-1",
                },
            ),
            PatchFindingInput(
                finding_id="f-o2",
                asset_id="h2",
                asset_name="web-2",
                cve_or_id="CVE-2024-1001",
                title="OpenSSL 1",
                severity="critical",
                risk_score=80.0,
                cvss_score=9.8,
                is_kev=True,
                match_evidence={
                    "package_name": "openssl",
                    "ecosystem": "deb:debian:12",
                    "fixed_version": "3.0.14-1",
                },
            ),
            PatchFindingInput(
                finding_id="f-o3",
                asset_id="h2",
                asset_name="web-2",
                cve_or_id="CVE-2024-1002",
                title="OpenSSL 2",
                severity="high",
                risk_score=65.0,
                cvss_score=7.5,
                match_evidence={
                    "package_name": "openssl",
                    "ecosystem": "deb:debian:12",
                    "fixed_version": "3.0.14-1",
                },
            ),
            PatchFindingInput(
                finding_id="f-c1",
                asset_id="h1",
                asset_name="web-1",
                cve_or_id="CVE-2024-2001",
                title="curl low",
                severity="low",
                risk_score=20.0,
                cvss_score=3.7,
                match_evidence={
                    "package_name": "curl",
                    "ecosystem": "deb:debian:12",
                    "fixed_version": "7.88.1-10",
                },
            ),
            PatchFindingInput(
                finding_id="f-wf",
                asset_id="h1",
                asset_name="web-1",
                cve_or_id="CVE-2024-9001",
                title="wget minor",
                severity="low",
                risk_score=15.0,
                cvss_score=3.1,
                match_evidence={
                    "package_name": "wget",
                    "ecosystem": "deb:debian:12",
                    "status_from_source": "wont_fix",
                    "wont_fix": True,
                },
            ),
            PatchFindingInput(
                finding_id="f-nf",
                asset_id="h2",
                asset_name="web-2",
                cve_or_id="CVE-2024-9002",
                title="zero day",
                severity="high",
                risk_score=70.0,
                cvss_score=8.1,
                internet_exposed=True,
                match_evidence={"package_name": "nginx", "ecosystem": "deb:debian:12"},
            ),
        ]
        fleet = build_fleet_patch_plan(findings, sort_by="risk_reduction")
        self.assertEqual(fleet.total_hosts_with_actions, 2)
        self.assertEqual(fleet.total_unique_cves_fixable, 3)
        self.assertEqual(fleet.total_wont_fix, 1)
        self.assertEqual(fleet.total_no_fix_available, 1)
        self.assertEqual(fleet.actions[0].package_name, "openssl")
        self.assertEqual(fleet.actions[0].summary, "upgrade openssl on 2 hosts fixes 2 CVEs")
        self.assertEqual(fleet.actions[0].total_risk_reduction, 230.0)
        self.assertEqual(fleet.actions[1].package_name, "curl")

        # Verify classification & mitigation guidance
        self.assertEqual(classify_fix_status({"wont_fix": True}), "wont_fix")
        self.assertEqual(classify_fix_status({"package_name": "nginx"}), "no_fix_available")
        guidance = build_mitigation_guidance(
            fix_status="no_fix_available",
            package_name="nginx",
            cve_or_id="CVE-2024-9002",
            is_kev=True,
            internet_exposed=True,
        )
        self.assertIn("firewall/WAF", guidance)
        self.assertIn("KEV", guidance)
        self.assertIn("exception or VEX", guidance)


class BeforeAfterInventoryVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 21, 10, 0, 0, tzinfo=UTC)

    def test_before_after_inventory_upgrade_auto_verifies_and_closes_with_evidence(self) -> None:
        # BEFORE inventory: openssl 3.0.11-1~deb12u1 (vulnerable; fixed in 3.0.14-1~deb12u1)
        # AFTER inventory: openssl 3.0.14-1~deb12u1 (patched)
        after_inventory = {"openssl": "3.0.14-1~deb12u1", "curl": "7.88.1-10+deb12u6"}
        res = evaluate_inventory_verification_transition(
            current_finding_status="open",
            package_name="openssl",
            ecosystem="deb:debian:12",
            installed_before="3.0.11-1~deb12u1",
            fixed_version="3.0.14-1~deb12u1",
            after_packages=after_inventory,
            cve_or_id="CVE-2024-0002",
            asset_name="web-01",
            compare_fn=_compare_for_eco,
            observed_at=self.now,
        )
        self.assertEqual(res.outcome, "verified")
        self.assertEqual(res.next_finding_status, "verified")
        self.assertEqual(res.verification_status, VerificationStatus.VERIFIED)
        self.assertEqual(res.event_type, "verification_passed")
        self.assertTrue(res.evidence["evidence_cleared"])
        self.assertEqual(res.evidence["previous_version"], "3.0.11-1~deb12u1")
        self.assertEqual(res.evidence["observed_version"], "3.0.14-1~deb12u1")
        self.assertEqual(res.evidence["fixed_version"], "3.0.14-1~deb12u1")
        self.assertIn("3.0.11-1~deb12u1 -> 3.0.14-1~deb12u1", res.summary)

    def test_after_inventory_regression_downgrade_reopens_and_resets_sla(self) -> None:
        # Regression: host restored from stale snapshot with vulnerable openssl 3.0.11-1~deb12u1
        regressed_inventory = {"openssl": "3.0.11-1~deb12u1"}
        res = evaluate_inventory_verification_transition(
            current_finding_status="verified",
            package_name="openssl",
            ecosystem="deb:debian:12",
            installed_before="3.0.14-1~deb12u1",
            fixed_version="3.0.14-1~deb12u1",
            after_packages=regressed_inventory,
            cve_or_id="CVE-2024-0002",
            asset_name="web-01",
            compare_fn=_compare_for_eco,
            observed_at=self.now,
        )
        self.assertEqual(res.outcome, "regressed")
        self.assertEqual(res.next_finding_status, "reopened")
        self.assertEqual(res.verification_status, VerificationStatus.REGRESSED)
        self.assertEqual(res.reopened_increment, 1)
        self.assertTrue(res.reset_sla)
        self.assertTrue(res.evidence["regression_detected"])
        self.assertEqual(res.evidence["observed_version"], "3.0.11-1~deb12u1")

    def test_after_inventory_still_vulnerable_stays_open(self) -> None:
        partial_upgrade = {"openssl": "3.0.12-1~deb12u1"}
        res = evaluate_inventory_verification_transition(
            current_finding_status="open",
            package_name="openssl",
            ecosystem="deb:debian:12",
            installed_before="3.0.11-1~deb12u1",
            fixed_version="3.0.14-1~deb12u1",
            after_packages=partial_upgrade,
            cve_or_id="CVE-2024-0002",
            asset_name="web-01",
            compare_fn=_compare_for_eco,
            observed_at=self.now,
        )
        self.assertEqual(res.outcome, "unchanged")
        self.assertEqual(res.next_finding_status, "open")


if __name__ == "__main__":
    unittest.main()
