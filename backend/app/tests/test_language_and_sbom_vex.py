"""Tests for language ecosystem comparators, containers/K8s, SBOM/VEX, and CI CLI policy gate."""

from __future__ import annotations

import sys
from pathlib import Path

from app.services.container_k8s_inventory import parse_k8s_workload_inventory
from app.services.matching.comparators import compare_ecosystem_version
from app.services.sbom_vex import (
    export_csaf_vex,
    export_cyclonedx_sbom,
    export_openvex,
    export_spdx_sbom,
    import_csaf_vex,
    import_cyclonedx_sbom,
    import_openvex,
    import_spdx_sbom,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT / "cli") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "cli"))

from kavach_scan import evaluate_policy, extract_trivy_findings  # noqa: E402


def test_language_ecosystem_version_comparators() -> None:
    # PyPI PEP 440 pre-release vs final
    assert compare_ecosystem_version("ECOSYSTEM", "pypi", "2.0.0a1", "2.0.0") < 0
    # npm / Go / Cargo / Composer / NuGet SemVer
    assert compare_ecosystem_version("SEMVER", "npm", "4.17.20", "4.17.21") < 0
    assert compare_ecosystem_version("SEMVER", "composer", "6.2.0", "6.2.1") < 0
    assert compare_ecosystem_version("SEMVER", "nuget", "12.0.3", "13.0.1") < 0
    # Maven qualifier ordering: 2.0-RC1 < 2.0 < 2.0-SP1
    assert compare_ecosystem_version("ECOSYSTEM", "maven", "2.0-RC1", "2.0") < 0
    assert compare_ecosystem_version("ECOSYSTEM", "maven", "2.0", "2.0-SP1") < 0


def test_k8s_workload_inventory_extracts_image_digest() -> None:
    resources = [
        {
            "kind": "Pod",
            "metadata": {"namespace": "prod", "name": "api-0"},
            "spec": {
                "nodeName": "node-a",
                "containers": [{"name": "api", "image": "ghcr.io/org/api:1.2"}],
            },
            "status": {
                "containerStatuses": [
                    {
                        "name": "api",
                        "containerID": "containerd://abc",
                        "imageID": "ghcr.io/org/api@sha256:deadbeef",
                    }
                ]
            },
        }
    ]
    bindings = parse_k8s_workload_inventory(resources)
    assert len(bindings) == 1
    assert bindings[0].host_asset_id == "node-a"
    assert bindings[0].image_digest == "sha256:deadbeef"


def test_cyclonedx_and_spdx_sbom_round_trip() -> None:
    pkgs = [
        {
            "ecosystem": "pypi",
            "name": "requests",
            "version": "2.31.0",
            "purl": "pkg:pypi/requests@2.31.0",
        }
    ]
    cdx = export_cyclonedx_sbom(pkgs)
    assert cdx["bomFormat"] == "CycloneDX"
    assert import_cyclonedx_sbom(cdx)[0]["name"] == "requests"

    spdx = export_spdx_sbom(pkgs)
    assert spdx["spdxVersion"] == "SPDX-2.3"
    assert import_spdx_sbom(spdx)[0]["version"] == "2.31.0"


def test_openvex_and_csaf_vex_round_trip() -> None:
    stmts = [
        {
            "cve_or_advisory_id": "CVE-2024-1234",
            "state": "not_affected",
            "justification": "vulnerable_code_not_present",
            "impact_statement": "Feature disabled.",
            "package_name": "openssl",
        }
    ]
    ov = export_openvex(stmts)
    parsed_ov = import_openvex(ov)
    assert parsed_ov[0]["cve_or_advisory_id"] == "CVE-2024-1234"
    assert parsed_ov[0]["state"] == "not_affected"

    csaf = export_csaf_vex(stmts)
    parsed_csaf = import_csaf_vex(csaf)
    assert parsed_csaf[0]["cve_or_advisory_id"] == "CVE-2024-1234"
    assert parsed_csaf[0]["state"] == "not_affected"


def test_cli_policy_gate_blocks_high_severity() -> None:
    report = {
        "Results": [
            {
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-1", "Severity": "LOW"},
                    {"VulnerabilityID": "CVE-2", "Severity": "HIGH"},
                ]
            }
        ]
    }
    findings = extract_trivy_findings(report)
    assert len(findings) == 2
    assert len(evaluate_policy(findings, "high")) == 1
    assert len(evaluate_policy(findings, "critical")) == 0
