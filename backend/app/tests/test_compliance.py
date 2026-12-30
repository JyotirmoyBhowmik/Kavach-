"""Unit tests for openly licensed compliance checks, drift alerts, exceptions & CSV export."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.services.compliance.catalog import COMPLIANCE_CHECKS, SUPPORTED_FRAMEWORKS
from app.services.compliance.engine import (
    ComplianceException,
    ComplianceResult,
    evaluate_compliance_dashboard,
    export_compliance_csv,
)


def test_catalog_uses_only_open_licenses_and_all_frameworks() -> None:
    allowed_licenses = {"BSD-3-Clause", "MIT", "GPL-3.0", "Apache-2.0"}
    assert len(COMPLIANCE_CHECKS) >= 8
    for check in COMPLIANCE_CHECKS:
        assert check.source_license in allowed_licenses
        assert "CIS" not in check.source_name.upper()
        for fw in SUPPORTED_FRAMEWORKS:
            assert fw in check.frameworks and len(check.frameworks[fw]) > 0


def test_dashboard_exceptions_and_drift_alerts() -> None:
    now = datetime(2026, 12, 31, 0, 0, 0, tzinfo=UTC)
    results = [
        ComplianceResult(
            asset_id="host-1",
            check_id="KVC-LNX-SSH-001",
            status="pass",
            evidence="PermitRootLogin no",
            previous_status="pass",
        ),
        ComplianceResult(
            asset_id="host-1",
            check_id="KVC-LNX-SSH-002",
            status="fail",
            evidence="PasswordAuthentication yes",
            previous_status="pass",
        ),
        ComplianceResult(
            asset_id="host-2",
            check_id="KVC-WIN-SMB-001",
            status="fail",
            evidence="smbv1_disabled=false",
            previous_status="pass",
        ),
    ]
    exceptions = [
        ComplianceException(
            asset_id="host-2",
            check_id="KVC-WIN-SMB-001",
            reason="Legacy print server pending decommission",
            approver_email="ciso@example.com",
            expires_at=now + timedelta(days=30),
        ),
        ComplianceException(
            asset_id="host-1",
            check_id="KVC-LNX-SSH-002",
            reason="Expired waiver",
            approver_email="ciso@example.com",
            expires_at=now - timedelta(days=1),
        ),
    ]

    dash = evaluate_compliance_dashboard(results, exceptions, now=now)
    assert dash["active_exceptions_count"] == 1
    assert len(dash["drift_alerts"]) == 1
    assert dash["drift_alerts"][0]["check_id"] == "KVC-LNX-SSH-002"
    assert dash["frameworks"]["pci_dss"]["pass"] == 1
    assert dash["frameworks"]["pci_dss"]["fail"] == 1
    assert dash["frameworks"]["pci_dss"]["excepted"] == 1

    csv_text = export_compliance_csv(dash)
    assert "KVC-LNX-SSH-002" in csv_text
    assert "ciso@example.com" in csv_text
