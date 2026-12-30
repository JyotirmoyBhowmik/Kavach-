"""Recorded-fixture tests for agentless SSH/WinRM/SNMP inventory & endpoint coverage report."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.services.agentless_inventory import (
    AgentlessTarget,
    build_agentless_audit_event,
    check_target_in_scope,
    parse_snmp_device_inventory,
    validate_readonly_command,
)
from app.services.coverage_report import build_coverage_report, classify_freshness


def test_agentless_readonly_command_allowlists() -> None:
    ok, err = validate_readonly_command("ssh", "cat /etc/os-release")
    assert ok is True and err is None

    bad, err2 = validate_readonly_command("ssh", "rm -rf /tmp/x")
    assert bad is False and err2 is not None

    ok_w, err_w = validate_readonly_command(
        "winrm",
        "Get-HotFix | Select-Object HotFixID,InstalledOn | ConvertTo-Json",
    )
    assert ok_w is True and err_w is None

    bad_w, _ = validate_readonly_command("winrm", "Stop-Service -Name sshd")
    assert bad_w is False


def test_scope_guard_and_audit_event_exclude_secrets() -> None:
    assert check_target_in_scope("10.10.1.5", ["10.10.0.0/16"]) is True
    assert check_target_in_scope("192.168.1.5", ["10.10.0.0/16"]) is False
    assert check_target_in_scope("db-01.internal", ["db-01.internal"]) is True

    evt = build_agentless_audit_event(
        target=AgentlessTarget(
            tenant_id="t-1",
            host="10.10.1.5",
            protocol="ssh",
            credential_ref="cred-enc-01",
        ),
        command="cat /etc/os-release",
        outcome="success",
    )
    assert evt["action"] == "agentless.ssh.collect"
    assert evt["credential_ref"] == "cred-enc-01"
    assert "password" not in evt


def test_snmp_device_inventory_parser() -> None:
    dev = parse_snmp_device_inventory(
        {
            "sysName": "edge-fw-01",
            "vendor": "Palo Alto",
            "model": "PA-440",
            "sysDescr": "PAN-OS 11.1.2",
            "ip": "10.0.0.1",
            "source": "snmp",
        }
    )
    assert dev["device_name"] == "edge-fw-01"
    assert dev["collection_method"] == "authenticated"
    assert dev["os_version"] == "PAN-OS 11.1.2"


def test_coverage_report_buckets_and_visibility_matrix() -> None:
    now = datetime(2026, 12, 31, 0, 0, 0, tzinfo=UTC)
    assert classify_freshness(now - timedelta(hours=2), now=now) == "fresh_24h"
    assert classify_freshness(now - timedelta(days=3), now=now) == "aging_7d"
    assert classify_freshness(now - timedelta(days=14), now=now) == "stale_gt_7d"
    assert classify_freshness(None, now=now) == "never"

    report = build_coverage_report(
        [
            {"collection_method": "agent", "last_inventory_at": now - timedelta(hours=1)},
            {"collection_method": "authenticated", "last_inventory_at": now - timedelta(days=2)},
            {"collection_method": "unauthenticated", "last_inventory_at": now - timedelta(days=10)},
            {"collection_method": "imported", "last_inventory_at": None},
        ],
        now=now,
    )
    assert report["total_assets"] == 4
    assert report["by_collection_method"] == {
        "agent": 1,
        "authenticated": 1,
        "unauthenticated": 1,
        "imported": 1,
    }
    assert report["by_freshness"] == {
        "fresh_24h": 1,
        "aging_7d": 1,
        "stale_gt_7d": 1,
        "never": 1,
    }
    assert "can_see" in report["visibility_matrix"]["agent"]
    assert "cannot_see" in report["visibility_matrix"]["agent"]
