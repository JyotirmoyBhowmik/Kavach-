"""Pure-stdlib snapshot, schema, pagination, and delivery tests for Kavach report exporters."""

from __future__ import annotations

import asyncio
import csv
import hashlib
import importlib.util
import io
import json
import os
import re
import sys
import types
import unittest
import zlib
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


def _load_module_from_path(module_name: str, path: Path) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load module {module_name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _bootstrap_modules() -> tuple[Any, Any, Any, Any, Any]:
    """Load target modules with pure-stdlib stubs only when fastapi/sqlalchemy are unavailable."""
    pdf_writer = _load_module_from_path(
        "app.services.pdf_writer", BACKEND_DIR / "app" / "services" / "pdf_writer.py"
    )
    report_delivery = _load_module_from_path(
        "app.services.report_delivery", BACKEND_DIR / "app" / "services" / "report_delivery.py"
    )
    report_generator = _load_module_from_path(
        "app.services.report_generator", BACKEND_DIR / "app" / "services" / "report_generator.py"
    )

    try:
        import fastapi  # noqa: F401
        import sqlalchemy  # noqa: F401

        from app.services.assessments import exporters, remediation

        return pdf_writer, report_delivery, report_generator, remediation, exporters
    except ModuleNotFoundError:
        pass

    # Register minimal package namespaces so assessments/__init__.py does not pull SQLAlchemy.
    for pkg_name, pkg_path in (
        ("app", BACKEND_DIR / "app"),
        ("app.core", BACKEND_DIR / "app" / "core"),
        ("app.services", BACKEND_DIR / "app" / "services"),
        ("app.services.assessments", BACKEND_DIR / "app" / "services" / "assessments"),
    ):
        if pkg_name not in sys.modules:
            pkg = types.ModuleType(pkg_name)
            pkg.__path__ = [str(pkg_path)]  # type: ignore[attr-defined]
            sys.modules[pkg_name] = pkg

    # Pure-stdlib equivalent of app.core.encoding (only the two functions exporters.py uses).
    encoding_stub = types.ModuleType("app.core.encoding")
    _formula_prefixes = ("=", "+", "-", "@", "\t", "\r", "\n")

    def _sanitize_csv_cell(value: object) -> str:
        text = "" if value is None else str(value)
        if not text:
            return text
        stripped = text.lstrip(" ")
        if text[0] in _formula_prefixes or (stripped and stripped[0] in ("=", "+", "-", "@")):
            return f"'{text}"
        return text

    def _sanitize_download_filename(raw: str, *, fallback: str = "download.bin") -> str:
        cleaned = os.path.basename(raw or "").strip()
        cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", cleaned).strip(".-")
        return cleaned[:160] or fallback

    encoding_stub.sanitize_csv_cell = _sanitize_csv_cell  # type: ignore[attr-defined]
    encoding_stub.sanitize_download_filename = _sanitize_download_filename  # type: ignore[attr-defined]
    sys.modules["app.core.encoding"] = encoding_stub

    remediation = _load_module_from_path(
        "app.services.assessments.remediation",
        BACKEND_DIR / "app" / "services" / "assessments" / "remediation.py",
    )
    exporters = _load_module_from_path(
        "app.services.assessments.exporters",
        BACKEND_DIR / "app" / "services" / "assessments" / "exporters.py",
    )
    return pdf_writer, report_delivery, report_generator, remediation, exporters


pdf_writer, report_delivery, report_generator, remediation, exporters = _bootstrap_modules()


def _validate_pdf_structure(pdf_bytes: bytes) -> tuple[int, list[int]]:
    """Verify PDF 1.4 header, xref count/offsets, startxref pointer, and %%EOF marker."""
    if not pdf_bytes.startswith(b"%PDF-1.4\n"):
        raise AssertionError("Missing %PDF-1.4 header")
    if not pdf_bytes.rstrip().endswith(b"%%EOF"):
        raise AssertionError("Missing %%EOF trailer")
    m_start = re.search(rb"startxref\s+(\d+)\s+%%EOF\s*$", pdf_bytes)
    if not m_start:
        raise AssertionError("Missing startxref offset")
    xref_off = int(m_start.group(1))
    if pdf_bytes[xref_off : xref_off + 5] != b"xref\n":
        raise AssertionError(f"Invalid xref offset {xref_off}")
    xref_text = pdf_bytes[xref_off:].decode("ascii", errors="replace").splitlines()
    count_parts = xref_text[1].split()
    total_entries = int(count_parts[1])
    offsets: list[int] = []
    for entry in xref_text[2 : 2 + total_entries]:
        off = int(entry[:10])
        flag = entry[17:18]
        if flag == "n":
            if pdf_bytes[off : off + 10].find(b" obj") == -1:
                raise AssertionError(f"Object offset {off} does not point to an obj header")
            offsets.append(off)
    m_pages = re.search(rb"/Type\s+/Pages\s+/Kids\s*\[[^\]]*\]\s*/Count\s+(\d+)", pdf_bytes)
    if not m_pages:
        raise AssertionError("Missing /Pages /Count entry")
    return int(m_pages.group(1)), offsets


def _max_rendered_tj_width_pt(pdf_bytes: bytes) -> float:
    """Measure the widest single Tj draw call across all pages to catch margin overflow."""
    stream_re = re.compile(rb"<<\s*(.*?)\s*>>\s*stream\r?\n(.*?)\r?\nendstream", re.DOTALL)
    tm_tj_re = re.compile(
        rb"/([F][123])\s+([0-9.]+)\s+Tf.*?1\s+0\s+0\s+1\s+([0-9.]+)\s+([0-9.]+)\s+Tm\s+\(((?:\\.|[^\\()])*)\)\s*Tj"
    )
    max_right = 0.0
    for match in stream_re.finditer(pdf_bytes):
        header, body = match.group(1), match.group(2)
        raw = zlib.decompress(body) if b"/FlateDecode" in header else body
        for line in raw.splitlines():
            m = tm_tj_re.search(line)
            if not m:
                continue
            font_key = m.group(1).decode("ascii")
            font_size = float(m.group(2))
            x_pt = float(m.group(3))
            text = (
                m.group(5)
                .decode("ascii", errors="replace")
                .replace("\\(", "(")
                .replace("\\)", ")")
                .replace("\\\\", "\\")
            )
            width = pdf_writer.estimate_text_width(text, font_key, font_size)
            max_right = max(max_right, x_pt + width)
    return max_right


def _make_golden_path_assessment(*, extra_findings: int = 0) -> dict[str, Any]:
    """Realistic multi-OS assessment snapshot mirroring golden-path output."""
    openssl_deb_fix_cmd = remediation.build_remediation_guidance(
        os_family="linux",
        os_name="Debian GNU/Linux 12 (bookworm)",
        evidence={
            "ecosystem": "deb",
            "distro": "debian",
            "package_name": "openssl",
            "installed_version": "3.0.11-1~deb12u2",
            "fixed_version": "3.0.15-1~deb12u1",
        },
    ).to_dict()
    openssl_deb_alt_cmd = remediation.build_remediation_guidance(
        os_family="linux",
        os_name="Debian GNU/Linux 12 (bookworm)",
        evidence={
            "ecosystem": "deb",
            "distro": "debian",
            "package_name": "openssl",
            "installed_version": "3.0.11-1~deb12u2",
            "fixed_version": "3.0.14-1~deb12u1",
        },
    ).to_dict()
    curl_rpm_cmd = remediation.build_remediation_guidance(
        os_family="linux",
        os_name="Rocky Linux 9.3",
        evidence={
            "ecosystem": "rpm",
            "distro": "rocky",
            "package_name": "curl",
            "installed_version": "7.76.1-26.el9",
            "fixed_version": "7.76.1-29.el9_4.1",
        },
    ).to_dict()
    win_kb_cmd = remediation.build_remediation_guidance(
        os_family="windows",
        os_name="Windows Server 2022",
        evidence={
            "ecosystem": "windows_update",
            "missing_kbs": ["KB5039227"],
            "package_name": "windows-server-2022",
        },
    ).to_dict()

    findings: list[dict[str, Any]] = [
        {
            "finding_id": "f-001",
            "asset_id": "a-deb-01",
            "asset_name": "web-deb-01.prod.internal",
            "asset_environment": "production",
            "os_family": "linux",
            "os_name": "Debian GNU/Linux 12 (bookworm)",
            "canonical_vuln_key": "CVE-2024-5535",
            "cve_id": "CVE-2024-5535",
            "external_id": "DSA-5720-1",
            "title": "OpenSSL SSL_select_next_proto buffer overread — verify fix → staging",
            "severity": "critical",
            "status": "open",
            "is_open": True,
            "risk_score": 94.2,
            "cvss_score": 9.1,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H",
            "cvss_source": "nvd",
            "epss_score": 0.742,
            "is_kev": True,
            "kev_due_date": "2026-12-30",
            "sla_status": "overdue",
            "scanner": "kavach-agent",
            "match_confidence": "high",
            "match_explanation": "Installed dpkg openssl 3.0.11-1~deb12u2 < fixed 3.0.15-1~deb12u1",
            "evidence": {
                "package_name": "openssl",
                "installed_version": "3.0.11-1~deb12u2",
                "fixed_version": "3.0.15-1~deb12u1",
                "advisory_id": "DSA-5720-1",
                "location": "/usr/lib/x86_64-linux-gnu/libssl.so.3",
                "port": 443,
                "protocol": "tcp",
                "data_source": "debian_tracker",
                "raw_evidence": "dpkg status openssl 3.0.11-1~deb12u2 · TLS listener",
            },
            "remediation": openssl_deb_fix_cmd,
        },
        {
            "finding_id": "f-002",
            "asset_id": "a-deb-01",
            "asset_name": "web-deb-01.prod.internal",
            "asset_environment": "production",
            "os_family": "linux",
            "os_name": "Debian GNU/Linux 12 (bookworm)",
            "canonical_vuln_key": "CVE-2024-4741",
            "cve_id": "CVE-2024-4741",
            "external_id": "DSA-5720-2",
            "title": "=CMD('calc') OpenSSL use after free",
            "severity": "high",
            "status": "open",
            "is_open": True,
            "risk_score": 78.5,
            "cvss_score": 7.5,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
            "cvss_source": "nvd",
            "epss_score": 0.184,
            "is_kev": False,
            "kev_due_date": None,
            "sla_status": "compliant",
            "scanner": "kavach-agent",
            "match_confidence": "high",
            "match_explanation": "Installed dpkg openssl 3.0.11-1~deb12u2 < fixed 3.0.15-1~deb12u1",
            "evidence": {
                "package_name": "openssl",
                "installed_version": "3.0.11-1~deb12u2",
                "fixed_version": "3.0.15-1~deb12u1",
                "advisory_id": "DSA-5720-2",
                "location": "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
                "data_source": "debian_tracker",
            },
            "remediation": openssl_deb_fix_cmd,
        },
        {
            "finding_id": "f-003",
            "asset_id": "a-deb-01",
            "asset_name": "web-deb-01.prod.internal",
            "asset_environment": "production",
            "os_family": "linux",
            "os_name": "Debian GNU/Linux 12 (bookworm)",
            "canonical_vuln_key": "CVE-2024-2511",
            "cve_id": "CVE-2024-2511",
            "external_id": "DSA-5699-1",
            "title": "+1+1 Unbounded memory growth with session handling",
            "severity": "medium",
            "status": "open",
            "is_open": True,
            "risk_score": 52.0,
            "cvss_score": 5.3,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
            "cvss_source": "osv",
            "epss_score": 0.031,
            "is_kev": False,
            "kev_due_date": None,
            "sla_status": "compliant",
            "scanner": "kavach-agent",
            "match_confidence": "high",
            "match_explanation": "Fixed in 3.0.14-1~deb12u1",
            "evidence": {
                "package_name": "openssl",
                "installed_version": "3.0.11-1~deb12u2",
                "fixed_version": "3.0.14-1~deb12u1",
                "advisory_id": "DSA-5699-1",
                "data_source": "osv",
            },
            "remediation": openssl_deb_alt_cmd,
        },
        {
            "finding_id": "f-004",
            "asset_id": "a-rocky-01",
            "asset_name": "api-rocky-01.prod.internal",
            "asset_environment": "production",
            "os_family": "linux",
            "os_name": "Rocky Linux 9.3",
            "canonical_vuln_key": "CVE-2024-2398",
            "cve_id": "CVE-2024-2398",
            "external_id": "RLSA-2024:3102",
            "title": "curl HTTP/2 push headers memory leak",
            "severity": "high",
            "status": "open",
            "is_open": True,
            "risk_score": 71.0,
            "cvss_score": 7.4,
            "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H",
            "cvss_source": "redhat",
            "epss_score": 0.112,
            "is_kev": False,
            "kev_due_date": None,
            "sla_status": "approaching",
            "scanner": "kavach-agent",
            "match_confidence": "high",
            "match_explanation": "Installed rpm curl 7.76.1-26.el9 < fixed 7.76.1-29.el9_4.1",
            "evidence": {
                "package_name": "curl",
                "installed_version": "7.76.1-26.el9",
                "fixed_version": "7.76.1-29.el9_4.1",
                "advisory_id": "RLSA-2024:3102",
                "location": "/usr/bin/curl",
                "data_source": "rocky_errata",
            },
            "remediation": curl_rpm_cmd,
        },
        {
            "finding_id": "f-005",
            "asset_id": "a-win-01",
            "asset_name": "dc-win-01.corp.internal",
            "asset_environment": "production",
            "os_family": "windows",
            "os_name": "Windows Server 2022",
            "canonical_vuln_key": "CVE-2024-30088",
            "cve_id": "CVE-2024-30088",
            "external_id": "MSRC-2024-Jun",
            "title": "Windows Kernel Elevation of Privilege",
            "severity": "critical",
            "status": "open",
            "is_open": True,
            "risk_score": 96.4,
            "cvss_score": 8.8,
            "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
            "cvss_source": "msrc",
            "epss_score": 0.625,
            "is_kev": True,
            "kev_due_date": "2026-12-25",
            "sla_status": "overdue",
            "reboot_required": True,
            "scanner": "kavach-agent",
            "match_confidence": "high",
            "match_explanation": "Missing cumulative update KB5039227",
            "evidence": {
                "package_name": "windows-server-2022",
                "installed_version": "10.0.20348.2402",
                "fixed_version": "10.0.20348.2527",
                "advisory_id": "KB5039227",
                "data_source": "msrc",
            },
            "remediation": win_kb_cmd,
        },
    ]

    for idx in range(extra_findings):
        findings.append(
            {
                "finding_id": f"f-extra-{idx:03d}",
                "asset_id": "a-deb-01",
                "asset_name": "web-deb-01.prod.internal",
                "asset_environment": "production",
                "os_family": "linux",
                "os_name": "Debian GNU/Linux 12 (bookworm)",
                "canonical_vuln_key": f"CVE-2025-9{idx:03d}",
                "cve_id": f"CVE-2025-9{idx:03d}",
                "title": f"Synthetic overflow pagination regression check item {idx} with extended descriptive text",
                "severity": "medium" if idx % 3 else "high",
                "status": "open",
                "is_open": True,
                "risk_score": 45.0 + (idx % 40),
                "cvss_score": 6.5,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                "cvss_source": "osv",
                "epss_score": 0.045,
                "is_kev": False,
                "kev_due_date": None,
                "sla_status": "compliant",
                "scanner": "kavach-agent",
                "match_confidence": "medium",
                "evidence": {
                    "package_name": f"libdemo{idx % 5}",
                    "installed_version": "1.0.0",
                    "fixed_version": "1.0.3",
                    "advisory_id": f"ADV-{idx:04d}",
                    "location": f"/usr/lib/libdemo{idx % 5}.so.1",
                    "data_source": "osv",
                },
                "remediation": openssl_deb_fix_cmd,
            }
        )

    return {
        "id": "11111111-2222-3333-4444-555555555555",
        "title": "Q4 Golden-Path Security Assessment — Prod Fleet",
        "scope_type": "tenant",
        "scope_id": "tenant-golden-01",
        "captured_at": "2026-12-21T08:00:00+00:00",
        "previous_assessment_id": "00000000-1111-2222-3333-444444444444",
        "snapshot_sha256": hashlib.sha256(b"golden-snapshot").hexdigest(),
        "inputs_snapshot": {
            "inputs_sha256": hashlib.sha256(b"golden-inputs").hexdigest(),
            "inventory_digest_sha256": hashlib.sha256(b"golden-inv").hexdigest(),
            "inventory_snapshot_count": 3,
            "kb_data_version": {
                "feed_count": 6,
                "kb_digest_sha256": hashlib.sha256(b"golden-kb").hexdigest(),
            },
        },
        "risk_summary": {
            "posture_grade": "C",
            "rating_score": 68.4,
            "rating_grade": "C+",
            "rating_trend_delta": 4.2,
            "rating_trend_summary": "64.2 (C) -> 68.4 (C+) [+4.2]",
            "avg_open_risk_score": 78.4,
            "max_risk_score": 96.4,
            "total_assets": 4,
            "covered_assets_with_inventory": 3,
            "coverage_pct": 75.0,
            "total_findings": len(findings),
            "open_findings": len(findings),
            "resolved_findings": 12,
            "suppressed_findings": 1,
            "kev_open_count": 2,
            "kev_overdue_count": 2,
            "open_by_severity": {
                "critical": 2,
                "high": 2,
                "medium": 1 + extra_findings,
                "low": 0,
                "info": 0,
            },
            "sla_summary": {
                "compliance_pct": 60.0,
                "compliant_count": 3,
                "total_evaluated": 5,
                "overdue_count": 2,
                "approaching_count": 1,
            },
            "top_risky_assets": [
                {
                    "asset_name": "dc-win-01.corp.internal",
                    "environment": "production",
                    "os_name": "Windows Server 2022",
                    "owner_group_name": "Core Infrastructure",
                    "open_count": 1,
                    "kev_count": 1,
                    "max_risk_score": 96.4,
                    "aggregate_risk_score": 96.4,
                },
                {
                    "asset_name": "web-deb-01.prod.internal",
                    "environment": "production",
                    "os_name": "Debian GNU/Linux 12",
                    "owner_group_name": "Platform Web",
                    "open_count": 3 + extra_findings,
                    "kev_count": 1,
                    "max_risk_score": 94.2,
                    "aggregate_risk_score": 224.7,
                },
            ],
        },
        "diff_summary": {
            "previous_assessment_id": "00000000-1111-2222-3333-444444444444",
            "new_count": 2,
            "fixed_count": 5,
            "unchanged_count": 3,
            "net_open_delta": -3,
        },
        "config_summary": {
            "compliance_pct": 75.0,
            "total_checks": 4,
            "evaluated_checks": 4,
            "pass_count": 3,
            "fail_count": 1,
            "warn_count": 0,
            "error_count": 0,
            "by_check": [
                {
                    "check_id": "CIS-5.2.8",
                    "benchmark": "CIS-Debian-12",
                    "pass_count": 1,
                    "fail_count": 1,
                    "warn_count": 0,
                    "title": "Ensure SSH root login is disabled",
                    "failing_assets": ["web-deb-01.prod.internal"],
                }
            ],
        },
        "config_results_snapshot": [
            {
                "asset_id": "a-deb-01",
                "asset_name": "web-deb-01.prod.internal",
                "benchmark": "CIS-Debian-12",
                "check_id": "CIS-5.2.8",
                "title": "=HYPERLINK('http://evil') Ensure SSH root login is disabled",
                "status": "fail",
                "expected": "PermitRootLogin no",
                "observed_summary": "PermitRootLogin yes",
                "checked_at": "2026-12-21T07:55:00+00:00",
            }
        ],
        "findings_snapshot": findings,
    }


def _make_dashboard_metrics() -> SimpleNamespace:
    now = datetime(2026, 12, 21, 9, 0, tzinfo=UTC)
    return SimpleNamespace(
        generated_at=now,
        scope_key="tenant:golden-01",
        open_findings_by_severity=SimpleNamespace(
            total_open=19,
            items=[
                SimpleNamespace(severity="critical", count=2),
                SimpleNamespace(severity="high", count=5),
                SimpleNamespace(severity="medium", count=9),
                SimpleNamespace(severity="low", count=3),
            ],
        ),
        open_kev_findings=SimpleNamespace(
            total_open_kev=2,
            overdue_kev_count=1,
            items=[
                SimpleNamespace(
                    cve_id="CVE-2024-5535",
                    title="OpenSSL SSL_select_next_proto overread",
                    severity="critical",
                    risk_score=94.2,
                    asset_name="web-deb-01.prod.internal",
                    is_overdue=True,
                    kev_due_date=date(2026, 12, 15),
                    status="open",
                ),
                SimpleNamespace(
                    cve_id="CVE-2024-30088",
                    title="Windows Kernel Elevation of Privilege",
                    severity="critical",
                    risk_score=96.4,
                    asset_name="dc-win-01.corp.internal",
                    is_overdue=False,
                    kev_due_date=date(2026, 12, 30),
                    status="open",
                ),
            ],
        ),
        sla_compliance=SimpleNamespace(
            compliance_pct=84.2,
            compliant_count=16,
            total_evaluated=19,
            overdue_count=3,
            approaching_count=2,
        ),
        trend_90d=SimpleNamespace(days=90, total_new=41, total_closed=37),
        reopen_metrics=SimpleNamespace(
            reopen_rate_pct=4.5,
            reopened_findings_count=2,
            ever_resolved_count=44,
            total_reopened_events=3,
        ),
        agent_coverage=SimpleNamespace(
            coverage_pct=75.0,
            assets_with_agent=3,
            assets_without_agent=1,
            total_assets=4,
            active_agents=3,
        ),
        coverage_by_source=SimpleNamespace(
            total_assets=4,
            covered_assets=3,
            items=[
                SimpleNamespace(
                    source="kavach-agent", assets_count=3, findings_count=18, open_count=15
                ),
                SimpleNamespace(source="trivy", assets_count=2, findings_count=6, open_count=4),
            ],
        ),
        security_rating=SimpleNamespace(
            scope_name="Prod Fleet",
            grade="B-",
            score=76.5,
            asset_count=4,
            open_findings_count=19,
            kev_count=2,
        ),
        rating_trend_90d=[
            SimpleNamespace(date="2026-09-22", score=69.0, grade="C+"),
            SimpleNamespace(date="2026-12-21", score=76.5, grade="B-"),
        ],
        mttr_by_severity=SimpleNamespace(
            overall_avg_mttr_hours=36.5,
            overall_resolved_count=37,
            items=[
                SimpleNamespace(
                    severity="critical", resolved_count=4, avg_mttr_hours=18.2, avg_mttr_days=0.8
                ),
                SimpleNamespace(
                    severity="high", resolved_count=12, avg_mttr_hours=42.0, avg_mttr_days=1.8
                ),
            ],
        ),
        top_risky_assets=[
            SimpleNamespace(
                asset_name="dc-win-01.corp.internal",
                environment="production",
                criticality="critical",
                open_count=5,
                kev_count=1,
                rating_score=62.0,
                rating_grade="D+",
                aggregate_risk_score=148.2,
                max_risk_score=96.4,
                owner_group_name="Core Infrastructure",
            ),
            SimpleNamespace(
                asset_name="web-deb-01.prod.internal",
                environment="production",
                criticality="high",
                open_count=8,
                kev_count=1,
                rating_score=71.3,
                rating_grade="C",
                aggregate_risk_score=192.4,
                max_risk_score=94.2,
                owner_group_name="Platform Web",
            ),
        ],
        findings_by_group=[
            SimpleNamespace(
                group_name="Platform Web",
                open_count=11,
                critical_high_count=4,
                overdue_count=2,
                avg_risk_score=61.5,
                rating_score=71.3,
                rating_grade="C",
            ),
            SimpleNamespace(
                group_name="Core Infrastructure",
                open_count=8,
                critical_high_count=3,
                overdue_count=1,
                avg_risk_score=58.2,
                rating_score=78.9,
                rating_grade="B-",
            ),
        ],
        connector_health=SimpleNamespace(
            healthy_count=2,
            connectors_total=2,
            collectors_online=3,
            collectors_total=3,
            connectors=[
                SimpleNamespace(
                    type="aws",
                    name="prod-aws",
                    status="healthy",
                    consecutive_failures=0,
                    schedule="6h",
                    open_alerts_count=0,
                    last_error=None,
                )
            ],
        ),
    )


class ReportExportersAndDeliveryTests(unittest.TestCase):
    def test_executive_assessment_pdf_snapshot(self) -> None:
        assessment = _make_golden_path_assessment()
        bundle = exporters.build_assessment_export_bundle(
            assessment,
            report_type="executive_summary",
            export_format="pdf",
            actor_email="ciso@example.com",
            generated_at=datetime(2026, 12, 21, 9, 0, tzinfo=UTC),
        )
        self.assertEqual(bundle.content_type, "application/pdf")
        self.assertLess(bundle.size_bytes, pdf_writer.MAX_PDF_PAYLOAD_BYTES)
        self.assertIn(b"/FlateDecode", bundle.payload_bytes)
        pages_count, offsets = _validate_pdf_structure(bundle.payload_bytes)
        self.assertGreaterEqual(pages_count, 1)
        self.assertGreater(len(offsets), 5)

        pages_text = pdf_writer.extract_pdf_pages_text(bundle.payload_bytes)
        full_text = "\n".join(pages_text)
        for expected in (
            "Executive Risk Posture, Rating & Coverage",
            "Posture Grade: C",
            "68.4 (C+)",
            "64.2 (C) -> 68.4 (C+) [+4.2]",
            "Inventory Coverage: 75.0%",
            "SLA Compliance: 60.0%",
            "Top Risky Assets",
            "dc-win-01.corp.internal",
            "Open CISA KEV Items",
            "CVE-2024-5535",
            "CVE-2024-30088",
            "2026-12-30",
            "Page 1 of",
        ):
            self.assertIn(expected, full_text)
        self.assertLessEqual(
            _max_rendered_tj_width_pt(bundle.payload_bytes),
            pdf_writer.PAGE_WIDTH - pdf_writer.MARGIN_RIGHT + 8.0,
        )

    def test_executive_dashboard_pdf_snapshot(self) -> None:
        metrics = _make_dashboard_metrics()
        pdf_bytes = report_generator.build_compact_security_pdf(metrics, report_type="executive")
        self.assertLess(len(pdf_bytes), pdf_writer.MAX_PDF_PAYLOAD_BYTES)
        self.assertIn(b"/FlateDecode", pdf_bytes)
        pages_count, _ = _validate_pdf_structure(pdf_bytes)
        self.assertGreaterEqual(pages_count, 1)

        text = "\n".join(pdf_writer.extract_pdf_pages_text(pdf_bytes))
        for expected in (
            "Security Rating: 76.5 (B-)",
            "69.0 (C+) -> 76.5 (B-) [+7.5 over 2d]",
            "SLA Compliance: 84.2%",
            "Asset Coverage: 75.0% (3/4 assets)",
            "Agent Coverage: 75.0% (3/4 assets)",
            "Top Risks - Top 10 Risky Assets",
            "Open CISA KEV Findings",
            "CVE-2024-5535",
            "Source & Scanner Coverage",
            "kavach-agent",
            "Findings & Rating by Group",
            "Platform Web",
            "Page 1 of",
        ):
            self.assertIn(expected, text)
        self.assertLessEqual(
            _max_rendered_tj_width_pt(pdf_bytes),
            pdf_writer.PAGE_WIDTH - pdf_writer.MARGIN_RIGHT + 8.0,
        )

    def test_technical_asset_pdf_snapshot_and_patch_plan(self) -> None:
        assessment = _make_golden_path_assessment()
        bundle = exporters.build_assessment_export_bundle(
            assessment,
            report_type="technical_asset",
            export_format="pdf",
            actor_email="analyst@example.com",
            generated_at=datetime(2026, 12, 21, 9, 0, tzinfo=UTC),
        )
        _validate_pdf_structure(bundle.payload_bytes)
        text = "\n".join(pdf_writer.extract_pdf_pages_text(bundle.payload_bytes))
        flat_text = " ".join(text.split())
        for expected in (
            "TO BE TESTED IN STAGING BEFORE PRODUCTION ROLLOUT",
            "web-deb-01.prod.internal",
            "api-rocky-01.prod.internal",
            "dc-win-01.corp.internal",
            "9.1 (nvd)",
            "AV:N/AC:L/PR:N/UI:N",
            "74.2%",
            "YES (2026-12-30)",
            "3.0.11-1~deb12u2",
            "3.0.15-1~deb12u1",
            "DSA-5720-1",
            "Per-Asset Patch Plan",
            "openssl",
            "apt-get install --only-upgrade",
            "dnf upgrade -y curl-7.76.1-29.el9_4.1",
            "KB5039227",
            "YES",
        ):
            self.assertIn(expected, flat_text)
        # RPM target version must not break onto a second line with an orphan trailing digit.
        self.assertIn("7.76.1-29.el9_4.1", text)
        # Verify Unicode punctuation is mapped cleanly (no '?' replacements for arrow/em-dash/middot).
        self.assertEqual(
            pdf_writer.pdf_escape("verify — fix → staging · ok"),
            "verify - fix -> staging | ok",
        )

    def test_long_table_pagination_repeating_headers_and_compression(self) -> None:
        assessment = _make_golden_path_assessment(extra_findings=55)
        bundle = exporters.build_assessment_export_bundle(
            assessment,
            report_type="technical_asset",
            export_format="pdf",
            actor_email="analyst@example.com",
            generated_at=datetime(2026, 12, 21, 9, 0, tzinfo=UTC),
        )
        pages_count, _ = _validate_pdf_structure(bundle.payload_bytes)
        self.assertGreaterEqual(pages_count, 2)
        self.assertLess(bundle.size_bytes, pdf_writer.MAX_PDF_PAYLOAD_BYTES)

        pages_text = pdf_writer.extract_pdf_pages_text(bundle.payload_bytes)
        self.assertEqual(len(pages_text), pages_count)
        # Continuation pages must carry running title header and repeated table column header.
        for idx, page_txt in enumerate(pages_text, start=1):
            self.assertIn(f"Page {idx} of {pages_count}", page_txt)
            if idx >= 2:
                self.assertIn("Kavach Technical Vulnerability", page_txt)
        self.assertIn("Finding / Status", pages_text[1])
        # Final finding must not be silently truncated at 30 findings.
        self.assertIn("CVE-2025-9054", "\n".join(pages_text))
        self.assertLessEqual(
            _max_rendered_tj_width_pt(bundle.payload_bytes),
            pdf_writer.PAGE_WIDTH - pdf_writer.MARGIN_RIGHT + 8.0,
        )

        # Verify FlateDecode actually shrinks serialized size compared to uncompressed mode.
        def _build_doc(compress: bool) -> bytes:
            doc = pdf_writer.PdfDocument(title="Compression Check", compress=compress)
            doc.add_table(
                columns=[
                    pdf_writer.TableColumn("Finding / Status", 120),
                    pdf_writer.TableColumn("Detail", 412, font_key="F1"),
                ],
                rows=[
                    [f"CVE-2025-{i:04d}", "Repeated advisory evidence description " * 2]
                    for i in range(60)
                ],
            )
            return doc.render()

        self.assertLess(len(_build_doc(True)), len(_build_doc(False)))

    def test_pdf_max_bytes_truncation_guard(self) -> None:
        doc = pdf_writer.PdfDocument(title="Tiny Limit", max_bytes=16_384)
        for i in range(10):
            doc.add_table(
                columns=[
                    pdf_writer.TableColumn("ID", 90),
                    pdf_writer.TableColumn("Payload", 442),
                ],
                rows=[
                    [f"ROW-{i}-{j}", hashlib.sha256(f"{i}:{j}".encode()).hexdigest() * 2]
                    for j in range(45)
                ],
            )
        rendered = doc.render()
        self.assertLessEqual(len(rendered), 16_384)
        self.assertTrue(doc.truncated)
        _validate_pdf_structure(rendered)
        full_text = "\n".join(pdf_writer.extract_pdf_pages_text(rendered))
        self.assertIn("Truncated", full_text)

    def test_csv_schemas_and_formula_injection_defense(self) -> None:
        assessment = _make_golden_path_assessment()

        exec_rows = list(
            csv.reader(
                io.StringIO(
                    exporters.build_assessment_csv_bytes(
                        assessment, report_type="executive_summary"
                    ).decode("utf-8")
                )
            )
        )
        self.assertEqual(
            exec_rows[0],
            [
                "section",
                "scope_type",
                "metric_or_asset",
                "severity_or_grade",
                "value",
                "open_count",
                "kev_count",
                "extra",
            ],
        )
        sections = {r[0] for r in exec_rows[1:]}
        self.assertTrue(
            {
                "posture",
                "diff",
                "coverage",
                "compliance",
                "rating",
                "kev_item",
                "top_risky_asset",
            }.issubset(sections)
        )

        tech_rows = list(
            csv.reader(
                io.StringIO(
                    exporters.build_assessment_csv_bytes(
                        assessment, report_type="technical_asset"
                    ).decode("utf-8")
                )
            )
        )
        self.assertEqual(
            tech_rows[0],
            [
                "asset_name",
                "os_name",
                "cve_or_id",
                "severity",
                "status",
                "risk_score",
                "cvss_score",
                "adjusted_cvss_score",
                "adjusted_cvss_vector",
                "cvss_vector",
                "cvss_source",
                "epss_score",
                "is_kev",
                "kev_due_date",
                "package_name",
                "installed_version",
                "fixed_version",
                "evidence",
                "advisory_source",
                "match_confidence",
                "reboot_required",
                "recommended_remediation_command",
                "safety_notice",
            ],
        )
        first_data = dict(zip(tech_rows[0], tech_rows[1], strict=True))
        self.assertEqual(first_data["cvss_source"], "nvd")
        self.assertTrue(first_data["cvss_vector"].startswith("CVSS:3.1/"))
        self.assertEqual(first_data["is_kev"], "true")
        self.assertEqual(first_data["kev_due_date"], "2026-12-30")
        self.assertEqual(first_data["reboot_required"], "true")
        self.assertIn("DSA-5720-1", first_data["evidence"])

        cfg_rows = list(
            csv.reader(
                io.StringIO(
                    exporters.build_assessment_csv_bytes(
                        assessment, report_type="compliance_config"
                    ).decode("utf-8")
                )
            )
        )
        self.assertEqual(
            cfg_rows[0],
            [
                "asset_name",
                "benchmark",
                "check_id",
                "title",
                "status",
                "expected",
                "observed_summary",
                "checked_at",
            ],
        )
        # Leading '=' formula injection must be prefixed with a single quote.
        self.assertTrue(cfg_rows[1][3].startswith("'=HYPERLINK("))

        dash_rows = list(
            csv.reader(
                io.StringIO(
                    report_generator.build_dashboard_csv_bytes(
                        _make_dashboard_metrics(), report_type="executive"
                    ).decode("utf-8")
                )
            )
        )
        self.assertEqual(dash_rows[0][0], "section")
        self.assertTrue(
            any(r[0] == "summary" and r[1] == "rating_trend_90d" for r in dash_rows[1:])
        )
        self.assertEqual(report_generator.sanitize_csv_cell("=CMD()"), "'=CMD()")
        self.assertEqual(report_generator.sanitize_csv_cell("+1+1"), "'+1+1")

    def test_json_schema_and_patch_plan_grouping(self) -> None:
        assessment = _make_golden_path_assessment()
        bundle = exporters.build_assessment_export_bundle(
            assessment,
            report_type="technical_asset",
            export_format="json",
            actor_email="auditor@example.com",
            generated_at=datetime(2026, 12, 21, 9, 0, tzinfo=UTC),
        )
        doc = json.loads(bundle.payload_bytes.decode("utf-8"))
        self.assertEqual(doc["schema_version"], "kavach.assessment_report/v1")
        self.assertEqual(
            (doc["generation_metadata"].get("content_sha256", bundle.content_sha256)),
            bundle.content_sha256,
        )
        self.assertEqual(doc["risk_summary"]["coverage_pct"], 75.0)
        self.assertIn("remediation_disclaimer", doc)

        by_asset = {a["asset_name"]: a for a in doc["assets"]}
        deb_plan = by_asset["web-deb-01.prod.internal"]["patch_plan"]
        self.assertEqual(len(deb_plan), 1)
        # 2 open CVEs point to 3.0.15-1~deb12u1 vs 1 pointing to 3.0.14-1~deb12u1 -> picks 3.0.15-1~deb12u1
        self.assertEqual(deb_plan[0]["package_name"], "openssl")
        self.assertEqual(deb_plan[0]["target_version"], "3.0.15-1~deb12u1")
        self.assertEqual(deb_plan[0]["cve_count"], 3)
        self.assertEqual(
            sorted(deb_plan[0]["cve_ids"]), ["CVE-2024-2511", "CVE-2024-4741", "CVE-2024-5535"]
        )
        self.assertTrue(deb_plan[0]["reboot_required"])
        self.assertEqual(deb_plan[0]["highest_cvss"], 9.1)

        exec_bundle = exporters.build_assessment_export_bundle(
            assessment,
            report_type="executive_summary",
            export_format="json",
            actor_email="auditor@example.com",
        )
        exec_doc = json.loads(exec_bundle.payload_bytes.decode("utf-8"))
        self.assertEqual(len(exec_doc["kev_items"]), 2)

    def test_sarif_v210_schema(self) -> None:
        assessment = _make_golden_path_assessment()
        bundle = exporters.build_assessment_export_bundle(
            assessment,
            report_type="technical_asset",
            export_format="sarif",
            actor_email="secops@example.com",
            generated_at=datetime(2026, 12, 21, 9, 0, tzinfo=UTC),
        )
        self.assertEqual(bundle.content_type, "application/sarif+json; charset=utf-8")
        doc = json.loads(bundle.payload_bytes.decode("utf-8"))
        self.assertEqual(doc["$schema"], exporters.SARIF_SCHEMA_URI)
        self.assertEqual(doc["version"], "2.1.0")
        run = doc["runs"][0]
        rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
        self.assertGreaterEqual(len(rules), 5)
        self.assertEqual(rules["CVE-2024-5535"]["properties"]["security-severity"], "9.1")
        self.assertIn("cisa-kev", rules["CVE-2024-5535"]["properties"]["tags"])

        for result in run["results"]:
            self.assertIn(result["ruleId"], rules)
            self.assertIn(result["level"], {"error", "warning", "note"})
            self.assertTrue(result["locations"])
            self.assertIn("primaryLocationLineHash", result["partialFingerprints"])
            props = result["properties"]
            for key in (
                "cvssScore",
                "cvssVector",
                "cvssSource",
                "epssScore",
                "isKev",
                "kevDueDate",
                "installedVersion",
                "fixedVersion",
                "evidenceSummary",
                "rebootRequired",
                "remediationCommand",
                "testRequiredNotice",
            ):
                self.assertIn(key, props)

    def test_signed_download_links_recipients_schedules_and_email(self) -> None:
        secret = "unit-test-signing-secret-material-32bytes"
        now = datetime(2026, 12, 21, 9, 0, tzinfo=UTC)

        token, exp = report_delivery.create_signed_download_token(
            secret_key=secret,
            report_kind="assessment",
            report_id="11111111-2222-3333-4444-555555555555",
            tenant_id="tenant-a",
            recipient_email="CISO@Example.com",
            ttl_hours=24,
            now=now,
        )
        claims = report_delivery.verify_signed_download_token(
            token=token,
            secret_key=secret,
            expected_report_kind="assessment",
            expected_tenant_id="tenant-a",
            now=now + timedelta(hours=1),
        )
        self.assertEqual(claims.report_id, "11111111-2222-3333-4444-555555555555")
        self.assertEqual(claims.tenant_id, "tenant-a")
        self.assertEqual(claims.recipient_email, "ciso@example.com")

        # Tampered token rejected
        tampered = token[:-2] + ("AA" if token[-2:] != "AA" else "BB")
        with self.assertRaises(report_delivery.ReportDeliveryError):
            report_delivery.verify_signed_download_token(token=tampered, secret_key=secret, now=now)
        # Expired token rejected
        with self.assertRaises(report_delivery.ReportDeliveryError):
            report_delivery.verify_signed_download_token(
                token=token, secret_key=secret, now=exp + timedelta(seconds=1)
            )
        # Wrong tenant rejected
        with self.assertRaises(report_delivery.ReportDeliveryError):
            report_delivery.verify_signed_download_token(
                token=token, secret_key=secret, expected_tenant_id="tenant-b", now=now
            )
        # Wrong report kind rejected
        with self.assertRaises(report_delivery.ReportDeliveryError):
            report_delivery.verify_signed_download_token(
                token=token, secret_key=secret, expected_report_kind="dashboard", now=now
            )
        # Malformed token rejected
        with self.assertRaises(report_delivery.ReportDeliveryError):
            report_delivery.verify_signed_download_token(
                token="not-a-valid-token", secret_key=secret, now=now
            )

        # Recipient validation
        deduped = report_delivery.validate_report_recipients(
            ["Alice@Example.com", "alice@example.com", "bob@corp.org"]
        )
        self.assertEqual(deduped, ("alice@example.com", "bob@corp.org"))
        with self.assertRaises(report_delivery.ReportDeliveryError):
            report_delivery.validate_report_recipients(
                ["evil@example.com\r\nBcc: victim@example.com"]
            )
        with self.assertRaises(report_delivery.ReportDeliveryError):
            report_delivery.validate_report_recipients([f"u{i}@example.com" for i in range(26)])

        # Schedule helpers
        self.assertEqual(report_delivery.normalize_schedule_cadence(" Weekly "), "weekly")
        self.assertEqual(
            report_delivery.next_scheduled_run_at("daily", from_time=now),
            now + timedelta(days=1),
        )
        self.assertEqual(
            report_delivery.next_scheduled_run_at("weekly", from_time=now),
            now + timedelta(days=7),
        )
        self.assertEqual(
            report_delivery.next_scheduled_run_at("monthly", from_time=now),
            now + timedelta(days=30),
        )
        sched = report_delivery.ReportScheduleConfig(
            schedule_id="s-1",
            tenant_id="tenant-a",
            report_kind="dashboard",
            report_type="executive",
            export_format="pdf",
            cadence="weekly",
            recipients=deduped,
            enabled=True,
            last_sent_at=now - timedelta(days=8),
        )
        self.assertTrue(report_delivery.is_schedule_due(sched, now=now))
        not_due = report_delivery.ReportScheduleConfig(
            schedule_id="s-2",
            tenant_id="tenant-a",
            report_kind="dashboard",
            report_type="executive",
            export_format="pdf",
            cadence="weekly",
            recipients=deduped,
            enabled=True,
            last_sent_at=now - timedelta(days=2),
        )
        self.assertFalse(report_delivery.is_schedule_due(not_due, now=now))

        # Email message builder & unconfigured SMTP fallback
        dl_url = f"https://kavach.example/api/v1/assessments/reports/download-signed?token={token}"
        sha = hashlib.sha256(b"pdf").hexdigest()
        msg = report_delivery.build_report_email_message(
            from_email="reports@kavach.example",
            to_email="CISO@Example.com",
            report_title="Q4 Executive Posture",
            report_type="executive_summary",
            export_format="pdf",
            download_url=dl_url,
            expires_at=exp,
            content_sha256=sha,
            summary_highlights=["2 open CISA KEV items"],
        )
        self.assertEqual(msg["To"], "ciso@example.com")
        body = msg.get_content()
        self.assertIn(dl_url, body)
        self.assertIn(sha, body)
        self.assertIn(exp.strftime("%Y-%m-%d %H:%M UTC"), body)
        self.assertIn("staging", body.lower())

        status, err = asyncio.run(
            report_delivery.send_report_email_async(message=msg, smtp_host=None)
        )
        self.assertEqual(status, "skipped_unconfigured")
        self.assertIsNotNone(err)


if __name__ == "__main__":
    unittest.main()
