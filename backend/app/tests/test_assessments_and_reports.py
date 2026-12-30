"""Comprehensive fixture-driven unit and API RBAC tests for vulnerability assessments and reports."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from httpx import AsyncClient

from app.core.config import Settings
from app.models.scan import FindingStatus, Severity
from app.services.assessments import (
    AssessmentAssetInput,
    AssessmentConfigResultInput,
    AssessmentFindingInput,
    AssessmentInventoryInput,
    AssessmentKbFeedInput,
    build_assessment_export_bundle,
    build_assessment_snapshot,
    build_remediation_guidance,
    compute_assessment_diff,
)
from app.services.assessments.remediation import TEST_REQUIRED_NOTICE
from app.tests.conftest import (
    FakeFinding,
    FakeVulnerability,
    InMemoryStore,
    Role,
    auth_headers_for,
    seed_asset,
    seed_domain,
    seed_group,
    seed_tenant,
    seed_user,
)


@dataclass
class _FixtureBundle:
    tenant_id: UUID
    domain_prod_id: UUID
    domain_corp_id: UUID
    group_web_id: UUID
    group_win_id: UUID
    group_corp_id: UUID
    asset_ubuntu_id: UUID
    asset_rhel_id: UUID
    asset_win_id: UUID
    asset_corp_id: UUID
    vuln_ssl_id: UUID
    vuln_curl_id: UUID
    vuln_win_id: UUID
    vuln_corp_id: UUID


def _seed_assessment_fixtures(store: InMemoryStore) -> _FixtureBundle:
    now = datetime.now(UTC)
    tenant = seed_tenant(store, name="Vanguard Systems", slug="vanguard")
    d_prod = seed_domain(store, tenant_id=tenant.id, name="Production Cloud", slug="prod-cloud")
    d_corp = seed_domain(store, tenant_id=tenant.id, name="Corporate IT", slug="corp-it")

    g_web = seed_group(
        store, tenant_id=tenant.id, domain_id=d_prod.id, name="Web Tier", slug="web-tier"
    )
    g_win = seed_group(
        store, tenant_id=tenant.id, domain_id=d_prod.id, name="Windows Fleet", slug="win-fleet"
    )
    g_corp = seed_group(
        store,
        tenant_id=tenant.id,
        domain_id=d_corp.id,
        name="Corp Endpoints",
        slug="corp-endpoints",
    )

    a_ubuntu = seed_asset(
        store,
        tenant_id=tenant.id,
        owner_group_id=g_web.id,
        name="api-gateway-01",
        environment="prod",
        criticality=5,
        internet_exposed=True,
    )
    a_rhel = seed_asset(
        store,
        tenant_id=tenant.id,
        owner_group_id=g_web.id,
        name="billing-worker-01",
        environment="prod",
        criticality=4,
    )
    a_win = seed_asset(
        store,
        tenant_id=tenant.id,
        owner_group_id=g_win.id,
        name="ad-dc-01",
        environment="prod",
        criticality=5,
    )
    a_corp = seed_asset(
        store,
        tenant_id=tenant.id,
        owner_group_id=g_corp.id,
        name="corp-jumpbox-01",
        environment="staging",
        criticality=3,
    )

    # Seed agent OS metadata & inventory snapshots
    agent_specs = [
        (a_ubuntu.id, "linux", "Ubuntu", "24.04", "hash-ubuntu-001", 120, 4, 5),
        (a_rhel.id, "linux", "Rocky Linux", "9.4", "hash-rhel-001", 98, 2, 4),
        (a_win.id, "windows", "Windows Server", "2022", "hash-win-001", 65, 6, 6),
        (a_corp.id, "linux", "Alpine Linux", "3.20", "hash-corp-001", 44, 1, 3),
    ]
    for aid, os_fam, os_name, os_ver, st_hash, pkgs, ports, cfgs in agent_specs:
        ag_id = uuid4()
        snap_id = uuid4()
        store.agents[ag_id] = SimpleNamespace(
            id=ag_id,
            tenant_id=tenant.id,
            asset_id=aid,
            status="active",
            os_family=os_fam,
            os_name=os_name,
            os_version=os_ver,
            last_seen=now - timedelta(minutes=2),
        )
        store.inventory_snapshots.append(
            SimpleNamespace(
                tenant_id=tenant.id,
                agent_id=ag_id,
                asset_id=aid,
                snapshot_id=snap_id,
                sequence=7,
                state_hash=st_hash,
                taken_at=now - timedelta(minutes=2),
                package_count=pkgs,
                port_count=ports,
                config_check_count=cfgs,
                is_latest=True,
            )
        )

    store.kb_sync_states["ubuntu:noble"] = SimpleNamespace(
        feed_key="ubuntu:noble",
        source="ubuntu",
        status="completed",
        etag='"ubuntu-etag-2026"',
        last_modified="Sat, 19 Dec 2026 04:00:00 GMT",
        last_success_at=now - timedelta(hours=1),
        items_upserted=840,
    )
    store.kb_sync_states["msrc:latest"] = SimpleNamespace(
        feed_key="msrc:latest",
        source="msrc",
        status="completed",
        etag='"msrc-etag-2026"',
        last_modified="Sat, 19 Dec 2026 04:05:00 GMT",
        last_success_at=now - timedelta(minutes=30),
        items_upserted=210,
    )

    v_ssl = FakeVulnerability(
        id=uuid4(),
        tenant_id=tenant.id,
        external_id="CVE-2024-5535",
        cve_id="CVE-2024-5535",
        title="OpenSSL SSL_select_next_proto buffer over-read",
        severity=Severity.CRITICAL.value,
        cvss_score=9.1,
        epss_score=0.82,
        is_kev=True,
        remediation="Upgrade openssl package",
    )
    v_curl = FakeVulnerability(
        id=uuid4(),
        tenant_id=tenant.id,
        external_id="CVE-2024-7264",
        cve_id="CVE-2024-7264",
        title='=HYPERLINK("http://bad.example","Click") curl ASN.1 parser issue',
        severity=Severity.HIGH.value,
        cvss_score=7.5,
        epss_score=0.14,
        is_kev=False,
    )
    v_win = FakeVulnerability(
        id=uuid4(),
        tenant_id=tenant.id,
        external_id="CVE-2025-21298",
        cve_id="CVE-2025-21298",
        title="Windows OLE Remote Code Execution",
        severity=Severity.CRITICAL.value,
        cvss_score=9.8,
        epss_score=0.91,
        is_kev=True,
    )
    v_corp = FakeVulnerability(
        id=uuid4(),
        tenant_id=tenant.id,
        external_id="CVE-2024-47176",
        cve_id="CVE-2024-47176",
        title="Alpine apk busybox vulnerability",
        severity=Severity.MEDIUM.value,
        cvss_score=5.3,
        is_kev=False,
    )
    for v in (v_ssl, v_curl, v_win, v_corp):
        store.vulnerabilities[v.id] = v

    f1 = FakeFinding(
        id=uuid4(),
        tenant_id=tenant.id,
        asset_id=a_ubuntu.id,
        vulnerability_id=v_ssl.id,
        scanner="kavach_kb",
        status=FindingStatus.OPEN.value,
        severity=Severity.CRITICAL.value,
        port=443,
        protocol="tcp",
        location="/usr/lib/x86_64-linux-gnu/libssl.so.3",
        evidence="Installed 3.0.13-0ubuntu3 < fixed 3.0.13-0ubuntu3.4",
        first_seen_at=now - timedelta(days=10),
        last_seen_at=now - timedelta(minutes=5),
        risk_score=95.0,
        sla_due=now - timedelta(days=2),
        match_confidence="high",
        match_explanation="Matched Ubuntu USN backport fix range for libssl3.",
        match_evidence={
            "ecosystem": "deb",
            "distro": "ubuntu:24.04",
            "package_name": "libssl3",
            "installed_version": "3.0.13-0ubuntu3",
            "fixed_version": "3.0.13-0ubuntu3.4",
            "advisory_id": "USN-6910-1",
            "data_source": "ubuntu",
        },
    )
    f2 = FakeFinding(
        id=uuid4(),
        tenant_id=tenant.id,
        asset_id=a_rhel.id,
        vulnerability_id=v_curl.id,
        scanner="kavach_kb",
        status=FindingStatus.OPEN.value,
        severity=Severity.HIGH.value,
        port=None,
        protocol=None,
        location="rpm://curl",
        evidence="Installed 7.76.1-29.el9 < 7.76.1-29.el9_4.1",
        first_seen_at=now - timedelta(days=4),
        last_seen_at=now - timedelta(minutes=5),
        risk_score=74.5,
        sla_due=now + timedelta(days=10),
        match_confidence="high",
        match_explanation="Matched Rocky Linux RLSA advisory.",
        match_evidence={
            "ecosystem": "rpm",
            "distro": "rocky:9",
            "package_name": "curl",
            "installed_version": "7.76.1-29.el9",
            "fixed_version": "7.76.1-29.el9_4.1",
            "advisory_id": "RLSA-2024:6501",
            "data_source": "rocky",
        },
    )
    f3 = FakeFinding(
        id=uuid4(),
        tenant_id=tenant.id,
        asset_id=a_win.id,
        vulnerability_id=v_win.id,
        scanner="kavach_kb",
        status=FindingStatus.OPEN.value,
        severity=Severity.CRITICAL.value,
        port=445,
        protocol="tcp",
        location="Windows Server 2022",
        evidence="Missing KB5050013 cumulative update",
        first_seen_at=now - timedelta(days=3),
        last_seen_at=now - timedelta(minutes=5),
        risk_score=96.5,
        sla_due=now + timedelta(days=4),
        match_confidence="high",
        match_explanation="Matched MSRC KB5050013.",
        match_evidence={
            "ecosystem": "windows_update",
            "distro": "windows",
            "missing_kbs": ["KB5050013"],
            "data_source": "msrc",
        },
    )
    f4 = FakeFinding(
        id=uuid4(),
        tenant_id=tenant.id,
        asset_id=a_corp.id,
        vulnerability_id=v_corp.id,
        scanner="kavach_kb",
        status=FindingStatus.OPEN.value,
        severity=Severity.MEDIUM.value,
        port=None,
        protocol=None,
        location="apk://busybox",
        evidence="Installed 1.36.1-r1 < 1.36.1-r2",
        first_seen_at=now - timedelta(days=2),
        last_seen_at=now - timedelta(minutes=5),
        risk_score=48.0,
        sla_due=now + timedelta(days=20),
        match_confidence="high",
        match_explanation="Matched Alpine secdb advisory.",
        match_evidence={
            "ecosystem": "apk",
            "distro": "alpine:3.20",
            "package_name": "busybox",
            "installed_version": "1.36.1-r1",
            "fixed_version": "1.36.1-r2",
            "advisory_id": "CVE-2024-47176",
            "data_source": "alpine",
        },
    )
    for finding in (f1, f2, f3, f4):
        store.findings[finding.id] = finding

    store.asset_config_results.extend(
        [
            SimpleNamespace(
                tenant_id=tenant.id,
                asset_id=a_ubuntu.id,
                check_id="linux-ssh-root-login",
                benchmark="CIS-Ubuntu-24.04",
                title="Disable direct root SSH login",
                status="pass",
                expected="PermitRootLogin no",
                observed_summary="PermitRootLogin no",
                checked_at=now - timedelta(minutes=3),
            ),
            SimpleNamespace(
                tenant_id=tenant.id,
                asset_id=a_ubuntu.id,
                check_id="linux-firewall-active",
                benchmark="CIS-Ubuntu-24.04",
                title="Ensure host firewall is active",
                status="fail",
                expected="ufw/nftables active",
                observed_summary="ufw inactive",
                checked_at=now - timedelta(minutes=3),
            ),
            SimpleNamespace(
                tenant_id=tenant.id,
                asset_id=a_win.id,
                check_id="win-smbv1-disabled",
                benchmark="CIS-Win2022",
                title="Ensure SMBv1 protocol is disabled",
                status="fail",
                expected="EnableSMB1Protocol=False",
                observed_summary="EnableSMB1Protocol=True",
                checked_at=now - timedelta(minutes=3),
            ),
            SimpleNamespace(
                tenant_id=tenant.id,
                asset_id=a_corp.id,
                check_id="linux-disk-encryption",
                benchmark="CIS-Linux",
                title="Verify disk encryption on root volume",
                status="warn",
                expected="dm-crypt / LUKS active",
                observed_summary="unencrypted loopback device",
                checked_at=now - timedelta(minutes=3),
            ),
        ]
    )

    return _FixtureBundle(
        tenant_id=tenant.id,
        domain_prod_id=d_prod.id,
        domain_corp_id=d_corp.id,
        group_web_id=g_web.id,
        group_win_id=g_win.id,
        group_corp_id=g_corp.id,
        asset_ubuntu_id=a_ubuntu.id,
        asset_rhel_id=a_rhel.id,
        asset_win_id=a_win.id,
        asset_corp_id=a_corp.id,
        vuln_ssl_id=v_ssl.id,
        vuln_curl_id=v_curl.id,
        vuln_win_id=v_win.id,
        vuln_corp_id=v_corp.id,
    )


def test_os_remediation_command_synthesis_and_injection_guard() -> None:
    deb = build_remediation_guidance(
        os_family="linux",
        os_name="Ubuntu 24.04",
        evidence={
            "ecosystem": "deb",
            "distro": "ubuntu:24.04",
            "package_name": "openssl",
            "installed_version": "3.0.13-0ubuntu3",
            "fixed_version": "3.0.13-0ubuntu3.4",
        },
    )
    assert deb.command is not None
    assert "apt-get install --only-upgrade -y openssl=3.0.13-0ubuntu3.4" in deb.command
    assert deb.requires_testing is True
    assert TEST_REQUIRED_NOTICE in deb.test_required_notice

    rpm = build_remediation_guidance(
        os_family="linux",
        os_name="Rocky Linux 9.4",
        evidence={
            "ecosystem": "rpm",
            "distro": "rocky:9",
            "package_name": "curl",
            "fixed_version": "7.76.1-29.el9_4.1",
        },
    )
    assert rpm.command == "sudo dnf upgrade -y curl-7.76.1-29.el9_4.1"

    apk = build_remediation_guidance(
        os_family="linux",
        os_name="Alpine 3.20",
        evidence={"ecosystem": "apk", "package_name": "zlib", "fixed_version": "1.3.1-r1"},
    )
    assert apk.command is not None and "apk add --no-cache 'zlib>=1.3.1-r1'" in apk.command

    win = build_remediation_guidance(
        os_family="windows",
        os_name="Windows Server 2022",
        evidence={"ecosystem": "windows_update", "missing_kbs": ["KB5050013"]},
    )
    assert win.command is not None
    assert "KB5050013" in win.command
    assert TEST_REQUIRED_NOTICE in win.command

    # Malicious shell metacharacters must never be interpolated into a command
    malicious = build_remediation_guidance(
        os_family="linux",
        os_name="Ubuntu 24.04",
        evidence={
            "ecosystem": "deb",
            "package_name": "openssl; rm -rf /",
            "fixed_version": "3.0.13$(id)",
        },
    )
    assert malicious.command is None
    assert "withheld" in malicious.notes.lower()


def test_pure_snapshot_diff_and_export_formats_from_fixtures() -> None:
    now = datetime(2026, 12, 19, 6, 0, 0, tzinfo=UTC)
    aid_1 = uuid4()
    gid_1 = uuid4()
    vid_1 = uuid4()
    vid_2 = uuid4()
    vid_3 = uuid4()

    assets = [
        AssessmentAssetInput(
            id=aid_1,
            name="prod-web-01",
            environment="prod",
            asset_type="host",
            criticality=5,
            internet_exposed=True,
            owner_group_id=gid_1,
            owner_group_name="Web Tier",
            os_family="linux",
            os_name="Ubuntu 24.04",
            os_version="24.04",
        )
    ]
    invs = [
        AssessmentInventoryInput(
            agent_id=uuid4(),
            asset_id=aid_1,
            snapshot_id=uuid4(),
            sequence=12,
            state_hash="sha256-inv-01",
            taken_at=now - timedelta(minutes=5),
            package_count=140,
            port_count=2,
            config_check_count=2,
        )
    ]
    feeds = [
        AssessmentKbFeedInput(
            feed_key="ubuntu:noble",
            source="ubuntu",
            status="completed",
            etag='"u-1"',
            last_success_at=now - timedelta(hours=1),
            items_upserted=400,
        )
    ]
    cfg_results = [
        AssessmentConfigResultInput(
            asset_id=aid_1,
            check_id="linux-ssh-root-login",
            benchmark="CIS",
            title="Disable root SSH",
            status="pass",
            expected="no",
            observed_summary="no",
            checked_at=now,
        ),
        AssessmentConfigResultInput(
            asset_id=aid_1,
            check_id="linux-fw",
            benchmark="CIS",
            title="Firewall active",
            status="fail",
            expected="active",
            observed_summary="inactive",
            checked_at=now,
        ),
    ]

    snap_prev = build_assessment_snapshot(
        scope_type="assets",
        scope_id=None,
        assets=assets,
        inventory_snapshots=invs,
        kb_feeds=feeds,
        findings=[
            AssessmentFindingInput(
                id=uuid4(),
                asset_id=aid_1,
                vulnerability_id=vid_1,
                external_id="CVE-2024-0001",
                cve_id="CVE-2024-0001",
                title="=cmd|' /C calc'!A0 Old Vuln",
                severity="critical",
                status="open",
                risk_score=92.0,
                scanner="kavach_kb",
                first_seen_at=now - timedelta(days=5),
                last_seen_at=now - timedelta(minutes=5),
                is_kev=True,
                match_confidence="high",
                match_evidence={
                    "ecosystem": "deb",
                    "package_name": "openssl",
                    "fixed_version": "3.0.2",
                },
            ),
            AssessmentFindingInput(
                id=uuid4(),
                asset_id=aid_1,
                vulnerability_id=vid_2,
                external_id="CVE-2024-0002",
                cve_id="CVE-2024-0002",
                title="Persistent Vuln",
                severity="high",
                status="open",
                risk_score=76.0,
                scanner="kavach_kb",
                first_seen_at=now - timedelta(days=5),
                last_seen_at=now - timedelta(minutes=5),
                match_confidence="high",
                match_evidence={
                    "ecosystem": "deb",
                    "package_name": "curl",
                    "fixed_version": "8.5.1",
                },
            ),
        ],
        config_results=cfg_results,
        captured_at=now - timedelta(hours=1),
    )

    snap_curr = build_assessment_snapshot(
        scope_type="assets",
        scope_id=None,
        assets=assets,
        inventory_snapshots=invs,
        kb_feeds=feeds,
        findings=[
            AssessmentFindingInput(
                id=uuid4(),
                asset_id=aid_1,
                vulnerability_id=vid_1,
                external_id="CVE-2024-0001",
                cve_id="CVE-2024-0001",
                title="=cmd|' /C calc'!A0 Old Vuln",
                severity="critical",
                status="fixed",
                risk_score=92.0,
                scanner="kavach_kb",
                first_seen_at=now - timedelta(days=5),
                last_seen_at=now,
                is_kev=True,
                match_confidence="high",
                match_evidence={
                    "ecosystem": "deb",
                    "package_name": "openssl",
                    "fixed_version": "3.0.2",
                },
            ),
            AssessmentFindingInput(
                id=uuid4(),
                asset_id=aid_1,
                vulnerability_id=vid_2,
                external_id="CVE-2024-0002",
                cve_id="CVE-2024-0002",
                title="Persistent Vuln",
                severity="high",
                status="open",
                risk_score=76.0,
                scanner="kavach_kb",
                first_seen_at=now - timedelta(days=5),
                last_seen_at=now,
                match_confidence="high",
                match_evidence={
                    "ecosystem": "deb",
                    "package_name": "curl",
                    "fixed_version": "8.5.1",
                },
            ),
            AssessmentFindingInput(
                id=uuid4(),
                asset_id=aid_1,
                vulnerability_id=vid_3,
                external_id="CVE-2025-9999",
                cve_id="CVE-2025-9999",
                title="Newly Detected Issue",
                severity="critical",
                status="open",
                risk_score=94.0,
                scanner="kavach_kb",
                first_seen_at=now,
                last_seen_at=now,
                is_kev=True,
                match_confidence="high",
                match_evidence={
                    "ecosystem": "deb",
                    "package_name": "openssh-server",
                    "fixed_version": "9.6p1-4",
                },
            ),
        ],
        config_results=cfg_results,
        captured_at=now,
    )

    prev_id = uuid4()
    diff = compute_assessment_diff(
        current_findings=snap_curr.findings_snapshot,
        previous_findings=snap_prev.findings_snapshot,
        previous_assessment_id=prev_id,
    )
    assert diff["new_count"] == 1
    assert diff["fixed_count"] == 1
    assert diff["unchanged_count"] == 1
    assert diff["net_open_delta"] == 0
    assert {item["change_type"]: item["cve_id"] for item in diff["items"]} == {
        "new": "CVE-2025-9999",
        "fixed": "CVE-2024-0001",
        "unchanged": "CVE-2024-0002",
    }

    assessment_dict = {
        "id": str(uuid4()),
        "title": "Q4 Prod Assessment",
        "scope_type": "assets",
        "scope_id": None,
        "captured_at": now.isoformat(),
        "previous_assessment_id": str(prev_id),
        "inputs_snapshot": snap_curr.inputs_snapshot,
        "risk_summary": snap_curr.risk_summary,
        "config_summary": snap_curr.config_summary,
        "findings_snapshot": snap_curr.findings_snapshot,
        "config_results_snapshot": snap_curr.config_results_snapshot,
        "diff_summary": {k: v for k, v in diff.items() if k != "items"},
        "snapshot_sha256": snap_curr.snapshot_sha256,
    }

    # Validate all 4 formats
    pdf_bundle = build_assessment_export_bundle(
        assessment_dict,
        report_type="technical_asset",
        export_format="pdf",
        actor_email="analyst@vanguard.test",
        generated_at=now,
    )
    assert pdf_bundle.payload_bytes.startswith(b"%PDF-1.4")
    from app.services.pdf_writer import extract_pdf_pages_text

    extracted_pdf = "\n".join(extract_pdf_pages_text(pdf_bundle.payload_bytes))
    assert "TO BE TESTED IN STAGING" in extracted_pdf
    assert pdf_bundle.content_sha256 == hashlib.sha256(pdf_bundle.payload_bytes).hexdigest()

    csv_bundle = build_assessment_export_bundle(
        assessment_dict,
        report_type="technical_asset",
        export_format="csv",
        actor_email="analyst@vanguard.test",
        generated_at=now,
    )
    csv_text = csv_bundle.payload_bytes.decode("utf-8")
    assert "apt-get install --only-upgrade -y openssh-server=9.6p1-4" in csv_text
    assert TEST_REQUIRED_NOTICE in csv_text

    # Formula injection neutralization on compliance_config / executive CSV
    exec_csv = build_assessment_export_bundle(
        {
            **assessment_dict,
            "title": '=IMPORTXML("http://bad.example","/")',
        },
        report_type="executive_summary",
        export_format="csv",
        actor_email="analyst@vanguard.test",
        generated_at=now,
    )
    assert b"'=IMPORTXML" in exec_csv.payload_bytes

    sarif_bundle = build_assessment_export_bundle(
        assessment_dict,
        report_type="technical_asset",
        export_format="sarif",
        actor_email="analyst@vanguard.test",
        generated_at=now,
    )
    sarif_doc = json.loads(sarif_bundle.payload_bytes.decode("utf-8"))
    assert sarif_doc["version"] == "2.1.0"
    assert sarif_doc["runs"][0]["tool"]["driver"]["name"].startswith("Kavach")
    assert len(sarif_doc["runs"][0]["results"]) == 3
    assert (
        sarif_doc["runs"][0]["results"][0]["properties"]["testRequiredNotice"]
        == TEST_REQUIRED_NOTICE
    )

    json_bundle = build_assessment_export_bundle(
        assessment_dict,
        report_type="compliance_config",
        export_format="json",
        actor_email="analyst@vanguard.test",
        generated_at=now,
    )
    json_doc = json.loads(json_bundle.payload_bytes.decode("utf-8"))
    assert json_doc["config_summary"]["compliance_pct"] == 50.0
    assert json_doc["generation_metadata"]["snapshot_sha256"] == snap_curr.snapshot_sha256


@pytest.mark.asyncio
async def test_assessment_lifecycle_diff_and_all_report_exports(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
) -> None:
    fx = _seed_assessment_fixtures(store)
    admin = seed_user(
        store,
        tenant_id=fx.tenant_id,
        role=Role.TENANT_ADMIN,
        email="admin@vanguard.test",
    )
    headers = auth_headers_for(admin, test_settings, store=store)

    # 1. Create baseline domain assessment (Production Cloud -> 3 assets, 2 groups, 3 open findings)
    create_1 = await client.post(
        "/api/v1/assessments",
        headers=headers,
        json={
            "title": "Prod Cloud Baseline",
            "scope_type": "domain",
            "scope_id": str(fx.domain_prod_id),
        },
    )
    assert create_1.status_code == 201, create_1.text
    a1 = create_1.json()
    assert a1["risk_summary"]["total_assets"] == 3
    assert a1["risk_summary"]["open_findings"] == 3
    assert a1["risk_summary"]["kev_open_count"] == 2
    assert a1["config_summary"]["pass_count"] == 1
    assert a1["config_summary"]["fail_count"] == 2
    assert a1["inputs_snapshot"]["inventory_snapshot_count"] == 3
    assert a1["inputs_snapshot"]["kb_data_version"]["feed_count"] == 2
    assert a1["diff_summary"]["has_baseline"] is False

    # Mutate live state: mark Ubuntu OpenSSL fixed, add a newly discovered vuln on RHEL
    for f in store.findings.values():
        if f.asset_id == fx.asset_ubuntu_id:
            f.status = FindingStatus.FIXED.value
    v_new = FakeVulnerability(
        id=uuid4(),
        tenant_id=fx.tenant_id,
        external_id="CVE-2025-10001",
        cve_id="CVE-2025-10001",
        title="Kernel netfilter privilege escalation",
        severity=Severity.HIGH.value,
        cvss_score=7.8,
    )
    store.vulnerabilities[v_new.id] = v_new
    f_new = FakeFinding(
        id=uuid4(),
        tenant_id=fx.tenant_id,
        asset_id=fx.asset_rhel_id,
        vulnerability_id=v_new.id,
        scanner="kavach_kb",
        status=FindingStatus.OPEN.value,
        severity=Severity.HIGH.value,
        port=None,
        protocol=None,
        location="rpm://kernel",
        evidence="Installed 5.14.0-427 < 5.14.0-427.18.1",
        first_seen_at=datetime.now(UTC),
        last_seen_at=datetime.now(UTC),
        risk_score=81.0,
        match_confidence="high",
        match_evidence={
            "ecosystem": "rpm",
            "distro": "rocky:9",
            "package_name": "kernel",
            "installed_version": "5.14.0-427",
            "fixed_version": "5.14.0-427.18.1",
        },
    )
    store.findings[f_new.id] = f_new

    # 2. Capture follow-up snapshot — auto-diffs against baseline!
    create_2 = await client.post(
        "/api/v1/assessments",
        headers=headers,
        json={
            "title": "Prod Cloud Post-Patch",
            "scope_type": "domain",
            "scope_id": str(fx.domain_prod_id),
        },
    )
    assert create_2.status_code == 201
    a2 = create_2.json()
    assert a2["previous_assessment_id"] == a1["id"]
    assert a2["diff_summary"]["new_count"] == 1
    assert a2["diff_summary"]["fixed_count"] == 1
    assert a2["diff_summary"]["unchanged_count"] == 2

    diff_resp = await client.get(f"/api/v1/assessments/{a2['id']}/diff", headers=headers)
    assert diff_resp.status_code == 200
    diff_data = diff_resp.json()
    assert diff_data["new_count"] == 1
    assert diff_data["fixed_count"] == 1
    assert diff_data["unchanged_count"] == 2

    # 3. Generate & download PDF, CSV, JSON, and SARIF across all 3 report types
    for rtype, fmt in (
        ("executive_summary", "pdf"),
        ("technical_asset", "sarif"),
        ("compliance_config", "json"),
        ("technical_asset", "csv"),
    ):
        gen_resp = await client.post(
            f"/api/v1/assessments/{a2['id']}/reports",
            headers=headers,
            json={"report_type": rtype, "format": fmt},
        )
        assert gen_resp.status_code == 201, gen_resp.text
        meta = gen_resp.json()
        assert len(meta["content_sha256"]) == 64
        assert meta["generation_metadata"]["assessment_id"] == a2["id"]

        dl_resp = await client.get(
            f"/api/v1/assessments/reports/{meta['id']}/download",
            headers=headers,
        )
        assert dl_resp.status_code == 200
        assert dl_resp.headers["x-content-sha256"] == meta["content_sha256"]
        assert hashlib.sha256(dl_resp.content).hexdigest() == meta["content_sha256"]
        assert dl_resp.headers["x-content-type-options"] == "nosniff"
        assert "sandbox" in dl_resp.headers["content-security-policy"]

    # 4. Streaming CSV endpoint
    stream_resp = await client.get(
        f"/api/v1/assessments/{a2['id']}/reports/stream.csv?report_type=technical_asset",
        headers=headers,
    )
    assert stream_resp.status_code == 200
    assert "dnf upgrade -y kernel-5.14.0-427.18.1" in stream_resp.text
    assert TEST_REQUIRED_NOTICE in stream_resp.text

    # 5. Verify audit log trail for creation, generation, downloads, and stream
    actions = [ev.action for ev in store.audit_logs if ev.tenant_id == fx.tenant_id]
    assert actions.count("assessment.created") == 2
    assert actions.count("assessment_report.generated") == 4
    assert actions.count("assessment_report.downloaded") == 4
    assert actions.count("assessment_report.streamed") == 1


@pytest.mark.asyncio
async def test_assessment_rbac_scope_and_cross_tenant_isolation(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
) -> None:
    fx = _seed_assessment_fixtures(store)
    other_tenant = seed_tenant(store, name="Outside Tenant", slug="outside")
    other_admin = seed_user(
        store,
        tenant_id=other_tenant.id,
        role=Role.TENANT_ADMIN,
        email="other@outside.test",
    )

    admin = seed_user(
        store,
        tenant_id=fx.tenant_id,
        role=Role.TENANT_ADMIN,
        email="admin@vanguard.test",
    )
    web_analyst = seed_user(
        store,
        tenant_id=fx.tenant_id,
        role=Role.ANALYST,
        email="web-analyst@vanguard.test",
        group_ids=(fx.group_web_id,),
    )
    exec_user = seed_user(
        store,
        tenant_id=fx.tenant_id,
        role=Role.EXECUTIVE,
        email="ciso@vanguard.test",
    )
    auditor = seed_user(
        store,
        tenant_id=fx.tenant_id,
        role=Role.AUDITOR,
        email="auditor@vanguard.test",
    )

    h_admin = auth_headers_for(admin, test_settings, store=store)
    h_web = auth_headers_for(web_analyst, test_settings, store=store)
    h_exec = auth_headers_for(exec_user, test_settings, store=store)
    h_auditor = auth_headers_for(auditor, test_settings, store=store)
    h_other = auth_headers_for(other_admin, test_settings, store=store)

    # Admin creates tenant-wide assessment and a web-group-scoped assessment
    tenant_assess = (
        await client.post(
            "/api/v1/assessments",
            headers=h_admin,
            json={"title": "Full Tenant Snapshot", "scope_type": "tenant"},
        )
    ).json()
    web_assess = (
        await client.post(
            "/api/v1/assessments",
            headers=h_web,
            json={
                "title": "Web Tier Snapshot",
                "scope_type": "group",
                "scope_id": str(fx.group_web_id),
            },
        )
    ).json()

    # Admin generates a technical report on tenant_assess
    tech_report = (
        await client.post(
            f"/api/v1/assessments/{tenant_assess['id']}/reports",
            headers=h_admin,
            json={"report_type": "technical_asset", "format": "json"},
        )
    ).json()

    # Cross-tenant isolation -> 404 (no existence leakage)
    assert (
        await client.get(f"/api/v1/assessments/{tenant_assess['id']}", headers=h_other)
    ).status_code == 404
    assert (
        await client.get(
            f"/api/v1/assessments/reports/{tech_report['id']}/download",
            headers=h_other,
        )
    ).status_code == 404

    # Analyst cannot see or access tenant-wide assessment (includes other groups)
    web_list = (await client.get("/api/v1/assessments", headers=h_web)).json()
    assert [item["id"] for item in web_list["items"]] == [web_assess["id"]]
    assert (
        await client.get(f"/api/v1/assessments/{tenant_assess['id']}", headers=h_web)
    ).status_code == 403
    assert (
        await client.get(
            f"/api/v1/assessments/reports/{tech_report['id']}/download",
            headers=h_web,
        )
    ).status_code == 403
    # Analyst cannot create assessment targeting Windows Fleet group
    assert (
        await client.post(
            "/api/v1/assessments",
            headers=h_web,
            json={
                "title": "Forbidden Win Snapshot",
                "scope_type": "group",
                "scope_id": str(fx.group_win_id),
            },
        )
    ).status_code == 403

    # Executive can generate/download executive_summary, but is denied technical_asset & compliance_config
    exec_ok = await client.post(
        f"/api/v1/assessments/{tenant_assess['id']}/reports",
        headers=h_exec,
        json={"report_type": "executive_summary", "format": "pdf"},
    )
    assert exec_ok.status_code == 201
    assert (
        await client.post(
            f"/api/v1/assessments/{tenant_assess['id']}/reports",
            headers=h_exec,
            json={"report_type": "technical_asset", "format": "csv"},
        )
    ).status_code == 403
    assert (
        await client.get(
            f"/api/v1/assessments/reports/{tech_report['id']}/download",
            headers=h_exec,
        )
    ).status_code == 403

    # Auditor cannot create assessments (read-only), but can generate & download compliance reports
    assert (
        await client.post(
            "/api/v1/assessments",
            headers=h_auditor,
            json={"title": "Blocked Auditor Create", "scope_type": "tenant"},
        )
    ).status_code == 403
    auditor_rep = await client.post(
        f"/api/v1/assessments/{tenant_assess['id']}/reports",
        headers=h_auditor,
        json={"report_type": "compliance_config", "format": "csv"},
    )
    assert auditor_rep.status_code == 201

    denials = [
        ev
        for ev in store.audit_logs
        if ev.tenant_id == fx.tenant_id and ev.action == "permission.denied"
    ]
    assert len(denials) >= 5
