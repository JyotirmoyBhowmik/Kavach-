from __future__ import annotations

from pathlib import Path
from uuid import UUID

import pytest
from httpx import AsyncClient

from app.core.config import Settings
from app.core.errors import KavachError
from app.core.security import Role
from app.models.scan import FindingStatus, ScannerType, ScanStatus, Severity
from app.services.parsers import build_default_parser_registry
from app.tests.conftest import (
    InMemoryStore,
    RecordingScanTaskDispatcher,
    auth_headers_for,
    seed_asset,
    seed_team,
    seed_user,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "scans"


def _load_fixture(name: str) -> bytes:
    return (FIXTURES_DIR / name).read_bytes()


# ---------------------------------------------------------------------------
# 1. Parser Plugin Unit Tests (All 5 Formats + Malformed / XXE Inputs)
# ---------------------------------------------------------------------------


def test_generic_csv_parser_valid_and_row_errors() -> None:
    parser = build_default_parser_registry().get(ScannerType.CSV)
    result = parser.parse(_load_fixture("sample_generic.csv"))

    assert len(result.findings) == 2
    assert len(result.errors) == 1
    assert result.errors[0].record_index == 4
    assert "Invalid IP" in result.errors[0].message
    assert result.findings[0].vulnerability_external_id == "CVE-2024-21626"
    assert result.findings[0].severity == Severity.CRITICAL
    assert result.findings[1].port == 22


def test_generic_csv_parser_rejects_missing_required_headers() -> None:
    parser = build_default_parser_registry().get(ScannerType.CSV)
    with pytest.raises(KavachError) as exc_info:
        parser.parse(b"foo,bar\n1,2\n")
    assert exc_info.value.code == "MALFORMED_CSV_SCAN"


def test_nessus_xml_parser_valid_and_blocks_xxe() -> None:
    parser = build_default_parser_registry().get(ScannerType.NESSUS)
    result = parser.parse(_load_fixture("sample_nessus.nessus"))

    assert len(result.scanned_assets) == 2
    assert len(result.findings) == 3
    assert result.findings[0].vulnerability_external_id == "CVE-2023-4863"
    assert result.findings[0].cwe_id == "CWE-327"
    assert result.findings[1].vulnerability_external_id == "NESSUS-70658"
    assert result.findings[2].severity == Severity.CRITICAL

    # DefusedXML strictly forbids DTD / ENTITY XXE payloads
    with pytest.raises(KavachError) as exc_info:
        parser.parse(_load_fixture("malformed_nessus_xxe.nessus"))
    assert exc_info.value.code == "MALFORMED_NESSUS_XML"

    # Malformed non-Nessus XML root
    with pytest.raises(KavachError) as root_exc:
        parser.parse(b"<OtherRoot><Item /></OtherRoot>")
    assert root_exc.value.code == "MALFORMED_NESSUS_XML"


def test_trivy_json_parser_valid_and_malformed() -> None:
    parser = build_default_parser_registry().get(ScannerType.TRIVY)
    result = parser.parse(_load_fixture("sample_trivy.json"))

    assert len(result.scanned_assets) == 1
    assert result.scanned_assets[0].name == "ghcr.io/acme/ledger-reconciler:2.4.1"
    assert len(result.findings) == 3  # 2 vulnerabilities + 1 failed misconfiguration
    assert result.findings[0].vulnerability_external_id == "CVE-2024-4741"
    assert result.findings[1].cvss_score == 10.0
    assert result.findings[2].vulnerability_external_id == "DS002"

    with pytest.raises(KavachError) as exc_info:
        parser.parse(b'{"not_trivy": true}')
    assert exc_info.value.code == "MALFORMED_TRIVY_JSON"


def test_nuclei_jsonl_parser_valid_partial_errors_and_malformed() -> None:
    parser = build_default_parser_registry().get(ScannerType.NUCLEI)
    result = parser.parse(_load_fixture("sample_nuclei.jsonl"))

    assert len(result.findings) == 2
    assert len(result.errors) == 1
    assert result.errors[0].record_index == 3
    assert result.findings[0].vulnerability_external_id == "NUCLEI-http-missing-security-headers"
    assert result.findings[1].vulnerability_external_id == "CVE-2024-27198"
    assert result.findings[1].port == 8443

    with pytest.raises(KavachError) as exc_info:
        parser.parse(b"not-json-at-all")
    assert exc_info.value.code == "MALFORMED_NUCLEI_JSON"


def test_sarif_parser_valid_and_malformed() -> None:
    parser = build_default_parser_registry().get(ScannerType.SARIF)
    result = parser.parse(_load_fixture("sample_sarif.sarif"))

    assert len(result.scanned_assets) == 1
    assert result.scanned_assets[0].name == "card-settlement-api"
    assert len(result.findings) == 2
    assert (
        result.findings[0].vulnerability_external_id
        == "SARIF-python.sqlalchemy.security.raw-sql-format"
    )
    assert result.findings[0].cwe_id == "CWE-89"
    assert result.findings[0].location == "app/repositories/ledger.py:74"
    assert result.findings[0].severity == Severity.HIGH

    with pytest.raises(KavachError) as exc_info:
        parser.parse(b'{"version": "2.1.0", "runs": []}')
    assert exc_info.value.code == "MALFORMED_SARIF"


# ---------------------------------------------------------------------------
# 2. Stateless In-Memory Upload Validation & Inline Serverless Ingestion
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_upload_validation_no_raw_file_stored_and_size_limit_enforced(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
) -> None:
    team = seed_team(store, organization_id=org_id, name="Platform", slug="platform")
    admin = seed_user(store, organization_id=org_id, role=Role.ADMIN, email="admin@jyotirmoyb.com")
    headers = auth_headers_for(admin, test_settings)

    # Disallowed extension for Trivy
    bad_ext = await client.post(
        "/api/v1/scans/upload",
        headers=headers,
        data={"scanner": "trivy", "owner_team_id": str(team.id)},
        files={"file": ("report.exe", b"{}", "application/octet-stream")},
    )
    assert bad_ext.status_code == 422
    assert bad_ext.json()["code"] == "INVALID_SCAN_FILE_TYPE"

    # Binary ELF magic bytes disguised with .json extension
    elf_resp = await client.post(
        "/api/v1/scans/upload",
        headers=headers,
        data={"scanner": "trivy", "owner_team_id": str(team.id)},
        files={"file": ("payload.json", b"\x7fELF\x02\x01\x01\x00binary", "application/json")},
    )
    assert elf_resp.status_code == 422
    assert elf_resp.json()["code"] == "UNSAFE_SCAN_CONTENT"

    # XXE DTD payload blocked at upload time before parsing
    xxe_resp = await client.post(
        "/api/v1/scans/upload",
        headers=headers,
        data={"scanner": "nessus", "owner_team_id": str(team.id)},
        files={"file": ("xxe.nessus", _load_fixture("malformed_nessus_xxe.nessus"), "text/xml")},
    )
    assert xxe_resp.status_code == 422
    assert xxe_resp.json()["code"] == "UNSAFE_XML_CONTENT"

    # Oversized upload rejected with 413 Request Entity Too Large
    oversized = b"{" + (b" " * test_settings.scan_max_upload_bytes) + b"}"
    too_large = await client.post(
        "/api/v1/scans/upload",
        headers=headers,
        data={"scanner": "trivy", "owner_team_id": str(team.id)},
        files={"file": ("huge.json", oversized, "application/json")},
    )
    assert too_large.status_code == 413
    assert too_large.json()["code"] == "SCAN_FILE_TOO_LARGE"

    # Path traversal filename is sanitized, parsed inline in memory, and NEVER persisted to disk
    ok_resp = await client.post(
        "/api/v1/scans/upload",
        headers=headers,
        data={"scanner": "sarif", "owner_team_id": str(team.id)},
        files={
            "file": (
                "../../etc/semgrep.sarif",
                _load_fixture("sample_sarif.sarif"),
                "application/json",
            )
        },
    )
    assert ok_resp.status_code == 202
    body = ok_resp.json()
    assert body["original_filename"] == "semgrep.sarif"
    assert body["status"] == ScanStatus.COMPLETED.value
    assert body["new_count"] == 2
    assert body["celery_task_id"].startswith("inline-")
    assert "stored_path" not in body

    scan_record = store.scans[UUID(body["id"])]
    assert scan_record.stored_path is None


@pytest.mark.asyncio
async def test_inline_ingestion_dedup_reopen_and_possibly_fixed_lifecycle(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
    scan_dispatcher: RecordingScanTaskDispatcher,
) -> None:
    team = seed_team(store, organization_id=org_id, name="Platform", slug="platform")
    admin = seed_user(store, organization_id=org_id, role=Role.ADMIN, email="admin@jyotirmoyb.com")
    headers = auth_headers_for(admin, test_settings)

    # Pre-seed one matching host asset (gw-01.acme.sec); second host (10.24.40.12) must be auto-created
    existing_asset = seed_asset(
        store,
        organization_id=org_id,
        owner_team_id=team.id,
        name="edge-api-gateway-01",
        hostname="gw-01.acme.sec",
        ip="203.0.113.10",
    )

    # 1. First Full Nessus Scan — parsed inline during the upload request
    up1 = await client.post(
        "/api/v1/scans/upload",
        headers=headers,
        data={"scanner": "nessus", "owner_team_id": str(team.id), "scan_type": "full"},
        files={"file": ("week1.nessus", _load_fixture("sample_nessus.nessus"), "text/xml")},
    )
    assert up1.status_code == 202
    res1 = up1.json()
    scan1_id = UUID(res1["id"])
    assert scan1_id in scan_dispatcher.dispatched_scan_ids
    assert res1["status"] == ScanStatus.COMPLETED.value
    assert res1["new_count"] == 3
    assert res1["updated_count"] == 0
    assert res1["assets_created_count"] == 1  # settlement.payments.internal auto-created
    assert len(store.findings) == 3

    # Mark CVE-2023-4863 on gw-01 as FIXED so we can test auto-reopen
    vuln_by_ext = {v.external_id: v for v in store.vulnerabilities.values()}
    finding_tls = next(
        f
        for f in store.findings.values()
        if f.asset_id == existing_asset.id and f.vulnerability_id == vuln_by_ext["CVE-2023-4863"].id
    )
    finding_ssh = next(
        f
        for f in store.findings.values()
        if f.asset_id == existing_asset.id and f.vulnerability_id == vuln_by_ext["NESSUS-70658"].id
    )
    finding_tls.status = FindingStatus.FIXED.value
    prev_last_seen = finding_tls.last_seen_at

    # 2. Second Full Nessus Scan on gw-01 (inline):
    #    - CVE-2023-4863 reappears -> must auto-reopen (status=reopened, reopened_count=1)
    #    - NESSUS-70658 is absent -> must be marked possibly_fixed
    #    - NESSUS-99999 is new -> new_count=1
    second_nessus = b"""<?xml version="1.0" encoding="UTF-8"?>
    <NessusClientData_v2>
      <Report name="Week 2 Full Scan">
        <ReportHost name="gw-01.acme.sec">
          <HostProperties>
            <tag name="host-ip">203.0.113.10</tag>
            <tag name="host-fqdn">gw-01.acme.sec</tag>
          </HostProperties>
          <ReportItem port="443" svc_name="https" protocol="tcp" severity="3" pluginID="195060" pluginName="TLS 1.0 / 1.1 Deprecated Protocol Enabled">
            <risk_factor>High</risk_factor>
            <cve>CVE-2023-4863</cve>
          </ReportItem>
          <ReportItem port="443" svc_name="https" protocol="tcp" severity="1" pluginID="99999" pluginName="HSTS Header Missing">
            <risk_factor>Low</risk_factor>
          </ReportItem>
        </ReportHost>
      </Report>
    </NessusClientData_v2>"""

    up2 = await client.post(
        "/api/v1/scans/upload",
        headers=headers,
        data={"scanner": "nessus", "owner_team_id": str(team.id), "scan_type": "full"},
        files={"file": ("week2.nessus", second_nessus, "text/xml")},
    )
    assert up2.status_code == 202
    res2 = up2.json()
    scan2_id = UUID(res2["id"])

    assert res2["status"] == ScanStatus.COMPLETED.value
    assert res2["new_count"] == 1
    assert res2["reopened_count"] == 1
    assert res2["possibly_fixed_count"] == 1
    assert finding_tls.status == FindingStatus.REOPENED.value
    assert finding_tls.reopened_count == 1
    assert finding_tls.last_seen_at >= prev_last_seen
    assert finding_ssh.status == FindingStatus.POSSIBLY_FIXED.value

    # 3. Incremental scan does NOT mark unseen findings as possibly_fixed
    incremental_nessus = b"""<?xml version="1.0" encoding="UTF-8"?>
    <NessusClientData_v2>
      <Report name="Targeted Retest">
        <ReportHost name="gw-01.acme.sec">
          <HostProperties><tag name="host-ip">203.0.113.10</tag></HostProperties>
          <ReportItem port="443" svc_name="https" protocol="tcp" severity="3" pluginID="195060" pluginName="TLS 1.0 / 1.1 Deprecated Protocol Enabled">
            <risk_factor>High</risk_factor>
            <cve>CVE-2023-4863</cve>
          </ReportItem>
        </ReportHost>
      </Report>
    </NessusClientData_v2>"""
    up3 = await client.post(
        "/api/v1/scans/upload",
        headers=headers,
        data={"scanner": "nessus", "owner_team_id": str(team.id), "scan_type": "incremental"},
        files={"file": ("retest.nessus", incremental_nessus, "text/xml")},
    )
    assert up3.status_code == 202
    res3 = up3.json()
    assert res3["updated_count"] == 1
    assert res3["possibly_fixed_count"] == 0

    # Verify GET /api/v1/scans/{id}/findings returns ingested findings
    findings_resp = await client.get(f"/api/v1/scans/{scan2_id}/findings", headers=headers)
    assert findings_resp.status_code == 200
    assert findings_resp.json()["total"] >= 2


# ---------------------------------------------------------------------------
# 3. RBAC Matrix & Cross-Team / Cross-Org IDOR Prevention
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("role", "upload_status", "list_status"),
    [
        (Role.ADMIN, 202, 200),
        (Role.ANALYST, 202, 200),
        (Role.REMEDIATOR, 403, 200),
        (Role.AUDITOR, 403, 200),
        (Role.EXECUTIVE, 403, 403),
    ],
)
async def test_scans_rbac_matrix_all_roles(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
    role: Role,
    upload_status: int,
    list_status: int,
) -> None:
    team = seed_team(store, organization_id=org_id, name="Platform", slug="platform")
    caller = seed_user(
        store,
        organization_id=org_id,
        role=role,
        email=f"{role.value}@jyotirmoyb.com",
        team_ids=(team.id,),
    )
    headers = auth_headers_for(caller, test_settings)

    up_resp = await client.post(
        "/api/v1/scans/upload",
        headers=headers,
        data={"scanner": "trivy", "owner_team_id": str(team.id)},
        files={"file": ("trivy.json", _load_fixture("sample_trivy.json"), "application/json")},
    )
    assert up_resp.status_code == upload_status

    list_resp = await client.get("/api/v1/scans", headers=headers)
    assert list_resp.status_code == list_status


@pytest.mark.asyncio
async def test_scans_idor_prevention_and_unauthenticated(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    other_org_id: UUID,
    test_settings: Settings,
) -> None:
    assert (await client.get("/api/v1/scans")).status_code == 401

    team_a = seed_team(store, organization_id=org_id, name="Platform", slug="platform")
    team_b = seed_team(store, organization_id=org_id, name="Payments", slug="payments")
    foreign_team = seed_team(store, organization_id=other_org_id, name="Foreign", slug="foreign")

    analyst_a = seed_user(
        store,
        organization_id=org_id,
        role=Role.ANALYST,
        email="analyst-a@jyotirmoyb.com",
        team_ids=(team_a.id,),
    )
    admin_b = seed_user(
        store,
        organization_id=org_id,
        role=Role.ADMIN,
        email="admin@jyotirmoyb.com",
        team_ids=(team_b.id,),
    )
    foreign_admin = seed_user(
        store,
        organization_id=other_org_id,
        role=Role.ADMIN,
        email="foreign@other-tenant.example",
        team_ids=(foreign_team.id,),
    )

    # Analyst A cannot upload into Team B
    cross_team_upload = await client.post(
        "/api/v1/scans/upload",
        headers=auth_headers_for(analyst_a, test_settings),
        data={"scanner": "sarif", "owner_team_id": str(team_b.id)},
        files={"file": ("sarif.json", _load_fixture("sample_sarif.sarif"), "application/json")},
    )
    assert cross_team_upload.status_code == 403

    # Admin uploads a scan for Team B; Analyst A cannot read Team B's scan
    ok_upload = await client.post(
        "/api/v1/scans/upload",
        headers=auth_headers_for(admin_b, test_settings),
        data={"scanner": "sarif", "owner_team_id": str(team_b.id)},
        files={"file": ("sarif.json", _load_fixture("sample_sarif.sarif"), "application/json")},
    )
    assert ok_upload.status_code == 202
    team_b_scan_id = ok_upload.json()["id"]

    cross_team_get = await client.get(
        f"/api/v1/scans/{team_b_scan_id}",
        headers=auth_headers_for(analyst_a, test_settings),
    )
    assert cross_team_get.status_code == 403

    # Foreign tenant admin cannot read or enumerate Tenant A's scan (strict 404)
    cross_org_get = await client.get(
        f"/api/v1/scans/{team_b_scan_id}",
        headers=auth_headers_for(foreign_admin, test_settings),
    )
    assert cross_org_get.status_code == 404
    assert cross_org_get.json()["code"] == "NOT_FOUND"
