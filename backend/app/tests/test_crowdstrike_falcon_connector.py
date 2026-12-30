from __future__ import annotations

import time
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from httpx import AsyncClient

from app.connectors.crowdstrike_falcon import (
    FALCON_CLOUD_BASE_URLS,
    CrowdStrikeFalconConnector,
    FalconTokenProvider,
    build_crowdstrike_falcon_setup_guide,
    normalize_spotlight_vulnerability,
    resolve_falcon_base_url,
)
from app.connectors.http_client import SafeVendorHttpClient
from app.core.config import Settings
from app.core.errors import ConnectorError, ErrorCode
from app.core.security import Role
from app.models.asset import AssetType, Environment
from app.models.connector import AssetIdentifierKind, FindingSourceState
from app.models.scan import FindingStatus, Severity
from app.tests.conftest import (
    InMemoryStore,
    auth_headers_for,
    seed_domain,
    seed_group,
    seed_tenant,
    seed_user,
)

# ---------------------------------------------------------------------------
# Sample CrowdStrike Falcon Spotlight Combined Vulnerability Payloads
# Covering all four documented lifecycle statuses: open, reopen, closed, expired
# ---------------------------------------------------------------------------

SAMPLE_AID_PROD = "a1b2c3d4e5f67890123456789abcdef0"
SAMPLE_AID_STAGING = "fedcba9876543210fedcba9876543210"

SAMPLE_VULN_OPEN: dict[str, Any] = {
    "id": f"{SAMPLE_AID_PROD}_CVE-2024-3094_open",
    "cid": "99887766554433221100aabbccddeeff",
    "aid": SAMPLE_AID_PROD,
    "status": "open",
    "created_timestamp": "2026-12-10T09:15:00Z",
    "updated_timestamp": "2026-12-13T04:00:00Z",
    "apps": [
        {
            "product_name_version": "xz-utils 5.6.0-1",
            "product_name_normalized": "xz-utils",
            "product_version": "5.6.0-1",
            "vendor_normalized": "tukaani",
        }
    ],
    "cve": {
        "id": "CVE-2024-3094",
        "base_score": 10.0,
        "severity": "CRITICAL",
        "exprt_rating": "CRITICAL",
        "description": "Malicious code inserted into upstream xz/liblzma tarballs.",
    },
    "remediation": {
        "entities": [
            {
                "action": "Upgrade xz-utils to 5.6.1 or later",
                "reference": "RHSA-2026:1234",
                "link": "https://access.redhat.com/errata/RHSA-2026:1234",
                "minimum_os_version": "9.4",
            }
        ]
    },
    "host_info": {
        "hostname": "api-edge-01",
        "machine_domain": "prod.kavach.internal",
        "local_ip": "10.24.1.18",
        "external_ip": "203.0.113.42",
        "platform": "Linux",
        "os_version": "RHEL 9.3",
        "os_build": "5.14.0-362",
        "site_name": "ap-south-1a",
        "instance_id": "i-0abc123def4567890",
        "internet_exposure": "Yes",
        "asset_criticality": "Critical",
        "tags": ["FalconGroupingTags/env=prod", "SensorGroupingTags/tier:edge"],
        "groups": [{"id": "grp-1", "name": "Prod-Linux-Edge"}],
    },
}

SAMPLE_VULN_REOPEN: dict[str, Any] = {
    "id": f"{SAMPLE_AID_PROD}_CVE-2024-21626_reopen",
    "cid": "99887766554433221100aabbccddeeff",
    "aid": SAMPLE_AID_PROD,
    "status": "reopen",
    "created_timestamp": "2026-12-01T12:00:00Z",
    "updated_timestamp": "2026-12-13T04:30:00Z",
    "apps": [
        {
            "product_name_normalized": "runc",
            "product_version": "1.1.9",
            "vendor_normalized": "opencontainers",
        }
    ],
    "cve": {
        "id": "CVE-2024-21626",
        "base_score": 8.6,
        "severity": "HIGH",
        "exprt_rating": "HIGH",
        "description": "Container escape via leaked internal file descriptor.",
    },
    "remediation": {
        "entities": [
            {
                "action": "Update runc to 1.1.12+",
                "reference": "GHSA-xr7r-f8xq-vfvv",
            }
        ]
    },
    "host_info": {
        "hostname": "api-edge-01.prod.kavach.internal",
        "local_ip": "10.24.1.18",
        "platform": "Linux",
        "os_version": "RHEL 9.3",
        "tags": ["FalconGroupingTags/env=prod"],
    },
}

SAMPLE_VULN_CLOSED: dict[str, Any] = {
    "id": f"{SAMPLE_AID_STAGING}_CVE-2024-2887_closed",
    "cid": "99887766554433221100aabbccddeeff",
    "aid": SAMPLE_AID_STAGING,
    "status": "closed",
    "created_timestamp": "2026-11-28T08:00:00Z",
    "updated_timestamp": "2026-12-13T05:10:00Z",
    "closed_timestamp": "2026-12-13T05:10:00Z",
    "apps": [
        {
            "product_name_version": "Google Chrome 123.0.6312.58",
            "vendor_normalized": "Google",
        }
    ],
    "cve": {
        "id": "CVE-2024-2887",
        "base_score": 8.8,
        "severity": "HIGH",
        "exprt_rating": "HIGH",
        "description": "Type confusion in WebAssembly.",
    },
    "remediation": {"entities": [{"action": "Upgrade Chrome to 123.0.6312.86"}]},
    "host_info": {
        "hostname": "wkstn-stg-04",
        "local_ip": "10.42.8.15",
        "platform": "Windows",
        "os_version": "Windows 11 23H2",
        "asset_criticality": "High",
        "tags": ["SensorGroupingTags/staging"],
    },
}

SAMPLE_VULN_EXPIRED: dict[str, Any] = {
    "id": f"{SAMPLE_AID_STAGING}_CVE-2023-4863_expired",
    "cid": "99887766554433221100aabbccddeeff",
    "aid": SAMPLE_AID_STAGING,
    "status": "expired",
    "created_timestamp": "2026-10-01T00:00:00Z",
    "updated_timestamp": "2026-12-13T06:15:00Z",
    "apps": [
        {
            "product_name_normalized": "libwebp",
            "product_version": "1.3.1",
            "vendor_normalized": "google",
        }
    ],
    "cve": {
        "id": "CVE-2023-4863",
        "base_score": 8.8,
        "severity": "HIGH",
        "exprt_rating": "CRITICAL",
        "description": "Heap buffer overflow in libwebp.",
    },
    "remediation": {"entities": [{"action": "Upgrade libwebp to 1.3.2 or later"}]},
    "host_info": {
        "hostname": "wkstn-stg-04",
        "local_ip": "10.42.8.15",
        "platform": "Windows",
        "os_version": "Windows 11 23H2",
        "tags": ["SensorGroupingTags/staging"],
    },
}


# ---------------------------------------------------------------------------
# Unit Tests: Normalization for all 4 Spotlight statuses, Cloud Allowlist & Setup Guide
# ---------------------------------------------------------------------------


def test_normalize_spotlight_all_statuses_and_expired_is_stale_not_fixed() -> None:
    open_f = normalize_spotlight_vulnerability(SAMPLE_VULN_OPEN)
    assert open_f.state == FindingSourceState.OPEN
    assert open_f.cve_id == "CVE-2024-3094"
    assert open_f.cve_list == ("CVE-2024-3094",)
    assert open_f.cvss_score == 10.0
    assert open_f.severity == Severity.CRITICAL
    assert open_f.remediation is not None and "RHSA-2026:1234" in open_f.remediation
    assert "exprt_rating:CRITICAL" in open_f.extra_references
    assert "spotlight_status:open" in open_f.extra_references
    assert any(ref.startswith("app:tukaani:xz-utils") for ref in open_f.extra_references)
    assert len(open_f.payload_sha256) == 64

    assert open_f.asset.asset_type == AssetType.HOST
    assert open_f.asset.environment == Environment.PROD
    assert open_f.asset.criticality == 5
    id_map = {ident.kind: ident.value for ident in open_f.asset.identifiers}
    assert id_map[AssetIdentifierKind.CROWDSTRIKE_AID] == SAMPLE_AID_PROD
    assert id_map[AssetIdentifierKind.HOSTNAME] == "api-edge-01"
    assert id_map[AssetIdentifierKind.FQDN] == "api-edge-01.prod.kavach.internal"
    assert id_map[AssetIdentifierKind.CLOUD_INSTANCE_ID] == "i-0abc123def4567890"
    ip_values = {
        ident.value for ident in open_f.asset.identifiers if ident.kind == AssetIdentifierKind.IP
    }
    assert {"10.24.1.18", "203.0.113.42"} == ip_values

    tags = dict(open_f.asset.tags)
    assert tags["platform"] == "Linux"
    assert tags["os_version"] == "RHEL 9.3"
    assert tags["env"] == "prod"
    assert tags["tier"] == "edge"
    assert tags["falcon_groups"] == "Prod-Linux-Edge"

    reopen_f = normalize_spotlight_vulnerability(SAMPLE_VULN_REOPEN)
    assert reopen_f.state == FindingSourceState.REOPENED
    assert reopen_f.cve_id == "CVE-2024-21626"
    assert "spotlight_status:reopen" in reopen_f.extra_references
    assert "app:opencontainers:runc@1.1.9" in reopen_f.extra_references

    closed_f = normalize_spotlight_vulnerability(SAMPLE_VULN_CLOSED)
    assert closed_f.state == FindingSourceState.FIXED
    assert closed_f.cve_id == "CVE-2024-2887"
    assert closed_f.asset.environment == Environment.STAGING
    assert "spotlight_status:closed" in closed_f.extra_references

    # Critical semantic check: Spotlight `expired` means host stopped reporting -> STALE, NEVER FIXED
    expired_f = normalize_spotlight_vulnerability(SAMPLE_VULN_EXPIRED)
    assert expired_f.state == FindingSourceState.STALE
    assert expired_f.state != FindingSourceState.FIXED
    assert "spotlight_status:expired" in expired_f.extra_references
    assert "stale_reason:falcon_host_expired_stopped_reporting" in expired_f.extra_references
    assert (
        expired_f.evidence is not None and "host_stopped_reporting_not_fixed" in expired_f.evidence
    )
    assert "exprt_rating:CRITICAL" in expired_f.extra_references


def test_falcon_cloud_allowlist_and_setup_guide() -> None:
    assert resolve_falcon_base_url({"cloud": "us-1"}) == "https://api.crowdstrike.com"
    assert resolve_falcon_base_url({"cloud": "us-2"}) == "https://api.us-2.crowdstrike.com"
    assert resolve_falcon_base_url({"cloud": "eu-1"}) == "https://api.eu-1.crowdstrike.com"
    assert (
        resolve_falcon_base_url({"cloud": "us-gov-1"}) == "https://api.laggar.gcw.crowdstrike.com"
    )
    assert (
        resolve_falcon_base_url({"base_url": "https://api.eu-1.crowdstrike.com/"})
        == "https://api.eu-1.crowdstrike.com"
    )

    for bad_url in (
        "https://evil.crowdstrike.com",
        "https://169.254.169.254",
        "http://api.crowdstrike.com",
        "https://api.crowdstrike.com/custom-path",
    ):
        with pytest.raises(ConnectorError) as exc_info:
            resolve_falcon_base_url({"base_url": bad_url})
        assert exc_info.value.code == ErrorCode.CONNECTOR_SSRF_BLOCKED

    guide = build_crowdstrike_falcon_setup_guide()
    assert len(guide["clouds"]) == len(FALCON_CLOUD_BASE_URLS) == 4
    assert all(scope["write"] is False for scope in guide["required_scopes"])
    assert "sensor" in guide["architecture_note"].lower()
    assert "only reads" in guide["architecture_note"].lower()


# ---------------------------------------------------------------------------
# Protocol Tests: Token Cache, Expired Token Re-auth, 429 Backoff, Paginated Cursor
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_falcon_token_provider_caches_and_refreshes_near_expiry() -> None:
    issued = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal issued
        assert request.url.path == "/oauth2/token"
        form = parse_qs(request.content.decode("utf-8"))
        assert form["client_id"] == ["cs-client-1"]
        assert form["client_secret"] == ["cs-secret-1"]
        issued += 1
        return httpx.Response(
            201, json={"access_token": f"falcon-tok-{issued}", "expires_in": 1799}
        )

    http_client = SafeVendorHttpClient(
        allowed_hosts=("api.crowdstrike.com",),
        transport=httpx.MockTransport(handler),
        dns_resolver=None,
    )
    provider = FalconTokenProvider(
        base_url="https://api.crowdstrike.com",
        client_id="cs-client-1",
        client_secret="cs-secret-1",
        http_client=http_client,
    )

    t1 = await provider.get_token()
    t2 = await provider.get_token()
    assert t1 == t2 == "falcon-tok-1"
    assert issued == 1

    # Simulate token nearing expiry -> automatically refreshes
    provider._cache[provider._cache_key].expires_at_monotonic = time.monotonic() - 1.0
    t3 = await provider.get_token()
    assert t3 == "falcon-tok-2"
    assert issued == 2


@pytest.mark.asyncio
async def test_falcon_connector_handles_expired_token_429_and_paginated_cursor() -> None:
    token_calls = 0
    spotlight_page1_calls = 0
    seen_queries: list[dict[str, list[str]]] = []
    sleeps: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal token_calls, spotlight_page1_calls
        assert request.url.host == "api.us-2.crowdstrike.com"

        if request.url.path == "/oauth2/token":
            token_calls += 1
            return httpx.Response(
                201,
                json={"access_token": f"bearer-v{token_calls}", "expires_in": 1799},
            )

        if request.url.path == "/spotlight/combined/vulnerabilities/v1":
            qs = parse_qs(request.url.query.decode("utf-8"))
            seen_queries.append(qs)
            after_val = qs.get("after", [None])[0]

            if not after_val:
                spotlight_page1_calls += 1
                # Attempt 1: simulate expired token -> connector must re-authenticate ONCE
                if spotlight_page1_calls == 1:
                    assert request.headers["Authorization"] == "Bearer bearer-v1"
                    return httpx.Response(
                        401,
                        json={"errors": [{"code": 401, "message": "access denied, token expired"}]},
                    )
                # Attempt 2: refreshed bearer-v2 hits HTTP 429 with CrowdStrike X-RateLimit-RetryAfter
                if spotlight_page1_calls == 2:
                    assert request.headers["Authorization"] == "Bearer bearer-v2"
                    return httpx.Response(
                        429,
                        headers={"X-RateLimit-RetryAfter": "1"},
                        json={"errors": [{"code": 429, "message": "rate limit exceeded"}]},
                    )
                # Attempt 3: succeeds with page 1 (open + reopen) and returns `after` pagination token
                assert request.headers["Authorization"] == "Bearer bearer-v2"
                return httpx.Response(
                    200,
                    json={
                        "meta": {"pagination": {"after": "cs-after-tok-page-2", "limit": 2}},
                        "resources": [SAMPLE_VULN_OPEN, SAMPLE_VULN_REOPEN],
                    },
                )

            # Page 2: uses `after=cs-after-tok-page-2` and cached bearer-v2 (no extra token call)
            assert after_val == "cs-after-tok-page-2"
            assert request.headers["Authorization"] == "Bearer bearer-v2"
            return httpx.Response(
                200,
                json={
                    "meta": {"pagination": {"after": "", "limit": 2}},
                    "resources": [SAMPLE_VULN_CLOSED, SAMPLE_VULN_EXPIRED],
                },
            )

        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    connector = CrowdStrikeFalconConnector(
        transport_factory=lambda: httpx.MockTransport(handler),
        dns_resolver=None,
        sleep_fn=fake_sleep,
    )
    creds = {"client_id": "falcon-ro-id", "client_secret": "falcon-ro-secret"}
    cfg = {"cloud": "us-2", "page_size": 2}
    deadline = time.monotonic() + 30.0

    # Page 1: handles expired token (401 -> re-auth once) + 429 backoff -> returns paginated cursor
    b1 = await connector.start_or_resume(None, creds, cfg, deadline_monotonic=deadline)
    assert len(b1.findings) == 2
    assert [f.state for f in b1.findings] == [FindingSourceState.OPEN, FindingSourceState.REOPENED]
    assert b1.has_more is True
    assert b1.next_cursor is not None
    assert b1.next_cursor["after"] == "cs-after-tok-page-2"
    assert b1.next_cursor["last_updated_timestamp"] == "2026-12-13T04:30:00Z"
    assert sleeps == [1.0]
    assert token_calls == 2  # initial token + 1 re-auth after 401

    # Page 2: resumes with `after` token, completes and preserves high watermark
    b2 = await connector.start_or_resume(b1.next_cursor, creds, cfg, deadline_monotonic=deadline)
    assert len(b2.findings) == 2
    assert [f.state for f in b2.findings] == [FindingSourceState.FIXED, FindingSourceState.STALE]
    assert b2.has_more is False
    assert b2.next_cursor == {
        "after": None,
        "last_updated_timestamp": "2026-12-13T06:15:00Z",
    }
    # Cached token was reused on page 2 without another /oauth2/token call
    assert token_calls == 2

    # Verify Spotlight query parameters: FQL filter, ascending updated_timestamp sort, required facets
    first_qs = seen_queries[0]
    assert first_qs["filter"] == ["updated_timestamp:>'1970-01-01T00:00:00Z'"]
    assert first_qs["sort"] == ["updated_timestamp|asc"]
    assert set(first_qs["facet"]) == {"host_info", "cve", "remediation"}


# ---------------------------------------------------------------------------
# End-to-End API Tests: Write-Only Credentials, Resumable Pagination,
# Watermark Incremental Sync, Stale vs Fixed Persistence, and Tenant Isolation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_crowdstrike_falcon_api_e2e_resumable_sync_and_tenant_isolation(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant_a = seed_tenant(store, name="Acme Falcon", slug="acme-falcon")
    dom_a = seed_domain(store, tenant_id=tenant_a.id, name="Endpoint Sec", slug="endpoint-sec")
    grp_a = seed_group(
        store, tenant_id=tenant_a.id, domain_id=dom_a.id, name="SecOps", slug="secops"
    )
    admin_a = seed_user(
        store,
        tenant_id=tenant_a.id,
        email="admin-a@acme-falcon.test",
        role=Role.ADMIN,
        group_ids=(grp_a.id,),
    )

    tenant_b = seed_tenant(store, name="Other Org", slug="other-org")
    dom_b = seed_domain(store, tenant_id=tenant_b.id, name="Other BU", slug="other-bu")
    grp_b = seed_group(
        store, tenant_id=tenant_b.id, domain_id=dom_b.id, name="Other Ops", slug="other-ops"
    )
    admin_b = seed_user(
        store,
        tenant_id=tenant_b.id,
        email="admin-b@other-org.test",
        role=Role.ADMIN,
        group_ids=(grp_b.id,),
    )

    observed_filters: list[str] = []

    def mock_falcon_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "api.eu-1.crowdstrike.com"
        if request.url.path == "/oauth2/token":
            return httpx.Response(201, json={"access_token": "eu1-bearer-tok", "expires_in": 1799})
        if request.url.path == "/spotlight/combined/vulnerabilities/v1":
            qs = parse_qs(request.url.query.decode("utf-8"))
            fql = qs.get("filter", [""])[0]
            observed_filters.append(fql)
            # Probe call from /test uses limit=1
            if qs.get("limit") == ["1"]:
                return httpx.Response(200, json={"meta": {"pagination": {}}, "resources": []})
            # Follow-up incremental sync after high watermark returns no new rows
            if "2026-12-13T06:15:00Z" in fql:
                return httpx.Response(200, json={"meta": {"pagination": {}}, "resources": []})
            after_val = qs.get("after", [None])[0]
            if not after_val:
                return httpx.Response(
                    200,
                    json={
                        "meta": {"pagination": {"after": "eu1-page-2"}},
                        "resources": [SAMPLE_VULN_OPEN, SAMPLE_VULN_REOPEN],
                    },
                )
            return httpx.Response(
                200,
                json={
                    "meta": {"pagination": {"after": None}},
                    "resources": [SAMPLE_VULN_CLOSED, SAMPLE_VULN_EXPIRED],
                },
            )
        raise AssertionError(f"Unexpected Falcon request: {request.url}")

    from app.connectors import registry as connector_registry

    monkeypatch.setitem(
        connector_registry._CONNECTOR_REGISTRY,
        "crowdstrike_falcon",
        lambda: CrowdStrikeFalconConnector(
            transport_factory=lambda: httpx.MockTransport(mock_falcon_handler),
            dns_resolver=None,
        ),
    )

    headers_a = auth_headers_for(admin_a, test_settings, store=store)
    headers_b = auth_headers_for(admin_b, test_settings, store=store)

    # 1. Create connector with write-only OAuth2 credentials on EU-1 cloud
    create_resp = await client.post(
        "/api/v1/connectors",
        headers=headers_a,
        json={
            "type": "crowdstrike_falcon",
            "name": "CrowdStrike EU-1 Spotlight",
            "owner_group_id": str(grp_a.id),
            "schedule": "hourly",
            "config": {
                "cloud": "eu-1",
                "base_url": "https://api.eu-1.crowdstrike.com",
                "page_size": 2,
            },
            "credentials": {
                "client_id": "eu1-ro-client-id",
                "client_secret": "super-secret-falcon-oauth-secret",
            },
        },
    )
    assert create_resp.status_code == 201, create_resp.text
    created = create_resp.json()
    connector_id = created["id"]
    assert created["type"] == "crowdstrike_falcon"
    assert created["has_credentials"] is True
    assert "super-secret-falcon-oauth-secret" not in create_resp.text
    assert "credentials_encrypted" not in created

    # 2. Test credentials against EU-1 allowlisted host
    test_resp = await client.post(f"/api/v1/connectors/{connector_id}/test", headers=headers_a)
    assert test_resp.status_code == 200, test_resp.text
    test_body = test_resp.json()
    assert test_body["ok"] is True
    assert test_body["checked_host"] == "api.eu-1.crowdstrike.com"

    # 3. Run first page only (max_batches=1) -> partial with saved `after` + watermark cursor
    run1_resp = await client.post(
        f"/api/v1/connectors/{connector_id}/runs",
        headers=headers_a,
        json={"max_batches": 1},
    )
    assert run1_resp.status_code == 202, run1_resp.text
    run1 = run1_resp.json()
    assert run1["status"] == "partial"
    assert run1["new_count"] == 2
    assert run1["cursor"]["after"] == "eu1-page-2"
    assert run1["cursor"]["last_updated_timestamp"] == "2026-12-13T04:30:00Z"

    # 4. Resume the partial sync -> ingests closed + expired findings and completes with watermark
    resume_resp = await client.post(
        f"/api/v1/connectors/{connector_id}/runs",
        headers=headers_a,
        json={"resume_run_id": run1["id"]},
    )
    assert resume_resp.status_code == 202, resume_resp.text
    run1_done = resume_resp.json()
    assert run1_done["status"] == "completed"
    assert run1_done["closed_count"] == 1  # ONLY `closed`, NOT `expired`!
    assert run1_done["cursor"] == {
        "after": None,
        "last_updated_timestamp": "2026-12-13T06:15:00Z",
    }

    # Verify persisted assets, crowdstrike_aid identifiers, and canonical finding statuses
    tenant_a_ids = [
        ident for ident in store.asset_identifiers.values() if ident.tenant_id == tenant_a.id
    ]
    aids = {
        ident.value for ident in tenant_a_ids if ident.kind == AssetIdentifierKind.CROWDSTRIKE_AID
    }
    assert aids == {SAMPLE_AID_PROD, SAMPLE_AID_STAGING}

    tenant_a_findings = [f for f in store.findings.values() if f.tenant_id == tenant_a.id]
    finding_status_by_cve = {
        store.vulnerabilities[f.vulnerability_id].external_id: f.status for f in tenant_a_findings
    }
    assert finding_status_by_cve["CVE-2024-3094"] == FindingStatus.OPEN
    assert finding_status_by_cve["CVE-2024-21626"] == FindingStatus.REOPENED
    assert finding_status_by_cve["CVE-2024-2887"] == FindingStatus.FIXED
    # Expired finding must be STALE, never FIXED
    assert finding_status_by_cve["CVE-2023-4863"] == FindingStatus.STALE

    # 5. Next incremental run automatically picks up `last_updated_timestamp` watermark in FQL filter
    run2_resp = await client.post(
        f"/api/v1/connectors/{connector_id}/runs",
        headers=headers_a,
        json={},
    )
    assert run2_resp.status_code == 202, run2_resp.text
    assert run2_resp.json()["status"] == "completed"
    assert any("updated_timestamp:>='2026-12-13T06:15:00Z'" in f for f in observed_filters)

    # 6. Cross-tenant isolation: Tenant B receives 404 on GET/test/runs
    assert (
        await client.get(f"/api/v1/connectors/{connector_id}", headers=headers_b)
    ).status_code == 404
    assert (
        await client.post(f"/api/v1/connectors/{connector_id}/test", headers=headers_b)
    ).status_code == 404
    assert (
        await client.post(f"/api/v1/connectors/{connector_id}/runs", headers=headers_b, json={})
    ).status_code == 404
