from __future__ import annotations

import json
import time
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from httpx import AsyncClient

from app.connectors.http_client import SafeVendorHttpClient
from app.connectors.microsoft_defender import (
    DEFENDER_SOURCE_CLOUD,
    DEFENDER_SOURCE_ENDPOINT,
    EntraTokenProvider,
    MicrosoftDefenderConnector,
    build_microsoft_defender_permissions_guide,
    normalize_defender_cloud_subassessment,
    normalize_defender_endpoint_vulnerability,
)
from app.core.config import Settings
from app.core.errors import ConnectorError, ConnectorHostNotAllowedError, ErrorCode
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
# Realistic Microsoft Defender sample payloads
# ---------------------------------------------------------------------------

SAMPLE_TENANT_UUID = "11111111-2222-4333-8444-555555555555"
SAMPLE_CLIENT_UUID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
SAMPLE_SUBSCRIPTION_ID = "99999999-8888-4777-8666-555555555555"

SAMPLE_CLOUD_VM_SUBASSESSMENT: dict[str, Any] = {
    "id": (
        f"/subscriptions/{SAMPLE_SUBSCRIPTION_ID}/resourceGroups/rg-prod-core"
        "/providers/Microsoft.Compute/virtualMachines/vm-api-edge-01"
        "/providers/Microsoft.Security/assessments/1195afff-c881-495e-9bc5-1486211ae03f"
        "/subassessments/cve-2024-3094-xz"
    ),
    "name": "cve-2024-3094-xz",
    "subscriptionId": SAMPLE_SUBSCRIPTION_ID,
    "resourceGroup": "rg-prod-core",
    "resourceId": (
        f"/subscriptions/{SAMPLE_SUBSCRIPTION_ID}/resourcegroups/rg-prod-core"
        "/providers/microsoft.compute/virtualmachines/vm-api-edge-01"
    ),
    "resourceName": "vm-api-edge-01",
    "resourceType": "microsoft.compute/virtualmachines",
    "resourceTags": {
        "Environment": "production",
        "CostCenter": "sec-platform",
        "Owner": "sre-edge",
    },
    "properties": {
        "id": "cve-2024-3094-xz",
        "displayName": "CVE-2024-3094 - xz-utils backdoor in liblzma",
        "category": "Compute",
        "description": "Malicious backdoor discovered in upstream xz/liblzma libraries.",
        "remediation": "Upgrade xz-utils package to 5.6.1+ and reboot affected VMs.",
        "timeGenerated": "2026-12-13T04:10:00Z",
        "status": {
            "code": "Unhealthy",
            "severity": "Critical",
        },
        "additionalData": {
            "assessedResourceType": "ServerVulnerability",
            "cve": [
                {"title": "CVE-2024-3094", "link": "https://nvd.nist.gov/vuln/detail/CVE-2024-3094"}
            ],
            "cvss": {
                "3.1": {"base": 10.0},
                "2.0": {"base": 9.3},
            },
            "patchable": True,
            "softwareVendor": "tukaani",
            "softwareName": "xz-utils",
            "softwareVersion": "5.6.0-1",
            "publishedTime": "2026-12-10T00:00:00Z",
        },
        "resourceDetails": {
            "source": "Azure",
            "id": (
                f"/subscriptions/{SAMPLE_SUBSCRIPTION_ID}/resourceGroups/rg-prod-core"
                "/providers/Microsoft.Compute/virtualMachines/vm-api-edge-01"
            ),
        },
    },
}

SAMPLE_CLOUD_ACR_SUBASSESSMENT: dict[str, Any] = {
    "id": (
        f"/subscriptions/{SAMPLE_SUBSCRIPTION_ID}/resourceGroups/rg-stg-containers"
        "/providers/Microsoft.ContainerRegistry/registries/kavachacr"
        "/providers/Microsoft.Security/assessments/dbd0cb49-b563-45e7-9724-889e799fa648"
        "/subassessments/cve-2024-21626-runc"
    ),
    "name": "cve-2024-21626-runc",
    "subscriptionId": SAMPLE_SUBSCRIPTION_ID,
    "resourceGroup": "rg-stg-containers",
    "resourceId": (
        f"/subscriptions/{SAMPLE_SUBSCRIPTION_ID}/resourcegroups/rg-stg-containers"
        "/providers/microsoft.containerregistry/registries/kavachacr"
    ),
    "resourceName": "kavachacr",
    "resourceType": "microsoft.containerregistry/registries",
    "resourceTags": {
        "env": "staging",
        "team": "cloud-infra",
    },
    "properties": {
        "id": "cve-2024-21626-runc",
        "displayName": "CVE-2024-21626 container escape in runc",
        "category": "Container",
        "description": "File descriptor leak allows container breakout.",
        "remediation": "Rebuild image with runc >= 1.1.12.",
        "timeGenerated": "2026-12-13T05:00:00Z",
        "status": {
            "code": "Unhealthy",
            "severity": "High",
        },
        "additionalData": {
            "assessedResourceType": "ContainerRegistryVulnerability",
            "repositoryName": "kavach/worker",
            "imageDigest": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "cve": [{"title": "CVE-2024-21626"}],
            "cvss": {"3.1": {"base": 8.6}},
            "patchable": True,
            "affectedSoftware": [{"name": "runc", "version": "1.1.9"}],
        },
    },
}

SAMPLE_CLOUD_HEALTHY_SUBASSESSMENT: dict[str, Any] = {
    **SAMPLE_CLOUD_VM_SUBASSESSMENT,
    "id": SAMPLE_CLOUD_VM_SUBASSESSMENT["id"].replace("cve-2024-3094-xz", "cve-2023-4863-fixed"),
    "name": "cve-2023-4863-fixed",
    "properties": {
        **SAMPLE_CLOUD_VM_SUBASSESSMENT["properties"],
        "id": "cve-2023-4863-fixed",
        "displayName": "CVE-2023-4863 - libwebp patched",
        "status": {"code": "Healthy", "severity": "High"},
        "additionalData": {
            "cve": [{"title": "CVE-2023-4863"}],
            "cvss": {"3.1": {"base": 8.8}},
            "patchable": True,
            "softwareName": "libwebp",
            "softwareVersion": "1.3.2",
        },
    },
}

SAMPLE_ENDPOINT_EXPORT_RECORD: dict[str, Any] = {
    "id": "mde-exp-001",
    "deviceId": "d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d",
    "deviceName": "wkstn-fin-042.corp.kavach.local",
    "rbacGroupName": "Finance-Endpoints",
    "osPlatform": "Windows11",
    "osVersion": "23H2",
    "softwareVendor": "google",
    "softwareName": "chrome",
    "softwareVersion": "123.0.6312.58",
    "cveId": "CVE-2024-2887",
    "vulnerabilitySeverityLevel": "High",
    "cvssScore": 8.8,
    "recommendedSecurityUpdate": "Update Google Chrome to 123.0.6312.86 or later",
    "recommendedSecurityUpdateId": "KB-CHROME-123.0.6312.86",
    "exploitabilityLevel": "ExploitIsVerified",
    "diskPaths": ["C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"],
    "azureResourceId": (
        f"/subscriptions/{SAMPLE_SUBSCRIPTION_ID}/resourceGroups/rg-avd-prod"
        "/providers/Microsoft.Compute/virtualMachines/wkstn-fin-042"
    ),
    "machineTags": ["tier-1", "finance"],
    "firstSeenTimestamp": "2026-12-01T10:00:00Z",
    "lastSeenTimestamp": "2026-12-13T07:30:00Z",
}

SAMPLE_ENDPOINT_ODATA_FIXED_RECORD: dict[str, Any] = {
    "id": "mde-odata-002",
    "machineId": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
    "computerDnsName": "app-win-02.corp.kavach.local",
    "productVendor": "microsoft",
    "productName": "openssl",
    "productVersion": "3.0.13",
    "cveId": "CVE-2024-0727",
    "severity": "Medium",
    "cvssScore": 5.5,
    "fixingKbId": "KB5036893",
    "status": "Fixed",
    "firstSeenTimestamp": "2026-11-20T09:00:00Z",
    "lastSeenTimestamp": "2026-12-12T18:00:00Z",
}


# ---------------------------------------------------------------------------
# Unit Tests: Canonical Normalization & Permissions Guide
# ---------------------------------------------------------------------------


def test_normalize_defender_cloud_vm_and_container_and_states() -> None:
    vm_finding = normalize_defender_cloud_subassessment(SAMPLE_CLOUD_VM_SUBASSESSMENT)
    assert vm_finding.cve_id == "CVE-2024-3094"
    assert vm_finding.cve_list == ("CVE-2024-3094",)
    assert vm_finding.cvss_score == 10.0
    assert vm_finding.severity == Severity.CRITICAL
    assert vm_finding.state == FindingSourceState.OPEN
    assert vm_finding.asset.asset_type == AssetType.HOST
    assert vm_finding.asset.environment == Environment.PROD
    assert vm_finding.asset.name == "vm-api-edge-01"

    tags = dict(vm_finding.asset.tags)
    assert tags["azure_subscription_id"] == SAMPLE_SUBSCRIPTION_ID
    assert tags["azure_resource_group"] == "rg-prod-core"
    assert tags["CostCenter"] == "sec-platform"
    assert tags["defender_source"] == DEFENDER_SOURCE_CLOUD

    id_kinds = {ident.kind for ident in vm_finding.asset.identifiers}
    assert AssetIdentifierKind.AZURE_RESOURCE_ID in id_kinds
    assert AssetIdentifierKind.HOSTNAME in id_kinds
    assert "fix_status:FIX_AVAILABLE" in vm_finding.extra_references
    assert "software:tukaani:xz-utils@5.6.0-1" in vm_finding.extra_references
    assert len(vm_finding.payload_sha256) == 64

    acr_finding = normalize_defender_cloud_subassessment(SAMPLE_CLOUD_ACR_SUBASSESSMENT)
    assert acr_finding.cve_id == "CVE-2024-21626"
    assert acr_finding.cvss_score == 8.6
    assert acr_finding.severity == Severity.HIGH
    assert acr_finding.asset.asset_type == AssetType.CONTAINER
    assert acr_finding.asset.environment == Environment.STAGING
    acr_id_kinds = {ident.kind: ident.value for ident in acr_finding.asset.identifiers}
    assert AssetIdentifierKind.AZURE_RESOURCE_ID in acr_id_kinds
    assert (
        acr_id_kinds[AssetIdentifierKind.CONTAINER_IMAGE_DIGEST]
        == "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    )

    fixed_finding = normalize_defender_cloud_subassessment(SAMPLE_CLOUD_HEALTHY_SUBASSESSMENT)
    assert fixed_finding.state == FindingSourceState.FIXED
    assert "fix_status:FIXED" in fixed_finding.extra_references

    not_applicable_row = {
        **SAMPLE_CLOUD_HEALTHY_SUBASSESSMENT,
        "properties": {
            **SAMPLE_CLOUD_HEALTHY_SUBASSESSMENT["properties"],
            "status": {"code": "NotApplicable", "severity": "Low"},
        },
    }
    suppressed = normalize_defender_cloud_subassessment(not_applicable_row)
    assert suppressed.state == FindingSourceState.SUPPRESSED


def test_normalize_defender_endpoint_export_and_odata_records() -> None:
    ep_finding = normalize_defender_endpoint_vulnerability(SAMPLE_ENDPOINT_EXPORT_RECORD)
    assert ep_finding.cve_id == "CVE-2024-2887"
    assert ep_finding.cvss_score == 8.8
    assert ep_finding.severity == Severity.HIGH
    assert ep_finding.state == FindingSourceState.OPEN
    assert ep_finding.asset.asset_type == AssetType.HOST
    assert ep_finding.asset.hostname == "wkstn-fin-042.corp.kavach.local"
    assert (
        ep_finding.remediation is not None and "KB-CHROME-123.0.6312.86" in ep_finding.remediation
    )

    id_map = {ident.kind: ident.value for ident in ep_finding.asset.identifiers}
    assert id_map[AssetIdentifierKind.MDE_DEVICE_ID] == "d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d"
    assert id_map[AssetIdentifierKind.FQDN] == "wkstn-fin-042.corp.kavach.local"
    assert id_map[AssetIdentifierKind.HOSTNAME] == "wkstn-fin-042"
    assert AssetIdentifierKind.AZURE_RESOURCE_ID in id_map

    tags = dict(ep_finding.asset.tags)
    assert tags["azure_subscription_id"] == SAMPLE_SUBSCRIPTION_ID
    assert tags["azure_resource_group"] == "rg-avd-prod"
    assert tags["rbac_group"] == "Finance-Endpoints"
    assert tags["device_tags"] == "tier-1,finance"
    assert "software:google:chrome@123.0.6312.58" in ep_finding.extra_references
    assert "fix_status:FIX_AVAILABLE" in ep_finding.extra_references

    fixed_ep = normalize_defender_endpoint_vulnerability(SAMPLE_ENDPOINT_ODATA_FIXED_RECORD)
    assert fixed_ep.state == FindingSourceState.FIXED
    assert "fix_status:FIXED" in fixed_ep.extra_references
    assert "fixing_kb:KB5036893" in fixed_ep.extra_references


def test_permissions_guide_declares_minimum_read_only_roles() -> None:
    guide = build_microsoft_defender_permissions_guide()
    rbac_roles = {item["role"] for item in guide["defender_for_cloud"]["azure_rbac_roles"]}
    assert "Security Reader" in rbac_roles
    assert "Reader" in rbac_roles
    entra_perms = {
        item["permission"]
        for item in guide["defender_vulnerability_management"]["entra_application_permissions"]
    }
    assert "Vulnerability.Read.All" in entra_perms
    assert "Machine.Read.All" in entra_perms


# ---------------------------------------------------------------------------
# Connector Protocol Tests: Token Refresh, 429 Throttling, Paging, SSRF, Independent Sources
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_defender_connector_handles_token_refresh_429_throttling_and_resumable_paging() -> (
    None
):
    calls: list[tuple[str, str]] = []
    token_counts: dict[str, int] = {}
    arg_attempts = 0
    endpoint_page1_attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal arg_attempts, endpoint_page1_attempts
        url_str = str(request.url)
        calls.append((request.method, url_str))

        # Entra ID OAuth 2.0 Client Credentials token endpoint
        if request.url.host == "login.microsoftonline.com":
            form = parse_qs(request.content.decode("utf-8"))
            scope = form["scope"][0]
            token_counts[scope] = token_counts.get(scope, 0) + 1
            count = token_counts[scope]
            return httpx.Response(
                200,
                json={
                    "token_type": "Bearer",
                    "expires_in": 3599,
                    "access_token": f"tok-{scope.split('//')[1].split('/')[0]}-{count}",
                },
            )

        # ARM subscriptions discovery
        if request.url.host == "management.azure.com" and request.url.path == "/subscriptions":
            return httpx.Response(
                200,
                json={"value": [{"subscriptionId": SAMPLE_SUBSCRIPTION_ID, "state": "Enabled"}]},
            )

        # Azure Resource Graph query with 429 + x-ms-user-quota-resets-after then 2 pages via $skipToken
        if (
            request.url.host == "management.azure.com"
            and request.url.path == "/providers/Microsoft.ResourceGraph/resources"
        ):
            payload = json.loads(request.content.decode("utf-8"))
            skip_token = (payload.get("options") or {}).get("$skipToken")
            if not skip_token:
                arg_attempts += 1
                if arg_attempts == 1:
                    return httpx.Response(
                        429,
                        headers={"x-ms-user-quota-resets-after": "00:00:00"},
                        json={"error": {"code": "RateLimiting", "message": "Throttled"}},
                    )
                return httpx.Response(
                    200,
                    json={
                        "count": 1,
                        "data": [SAMPLE_CLOUD_VM_SUBASSESSMENT],
                        "$skipToken": "arg-skip-page-2",
                    },
                )
            assert skip_token == "arg-skip-page-2"
            return httpx.Response(
                200,
                json={
                    "count": 1,
                    "data": [SAMPLE_CLOUD_ACR_SUBASSESSMENT],
                },
            )

        # Defender Endpoint API: first call returns 401 (forces token refresh!),
        # second call returns 429 with Retry-After: 0, third returns page 1 + @odata.nextLink,
        # fourth returns page 2 with fixed vulnerability.
        if request.url.host == "api.security.microsoft.com":
            if "skiptoken=ep-p2" in url_str:
                return httpx.Response(
                    200,
                    json={"value": [SAMPLE_ENDPOINT_ODATA_FIXED_RECORD]},
                )
            endpoint_page1_attempts += 1
            if endpoint_page1_attempts == 1:
                assert request.headers["Authorization"] == "Bearer tok-api.security.microsoft.com-1"
                return httpx.Response(401, json={"error": {"code": "ExpiredToken"}})
            if endpoint_page1_attempts == 2:
                # Must have refreshed the Entra token automatically!
                assert request.headers["Authorization"] == "Bearer tok-api.security.microsoft.com-2"
                return httpx.Response(
                    429, headers={"Retry-After": "0"}, json={"error": "TooManyRequests"}
                )
            assert request.headers["Authorization"] == "Bearer tok-api.security.microsoft.com-2"
            return httpx.Response(
                200,
                json={
                    "value": [SAMPLE_ENDPOINT_EXPORT_RECORD],
                    "@odata.nextLink": (
                        "https://api.security.microsoft.com/api/machines/"
                        "SoftwareVulnerabilitiesByMachine?$skiptoken=ep-p2"
                    ),
                },
            )

        raise AssertionError(f"Unexpected HTTP call: {request.method} {url_str}")

    connector = MicrosoftDefenderConnector(transport_factory=lambda: httpx.MockTransport(handler))
    creds = {
        "tenant_id": SAMPLE_TENANT_UUID,
        "client_id": SAMPLE_CLIENT_UUID,
        "client_secret": "entra-ro-secret-value",
    }
    config = {"sources": [DEFENDER_SOURCE_CLOUD, DEFENDER_SOURCE_ENDPOINT], "arg_page_size": 1}

    # Page 1: Defender for Cloud (after 429 retry) -> returns $skipToken cursor
    b1 = await connector.start_or_resume(
        None, creds, config, deadline_monotonic=time.monotonic() + 30.0
    )
    assert len(b1.findings) == 1
    assert b1.findings[0].cve_id == "CVE-2024-3094"
    assert b1.has_more is True
    assert b1.next_cursor is not None
    assert b1.next_cursor[DEFENDER_SOURCE_CLOUD]["skip_token"] == "arg-skip-page-2"

    # Page 2: Defender for Cloud final page -> advances cursor to defender_endpoint
    b2 = await connector.start_or_resume(
        b1.next_cursor, creds, config, deadline_monotonic=time.monotonic() + 30.0
    )
    assert len(b2.findings) == 1
    assert b2.findings[0].cve_id == "CVE-2024-21626"
    assert b2.has_more is True
    assert b2.next_cursor is not None
    assert b2.next_cursor["active_source_index"] == 1

    # Page 3: Defender Endpoint page 1 (401 -> token refresh -> 429 retry -> 200 + @odata.nextLink)
    b3 = await connector.start_or_resume(
        b2.next_cursor, creds, config, deadline_monotonic=time.monotonic() + 30.0
    )
    assert len(b3.findings) == 1
    assert b3.findings[0].cve_id == "CVE-2024-2887"
    assert b3.has_more is True
    assert b3.next_cursor is not None
    assert "skiptoken=ep-p2" in b3.next_cursor[DEFENDER_SOURCE_ENDPOINT]["next_link"]

    # Page 4: Defender Endpoint final page -> completes sync
    b4 = await connector.start_or_resume(
        b3.next_cursor, creds, config, deadline_monotonic=time.monotonic() + 30.0
    )
    assert len(b4.findings) == 1
    assert b4.findings[0].cve_id == "CVE-2024-0727"
    assert b4.findings[0].state == FindingSourceState.FIXED
    assert b4.has_more is False
    assert b4.next_cursor is None

    # Verify Entra token refresh happened on 401 for Defender Endpoint scope
    assert token_counts["https://api.security.microsoft.com/.default"] == 2
    assert token_counts["https://management.azure.com/.default"] == 1


@pytest.mark.asyncio
async def test_defender_connector_blocks_ssrf_malicious_next_link() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "tok-ep", "expires_in": 3600})
        if request.url.host == "api.security.microsoft.com":
            return httpx.Response(
                200,
                json={
                    "value": [SAMPLE_ENDPOINT_EXPORT_RECORD],
                    "@odata.nextLink": "https://169.254.169.254/latest/meta-data/iam",
                },
            )
        raise AssertionError(f"Blocked host should never be reached: {request.url}")

    connector = MicrosoftDefenderConnector(transport_factory=lambda: httpx.MockTransport(handler))
    creds = {
        "tenant_id": SAMPLE_TENANT_UUID,
        "client_id": SAMPLE_CLIENT_UUID,
        "client_secret": "entra-ro-secret-value",
    }
    cfg = {"sources": [DEFENDER_SOURCE_ENDPOINT]}

    b1 = await connector.start_or_resume(
        None, creds, cfg, deadline_monotonic=time.monotonic() + 30.0
    )
    assert b1.has_more is True
    assert b1.next_cursor is not None

    with pytest.raises((ConnectorError, ConnectorHostNotAllowedError)) as exc_info:
        await connector.start_or_resume(
            b1.next_cursor, creds, cfg, deadline_monotonic=time.monotonic() + 30.0
        )
    assert exc_info.value.code in (
        ErrorCode.CONNECTOR_SSRF_BLOCKED.value,
        ErrorCode.CONNECTOR_HOST_NOT_ALLOWED.value,
        ErrorCode.CONNECTOR_SSRF_BLOCKED,
        ErrorCode.CONNECTOR_HOST_NOT_ALLOWED,
    )


@pytest.mark.asyncio
async def test_defender_sources_sync_completely_independently() -> None:
    hosts_hit: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        hosts_hit.append(request.url.host or "")
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "tok-ok", "expires_in": 3600})
        if request.url.host == "management.azure.com" and request.url.path == "/subscriptions":
            return httpx.Response(200, json={"value": [{"subscriptionId": SAMPLE_SUBSCRIPTION_ID}]})
        if request.url.host == "management.azure.com":
            return httpx.Response(200, json={"count": 1, "data": [SAMPLE_CLOUD_VM_SUBASSESSMENT]})
        if request.url.host == "api.security.microsoft.com":
            return httpx.Response(200, json={"value": [SAMPLE_ENDPOINT_EXPORT_RECORD]})
        raise AssertionError(f"Unexpected host {request.url.host}")

    connector = MicrosoftDefenderConnector(transport_factory=lambda: httpx.MockTransport(handler))
    creds = {
        "tenant_id": SAMPLE_TENANT_UUID,
        "client_id": SAMPLE_CLIENT_UUID,
        "client_secret": "entra-ro-secret-value",
    }

    # Cloud-only sync must never contact api.security.microsoft.com
    hosts_hit.clear()
    cloud_batch = await connector.start_or_resume(
        None,
        creds,
        {"sources": [DEFENDER_SOURCE_CLOUD]},
        deadline_monotonic=time.monotonic() + 30.0,
    )
    assert len(cloud_batch.findings) == 1
    assert cloud_batch.has_more is False
    assert "management.azure.com" in hosts_hit
    assert "api.security.microsoft.com" not in hosts_hit

    # Endpoint-only sync must never contact management.azure.com
    hosts_hit.clear()
    ep_batch = await connector.start_or_resume(
        None,
        creds,
        {"sources": [DEFENDER_SOURCE_ENDPOINT]},
        deadline_monotonic=time.monotonic() + 30.0,
    )
    assert len(ep_batch.findings) == 1
    assert ep_batch.has_more is False
    assert "api.security.microsoft.com" in hosts_hit
    assert "management.azure.com" not in hosts_hit


@pytest.mark.asyncio
async def test_entra_token_provider_caches_by_scope_and_forces_refresh() -> None:
    issued = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal issued
        issued += 1
        return httpx.Response(200, json={"access_token": f"token-{issued}", "expires_in": 3600})

    async with SafeVendorHttpClient(
        allowed_hosts=("login.microsoftonline.com",),
        transport=httpx.MockTransport(handler),
    ) as client:
        provider = EntraTokenProvider(
            tenant_id=SAMPLE_TENANT_UUID,
            client_id=SAMPLE_CLIENT_UUID,
            client_secret="secret-xyz",
            http_client=client,
        )
        t1 = await provider.get_token("https://management.azure.com/.default")
        t2 = await provider.get_token("https://management.azure.com/.default")
        t3 = await provider.get_token("https://api.security.microsoft.com/.default")
        t4 = await provider.get_token("https://management.azure.com/.default", force_refresh=True)

        assert t1 == t2 == "token-1"
        assert t3 == "token-2"
        assert t4 == "token-3"
        assert issued == 3


# ---------------------------------------------------------------------------
# End-to-End API Tests: Write-Only Credentials, Independent Runs & Tenant Isolation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_microsoft_defender_api_lifecycle_independent_runs_and_tenant_isolation(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant_a = seed_tenant(store, name="Acme Azure", slug="acme-azure")
    dom_a = seed_domain(store, tenant_id=tenant_a.id, name="Cloud Sec", slug="cloud-sec")
    grp_a = seed_group(
        store, tenant_id=tenant_a.id, domain_id=dom_a.id, name="Azure Ops", slug="azure-ops"
    )
    admin_a = seed_user(
        store,
        tenant_id=tenant_a.id,
        email="admin-a@acme-azure.test",
        role=Role.ADMIN,
        group_ids=(grp_a.id,),
    )

    tenant_b = seed_tenant(store, name="Beta Corp", slug="beta-corp")
    dom_b = seed_domain(store, tenant_id=tenant_b.id, name="Beta BU", slug="beta-bu")
    grp_b = seed_group(
        store, tenant_id=tenant_b.id, domain_id=dom_b.id, name="Beta Ops", slug="beta-ops"
    )
    admin_b = seed_user(
        store,
        tenant_id=tenant_b.id,
        email="admin-b@beta-corp.test",
        role=Role.ADMIN,
        group_ids=(grp_b.id,),
    )

    def mock_defender_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "tok-e2e", "expires_in": 3600})
        if request.url.host == "management.azure.com" and request.url.path == "/subscriptions":
            return httpx.Response(200, json={"value": [{"subscriptionId": SAMPLE_SUBSCRIPTION_ID}]})
        if request.url.host == "management.azure.com":
            return httpx.Response(
                200,
                json={
                    "count": 2,
                    "data": [SAMPLE_CLOUD_VM_SUBASSESSMENT, SAMPLE_CLOUD_HEALTHY_SUBASSESSMENT],
                },
            )
        if request.url.host == "api.security.microsoft.com":
            return httpx.Response(200, json={"value": [SAMPLE_ENDPOINT_EXPORT_RECORD]})
        raise AssertionError(f"Unexpected call: {request.url}")

    from app.connectors import registry as connector_registry

    monkeypatch.setitem(
        connector_registry._CONNECTOR_REGISTRY,
        "microsoft_defender",
        lambda: MicrosoftDefenderConnector(
            transport_factory=lambda: httpx.MockTransport(mock_defender_handler)
        ),
    )

    headers_a = auth_headers_for(admin_a, test_settings, store=store)
    headers_b = auth_headers_for(admin_b, test_settings, store=store)

    # 1. Create connector with write-only Entra credentials
    create_resp = await client.post(
        "/api/v1/connectors",
        headers=headers_a,
        json={
            "type": "microsoft_defender",
            "name": "Production Microsoft Defender",
            "owner_group_id": str(grp_a.id),
            "schedule": "every_6h",
            "config": {
                "sources": [DEFENDER_SOURCE_CLOUD, DEFENDER_SOURCE_ENDPOINT],
                "endpoint_api_mode": "software_vulnerabilities_by_machine",
            },
            "credentials": {
                "tenant_id": SAMPLE_TENANT_UUID,
                "client_id": SAMPLE_CLIENT_UUID,
                "client_secret": "super-secret-entra-client-value",
            },
        },
    )
    assert create_resp.status_code == 201, create_resp.text
    created = create_resp.json()
    connector_id = created["id"]
    assert created["type"] == "microsoft_defender"
    assert created["has_credentials"] is True
    assert "super-secret-entra-client-value" not in create_resp.text
    assert "credentials_encrypted" not in created

    # 2. Validate credentials via /test endpoint
    test_resp = await client.post(
        f"/api/v1/connectors/{connector_id}/test",
        headers=headers_a,
    )
    assert test_resp.status_code == 200, test_resp.text
    assert test_resp.json()["ok"] is True

    # 3. Run Source 1 (defender_cloud) independently
    cloud_run_resp = await client.post(
        f"/api/v1/connectors/{connector_id}/runs",
        headers=headers_a,
        json={"sources": [DEFENDER_SOURCE_CLOUD]},
    )
    assert cloud_run_resp.status_code == 202, cloud_run_resp.text
    cloud_run = cloud_run_resp.json()
    assert cloud_run["status"] == "completed"
    assert cloud_run["new_count"] >= 1

    # 4. Run Source 2 (defender_endpoint) independently
    ep_run_resp = await client.post(
        f"/api/v1/connectors/{connector_id}/runs",
        headers=headers_a,
        json={"sources": [DEFENDER_SOURCE_ENDPOINT]},
    )
    assert ep_run_resp.status_code == 202, ep_run_resp.text
    ep_run = ep_run_resp.json()
    assert ep_run["status"] == "completed"
    assert ep_run["new_count"] == 1

    # Verify normalized assets, identifiers, and findings were persisted under tenant_a only
    tenant_a_identifiers = [
        ident for ident in store.asset_identifiers.values() if ident.tenant_id == tenant_a.id
    ]
    persisted_kinds = {ident.kind for ident in tenant_a_identifiers}
    assert AssetIdentifierKind.AZURE_RESOURCE_ID in persisted_kinds
    assert AssetIdentifierKind.MDE_DEVICE_ID in persisted_kinds

    tenant_a_findings = [f for f in store.findings.values() if f.tenant_id == tenant_a.id]
    statuses = {f.status for f in tenant_a_findings}
    assert FindingStatus.OPEN in statuses
    assert FindingStatus.FIXED in statuses

    # 5. Cross-tenant isolation: Tenant B cannot access, test, or run Tenant A's connector
    assert (
        await client.get(f"/api/v1/connectors/{connector_id}", headers=headers_b)
    ).status_code == 404
    assert (
        await client.post(f"/api/v1/connectors/{connector_id}/test", headers=headers_b)
    ).status_code == 404
    assert (
        await client.post(
            f"/api/v1/connectors/{connector_id}/runs",
            headers=headers_b,
            json={"sources": [DEFENDER_SOURCE_CLOUD]},
        )
    ).status_code == 404
