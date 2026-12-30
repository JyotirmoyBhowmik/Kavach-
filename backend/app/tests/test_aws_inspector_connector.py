from __future__ import annotations

import json
import time
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from httpx import AsyncClient

from app.connectors.aws_inspector import (
    AwsInspectorConnector,
    build_cross_account_trust_policy,
    build_eventbridge_rule_pattern,
    build_least_privilege_iam_policy,
    normalize_inspector_finding,
)
from app.connectors.aws_sigv4 import AwsCredentials, sign_aws_sigv4_headers
from app.connectors.http_client import SafeVendorHttpClient
from app.core.config import Settings
from app.core.security import Role
from app.models.asset import AssetType
from app.models.connector import AssetIdentifierKind, FindingSourceState
from app.models.scan import FindingStatus, Severity
from app.services.connector_service import compute_aws_inspector_webhook_signature
from app.tests.conftest import (
    InMemoryStore,
    auth_headers_for,
    seed_domain,
    seed_group,
    seed_tenant,
    seed_user,
)

# ---------------------------------------------------------------------------
# Realistic AWS Inspector2 sample findings for EC2, ECR, and Lambda
# Matches AWS Inspector2 REST-JSON ListFindings & EventBridge detail schema.
# ---------------------------------------------------------------------------

SAMPLE_EC2_FINDING: dict[str, Any] = {
    "findingArn": "arn:aws:inspector2:ap-southeast-1:111122223333:finding/ec2-cve-2024-3094-001",
    "awsAccountId": "111122223333",
    "type": "PACKAGE_VULNERABILITY",
    "status": "ACTIVE",
    "severity": "CRITICAL",
    "inspectorScore": 9.8,
    "fixAvailable": "YES",
    "title": "CVE-2024-3094 - xz-libs",
    "description": "Malicious code discovered in upstream xz/liblzma packages affecting SSH daemon.",
    "firstObservedAt": 1733900000,
    "lastObservedAt": 1733990000,
    "updatedAt": 1733991200,
    "remediation": {
        "recommendation": {
            "text": "Upgrade xz-libs via dnf/yum and restart affected services.",
        }
    },
    "packageVulnerabilityDetails": {
        "vulnerabilityId": "CVE-2024-3094",
        "source": "NVD",
        "cvss": [
            {
                "version": "3.1",
                "baseScore": 10.0,
                "scoringVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "source": "NVD",
            },
            {
                "version": "2.0",
                "baseScore": 9.3,
                "scoringVector": "AV:N/AC:M/Au:N/C:C/I:C/A:C",
                "source": "NVD",
            },
        ],
        "vulnerablePackages": [
            {
                "name": "xz-libs",
                "version": "5.6.0",
                "release": "1.amzn2023",
                "arch": "x86_64",
                "packageManager": "OS",
                "fixedInVersion": "5.6.1-2.amzn2023",
                "remediation": "dnf update xz-libs",
            }
        ],
    },
    "resources": [
        {
            "id": "i-0a1b2c3d4e5f67890",
            "type": "AWS_EC2_INSTANCE",
            "region": "ap-southeast-1",
            "tags": {
                "Name": "edge-gateway-sg-01",
                "Environment": "production",
                "Team": "platform",
            },
            "details": {
                "awsEc2Instance": {
                    "ipV4Addresses": ["10.20.4.18"],
                    "vpcId": "vpc-0123456789abcdef0",
                    "subnetId": "subnet-0fedcba9876543210",
                    "platform": "AMAZON_LINUX_2023",
                }
            },
        }
    ],
}

SAMPLE_ECR_FINDING: dict[str, Any] = {
    "findingArn": "arn:aws:inspector2:us-east-1:111122223333:finding/ecr-cve-2024-21626-002",
    "awsAccountId": "111122223333",
    "type": "PACKAGE_VULNERABILITY",
    "status": "ACTIVE",
    "severity": "HIGH",
    "inspectorScore": 8.6,
    "fixAvailable": "YES",
    "title": "CVE-2024-21626 - openssl",
    "description": "OpenSSL heap buffer over-read in X.509 certificate verification.",
    "firstObservedAt": 1733910000,
    "lastObservedAt": 1733995000,
    "updatedAt": 1733995600,
    "remediation": {
        "recommendation": {
            "text": "Rebuild container image with patched openssl base layer.",
        }
    },
    "packageVulnerabilityDetails": {
        "vulnerabilityId": "CVE-2024-21626",
        "source": "NVD",
        "cvss": [
            {
                "version": "3.1",
                "baseScore": 8.6,
                "scoringVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
                "source": "NVD",
            }
        ],
        "vulnerablePackages": [
            {
                "name": "openssl",
                "version": "3.0.11",
                "release": "1~deb12u2",
                "arch": "amd64",
                "packageManager": "OS",
                "fixedInVersion": "3.0.13-1~deb12u1",
                "filePath": "/usr/lib/x86_64-linux-gnu/libssl.so.3",
                "remediation": "apt-get install --only-upgrade openssl",
            }
        ],
    },
    "resources": [
        {
            "id": "arn:aws:ecr:us-east-1:111122223333:repository/kavach-api/sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "type": "AWS_ECR_CONTAINER_IMAGE",
            "region": "us-east-1",
            "tags": {"env": "staging"},
            "details": {
                "awsEcrContainerImage": {
                    "repositoryName": "kavach-api",
                    "imageHash": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                    "imageTags": ["v1.4.2", "latest"],
                    "registry": "111122223333",
                    "architecture": "amd64",
                    "platform": "DEBIAN_12",
                }
            },
        }
    ],
}

SAMPLE_LAMBDA_FINDING: dict[str, Any] = {
    "findingArn": "arn:aws:inspector2:ap-southeast-1:444455556666:finding/lambda-cve-2024-45337-003",
    "awsAccountId": "444455556666",
    "type": "PACKAGE_VULNERABILITY",
    "status": "CLOSED",
    "severity": "MEDIUM",
    "inspectorScore": 6.5,
    "fixAvailable": "PARTIAL",
    "title": "CVE-2024-45337 - urllib3",
    "description": "Improper handling of proxy credentials on cross-origin redirects in urllib3.",
    "firstObservedAt": 1733800000,
    "lastObservedAt": 1733980000,
    "updatedAt": 1733999000,
    "packageVulnerabilityDetails": {
        "vulnerabilityId": "CVE-2024-45337",
        "source": "NVD",
        "cvss": [
            {
                "version": "3.1",
                "baseScore": 6.5,
                "scoringVector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
                "source": "NVD",
            }
        ],
        "vulnerablePackages": [
            {
                "name": "urllib3",
                "version": "2.0.7",
                "packageManager": "PYTHONPKG",
                "filePath": "/var/task/urllib3/__init__.py",
                "fixedInVersion": "2.2.2",
                "remediation": "Upgrade urllib3>=2.2.2 in requirements.txt",
            }
        ],
    },
    "resources": [
        {
            "id": "arn:aws:lambda:ap-southeast-1:444455556666:function:billing-invoice-worker:$LATEST",
            "type": "AWS_LAMBDA_FUNCTION",
            "region": "ap-southeast-1",
            "tags": {"environment": "prod", "owner": "billing"},
            "details": {
                "awsLambdaFunction": {
                    "functionName": "billing-invoice-worker",
                    "runtime": "python3.12",
                    "version": "$LATEST",
                    "packageType": "Zip",
                    "codeSha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                }
            },
        }
    ],
}

SAMPLE_SUPPRESSED_FINDING: dict[str, Any] = {
    **SAMPLE_EC2_FINDING,
    "findingArn": "arn:aws:inspector2:ap-southeast-1:111122223333:finding/ec2-suppressed-004",
    "status": "SUPPRESSED",
    "severity": "LOW",
    "inspectorScore": 3.1,
    "fixAvailable": "NO",
}


def _sts_assume_role_xml(
    *,
    access_key: str = "ASIATEMPKEY123456789",
    secret_key: str = "TempSecretKeyForUnitTestsOnly0123456789",
    session_token: str = "FwoGZXIvYXdzEBYaDTestSessionToken==",
) -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <Credentials>
      <AccessKeyId>{access_key}</AccessKeyId>
      <SecretAccessKey>{secret_key}</SecretAccessKey>
      <SessionToken>{session_token}</SessionToken>
      <Expiration>2026-12-14T12:00:00Z</Expiration>
    </Credentials>
  </AssumeRoleResult>
</AssumeRoleResponse>"""


def _mock_platform_creds() -> AwsCredentials:
    return AwsCredentials(
        access_key_id="AKIAPLATFORMTEST0001",
        secret_access_key="PlatformSecretKeyForSigV4TestsOnly0123456789",
    )


def _public_dns(_hostname: str) -> list[str]:
    return ["52.95.110.1"]


def test_policy_and_trust_helpers_match_least_privilege_contract() -> None:
    iam_policy = build_least_privilege_iam_policy()
    assert iam_policy["Statement"][0]["Action"] == [
        "inspector2:ListFindings",
        "inspector2:BatchGetAccountStatus",
    ]
    assert iam_policy["Statement"][0]["Effect"] == "Allow"

    trust = build_cross_account_trust_policy(
        kavach_principal_arn="arn:aws:iam::999988887777:role/kavach-prod",
        external_id="kavach-ext-0123456789abcdef",
    )
    stmt = trust["Statement"][0]
    assert stmt["Action"] == "sts:AssumeRole"
    assert stmt["Principal"]["AWS"] == "arn:aws:iam::999988887777:role/kavach-prod"
    assert stmt["Condition"]["StringEquals"]["sts:ExternalId"] == "kavach-ext-0123456789abcdef"

    eb_pattern = build_eventbridge_rule_pattern()
    assert eb_pattern["source"] == ["aws.inspector2"]
    assert eb_pattern["detail-type"] == ["Inspector2 Finding"]


def test_sigv4_signer_generates_deterministic_authorization_header() -> None:
    creds = AwsCredentials(
        access_key_id="ASIATESTKEY00000001",
        secret_access_key="SecretTestKey0000000000000000000000000001",
        session_token="SessionTok123",
    )
    headers = sign_aws_sigv4_headers(
        method="POST",
        url="https://inspector2.ap-southeast-1.amazonaws.com/findings/list",
        service="inspector2",
        region="ap-southeast-1",
        credentials=creds,
        body_bytes=b'{"maxResults":10}',
    )
    assert headers["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=ASIATESTKEY00000001/")
    assert "/ap-southeast-1/inspector2/aws4_request" in headers["Authorization"]
    assert headers["X-Amz-Security-Token"] == "SessionTok123"
    assert len(headers["X-Amz-Content-Sha256"]) == 64


def test_normalize_inspector_findings_for_ec2_ecr_and_lambda() -> None:
    # 1. EC2
    ec2_norm = normalize_inspector_finding(SAMPLE_EC2_FINDING, default_region="ap-southeast-1")
    assert ec2_norm.cve_id == "CVE-2024-3094"
    assert ec2_norm.severity == Severity.CRITICAL
    assert ec2_norm.cvss_score == 10.0
    assert ec2_norm.source_score == 9.8
    assert ec2_norm.state == FindingSourceState.OPEN
    assert ec2_norm.asset.asset_type == AssetType.HOST
    assert ec2_norm.asset.ip_address == "10.20.4.18"
    assert ec2_norm.asset.hostname == "edge-gateway-sg-01"
    ec2_idents = {(i.kind, i.value) for i in ec2_norm.asset.identifiers}
    assert (AssetIdentifierKind.CLOUD_INSTANCE_ID, "i-0a1b2c3d4e5f67890") in ec2_idents
    assert (AssetIdentifierKind.IP, "10.20.4.18") in ec2_idents
    assert (
        AssetIdentifierKind.AWS_RESOURCE_ARN,
        "arn:aws:ec2:ap-southeast-1:111122223333:instance/i-0a1b2c3d4e5f67890",
    ) in ec2_idents
    assert "fix_available:YES" in ec2_norm.extra_references
    assert "fixed_in:xz-libs:5.6.1-2.amzn2023" in ec2_norm.extra_references
    assert "inspector_score:9.8" in ec2_norm.extra_references
    assert ec2_norm.remediation and "5.6.1-2.amzn2023" in ec2_norm.remediation

    # 2. ECR Container Image
    ecr_norm = normalize_inspector_finding(SAMPLE_ECR_FINDING, default_region="us-east-1")
    assert ecr_norm.cve_id == "CVE-2024-21626"
    assert ecr_norm.severity == Severity.HIGH
    assert ecr_norm.cvss_score == 8.6
    assert ecr_norm.asset.asset_type == AssetType.CONTAINER
    assert ecr_norm.asset.environment.value == "staging"
    ecr_idents = {(i.kind, i.value) for i in ecr_norm.asset.identifiers}
    assert (
        AssetIdentifierKind.CONTAINER_IMAGE_DIGEST,
        "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    ) in ecr_idents
    assert (
        AssetIdentifierKind.AWS_RESOURCE_ARN,
        SAMPLE_ECR_FINDING["resources"][0]["id"],
    ) in ecr_idents
    assert ecr_norm.location == "/usr/lib/x86_64-linux-gnu/libssl.so.3"

    # 3. Lambda Function (CLOSED -> fixed)
    lambda_norm = normalize_inspector_finding(
        SAMPLE_LAMBDA_FINDING, default_region="ap-southeast-1"
    )
    assert lambda_norm.cve_id == "CVE-2024-45337"
    assert lambda_norm.severity == Severity.MEDIUM
    assert lambda_norm.state == FindingSourceState.CLOSED
    assert lambda_norm.asset.asset_type == AssetType.CLOUD_RESOURCE
    assert lambda_norm.asset.name == "lambda:billing-invoice-worker"
    lambda_idents = {(i.kind, i.value) for i in lambda_norm.asset.identifiers}
    assert (
        AssetIdentifierKind.AWS_RESOURCE_ARN,
        "arn:aws:lambda:ap-southeast-1:444455556666:function:billing-invoice-worker:$LATEST",
    ) in lambda_idents
    assert (
        AssetIdentifierKind.CLOUD_INSTANCE_ID,
        "lambda:444455556666:ap-southeast-1:billing-invoice-worker",
    ) in lambda_idents
    assert "fix_available:PARTIAL" in lambda_norm.extra_references
    assert "fixed_in:urllib3:2.2.2" in lambda_norm.extra_references

    # 4. SUPPRESSED
    supp_norm = normalize_inspector_finding(
        SAMPLE_SUPPRESSED_FINDING, default_region="ap-southeast-1"
    )
    assert supp_norm.state == FindingSourceState.SUPPRESSED
    assert "fix_available:NO" in supp_norm.extra_references


@pytest.mark.asyncio
async def test_aws_inspector_validate_credentials_and_multi_account_resumable_pagination() -> None:
    calls: list[tuple[str, str, dict[str, Any] | None]] = []
    throttle_once = {"done": False}

    async def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        path = request.url.path
        assert "Authorization" in request.headers
        assert request.headers["Authorization"].startswith("AWS4-HMAC-SHA256 ")

        if host.startswith("sts."):
            form = parse_qs(request.content.decode("utf-8"))
            assert form["Action"] == ["AssumeRole"]
            assert form["ExternalId"] == ["kavach-ext-secure-1234567890"]
            calls.append((host, "AssumeRole", {"role_arn": form["RoleArn"][0]}))
            return httpx.Response(
                200, text=_sts_assume_role_xml(), headers={"Content-Type": "text/xml"}
            )

        body = json.loads(request.content.decode("utf-8"))
        calls.append((host, path, body))

        if path == "/status/batch/get":
            acct_id = body["accountIds"][0]
            return httpx.Response(
                200,
                json={"accounts": [{"accountId": acct_id, "state": {"status": "ENABLED"}}]},
            )

        if path == "/findings/list":
            # Verify filterCriteria includes statuses, resource types, and updatedAt
            fc = body["filterCriteria"]
            assert {s["value"] for s in fc["findingStatus"]} == {"ACTIVE", "CLOSED", "SUPPRESSED"}
            assert {r["value"] for r in fc["resourceType"]} == {
                "AWS_EC2_INSTANCE",
                "AWS_ECR_CONTAINER_IMAGE",
                "AWS_LAMBDA_FUNCTION",
            }
            assert fc["updatedAt"] == [{"startInclusive": 1733800000}]

            # Simulate HTTP 429 throttling once on first page to verify retry/backoff handling
            if not throttle_once["done"]:
                throttle_once["done"] = True
                return httpx.Response(
                    429, headers={"Retry-After": "0"}, json={"message": "Throttled"}
                )

            if host == "inspector2.ap-southeast-1.amazonaws.com" and body.get("nextToken") is None:
                # Account 111122223333, ap-southeast-1 page 1 -> returns EC2 + nextToken
                if len([c for c in calls if c[1] == "/findings/list" and c[0] == host]) <= 2:
                    return httpx.Response(
                        200,
                        json={"findings": [SAMPLE_EC2_FINDING], "nextToken": "tok-page-2"},
                    )
                # Account 444455556666, ap-southeast-1 -> returns Lambda CLOSED finding
                return httpx.Response(200, json={"findings": [SAMPLE_LAMBDA_FINDING]})

            if (
                host == "inspector2.ap-southeast-1.amazonaws.com"
                and body.get("nextToken") == "tok-page-2"
            ):
                return httpx.Response(200, json={"findings": [SAMPLE_SUPPRESSED_FINDING]})

            if host == "inspector2.us-east-1.amazonaws.com":
                return httpx.Response(200, json={"findings": [SAMPLE_ECR_FINDING]})

        return httpx.Response(404, json={"message": "Unexpected request"})

    async def _no_sleep(_seconds: float) -> None:
        return None

    http_client = SafeVendorHttpClient(
        allowed_hosts=AwsInspectorConnector.allowed_hosts,
        dns_resolver=_public_dns,
        transport=httpx.MockTransport(handler),
        sleep_fn=_no_sleep,
        max_retries=2,
    )
    connector = AwsInspectorConnector(
        http_client=http_client,
        platform_credentials=_mock_platform_creds(),
    )

    credentials = {"external_id": "kavach-ext-secure-1234567890"}
    config = {
        "accounts": [
            {
                "account_id": "111122223333",
                "role_arn": "arn:aws:iam::111122223333:role/KavachInspector2ReadOnly",
                "regions": ["ap-southeast-1", "us-east-1"],
            },
            {
                "account_id": "444455556666",
                "role_arn": "arn:aws:iam::444455556666:role/KavachInspector2ReadOnly",
                "regions": ["ap-southeast-1"],
            },
        ],
        "updated_since": 1733800000,
    }

    # 1. Credential test calls AssumeRole + BatchGetAccountStatus per unique account
    validation = await connector.validate_credentials(credentials, config)
    assert validation.ok is True
    assert "111122223333@ap-southeast-1 (ENABLED)" in validation.message
    assert "444455556666@ap-southeast-1 (ENABLED)" in validation.message

    # 2. Resumable pagination across 3 targets + 2 pages on target 0 (4 batches total)
    deadline = time.monotonic() + 30.0
    batch1 = await connector.start_or_resume(None, credentials, config, deadline_monotonic=deadline)
    assert len(batch1.findings) == 1
    assert batch1.findings[0].cve_id == "CVE-2024-3094"
    assert batch1.has_more is True
    assert batch1.next_cursor is not None
    assert batch1.next_cursor["target_index"] == 0
    assert batch1.next_cursor["next_token"] == "tok-page-2"
    assert batch1.next_cursor["updated_since"] == 1733800000

    # Resume page 2 of target 0
    batch2 = await connector.start_or_resume(
        batch1.next_cursor, credentials, config, deadline_monotonic=deadline
    )
    assert len(batch2.findings) == 1
    assert batch2.findings[0].state == FindingSourceState.SUPPRESSED
    assert batch2.has_more is True
    assert batch2.next_cursor is not None
    assert batch2.next_cursor["target_index"] == 1
    assert batch2.next_cursor["next_token"] is None

    # Resume target 1 (us-east-1 ECR)
    batch3 = await connector.start_or_resume(
        batch2.next_cursor, credentials, config, deadline_monotonic=deadline
    )
    assert len(batch3.findings) == 1
    assert batch3.findings[0].asset.asset_type == AssetType.CONTAINER
    assert batch3.has_more is True
    assert batch3.next_cursor is not None
    assert batch3.next_cursor["target_index"] == 2

    # Resume target 2 (account 444455556666, ap-southeast-1 Lambda CLOSED)
    batch4 = await connector.start_or_resume(
        batch3.next_cursor, credentials, config, deadline_monotonic=deadline
    )
    assert len(batch4.findings) == 1
    assert batch4.findings[0].asset.asset_type == AssetType.CLOUD_RESOURCE
    assert batch4.findings[0].state == FindingSourceState.CLOSED
    assert batch4.has_more is False
    assert batch4.next_cursor is None


@pytest.mark.asyncio
async def test_api_rejects_long_lived_iam_keys_and_handles_signed_eventbridge_webhooks(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
) -> None:
    tenant_a = seed_tenant(store, name="Alpha Corp", slug="alpha-corp")
    dom_a = seed_domain(store, tenant_id=tenant_a.id, name="Cloud")
    grp_a = seed_group(store, tenant_id=tenant_a.id, domain_id=dom_a.id, name="CloudSec")
    admin_a = seed_user(
        store,
        tenant_id=tenant_a.id,
        email="admin@alpha.test",
        role=Role.TENANT_ADMIN,
        group_ids=(grp_a.id,),
    )

    tenant_b = seed_tenant(store, name="Beta Corp", slug="beta-corp")
    headers_a = auth_headers_for(admin_a, test_settings, store=store)

    valid_config = {
        "accounts": [
            {
                "account_id": "111122223333",
                "role_arn": "arn:aws:iam::111122223333:role/KavachInspector2ReadOnly",
            },
            {
                "account_id": "444455556666",
                "role_arn": "arn:aws:iam::444455556666:role/KavachInspector2ReadOnly",
            },
        ],
        "regions": ["ap-southeast-1", "us-east-1"],
    }

    # 1. Submitting long-lived IAM user keys is strictly rejected (400)
    bad_key_resp = await client.post(
        "/api/v1/connectors",
        headers=headers_a,
        json={
            "type": "aws_inspector",
            "name": "Bad IAM Keys Connector",
            "owner_group_id": str(grp_a.id),
            "schedule": "hourly",
            "config": valid_config,
            "credentials": {
                "external_id": "kavach-ext-valid-1234567890",
                "aws_access_key_id": "AKIAFORBIDDENKEY0001",
                "aws_secret_access_key": "ForbiddenSecretKey",
            },
        },
    )
    assert bad_key_resp.status_code == 400
    assert "Long-lived AWS IAM user keys are forbidden" in bad_key_resp.json()["detail"]

    # 2. Create valid AWS Inspector2 connector with ExternalId + EventBridge webhook_secret
    webhook_secret = "whsec_kavach_inspector2_super_secret_0123456789"
    create_resp = await client.post(
        "/api/v1/connectors",
        headers=headers_a,
        json={
            "type": "aws_inspector",
            "name": "Prod AWS Inspector2",
            "owner_group_id": str(grp_a.id),
            "schedule": "hourly",
            "config": valid_config,
            "credentials": {
                "external_id": "kavach-ext-prod-1234567890abcdef",
                "webhook_secret": webhook_secret,
            },
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    connector_id = created["id"]
    # Credentials must remain strictly write-only
    assert "external_id" not in json.dumps(created)
    assert webhook_secret not in json.dumps(created)

    webhook_url = f"/api/v1/webhooks/aws-inspector/{tenant_a.id}/{connector_id}"

    def _signed_headers(
        raw_bytes: bytes, *, ts: int | None = None, secret: str = webhook_secret
    ) -> dict[str, str]:
        timestamp_str = str(ts if ts is not None else int(time.time()))
        sig = compute_aws_inspector_webhook_signature(
            secret=secret,
            timestamp=timestamp_str,
            raw_body=raw_bytes,
        )
        return {
            "Content-Type": "application/json",
            "X-Kavach-Timestamp": timestamp_str,
            "X-Kavach-Signature": sig,
        }

    # 3. Signed EventBridge push for EC2 (ACTIVE) -> creates asset + identifiers + open finding
    ec2_event = {
        "version": "0",
        "id": "eb-evt-001",
        "detail-type": "Inspector2 Finding",
        "source": "aws.inspector2",
        "account": "111122223333",
        "region": "ap-southeast-1",
        "detail": SAMPLE_EC2_FINDING,
    }
    ec2_bytes = json.dumps(ec2_event).encode("utf-8")
    resp_ec2 = await client.post(webhook_url, content=ec2_bytes, headers=_signed_headers(ec2_bytes))
    assert resp_ec2.status_code == 202
    body_ec2 = resp_ec2.json()
    assert body_ec2["outcome"] == "new"
    assert body_ec2["finding_arn"] == SAMPLE_EC2_FINDING["findingArn"]

    # 4. Signed EventBridge push for ECR (ACTIVE) -> creates container asset + image digest identifier
    ecr_event = {
        "version": "0",
        "id": "eb-evt-002",
        "detail-type": "Inspector2 Finding",
        "source": "aws.inspector2",
        "account": "111122223333",
        "region": "us-east-1",
        "detail": SAMPLE_ECR_FINDING,
    }
    ecr_bytes = json.dumps(ecr_event).encode("utf-8")
    resp_ecr = await client.post(webhook_url, content=ecr_bytes, headers=_signed_headers(ecr_bytes))
    assert resp_ecr.status_code == 202
    assert resp_ecr.json()["outcome"] == "new"

    # 5. Signed EventBridge push for EC2 transitioning ACTIVE -> CLOSED marks canonical finding FIXED
    ec2_closed_event = {
        **ec2_event,
        "id": "eb-evt-003",
        "detail": {**SAMPLE_EC2_FINDING, "status": "CLOSED", "updatedAt": 1733999999},
    }
    ec2_closed_bytes = json.dumps(ec2_closed_event).encode("utf-8")
    resp_closed = await client.post(
        webhook_url, content=ec2_closed_bytes, headers=_signed_headers(ec2_closed_bytes)
    )
    assert resp_closed.status_code == 202
    assert resp_closed.json()["outcome"] == "closed"

    ec2_fs = next(
        fs
        for fs in store.finding_sources.values()
        if fs.source_finding_id == SAMPLE_EC2_FINDING["findingArn"]
    )
    assert ec2_fs.state == FindingSourceState.CLOSED.value
    assert store.findings[ec2_fs.finding_id].status == FindingStatus.FIXED.value

    # 6. Signed EventBridge push for Lambda (CLOSED) -> ingested cleanly as fixed
    lambda_event = {
        "version": "0",
        "id": "eb-evt-004",
        "detail-type": "Inspector2 Finding",
        "source": "aws.inspector2",
        "account": "444455556666",
        "region": "ap-southeast-1",
        "detail": SAMPLE_LAMBDA_FINDING,
    }
    lambda_bytes = json.dumps(lambda_event).encode("utf-8")
    resp_lambda = await client.post(
        webhook_url, content=lambda_bytes, headers=_signed_headers(lambda_bytes)
    )
    assert resp_lambda.status_code == 202
    assert resp_lambda.json()["outcome"] == "closed"

    # 7. Invalid HMAC signature -> 401
    bad_sig_resp = await client.post(
        webhook_url,
        content=ec2_bytes,
        headers=_signed_headers(ec2_bytes, secret="wrong_webhook_secret_00000000000000"),
    )
    assert bad_sig_resp.status_code == 401

    # 8. Stale timestamp replay (>5 min old) -> 401
    stale_resp = await client.post(
        webhook_url,
        content=ec2_bytes,
        headers=_signed_headers(ec2_bytes, ts=int(time.time()) - 600),
    )
    assert stale_resp.status_code == 401

    # 9. Unconfigured AWS account in EventBridge event -> 403
    rogue_event = {
        **ec2_event,
        "account": "999999999999",
        "detail": {**SAMPLE_EC2_FINDING, "awsAccountId": "999999999999"},
    }
    rogue_bytes = json.dumps(rogue_event).encode("utf-8")
    rogue_resp = await client.post(
        webhook_url, content=rogue_bytes, headers=_signed_headers(rogue_bytes)
    )
    assert rogue_resp.status_code == 403

    # 10. Cross-tenant webhook path mismatch (Tenant B URL targeting Tenant A connector) -> 404
    cross_tenant_url = f"/api/v1/webhooks/aws-inspector/{tenant_b.id}/{connector_id}"
    cross_resp = await client.post(
        cross_tenant_url, content=ec2_bytes, headers=_signed_headers(ec2_bytes)
    )
    assert cross_resp.status_code == 404

    # 11. Disabled connector refuses webhook deliveries -> 409
    disable_resp = await client.post(
        f"/api/v1/connectors/{connector_id}/disable",
        headers=headers_a,
    )
    assert disable_resp.status_code == 200
    disabled_webhook_resp = await client.post(
        webhook_url, content=ec2_bytes, headers=_signed_headers(ec2_bytes)
    )
    assert disabled_webhook_resp.status_code == 409

    # 12. Audit logs recorded webhook ingestions & rejections without leaking secrets
    audit_blob = json.dumps([e.details for e in store.audit_logs])
    assert webhook_secret not in audit_blob
    assert "kavach-ext-prod-1234567890abcdef" not in audit_blob
    assert any(e.action == "connector.webhook_ingested" for e in store.audit_logs)
    assert any(e.action == "connector.webhook_rejected" for e in store.audit_logs)
