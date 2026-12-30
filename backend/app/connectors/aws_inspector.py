from __future__ import annotations

import json
import os
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx

from app.connectors.aws_sigv4 import (
    AwsCredentials,
    assume_cross_account_role,
    sign_aws_sigv4_headers,
    validate_aws_account_id,
    validate_aws_external_id,
    validate_aws_region,
    validate_aws_role_arn,
)
from app.connectors.base import (
    BaseConnector,
    ConnectorBatch,
    ConnectorValidationResult,
    NormalizedAsset,
    NormalizedAssetIdentifier,
    NormalizedFinding,
    compute_payload_sha256,
    remaining_budget_seconds,
)
from app.connectors.http_client import SafeVendorHttpClient
from app.core.config import get_settings
from app.core.errors import ConnectorError, ErrorCode
from app.models.asset import AssetType, Environment
from app.models.connector import AssetIdentifierKind, FindingSourceState
from app.models.scan import Severity

# Official AWS Inspector2 resource types and finding statuses per AWS Inspector2 ListFindings API docs
SUPPORTED_INSPECTOR_RESOURCE_TYPES: tuple[str, ...] = (
    "AWS_EC2_INSTANCE",
    "AWS_ECR_CONTAINER_IMAGE",
    "AWS_LAMBDA_FUNCTION",
)
SUPPORTED_INSPECTOR_STATUSES: tuple[str, ...] = (
    "ACTIVE",
    "CLOSED",
    "SUPPRESSED",
)

# Strictly forbidden in customer connector credentials/config: never store long-lived IAM user keys.
FORBIDDEN_IAM_USER_CREDENTIAL_KEYS: frozenset[str] = frozenset(
    {
        "aws_access_key_id",
        "aws_secret_access_key",
        "access_key_id",
        "secret_access_key",
        "aws_session_token",
        "session_token",
        "iam_access_key",
        "iam_secret_key",
    }
)

DEFAULT_PAGE_SIZE: int = 100
MAX_PAGE_SIZE: int = 100
MIN_WEBHOOK_SECRET_LENGTH: int = 24
DEFAULT_KAVACH_PRINCIPAL_ARN: str = (
    "arn:aws:iam::<KAVACH_AWS_ACCOUNT_ID>:role/kavach-inspector-reader"
)


@dataclass(frozen=True, slots=True)
class AwsInspectorTarget:
    """Single (AWS account, cross-account role ARN, AWS region) scan target."""

    account_id: str
    role_arn: str
    region: str


def build_least_privilege_iam_policy() -> dict[str, Any]:
    """Return the exact least-privilege read-only IAM policy required for AWS Inspector2."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "KavachInspector2ReadOnly",
                "Effect": "Allow",
                "Action": [
                    "inspector2:ListFindings",
                    "inspector2:BatchGetAccountStatus",
                ],
                "Resource": "*",
            }
        ],
    }


def build_cross_account_trust_policy(
    *,
    kavach_principal_arn: str | None = None,
    external_id: str = "<YOUR_UNIQUE_EXTERNAL_ID>",
) -> dict[str, Any]:
    """Return the IAM trust policy allowing Kavach to AssumeRole only with the configured ExternalId."""
    principal = (kavach_principal_arn or "").strip() or DEFAULT_KAVACH_PRINCIPAL_ARN
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowKavachReadOnlyAssumeRole",
                "Effect": "Allow",
                "Principal": {
                    "AWS": principal,
                },
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {
                        "sts:ExternalId": external_id,
                    }
                },
            }
        ],
    }


def build_eventbridge_rule_pattern() -> dict[str, Any]:
    """Return the AWS EventBridge rule pattern for pushing Inspector2 findings to Kavach's signed webhook."""
    return {
        "source": ["aws.inspector2"],
        "detail-type": ["Inspector2 Finding"],
        "detail": {
            "status": list(SUPPORTED_INSPECTOR_STATUSES),
            "resources": {
                "type": list(SUPPORTED_INSPECTOR_RESOURCE_TYPES),
            },
        },
    }


def _parse_inspector_timestamp(value: Any, *, fallback: datetime) -> datetime:
    """Parse AWS Inspector2 REST-JSON timestamps (Unix epoch float/int or ISO-8601 string)."""
    if value is None:
        return fallback
    if isinstance(value, int | float):
        numeric = float(value)
        if numeric > 1e12:
            numeric = numeric / 1000.0
        try:
            return datetime.fromtimestamp(numeric, tz=UTC)
        except (OSError, OverflowError, ValueError):
            return fallback
    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            return fallback
        try:
            return datetime.fromtimestamp(float(cleaned), tz=UTC)
        except ValueError:
            pass
        try:
            parsed = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
            return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        except ValueError:
            return fallback
    return fallback


def _map_inspector_severity(raw_severity: Any) -> tuple[Severity, str]:
    label = str(raw_severity or "UNTRIAGED").strip().upper()
    mapping = {
        "CRITICAL": Severity.CRITICAL,
        "HIGH": Severity.HIGH,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
        "INFORMATIONAL": Severity.INFO,
        "UNTRIAGED": Severity.INFO,
    }
    return mapping.get(label, Severity.INFO), label


def _map_inspector_status(raw_status: Any) -> FindingSourceState:
    status = str(raw_status or "ACTIVE").strip().upper()
    if status == "CLOSED":
        return FindingSourceState.CLOSED
    if status == "SUPPRESSED":
        return FindingSourceState.SUPPRESSED
    return FindingSourceState.OPEN


def _infer_environment(tags: Mapping[str, str], default_env: Environment) -> Environment:
    for key, val in tags.items():
        if key.lower() in ("env", "environment", "stage"):
            lowered = val.strip().lower()
            if lowered in ("prod", "production"):
                return Environment.PROD
            if lowered in ("stage", "staging", "uat", "preprod"):
                return Environment.STAGING
            if lowered in ("dev", "development", "sandbox", "test"):
                return Environment.DEV
    return default_env


def _extract_best_cvss(cvss_entries: Any) -> tuple[float | None, str | None]:
    """Select preferred CVSS baseScore from packageVulnerabilityDetails.cvss[] (3.1 > 3.0 > 4.0 > 2.0)."""
    if not isinstance(cvss_entries, list):
        return None, None
    preferred_order = {"3.1": 4, "3.0": 3, "4.0": 2, "2.0": 1}
    best_rank = -1
    best_score: float | None = None
    best_vector: str | None = None
    for entry in cvss_entries:
        if not isinstance(entry, Mapping):
            continue
        raw_score = entry.get("baseScore")
        if raw_score is None:
            continue
        try:
            score = float(raw_score)
        except (TypeError, ValueError):
            continue
        version = str(entry.get("version") or "").strip()
        rank = preferred_order.get(version, 0)
        # Prefer NVD/AWS_INSPECTOR tie-break via higher score when rank matches
        if rank > best_rank or (rank == best_rank and (best_score is None or score > best_score)):
            best_rank = rank
            best_score = round(score, 1)
            vector = str(entry.get("scoringVector") or "").strip()
            best_vector = vector or None
    return best_score, best_vector


def _normalize_resource_to_asset(
    *,
    resource: Mapping[str, Any],
    aws_account_id: str,
    default_region: str,
    default_env: Environment,
) -> tuple[NormalizedAsset, str]:
    """Normalize an AWS Inspector2 Finding resource (EC2, ECR, or Lambda) into a canonical NormalizedAsset."""
    resource_type = str(resource.get("type") or "").strip().upper()
    resource_id = str(resource.get("id") or "").strip()
    region = str(resource.get("region") or default_region).strip().lower()
    raw_tags = resource.get("tags") if isinstance(resource.get("tags"), Mapping) else {}
    clean_tags: dict[str, str] = {
        str(k).strip()[:64]: str(v).strip()[:160]
        for k, v in raw_tags.items()
        if str(k).strip() and str(v).strip()
    }
    clean_tags["aws_account_id"] = aws_account_id
    clean_tags["aws_region"] = region
    if resource_type:
        clean_tags["aws_resource_type"] = resource_type

    details = resource.get("details") if isinstance(resource.get("details"), Mapping) else {}
    identifiers: list[NormalizedAssetIdentifier] = []
    seen_ident: set[tuple[AssetIdentifierKind, str]] = set()

    def _add_ident(kind: AssetIdentifierKind, val: Any) -> None:
        text = str(val or "").strip()
        if text and (kind, text) not in seen_ident:
            seen_ident.add((kind, text))
            identifiers.append(NormalizedAssetIdentifier(kind=kind, value=text))

    env = _infer_environment(clean_tags, default_env)
    ip_address: str | None = None
    hostname: str | None = None
    asset_type = AssetType.CLOUD_RESOURCE
    asset_name = resource_id or f"aws-{aws_account_id}-{region}"

    if resource_type == "AWS_EC2_INSTANCE":
        asset_type = AssetType.HOST
        ec2 = (
            details.get("awsEc2Instance")
            if isinstance(details.get("awsEc2Instance"), Mapping)
            else {}
        )
        # resource.id is either instance ID (i-...) or ARN ending in instance/i-...
        instance_id = (
            resource_id.rsplit("/", 1)[-1] if resource_id.startswith("arn:") else resource_id
        )
        if instance_id:
            _add_ident(AssetIdentifierKind.CLOUD_INSTANCE_ID, instance_id)
        if resource_id.startswith("arn:"):
            _add_ident(AssetIdentifierKind.AWS_RESOURCE_ARN, resource_id)
        elif instance_id:
            _add_ident(
                AssetIdentifierKind.AWS_RESOURCE_ARN,
                f"arn:aws:ec2:{region}:{aws_account_id}:instance/{instance_id}",
            )

        private_ips = ec2.get("ipV4Addresses") if isinstance(ec2.get("ipV4Addresses"), list) else []
        for ip_val in private_ips:
            cleaned_ip = str(ip_val or "").strip()
            if cleaned_ip:
                _add_ident(AssetIdentifierKind.IP, cleaned_ip)
                if ip_address is None:
                    ip_address = cleaned_ip

        ipv6_addrs = ec2.get("ipV6Addresses") if isinstance(ec2.get("ipV6Addresses"), list) else []
        for ip6_val in ipv6_addrs:
            cleaned_ip6 = str(ip6_val or "").strip()
            if cleaned_ip6:
                _add_ident(AssetIdentifierKind.IP, cleaned_ip6)

        if ec2.get("vpcId"):
            clean_tags["aws_vpc_id"] = str(ec2["vpcId"]).strip()[:64]
        if ec2.get("subnetId"):
            clean_tags["aws_subnet_id"] = str(ec2["subnetId"]).strip()[:64]
        if ec2.get("platform"):
            clean_tags["aws_platform"] = str(ec2["platform"]).strip()[:64]

        ec2_name_tag = clean_tags.get("Name") or clean_tags.get("name")
        if ec2_name_tag:
            hostname = ec2_name_tag[:255]
            _add_ident(AssetIdentifierKind.HOSTNAME, ec2_name_tag)
            asset_name = f"{ec2_name_tag} ({instance_id})" if instance_id else ec2_name_tag
        else:
            asset_name = instance_id or resource_id

    elif resource_type == "AWS_ECR_CONTAINER_IMAGE":
        asset_type = AssetType.CONTAINER
        ecr = (
            details.get("awsEcrContainerImage")
            if isinstance(details.get("awsEcrContainerImage"), Mapping)
            else {}
        )
        repo_name = str(ecr.get("repositoryName") or "").strip()
        image_hash = str(ecr.get("imageHash") or "").strip()
        registry = str(ecr.get("registry") or aws_account_id).strip()
        raw_image_tags = ecr.get("imageTags") if isinstance(ecr.get("imageTags"), list) else []
        image_tags = [str(t).strip() for t in raw_image_tags if str(t).strip()]

        if not image_hash and "@" in resource_id:
            image_hash = resource_id.rsplit("@", 1)[-1].strip()
        if image_hash:
            _add_ident(AssetIdentifierKind.CONTAINER_IMAGE_DIGEST, image_hash)
        if resource_id:
            _add_ident(AssetIdentifierKind.AWS_RESOURCE_ARN, resource_id)

        short_digest = image_hash[:19] if image_hash else "unknown"
        canonical_cloud_id = (
            f"ecr:{registry}:{region}:{repo_name or 'repo'}@{image_hash or resource_id}"
        )
        _add_ident(AssetIdentifierKind.CLOUD_INSTANCE_ID, canonical_cloud_id)

        if repo_name:
            clean_tags["ecr_repository"] = repo_name[:160]
        if registry:
            clean_tags["ecr_registry"] = registry[:64]
        if image_tags:
            clean_tags["ecr_image_tags"] = ",".join(image_tags[:5])[:160]
        if ecr.get("architecture"):
            clean_tags["ecr_architecture"] = str(ecr["architecture"]).strip()[:32]
        if ecr.get("platform"):
            clean_tags["ecr_platform"] = str(ecr["platform"]).strip()[:64]

        if repo_name and image_tags:
            asset_name = f"{repo_name}:{image_tags[0]} ({short_digest})"
        elif repo_name:
            asset_name = f"{repo_name}@{short_digest}"
        else:
            asset_name = image_hash or resource_id

    elif resource_type == "AWS_LAMBDA_FUNCTION":
        asset_type = AssetType.CLOUD_RESOURCE
        fn = (
            details.get("awsLambdaFunction")
            if isinstance(details.get("awsLambdaFunction"), Mapping)
            else {}
        )
        fn_name = str(fn.get("functionName") or "").strip()
        if not fn_name and ":function:" in resource_id:
            fn_name = resource_id.split(":function:", 1)[1].split(":", 1)[0]
        if resource_id:
            _add_ident(AssetIdentifierKind.AWS_RESOURCE_ARN, resource_id)
        if fn_name:
            _add_ident(
                AssetIdentifierKind.CLOUD_INSTANCE_ID,
                f"lambda:{aws_account_id}:{region}:{fn_name}",
            )
            clean_tags["lambda_function"] = fn_name[:160]
        if fn.get("runtime"):
            clean_tags["lambda_runtime"] = str(fn["runtime"]).strip()[:64]
        if fn.get("version"):
            clean_tags["lambda_version"] = str(fn["version"]).strip()[:32]
        if fn.get("packageType"):
            clean_tags["lambda_package_type"] = str(fn["packageType"]).strip()[:32]
        if fn.get("codeSha256"):
            _add_ident(AssetIdentifierKind.CONTAINER_IMAGE_DIGEST, f"sha256:{fn['codeSha256']}")

        asset_name = f"lambda:{fn_name}" if fn_name else resource_id

    else:
        if resource_id:
            _add_ident(AssetIdentifierKind.AWS_RESOURCE_ARN, resource_id)
            _add_ident(AssetIdentifierKind.CLOUD_INSTANCE_ID, resource_id)

    asset = NormalizedAsset(
        name=asset_name[:160],
        asset_type=asset_type,
        environment=env,
        ip_address=ip_address,
        hostname=hostname,
        tags=tuple(sorted(clean_tags.items())),
        identifiers=tuple(identifiers),
    )
    return asset, resource_type or "AWS_RESOURCE"


def normalize_inspector_finding(
    raw_finding: Mapping[str, Any],
    *,
    default_region: str,
    config: Mapping[str, Any] | None = None,
) -> NormalizedFinding:
    """Normalize one AWS Inspector2 Finding dict (from ListFindings or EventBridge) without storing raw payload."""
    finding_arn = str(raw_finding.get("findingArn") or "").strip()
    if not finding_arn:
        raise ValueError("AWS Inspector2 finding is missing required 'findingArn'.")

    aws_account_id = str(raw_finding.get("awsAccountId") or "").strip() or "unknown"
    resources = raw_finding.get("resources")
    primary_resource: Mapping[str, Any] = (
        resources[0]
        if isinstance(resources, list) and resources and isinstance(resources[0], Mapping)
        else {}
    )
    region = str(primary_resource.get("region") or default_region).strip().lower()

    default_env_raw = str((config or {}).get("default_environment") or "prod").strip().lower()
    default_env = (
        Environment(default_env_raw)
        if default_env_raw in {e.value for e in Environment}
        else Environment.PROD
    )

    asset, resource_type = _normalize_resource_to_asset(
        resource=primary_resource,
        aws_account_id=aws_account_id,
        default_region=region,
        default_env=default_env,
    )

    severity, source_severity = _map_inspector_severity(raw_finding.get("severity"))
    state = _map_inspector_status(raw_finding.get("status"))

    now = datetime.now(UTC)
    first_seen = _parse_inspector_timestamp(raw_finding.get("firstObservedAt"), fallback=now)
    last_seen = _parse_inspector_timestamp(
        raw_finding.get("updatedAt") or raw_finding.get("lastObservedAt"),
        fallback=first_seen,
    )

    pkg_details = (
        raw_finding.get("packageVulnerabilityDetails")
        if isinstance(raw_finding.get("packageVulnerabilityDetails"), Mapping)
        else {}
    )
    vuln_id = str(pkg_details.get("vulnerabilityId") or "").strip()
    cve_id = vuln_id.upper() if vuln_id.upper().startswith("CVE-") else None
    cve_list: tuple[str, ...] = (cve_id,) if cve_id else ()

    cvss_score, cvss_vector = _extract_best_cvss(pkg_details.get("cvss"))

    inspector_score: float | None = None
    raw_inspector_score = raw_finding.get("inspectorScore")
    if raw_inspector_score is not None:
        try:
            inspector_score = round(float(raw_inspector_score), 1)
        except (TypeError, ValueError):
            inspector_score = None

    fix_available = str(raw_finding.get("fixAvailable") or "UNKNOWN").strip().upper()

    vulnerable_packages = (
        pkg_details.get("vulnerablePackages")
        if isinstance(pkg_details.get("vulnerablePackages"), list)
        else []
    )
    affected_summaries: list[str] = []
    fixed_versions: list[str] = []
    pkg_remediations: list[str] = []
    first_location: str | None = None

    for pkg in vulnerable_packages:
        if not isinstance(pkg, Mapping):
            continue
        pkg_name = str(pkg.get("name") or "").strip()
        pkg_ver = str(pkg.get("version") or "").strip()
        pkg_rel = str(pkg.get("release") or "").strip()
        pkg_mgr = str(pkg.get("packageManager") or "").strip()
        pkg_file = str(pkg.get("filePath") or "").strip()
        fixed_in = str(pkg.get("fixedInVersion") or "").strip()
        pkg_rem = str(pkg.get("remediation") or "").strip()

        full_ver = f"{pkg_ver}-{pkg_rel}" if pkg_ver and pkg_rel else pkg_ver
        if pkg_name:
            label = f"{pkg_name}@{full_ver}" if full_ver else pkg_name
            if pkg_mgr:
                label = f"{label} ({pkg_mgr})"
            affected_summaries.append(label)
            if first_location is None:
                first_location = pkg_file or label
        if fixed_in:
            fixed_entry = f"{pkg_name}:{fixed_in}" if pkg_name else fixed_in
            if fixed_entry not in fixed_versions:
                fixed_versions.append(fixed_entry)
        if pkg_rem and pkg_rem not in pkg_remediations:
            pkg_remediations.append(pkg_rem)

    remediation_obj = (
        raw_finding.get("remediation")
        if isinstance(raw_finding.get("remediation"), Mapping)
        else {}
    )
    recommendation_obj = (
        remediation_obj.get("recommendation")
        if isinstance(remediation_obj.get("recommendation"), Mapping)
        else {}
    )
    recommendation_text = str(recommendation_obj.get("text") or "").strip()

    remediation_parts: list[str] = []
    if recommendation_text:
        remediation_parts.append(recommendation_text)
    if pkg_remediations:
        remediation_parts.append("; ".join(pkg_remediations[:3]))
    if fixed_versions:
        remediation_parts.append(f"Fixed in: {', '.join(fixed_versions[:5])}")
    remediation_str = " | ".join(remediation_parts)[:2000] if remediation_parts else None

    title = str(raw_finding.get("title") or "").strip()
    if not title:
        title = f"{vuln_id or 'AWS Inspector2 Finding'} on {asset.name}"
    description = str(raw_finding.get("description") or "").strip() or None

    extra_refs: list[str] = [
        f"fix_available:{fix_available}",
        f"aws_account:{aws_account_id}",
        f"aws_region:{region}",
        f"resource_type:{resource_type}",
    ]
    if inspector_score is not None:
        extra_refs.append(f"inspector_score:{inspector_score:.1f}")
    if cvss_vector:
        extra_refs.append(f"cvss_vector:{cvss_vector}")
    for fv in fixed_versions[:5]:
        extra_refs.append(f"fixed_in:{fv}")
    for pkg_summary in affected_summaries[:5]:
        extra_refs.append(f"package:{pkg_summary}")

    evidence_parts: list[str] = [
        f"account={aws_account_id}",
        f"region={region}",
        f"resource_type={resource_type}",
        f"fix_available={fix_available}",
    ]
    if inspector_score is not None:
        evidence_parts.append(f"inspector_score={inspector_score:.1f}")
    if affected_summaries:
        evidence_parts.append(f"affected_packages={', '.join(affected_summaries[:5])}")
    if fixed_versions:
        evidence_parts.append(f"fixed_in={', '.join(fixed_versions[:5])}")
    evidence_summary = " | ".join(evidence_parts)[:2000]

    normalized_hash_basis: dict[str, Any] = {
        "source_finding_id": finding_arn,
        "aws_account_id": aws_account_id,
        "region": region,
        "resource_type": resource_type,
        "asset_name": asset.name,
        "cve_id": cve_id,
        "title": title,
        "severity": severity.value,
        "state": state.value,
        "cvss_score": cvss_score,
        "inspector_score": inspector_score,
        "fix_available": fix_available,
        "fixed_versions": fixed_versions,
        "affected_packages": affected_summaries,
        "last_seen": last_seen.isoformat(),
    }

    return NormalizedFinding(
        source_finding_id=finding_arn[:255],
        asset=asset,
        title=title[:300],
        severity=severity,
        source_severity=source_severity[:32],
        first_seen=first_seen,
        last_seen=last_seen,
        payload_sha256=compute_payload_sha256(normalized_hash_basis),
        cve_id=cve_id,
        cve_list=cve_list,
        plugin_id=None,
        description=description[:4000] if description else None,
        source_score=inspector_score if inspector_score is not None else cvss_score,
        cvss_score=cvss_score,
        remediation=remediation_str,
        location=first_location[:255] if first_location else None,
        evidence=evidence_summary,
        extra_references=tuple(extra_refs),
        state=state,
    )


class AwsInspectorConnector(BaseConnector):
    """AWS Inspector (Inspector2) read-only connector using cross-account IAM Role + ExternalId.

    Official AWS API endpoints used (REST-JSON / SigV4):
    - ``POST https://sts.{region}.amazonaws.com/`` (``sts:AssumeRole`` with ``ExternalId``)
    - ``POST https://inspector2.{region}.amazonaws.com/status/batch/get`` (``inspector2:BatchGetAccountStatus``)
    - ``POST https://inspector2.{region}.amazonaws.com/findings/list`` (``inspector2:ListFindings``)

    Security & serverless guarantees:
    - Never accepts or stores long-lived IAM user access keys in connector credentials.
    - Supports multiple AWS accounts and regions per connector.
    - Resumable pagination cursor persists ``(target_index, next_token, updated_since)`` in ``sync_runs.cursor``.
    - Marks ``CLOSED`` findings as ``fixed`` and ``SUPPRESSED`` findings as ``accepted_risk``.
    - Stores only normalized canonical records plus deterministic ``payload_sha256`` (never raw payloads).
    """

    connector_type = "aws_inspector"
    display_name = "AWS Inspector (Inspector2)"
    description = (
        "Pulls EC2, ECR container image, and Lambda package vulnerability findings across multiple "
        "AWS accounts and regions via cross-account IAM Role (ExternalId) and optional EventBridge push."
    )
    allowed_hosts = ("sts.amazonaws.com", "*.amazonaws.com")
    required_credential_fields = ("external_id",)
    optional_config_fields = (
        "accounts",
        "regions",
        "resource_types",
        "statuses",
        "page_size",
        "updated_since",
        "default_environment",
    )
    read_only_guidance = (
        "Create a read-only cross-account IAM role with inspector2:ListFindings and "
        "inspector2:BatchGetAccountStatus restricted by sts:ExternalId. Never provide IAM user keys."
    )

    def __init__(
        self,
        *,
        http_client: SafeVendorHttpClient | None = None,
        platform_credentials: AwsCredentials | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        dns_resolver: Callable[[str], list[str]] | None = None,
    ) -> None:
        self._injected_http_client = http_client
        self._injected_platform_credentials = platform_credentials
        self._transport = transport
        self._dns_resolver = dns_resolver

    def _get_http_client(self, *, timeout_seconds: float = 15.0) -> SafeVendorHttpClient:
        if self._injected_http_client is not None:
            return self._injected_http_client
        kwargs: dict[str, Any] = {
            "allowed_hosts": self.allowed_hosts,
            "timeout_seconds": timeout_seconds,
            "max_retries": 3,
            "transport": self._transport,
        }
        if self._dns_resolver is not None:
            kwargs["dns_resolver"] = self._dns_resolver
        return SafeVendorHttpClient(**kwargs)

    def _resolve_platform_credentials(self) -> AwsCredentials:
        """Load Kavach's platform STS caller credentials from runtime env/Settings (never from customer DB)."""
        if self._injected_platform_credentials is not None:
            return self._injected_platform_credentials

        access_key: str | None = None
        secret_key: str | None = None
        session_token: str | None = None

        try:
            settings = get_settings()
            if settings.aws_access_key_id is not None:
                access_key = settings.aws_access_key_id.get_secret_value().strip()
            if settings.aws_secret_access_key is not None:
                secret_key = settings.aws_secret_access_key.get_secret_value().strip()
            if settings.aws_session_token is not None:
                session_token = settings.aws_session_token.get_secret_value().strip() or None
        except Exception:  # noqa: S110
            pass

        access_key = access_key or os.environ.get("AWS_ACCESS_KEY_ID", "").strip()
        secret_key = secret_key or os.environ.get("AWS_SECRET_ACCESS_KEY", "").strip()
        session_token = session_token or (os.environ.get("AWS_SESSION_TOKEN", "").strip() or None)

        if not access_key or not secret_key:
            raise ConnectorError(
                "Kavach platform AWS STS credentials (AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY) "
                "are not configured on the server; cross-account AssumeRole cannot execute.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=503,
            )
        return AwsCredentials(
            access_key_id=access_key,
            secret_access_key=secret_key,
            session_token=session_token,
        )

    @classmethod
    def extract_targets(cls, config: Mapping[str, Any]) -> list[AwsInspectorTarget]:
        """Validate and flatten multi-account x multi-region configuration into ordered targets."""
        raw_accounts = config.get("accounts")
        if not isinstance(raw_accounts, list) or not raw_accounts:
            raise ConnectorError(
                "AWS Inspector2 config requires a non-empty 'accounts' list with 'account_id' and 'role_arn'.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=400,
            )

        raw_default_regions = config.get("regions")
        default_regions: list[str] = []
        if isinstance(raw_default_regions, list):
            for reg in raw_default_regions:
                if isinstance(reg, str) and reg.strip():
                    validated = validate_aws_region(reg)
                    if validated not in default_regions:
                        default_regions.append(validated)

        targets: list[AwsInspectorTarget] = []
        seen_targets: set[tuple[str, str, str]] = set()
        for idx, entry in enumerate(raw_accounts):
            if not isinstance(entry, Mapping):
                raise ConnectorError(
                    f"AWS Inspector2 config.accounts[{idx}] must be an object with 'account_id' and 'role_arn'.",
                    code=ErrorCode.CONNECTOR_AUTH_FAILED,
                    status_code=400,
                )
            account_id = validate_aws_account_id(str(entry.get("account_id") or ""))
            role_arn, _ = validate_aws_role_arn(
                str(entry.get("role_arn") or ""),
                expected_account_id=account_id,
            )
            entry_regions_raw = entry.get("regions")
            entry_regions: list[str] = []
            if isinstance(entry_regions_raw, list) and entry_regions_raw:
                for reg in entry_regions_raw:
                    if isinstance(reg, str) and reg.strip():
                        validated = validate_aws_region(reg)
                        if validated not in entry_regions:
                            entry_regions.append(validated)
            else:
                entry_regions = list(default_regions)

            if not entry_regions:
                raise ConnectorError(
                    f"AWS Inspector2 account '{account_id}' has no regions configured. "
                    "Set top-level 'regions' or per-account 'regions'.",
                    code=ErrorCode.CONNECTOR_AUTH_FAILED,
                    status_code=400,
                )

            for reg in entry_regions:
                key = (account_id, role_arn, reg)
                if key not in seen_targets:
                    seen_targets.add(key)
                    targets.append(
                        AwsInspectorTarget(account_id=account_id, role_arn=role_arn, region=reg)
                    )

        return targets

    @classmethod
    def _extract_resource_types(cls, config: Mapping[str, Any]) -> list[str]:
        raw = config.get("resource_types")
        if raw is None:
            return list(SUPPORTED_INSPECTOR_RESOURCE_TYPES)
        if not isinstance(raw, list) or not raw:
            raise ConnectorError(
                "AWS Inspector2 config.resource_types must be a non-empty list.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=400,
            )
        selected: list[str] = []
        for item in raw:
            val = str(item or "").strip().upper()
            if val not in SUPPORTED_INSPECTOR_RESOURCE_TYPES:
                allowed = ", ".join(SUPPORTED_INSPECTOR_RESOURCE_TYPES)
                raise ConnectorError(
                    f"Unsupported AWS Inspector2 resource_type '{val}'. Allowed: {allowed}.",
                    code=ErrorCode.CONNECTOR_AUTH_FAILED,
                    status_code=400,
                )
            if val not in selected:
                selected.append(val)
        return selected

    @classmethod
    def _extract_statuses(cls, config: Mapping[str, Any]) -> list[str]:
        raw = config.get("statuses")
        if raw is None:
            return list(SUPPORTED_INSPECTOR_STATUSES)
        if not isinstance(raw, list) or not raw:
            raise ConnectorError(
                "AWS Inspector2 config.statuses must be a non-empty list.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=400,
            )
        selected: list[str] = []
        for item in raw:
            val = str(item or "").strip().upper()
            if val not in SUPPORTED_INSPECTOR_STATUSES:
                allowed = ", ".join(SUPPORTED_INSPECTOR_STATUSES)
                raise ConnectorError(
                    f"Unsupported AWS Inspector2 status '{val}'. Allowed: {allowed}.",
                    code=ErrorCode.CONNECTOR_AUTH_FAILED,
                    status_code=400,
                )
            if val not in selected:
                selected.append(val)
        return selected

    def validate_credentials_and_config(
        self,
        credentials: Mapping[str, Any] | None,
        config: Mapping[str, Any] | None,
    ) -> None:
        """Enforce cross-account IAM Role + ExternalId policy; strictly reject long-lived IAM user keys."""
        if credentials is not None:
            forbidden_found = sorted(
                k
                for k in credentials
                if str(k).strip().lower() in FORBIDDEN_IAM_USER_CREDENTIAL_KEYS
            )
            if forbidden_found:
                raise ConnectorError(
                    "Long-lived AWS IAM user keys are forbidden for AWS Inspector2 connectors "
                    f"(rejected keys: {', '.join(forbidden_found)}). Use a cross-account IAM role with ExternalId.",
                    code=ErrorCode.CONNECTOR_AUTH_FAILED,
                    status_code=400,
                )
            validate_aws_external_id(str(credentials.get("external_id") or ""))
            raw_webhook_secret = credentials.get("webhook_secret")
            if raw_webhook_secret is not None and str(raw_webhook_secret).strip():
                if len(str(raw_webhook_secret).strip()) < MIN_WEBHOOK_SECRET_LENGTH:
                    raise ConnectorError(
                        f"AWS Inspector2 webhook_secret must be at least {MIN_WEBHOOK_SECRET_LENGTH} characters.",
                        code=ErrorCode.CONNECTOR_AUTH_FAILED,
                        status_code=400,
                    )

        if config is not None:
            forbidden_cfg = sorted(
                k for k in config if str(k).strip().lower() in FORBIDDEN_IAM_USER_CREDENTIAL_KEYS
            )
            if forbidden_cfg:
                raise ConnectorError(
                    "AWS credentials must never be placed in connector config "
                    f"(rejected keys: {', '.join(forbidden_cfg)}).",
                    code=ErrorCode.CONNECTOR_AUTH_FAILED,
                    status_code=400,
                )
            self.extract_targets(config)
            self._extract_resource_types(config)
            self._extract_statuses(config)

    async def _inspector_post(
        self,
        *,
        http_client: SafeVendorHttpClient,
        temp_creds: AwsCredentials,
        region: str,
        path: str,
        payload: Mapping[str, Any],
        deadline_monotonic: float | None = None,
    ) -> dict[str, Any]:
        """Sign and invoke a regional AWS Inspector2 REST-JSON endpoint via SafeVendorHttpClient."""
        validated_region = validate_aws_region(region)
        url = f"https://inspector2.{validated_region}.amazonaws.com{path}"
        body_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        headers = sign_aws_sigv4_headers(
            method="POST",
            url=url,
            service="inspector2",
            region=validated_region,
            credentials=temp_creds,
            body_bytes=body_bytes,
            content_type="application/json",
        )
        response = await http_client.request(
            "POST",
            url,
            headers=headers,
            content=body_bytes,
            deadline_monotonic=deadline_monotonic,
        )
        if response.status_code in (401, 403):
            raise ConnectorError(
                f"AWS Inspector2 rejected authorization in {validated_region} (HTTP {response.status_code}). "
                "Verify the cross-account role has inspector2:ListFindings and inspector2:BatchGetAccountStatus.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=502,
            )
        if response.status_code != 200:
            raise ConnectorError(
                f"AWS Inspector2 API {path} in {validated_region} failed with HTTP {response.status_code}.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
                status_code=502,
            )
        try:
            data = response.json()
        except ValueError as exc:
            raise ConnectorError(
                f"AWS Inspector2 API {path} in {validated_region} returned invalid JSON.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
                status_code=502,
            ) from exc
        if not isinstance(data, dict):
            raise ConnectorError(
                f"AWS Inspector2 API {path} in {validated_region} returned unexpected payload structure.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
                status_code=502,
            )
        return data

    async def validate_credentials(
        self,
        credentials: Mapping[str, Any],
        config: Mapping[str, Any],
        *,
        timeout_seconds: float = 10.0,
    ) -> ConnectorValidationResult:
        """Assume each configured account's read-only role with ExternalId and call BatchGetAccountStatus."""
        started = time.monotonic()
        self.validate_credentials_and_config(credentials, config)
        targets = self.extract_targets(config)
        external_id = str(credentials["external_id"]).strip()

        try:
            platform_creds = self._resolve_platform_credentials()
        except ConnectorError as exc:
            return ConnectorValidationResult(
                ok=False,
                message=exc.message,
                checked_host=f"sts.{targets[0].region}.amazonaws.com",
                latency_ms=int((time.monotonic() - started) * 1000),
            )

        http_client = self._get_http_client(timeout_seconds=timeout_seconds)
        # Validate one region per unique configured account
        checked_accounts: list[str] = []
        seen_accounts: set[str] = set()
        last_host = f"inspector2.{targets[0].region}.amazonaws.com"

        for target in targets:
            if target.account_id in seen_accounts:
                continue
            seen_accounts.add(target.account_id)
            last_host = f"inspector2.{target.region}.amazonaws.com"
            try:
                temp_creds = await assume_cross_account_role(
                    http_client=http_client,
                    platform_credentials=platform_creds,
                    role_arn=target.role_arn,
                    external_id=external_id,
                    region=target.region,
                )
                status_payload = await self._inspector_post(
                    http_client=http_client,
                    temp_creds=temp_creds,
                    region=target.region,
                    path="/status/batch/get",
                    payload={"accountIds": [target.account_id]},
                )
            except ConnectorError as exc:
                return ConnectorValidationResult(
                    ok=False,
                    message=exc.message,
                    checked_host=last_host,
                    latency_ms=int((time.monotonic() - started) * 1000),
                )

            accounts_resp = status_payload.get("accounts")
            state_label = "VERIFIED"
            if isinstance(accounts_resp, list) and accounts_resp:
                first_acct = accounts_resp[0]
                if isinstance(first_acct, Mapping):
                    state_obj = first_acct.get("state")
                    if isinstance(state_obj, Mapping) and state_obj.get("status"):
                        state_label = str(state_obj["status"]).strip().upper()
            checked_accounts.append(f"{target.account_id}@{target.region} ({state_label})")

        latency_ms = int((time.monotonic() - started) * 1000)
        return ConnectorValidationResult(
            ok=True,
            message=(
                f"Verified cross-account AWS Inspector2 read-only access for "
                f"{len(checked_accounts)} account(s): {', '.join(checked_accounts)}."
            ),
            checked_host=last_host,
            latency_ms=latency_ms,
        )

    async def start_or_resume(
        self,
        cursor: dict[str, Any] | None,
        credentials: Mapping[str, Any],
        config: Mapping[str, Any],
        *,
        deadline_monotonic: float,
    ) -> ConnectorBatch:
        """Pull one resumable page from AWS Inspector2 ListFindings across configured accounts and regions."""
        self.validate_credentials_and_config(credentials, config)
        targets = self.extract_targets(config)
        resource_types = self._extract_resource_types(config)
        statuses = self._extract_statuses(config)
        external_id = str(credentials["external_id"]).strip()

        page_size_raw = config.get("page_size", DEFAULT_PAGE_SIZE)
        try:
            page_size = max(1, min(int(page_size_raw), MAX_PAGE_SIZE))
        except (TypeError, ValueError):
            page_size = DEFAULT_PAGE_SIZE

        state_cursor = dict(cursor) if isinstance(cursor, dict) else {}
        target_index = int(state_cursor.get("target_index", 0) or 0)
        next_token = state_cursor.get("next_token")
        if next_token is not None:
            next_token = str(next_token).strip() or None

        updated_since_raw = state_cursor.get("updated_since")
        if updated_since_raw is None:
            updated_since_raw = config.get("updated_since", config.get("_last_success_epoch"))
        updated_since: int | None = None
        if updated_since_raw is not None:
            try:
                updated_since = int(float(updated_since_raw))
            except (TypeError, ValueError):
                updated_since = None

        if target_index >= len(targets):
            return ConnectorBatch(has_more=False, next_cursor=None)

        if remaining_budget_seconds(deadline_monotonic) <= 0.1:
            raise TimeoutError("Serverless time budget exhausted before AWS Inspector2 page fetch.")

        target = targets[target_index]
        platform_creds = self._resolve_platform_credentials()
        http_client = self._get_http_client(
            timeout_seconds=min(15.0, max(2.0, remaining_budget_seconds(deadline_monotonic)))
        )

        temp_creds = await assume_cross_account_role(
            http_client=http_client,
            platform_credentials=platform_creds,
            role_arn=target.role_arn,
            external_id=external_id,
            region=target.region,
            deadline_monotonic=deadline_monotonic,
        )

        filter_criteria: dict[str, Any] = {
            "findingStatus": [
                {"comparison": "EQUALS", "value": status_val} for status_val in statuses
            ],
            "resourceType": [
                {"comparison": "EQUALS", "value": rt_val} for rt_val in resource_types
            ],
        }
        if updated_since is not None and updated_since > 0:
            # AWS Inspector2 REST-JSON DateFilter expects Unix epoch seconds for startInclusive
            filter_criteria["updatedAt"] = [{"startInclusive": updated_since}]

        request_body: dict[str, Any] = {
            "maxResults": page_size,
            "filterCriteria": filter_criteria,
        }
        if next_token:
            request_body["nextToken"] = next_token

        response_data = await self._inspector_post(
            http_client=http_client,
            temp_creds=temp_creds,
            region=target.region,
            path="/findings/list",
            payload=request_body,
            deadline_monotonic=deadline_monotonic,
        )

        raw_findings = response_data.get("findings")
        if raw_findings is None:
            raw_findings = []
        if not isinstance(raw_findings, list):
            raise ConnectorError(
                f"AWS Inspector2 ListFindings in {target.region} returned non-list 'findings'.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
                status_code=502,
            )

        normalized_findings: list[NormalizedFinding] = []
        failed_count = 0
        errors: list[str] = []

        for idx, item in enumerate(raw_findings):
            if not isinstance(item, Mapping):
                failed_count += 1
                errors.append(
                    f"{target.account_id}/{target.region}[{idx}]: finding item is not a JSON object"
                )
                continue
            try:
                normalized_findings.append(
                    normalize_inspector_finding(
                        item,
                        default_region=target.region,
                        config=config,
                    )
                )
            except Exception as exc:
                failed_count += 1
                errors.append(f"{target.account_id}/{target.region}[{idx}]: {exc}")

        resp_next_token = response_data.get("nextToken")
        cleaned_next_token = str(resp_next_token).strip() if resp_next_token else None

        if cleaned_next_token:
            out_cursor: dict[str, Any] | None = {
                "connector": self.connector_type,
                "target_index": target_index,
                "next_token": cleaned_next_token,
                "updated_since": updated_since,
                "active_account_id": target.account_id,
                "active_region": target.region,
            }
            has_more = True
        elif target_index + 1 < len(targets):
            next_target = targets[target_index + 1]
            out_cursor = {
                "connector": self.connector_type,
                "target_index": target_index + 1,
                "next_token": None,
                "updated_since": updated_since,
                "active_account_id": next_target.account_id,
                "active_region": next_target.region,
            }
            has_more = True
        else:
            out_cursor = None
            has_more = False

        batch_hash = compute_payload_sha256(
            {
                "connector": self.connector_type,
                "account_id": target.account_id,
                "region": target.region,
                "finding_hashes": [f.payload_sha256 for f in normalized_findings],
                "next_token": cleaned_next_token,
            }
        )

        return ConnectorBatch(
            findings=tuple(normalized_findings),
            next_cursor=out_cursor,
            has_more=has_more,
            failed_count=failed_count,
            errors=tuple(errors[:10]),
            batch_payload_sha256=batch_hash,
        )
