from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx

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
from app.core.errors import ConnectorError, ErrorCode
from app.models.asset import AssetType, Environment
from app.models.connector import AssetIdentifierKind, FindingSourceState
from app.models.scan import Severity

# Official Microsoft Defender commercial API hosts (explicit SSRF allowlist; no wildcards)
ENTRA_LOGIN_HOST = "login.microsoftonline.com"
AZURE_MANAGEMENT_HOST = "management.azure.com"
ALLOWED_DEFENDER_SECURITY_HOSTS: tuple[str, ...] = (
    "api.security.microsoft.com",
    "api-us.security.microsoft.com",
    "api-eu.security.microsoft.com",
    "api-uk.security.microsoft.com",
    "api.securitycenter.microsoft.com",
)
DEFAULT_SECURITY_API_BASE_URL = "https://api.security.microsoft.com"

# Official API versions verified against learn.microsoft.com
ARM_SUBSCRIPTIONS_API_VERSION = "2022-12-01"
AZURE_RESOURCE_GRAPH_API_VERSION = "2024-04-01"
ARG_MAX_SUBSCRIPTIONS_PER_QUERY = 1000
ARG_DEFAULT_PAGE_SIZE = 500
ARG_MAX_PAGE_SIZE = 1000

DEFENDER_SOURCE_CLOUD = "defender_cloud"
DEFENDER_SOURCE_ENDPOINT = "defender_endpoint"
SUPPORTED_DEFENDER_SOURCES: tuple[str, ...] = (
    DEFENDER_SOURCE_CLOUD,
    DEFENDER_SOURCE_ENDPOINT,
)

ENDPOINT_MODE_EXPORT = "software_vulnerabilities_by_machine"
ENDPOINT_MODE_ODATA = "machines_vulnerabilities"
SUPPORTED_ENDPOINT_MODES: tuple[str, ...] = (
    ENDPOINT_MODE_EXPORT,
    ENDPOINT_MODE_ODATA,
)

UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
AZURE_SUB_RG_RE = re.compile(
    r"/subscriptions/([^/]+)(?:/resourcegroups/([^/]+))?",
    re.IGNORECASE,
)

# Azure Resource Graph KQL for Defender for Cloud vulnerability sub-assessments enriched with resource tags.
# Note: Tenants using recommendation-level `microsoft.security/cvedetails` schemas expose CVE details
# under `properties.additionalData.cve` when available.
DEFENDER_CLOUD_SUBASSESSMENTS_KQL = (
    "securityresources "
    "| where type == 'microsoft.security/assessments/subassessments' "
    "| extend targetResourceId = tolower(tostring(coalesce("
    "properties.resourceDetails.id, "
    "properties.resourceDetails.Id, "
    "properties.resourceDetails.ResourceId, "
    "id))) "
    "| join kind=leftouter ("
    "resources "
    "| project targetResourceId = tolower(id), resourceTags = tags, resourceName = name, resourceType = type"
    ") on targetResourceId "
    "| project id, name, subscriptionId, resourceGroup, "
    "resourceId = targetResourceId, resourceName, resourceType, resourceTags, properties"
)


@dataclass(slots=True)
class _CachedBearerToken:
    access_token: str
    expires_at_monotonic: float


class EntraTokenProvider:
    """In-memory OAuth 2.0 Client Credentials token provider for Microsoft Entra ID.

    Acquires separate scoped bearer tokens for:
    - Azure Resource Manager / Resource Graph (``https://management.azure.com/.default``)
    - Microsoft Defender for Endpoint / TVM (``https://api.security.microsoft.com/.default``)

    Refreshes tokens automatically 60 seconds before expiry or immediately when forced after HTTP 401.
    Never logs client secrets or bearer tokens.
    """

    def __init__(
        self,
        *,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        http_client: SafeVendorHttpClient,
    ) -> None:
        self._tenant_id = _validate_uuid(tenant_id, field_name="tenant_id")
        self._client_id = _validate_uuid(client_id, field_name="client_id")
        cleaned_secret = client_secret.strip()
        if not cleaned_secret:
            raise ConnectorError(
                "Entra ID client_secret is required.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=400,
            )
        self._client_secret = cleaned_secret
        self._http = http_client
        self._cache: dict[str, _CachedBearerToken] = {}

    async def get_token(
        self,
        scope: str,
        *,
        force_refresh: bool = False,
        deadline_monotonic: float | None = None,
    ) -> str:
        cached = self._cache.get(scope)
        now = time.monotonic()
        if not force_refresh and cached is not None and now < cached.expires_at_monotonic:
            return cached.access_token

        token_url = f"https://{ENTRA_LOGIN_HOST}/{self._tenant_id}/oauth2/v2.0/token"
        form_bytes = urlencode(
            {
                "grant_type": "client_credentials",
                "client_id": self._client_id,
                "client_secret": self._client_secret,
                "scope": scope,
            }
        ).encode("utf-8")

        response = await self._http.request(
            "POST",
            token_url,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            content=form_bytes,
            deadline_monotonic=deadline_monotonic,
        )

        if response.status_code != 200:
            err_code = "invalid_client"
            try:
                err_body = response.json()
                if isinstance(err_body, Mapping) and err_body.get("error"):
                    err_code = str(err_body["error"])
            except Exception:  # noqa: S110
                pass
            raise ConnectorError(
                f"Microsoft Entra ID token acquisition failed for scope '{scope}' "
                f"(HTTP {response.status_code}: {err_code}). Verify tenant_id, client_id, client_secret, "
                "and admin consent.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=502,
            )

        try:
            payload = response.json()
        except ValueError as exc:
            raise ConnectorError(
                "Microsoft Entra ID token endpoint returned invalid JSON.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=502,
            ) from exc

        access_token = (
            str(payload.get("access_token") or "").strip() if isinstance(payload, Mapping) else ""
        )
        if not access_token:
            raise ConnectorError(
                "Microsoft Entra ID token response was missing 'access_token'.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=502,
            )

        raw_expires = payload.get("expires_in", 3600) if isinstance(payload, Mapping) else 3600
        try:
            expires_in = max(120, int(raw_expires))
        except (TypeError, ValueError):
            expires_in = 3600

        # Refresh 60 seconds prior to token expiration
        self._cache[scope] = _CachedBearerToken(
            access_token=access_token,
            expires_at_monotonic=time.monotonic() + max(30, expires_in - 60),
        )
        return access_token


def build_microsoft_defender_permissions_guide() -> dict[str, Any]:
    """Return exact minimum read-only RBAC and Entra ID Application permissions for UI/docs."""
    return {
        "auth_method": "Microsoft Entra ID App Registration (OAuth 2.0 Client Credentials)",
        "defender_for_cloud": {
            "scope": "https://management.azure.com/.default",
            "azure_rbac_roles": [
                {
                    "role": "Security Reader",
                    "scope": "Management Group or target Subscriptions",
                    "purpose": "Read Defender for Cloud vulnerability sub-assessments via Azure Resource Graph.",
                },
                {
                    "role": "Reader",
                    "scope": "Management Group or target Subscriptions (optional for resource tags)",
                    "purpose": "Read Azure subscription list, resource groups, and resource tags.",
                },
            ],
        },
        "defender_vulnerability_management": {
            "scope": "https://api.security.microsoft.com/.default",
            "entra_application_permissions": [
                {
                    "api": "WindowsDefenderATP (Microsoft Defender for Endpoint)",
                    "permission": "Vulnerability.Read.All",
                    "type": "Application",
                    "admin_consent_required": True,
                    "purpose": "Read machine and software vulnerability assessments.",
                },
                {
                    "api": "WindowsDefenderATP (Microsoft Defender for Endpoint)",
                    "permission": "Machine.Read.All",
                    "type": "Application",
                    "admin_consent_required": True,
                    "purpose": "Read device metadata, OS platform, and RBAC device groups.",
                },
            ],
        },
    }


def _validate_uuid(value: str, *, field_name: str) -> str:
    cleaned = value.strip()
    if not UUID_RE.match(cleaned):
        raise ConnectorError(
            f"Invalid Microsoft '{field_name}'. Expected a standard UUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx).",
            code=ErrorCode.CONNECTOR_AUTH_FAILED,
            status_code=400,
        )
    return cleaned.lower()


def _parse_timestamp(value: Any, *, fallback: datetime) -> datetime:
    if value is None:
        return fallback
    if isinstance(value, int | float):
        numeric = float(value)
        if numeric > 1e12:
            numeric /= 1000.0
        try:
            return datetime.fromtimestamp(numeric, tz=UTC)
        except (OSError, OverflowError, ValueError):
            return fallback
    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            return fallback
        try:
            parsed = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
            return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        except ValueError:
            return fallback
    return fallback


def _map_defender_severity(raw_severity: Any) -> tuple[Severity, str]:
    label = str(raw_severity or "Informational").strip()
    upper = label.upper()
    mapping = {
        "CRITICAL": Severity.CRITICAL,
        "HIGH": Severity.HIGH,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
        "INFORMATIONAL": Severity.INFO,
        "INFO": Severity.INFO,
        "NONE": Severity.INFO,
    }
    return mapping.get(upper, Severity.INFO), (label[:32] or "Informational")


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


def _parse_azure_subscription_and_rg(resource_id: str) -> tuple[str | None, str | None]:
    match = AZURE_SUB_RG_RE.search(resource_id or "")
    if not match:
        return None, None
    sub = match.group(1).strip() if match.group(1) else None
    rg = match.group(2).strip() if match.group(2) else None
    return sub, rg


def _extract_cloud_cvss(additional_data: Mapping[str, Any]) -> float | None:
    """Extract preferred CVSS base score from Defender for Cloud ``additionalData.cvss``."""
    raw_cvss = additional_data.get("cvss")
    if isinstance(raw_cvss, int | float):
        return round(float(raw_cvss), 1)
    if isinstance(raw_cvss, Mapping):
        for ver in ("3.1", "3.0", "4.0", "2.0"):
            entry = raw_cvss.get(ver)
            if isinstance(entry, Mapping) and entry.get("base") is not None:
                try:
                    return round(float(entry["base"]), 1)
                except (TypeError, ValueError):
                    pass
            elif isinstance(entry, int | float):
                return round(float(entry), 1)
        for entry in raw_cvss.values():
            if isinstance(entry, Mapping) and entry.get("base") is not None:
                try:
                    return round(float(entry["base"]), 1)
                except (TypeError, ValueError):
                    pass
    raw_single = additional_data.get("cvssScore")
    if raw_single is not None:
        try:
            return round(float(raw_single), 1)
        except (TypeError, ValueError):
            return None
    return None


def _extract_cloud_cves(
    additional_data: Mapping[str, Any], display_name: str, sub_id: str
) -> list[str]:
    cves: list[str] = []
    raw_cve = additional_data.get("cve")
    if isinstance(raw_cve, list):
        for item in raw_cve:
            if isinstance(item, Mapping):
                candidate = str(item.get("title") or item.get("id") or "").strip().upper()
            else:
                candidate = str(item or "").strip().upper()
            for found in CVE_RE.findall(candidate):
                up = found.upper()
                if up not in cves:
                    cves.append(up)
    elif isinstance(raw_cve, str):
        for found in CVE_RE.findall(raw_cve):
            up = found.upper()
            if up not in cves:
                cves.append(up)

    if not cves:
        for text_source in (display_name, sub_id):
            for found in CVE_RE.findall(text_source):
                up = found.upper()
                if up not in cves:
                    cves.append(up)
    return cves


def normalize_defender_cloud_subassessment(
    row: Mapping[str, Any],
    *,
    config: Mapping[str, Any] | None = None,
) -> NormalizedFinding:
    """Normalize one Azure Resource Graph Defender for Cloud sub-assessment row without raw payload storage."""
    subassessment_id = str(row.get("id") or "").strip()
    if not subassessment_id:
        raise ValueError("Defender for Cloud sub-assessment row is missing 'id'.")

    props = row.get("properties") if isinstance(row.get("properties"), Mapping) else {}
    status_obj = props.get("status") if isinstance(props.get("status"), Mapping) else {}
    additional = (
        props.get("additionalData") if isinstance(props.get("additionalData"), Mapping) else {}
    )
    resource_details = (
        props.get("resourceDetails") if isinstance(props.get("resourceDetails"), Mapping) else {}
    )

    # Resolve target Azure Resource ID (strip Defender sub-assessment suffix if needed)
    raw_resource_id = str(
        row.get("resourceId")
        or resource_details.get("id")
        or resource_details.get("Id")
        or resource_details.get("ResourceId")
        or ""
    ).strip()
    if not raw_resource_id:
        if "/providers/microsoft.security/" in subassessment_id.lower():
            idx = subassessment_id.lower().index("/providers/microsoft.security/")
            raw_resource_id = subassessment_id[:idx]
        else:
            raw_resource_id = subassessment_id
    normalized_resource_id = raw_resource_id.lower()

    parsed_sub, parsed_rg = _parse_azure_subscription_and_rg(raw_resource_id)
    subscription_id = str(row.get("subscriptionId") or parsed_sub or "").strip().lower()
    resource_group = str(row.get("resourceGroup") or parsed_rg or "").strip()
    resource_type = str(row.get("resourceType") or "").strip().lower()
    resource_name = str(row.get("resourceName") or "").strip()
    if not resource_name and "/" in raw_resource_id:
        resource_name = raw_resource_id.rstrip("/").rsplit("/", 1)[-1]

    # Collect resource tags (Azure tags + subscription/resource group context)
    clean_tags: dict[str, str] = {"defender_source": DEFENDER_SOURCE_CLOUD}
    raw_tags = row.get("resourceTags")
    if isinstance(raw_tags, Mapping):
        for k, v in raw_tags.items():
            ck = str(k).strip()[:64]
            cv = str(v).strip()[:160]
            if ck and cv:
                clean_tags[ck] = cv
    if subscription_id:
        clean_tags["azure_subscription_id"] = subscription_id[:64]
    if resource_group:
        clean_tags["azure_resource_group"] = resource_group[:128]
    if resource_type:
        clean_tags["azure_resource_type"] = resource_type[:128]
    category = str(props.get("category") or "").strip()
    if category:
        clean_tags["defender_category"] = category[:64]

    # Determine canonical asset type and correlation identifiers
    image_digest = str(
        additional.get("imageDigest") or additional.get("image_digest") or ""
    ).strip()
    repo_name = str(additional.get("repositoryName") or additional.get("repository") or "").strip()
    if repo_name:
        clean_tags["acr_repository"] = repo_name[:128]

    identifiers: list[NormalizedAssetIdentifier] = [
        NormalizedAssetIdentifier(
            kind=AssetIdentifierKind.AZURE_RESOURCE_ID,
            value=normalized_resource_id[:512],
        )
    ]
    hostname: str | None = None

    if image_digest or "containerregistry" in resource_type or "kubernetes" in resource_type:
        asset_type = AssetType.CONTAINER
        if image_digest:
            identifiers.append(
                NormalizedAssetIdentifier(
                    kind=AssetIdentifierKind.CONTAINER_IMAGE_DIGEST,
                    value=image_digest[:512],
                )
            )
            short_digest = image_digest[:19]
            asset_name = f"{repo_name or resource_name}@{short_digest}"
        else:
            asset_name = resource_name or normalized_resource_id
    elif "virtualmachines" in resource_type or "hybridcompute/machines" in resource_type:
        asset_type = AssetType.HOST
        asset_name = resource_name or normalized_resource_id
        if resource_name:
            hostname = resource_name[:255]
            identifiers.append(
                NormalizedAssetIdentifier(
                    kind=AssetIdentifierKind.HOSTNAME,
                    value=resource_name[:255],
                )
            )
            identifiers.append(
                NormalizedAssetIdentifier(
                    kind=AssetIdentifierKind.CLOUD_INSTANCE_ID,
                    value=resource_name[:255],
                )
            )
    else:
        asset_type = AssetType.CLOUD_RESOURCE
        asset_name = resource_name or normalized_resource_id

    default_env_raw = str((config or {}).get("default_environment") or "prod").strip().lower()
    default_env = (
        Environment(default_env_raw)
        if default_env_raw in {e.value for e in Environment}
        else Environment.PROD
    )
    asset = NormalizedAsset(
        name=asset_name[:160],
        asset_type=asset_type,
        environment=_infer_environment(clean_tags, default_env),
        hostname=hostname,
        tags=tuple(sorted(clean_tags.items())),
        identifiers=tuple(identifiers),
    )

    display_name = str(props.get("displayName") or row.get("name") or "").strip()
    vuln_sub_id = str(props.get("id") or row.get("name") or "").strip()
    cves = _extract_cloud_cves(additional, display_name, vuln_sub_id)
    primary_cve = cves[0] if cves else None
    cvss_score = _extract_cloud_cvss(additional)
    severity, source_severity = _map_defender_severity(status_obj.get("severity"))

    # Status code mapping: Healthy -> FIXED, NotApplicable -> SUPPRESSED, Unhealthy -> OPEN
    status_code = str(status_obj.get("code") or "Unhealthy").strip().upper()
    if status_code == "HEALTHY":
        state = FindingSourceState.FIXED
        fix_status = "FIXED"
    elif status_code == "NOTAPPLICABLE":
        state = FindingSourceState.SUPPRESSED
        fix_status = "NOT_APPLICABLE"
    else:
        state = FindingSourceState.OPEN
        patchable = additional.get("patchable")
        if patchable is True or str(patchable).strip().lower() == "true":
            fix_status = "FIX_AVAILABLE"
        elif patchable is False or str(patchable).strip().lower() == "false":
            fix_status = "NO_FIX_AVAILABLE"
        else:
            fix_status = "OPEN"

    # Extract affected software / version metadata
    software_entries: list[str] = []
    sw_name = str(
        additional.get("softwareName")
        or additional.get("productName")
        or additional.get("packageName")
        or ""
    ).strip()
    sw_ver = str(
        additional.get("softwareVersion")
        or additional.get("productVersion")
        or additional.get("installedVersion")
        or ""
    ).strip()
    sw_vendor = str(additional.get("softwareVendor") or additional.get("vendorName") or "").strip()
    if sw_name:
        label = f"{sw_vendor}:{sw_name}" if sw_vendor else sw_name
        if sw_ver:
            label = f"{label}@{sw_ver}"
        software_entries.append(label)
    raw_sw_list = additional.get("affectedSoftware")
    if isinstance(raw_sw_list, list):
        for sw in raw_sw_list[:5]:
            if isinstance(sw, Mapping):
                n = str(sw.get("name") or sw.get("softwareName") or "").strip()
                v = str(sw.get("version") or sw.get("softwareVersion") or "").strip()
                if n:
                    software_entries.append(f"{n}@{v}" if v else n)
            elif str(sw or "").strip():
                software_entries.append(str(sw).strip())

    remediation = str(props.get("remediation") or "").strip() or None
    description = str(props.get("description") or props.get("impact") or "").strip() or None
    now = datetime.now(UTC)
    observed = _parse_timestamp(
        props.get("timeGenerated") or additional.get("publishedTime"),
        fallback=now,
    )

    title = display_name or (
        f"{primary_cve} on {asset.name}" if primary_cve else f"Defender for Cloud {vuln_sub_id}"
    )
    source_finding_id = f"mdc:{subassessment_id.lower()}"[:255]

    extra_refs: list[str] = [
        f"defender_source:{DEFENDER_SOURCE_CLOUD}",
        f"fix_status:{fix_status}",
    ]
    if subscription_id:
        extra_refs.append(f"azure_subscription:{subscription_id}")
    if resource_group:
        extra_refs.append(f"azure_resource_group:{resource_group}")
    if vuln_sub_id:
        extra_refs.append(f"mdc_subassessment:{vuln_sub_id}")
    for sw_label in software_entries[:5]:
        extra_refs.append(f"software:{sw_label}")

    evidence_parts = [
        f"source={DEFENDER_SOURCE_CLOUD}",
        f"subscription={subscription_id or 'unknown'}",
        f"resource_group={resource_group or 'unknown'}",
        f"status_code={status_code}",
        f"fix_status={fix_status}",
    ]
    if software_entries:
        evidence_parts.append(f"affected_software={', '.join(software_entries[:5])}")
    if image_digest:
        evidence_parts.append(f"image_digest={image_digest}")
    evidence_summary = " | ".join(evidence_parts)[:2000]

    hash_basis: dict[str, Any] = {
        "source_finding_id": source_finding_id,
        "resource_id": normalized_resource_id,
        "subscription_id": subscription_id,
        "resource_group": resource_group,
        "cves": cves,
        "cvss_score": cvss_score,
        "severity": severity.value,
        "state": state.value,
        "fix_status": fix_status,
        "software": software_entries,
        "observed": observed.isoformat(),
    }

    return NormalizedFinding(
        source_finding_id=source_finding_id,
        asset=asset,
        title=title[:300],
        severity=severity,
        source_severity=source_severity,
        first_seen=observed,
        last_seen=observed,
        payload_sha256=compute_payload_sha256(hash_basis),
        cve_id=primary_cve,
        cve_list=tuple(cves),
        description=description[:4000] if description else None,
        source_score=cvss_score,
        cvss_score=cvss_score,
        remediation=remediation[:2000] if remediation else None,
        location=(software_entries[0][:255] if software_entries else None),
        evidence=evidence_summary,
        extra_references=tuple(extra_refs),
        state=state,
    )


def normalize_defender_endpoint_vulnerability(
    record: Mapping[str, Any],
    *,
    config: Mapping[str, Any] | None = None,
) -> NormalizedFinding:
    """Normalize one Microsoft Defender Vulnerability Management / MDE vulnerability record.

    Supports both official schemas:
    - ``GET /api/machines/SoftwareVulnerabilitiesByMachine`` (``deviceId``, ``deviceName``, ``softwareName``,
      ``softwareVendor``, ``softwareVersion``, ``cveId``, ``vulnerabilitySeverityLevel``,
      ``recommendedSecurityUpdate``, ``recommendedSecurityUpdateId``, ``rbacGroupName``, ``osPlatform``, ``diskPaths``)
    - ``GET /api/vulnerabilities/machinesVulnerabilities`` (``machineId``, ``productName``, ``productVendor``,
      ``productVersion``, ``cveId``, ``severity``, ``fixingKbId``)
    """
    device_id = str(record.get("deviceId") or record.get("machineId") or "").strip()
    cve_raw = str(record.get("cveId") or "").strip().upper()
    if not device_id or not cve_raw:
        raise ValueError(
            "Defender Endpoint vulnerability record is missing 'deviceId'/'machineId' or 'cveId'."
        )

    device_name = str(record.get("deviceName") or record.get("computerDnsName") or "").strip()
    software_name = str(record.get("softwareName") or record.get("productName") or "").strip()
    software_vendor = str(record.get("softwareVendor") or record.get("productVendor") or "").strip()
    software_version = str(
        record.get("softwareVersion") or record.get("productVersion") or ""
    ).strip()
    os_platform = str(record.get("osPlatform") or "").strip()
    os_version = str(record.get("osVersion") or "").strip()
    rbac_group = str(record.get("rbacGroupName") or "").strip()
    azure_resource_id = str(record.get("azureResourceId") or "").strip()
    subscription_id = str(record.get("subscriptionId") or "").strip().lower()
    resource_group = str(record.get("resourceGroup") or "").strip()
    if azure_resource_id and (not subscription_id or not resource_group):
        parsed_sub, parsed_rg = _parse_azure_subscription_and_rg(azure_resource_id)
        subscription_id = subscription_id or (parsed_sub.lower() if parsed_sub else "")
        resource_group = resource_group or (parsed_rg or "")

    clean_tags: dict[str, str] = {"defender_source": DEFENDER_SOURCE_ENDPOINT}
    if os_platform:
        clean_tags["os_platform"] = os_platform[:64]
    if os_version:
        clean_tags["os_version"] = os_version[:64]
    if rbac_group:
        clean_tags["rbac_group"] = rbac_group[:128]
    if subscription_id:
        clean_tags["azure_subscription_id"] = subscription_id[:64]
    if resource_group:
        clean_tags["azure_resource_group"] = resource_group[:128]

    raw_device_tags = record.get("machineTags") or record.get("deviceTags") or record.get("tags")
    if isinstance(raw_device_tags, Mapping):
        for k, v in raw_device_tags.items():
            ck = str(k).strip()[:64]
            cv = str(v).strip()[:160]
            if ck and cv:
                clean_tags[ck] = cv
    elif isinstance(raw_device_tags, list):
        cleaned_list = [str(item).strip() for item in raw_device_tags if str(item or "").strip()]
        if cleaned_list:
            clean_tags["device_tags"] = ",".join(cleaned_list[:8])[:160]

    identifiers: list[NormalizedAssetIdentifier] = [
        NormalizedAssetIdentifier(
            kind=AssetIdentifierKind.MDE_DEVICE_ID,
            value=device_id[:255],
        )
    ]
    hostname: str | None = None
    if device_name:
        hostname = device_name[:255]
        if "." in device_name:
            identifiers.append(
                NormalizedAssetIdentifier(
                    kind=AssetIdentifierKind.FQDN, value=device_name.lower()[:255]
                )
            )
            short_host = device_name.split(".", 1)[0].strip()
            if short_host:
                identifiers.append(
                    NormalizedAssetIdentifier(
                        kind=AssetIdentifierKind.HOSTNAME, value=short_host.lower()[:255]
                    )
                )
        else:
            identifiers.append(
                NormalizedAssetIdentifier(
                    kind=AssetIdentifierKind.HOSTNAME, value=device_name.lower()[:255]
                )
            )
    if azure_resource_id:
        identifiers.append(
            NormalizedAssetIdentifier(
                kind=AssetIdentifierKind.AZURE_RESOURCE_ID,
                value=azure_resource_id.lower()[:512],
            )
        )

    default_env_raw = str((config or {}).get("default_environment") or "prod").strip().lower()
    default_env = (
        Environment(default_env_raw)
        if default_env_raw in {e.value for e in Environment}
        else Environment.PROD
    )

    asset = NormalizedAsset(
        name=(device_name or f"mde-{device_id}")[:160],
        asset_type=AssetType.HOST,
        environment=_infer_environment(clean_tags, default_env),
        hostname=hostname,
        tags=tuple(sorted(clean_tags.items())),
        identifiers=tuple(identifiers),
    )

    raw_sev = record.get("vulnerabilitySeverityLevel") or record.get("severity")
    severity, source_severity = _map_defender_severity(raw_sev)

    cvss_score: float | None = None
    raw_cvss = record.get("cvssScore")
    if raw_cvss is not None:
        try:
            cvss_score = round(float(raw_cvss), 1)
        except (TypeError, ValueError):
            cvss_score = None

    rec_update = str(record.get("recommendedSecurityUpdate") or "").strip()
    rec_update_id = str(
        record.get("recommendedSecurityUpdateId") or record.get("fixingKbId") or ""
    ).strip()

    raw_status = str(record.get("status") or "Active").strip().upper()
    if raw_status in ("FIXED", "RESOLVED", "REMEDIATED", "CLOSED"):
        state = FindingSourceState.FIXED
        fix_status = "FIXED"
    elif raw_status in ("MITIGATED", "SUPPRESSED", "EXCEPTION"):
        state = FindingSourceState.SUPPRESSED
        fix_status = "MITIGATED"
    else:
        state = FindingSourceState.OPEN
        fix_status = "FIX_AVAILABLE" if (rec_update or rec_update_id) else "NO_FIX_AVAILABLE"

    software_label = ""
    if software_name:
        software_label = f"{software_vendor}:{software_name}" if software_vendor else software_name
        if software_version:
            software_label = f"{software_label}@{software_version}"

    disk_paths = record.get("diskPaths")
    first_path: str | None = None
    if isinstance(disk_paths, list) and disk_paths:
        first_path = str(disk_paths[0] or "").strip() or None

    remediation_parts: list[str] = []
    if rec_update:
        remediation_parts.append(rec_update)
    if rec_update_id:
        remediation_parts.append(f"Update/KB ID: {rec_update_id}")
    remediation = " | ".join(remediation_parts)[:2000] if remediation_parts else None

    now = datetime.now(UTC)
    first_seen = _parse_timestamp(record.get("firstSeenTimestamp"), fallback=now)
    last_seen = _parse_timestamp(record.get("lastSeenTimestamp"), fallback=first_seen)

    record_id = str(record.get("id") or "").strip()
    if record_id:
        source_finding_id = f"mde:{record_id}"[:255]
    else:
        source_finding_id = f"mde:{device_id}:{cve_raw}:{software_name}:{software_version}"[:255]

    cve_id = cve_raw if cve_raw.startswith("CVE-") else None
    cve_list: tuple[str, ...] = (cve_id,) if cve_id else ()
    title = (
        f"{cve_raw} - {software_name} ({software_version})"
        if software_name and software_version
        else (f"{cve_raw} - {software_name}" if software_name else cve_raw)
    )

    exploitability = str(record.get("exploitabilityLevel") or "").strip()
    extra_refs: list[str] = [
        f"defender_source:{DEFENDER_SOURCE_ENDPOINT}",
        f"fix_status:{fix_status}",
    ]
    if software_label:
        extra_refs.append(f"software:{software_label}")
    if rec_update_id:
        extra_refs.append(f"fixing_kb:{rec_update_id}")
    if exploitability:
        extra_refs.append(f"exploitability:{exploitability}")
    if subscription_id:
        extra_refs.append(f"azure_subscription:{subscription_id}")
    if resource_group:
        extra_refs.append(f"azure_resource_group:{resource_group}")

    evidence_parts = [
        f"source={DEFENDER_SOURCE_ENDPOINT}",
        f"device_id={device_id}",
        f"fix_status={fix_status}",
    ]
    if software_label:
        evidence_parts.append(f"affected_software={software_label}")
    if rec_update_id:
        evidence_parts.append(f"fixing_kb={rec_update_id}")
    if os_platform:
        evidence_parts.append(f"os={os_platform} {os_version}".strip())
    if rbac_group:
        evidence_parts.append(f"rbac_group={rbac_group}")
    evidence_summary = " | ".join(evidence_parts)[:2000]

    hash_basis: dict[str, Any] = {
        "source_finding_id": source_finding_id,
        "device_id": device_id,
        "device_name": device_name,
        "cve_id": cve_raw,
        "cvss_score": cvss_score,
        "severity": severity.value,
        "software": software_label,
        "fix_status": fix_status,
        "fixing_kb": rec_update_id,
        "state": state.value,
        "last_seen": last_seen.isoformat(),
    }

    return NormalizedFinding(
        source_finding_id=source_finding_id,
        asset=asset,
        title=title[:300],
        severity=severity,
        source_severity=source_severity,
        first_seen=first_seen,
        last_seen=last_seen,
        payload_sha256=compute_payload_sha256(hash_basis),
        cve_id=cve_id,
        cve_list=cve_list,
        description=None,
        source_score=cvss_score,
        cvss_score=cvss_score,
        remediation=remediation,
        location=(first_path or software_label or None),
        evidence=evidence_summary,
        extra_references=tuple(extra_refs),
        state=state,
    )


class MicrosoftDefenderConnector(BaseConnector):
    """Microsoft Defender unified read-only connector supporting two independent sources.

    - **Source 1 (`defender_cloud`)**: Queries Defender for Cloud vulnerability sub-assessments
      via Azure Resource Graph (`POST https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01`)
      across all readable subscriptions (`GET https://management.azure.com/subscriptions?api-version=2022-12-01`).
    - **Source 2 (`defender_endpoint`)**: Pulls Defender Vulnerability Management / Defender for Endpoint
      software vulnerabilities per machine (`GET https://api.security.microsoft.com/api/machines/SoftwareVulnerabilitiesByMachine`
      or `GET https://api.security.microsoft.com/api/vulnerabilities/machinesVulnerabilities`) with `@odata.nextLink` paging.

    Auth & resilience:
    - Microsoft Entra ID App Registration (OAuth 2.0 Client Credentials: `tenant_id`, `client_id`, `client_secret`).
    - Independent per-source scopes, automatic token refresh on expiry or HTTP 401, HTTP 429 backoff
      respecting `Retry-After` and Azure Resource Graph `x-ms-user-quota-resets-after`.
    - Resumable per-source cursor persisted in `sync_runs.cursor`.
    - No raw vendor payloads stored; only canonical normalized records plus deterministic `payload_sha256`.
    """

    connector_type = "microsoft_defender"
    display_name = "Microsoft Defender (Cloud & Vulnerability Management)"
    description = (
        "Pulls Defender for Cloud vulnerability sub-assessments via Azure Resource Graph and "
        "Defender Vulnerability Management / Endpoint software vulnerabilities using Entra ID client credentials."
    )
    allowed_hosts = (
        ENTRA_LOGIN_HOST,
        AZURE_MANAGEMENT_HOST,
        *ALLOWED_DEFENDER_SECURITY_HOSTS,
    )
    required_credential_fields = ("tenant_id", "client_id", "client_secret")
    optional_config_fields = (
        "sources",
        "subscription_ids",
        "arg_page_size",
        "endpoint_api_mode",
        "endpoint_page_size",
        "security_api_base_url",
        "default_environment",
    )
    read_only_guidance = (
        "Create an Entra ID app registration with Azure RBAC 'Security Reader' (and 'Reader' for resource tags) "
        "on target subscriptions/management groups, plus WindowsDefenderATP Application permissions "
        "'Vulnerability.Read.All' and 'Machine.Read.All' with admin consent."
    )

    def __init__(
        self,
        *,
        http_client: SafeVendorHttpClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        transport_factory: Callable[[], httpx.AsyncBaseTransport] | None = None,
        dns_resolver: Callable[[str], list[str]] | None = None,
    ) -> None:
        self._injected_http_client = http_client
        self._transport = transport
        self._transport_factory = transport_factory
        self._dns_resolver = dns_resolver
        self._token_cache: dict[tuple[str, str], dict[str, _CachedBearerToken]] = {}

    def _get_http_client(self, *, timeout_seconds: float = 15.0) -> SafeVendorHttpClient:
        if self._injected_http_client is not None:
            return self._injected_http_client
        transport = (
            self._transport
            if self._transport is not None
            else (self._transport_factory() if self._transport_factory is not None else None)
        )
        kwargs: dict[str, Any] = {
            "allowed_hosts": self.allowed_hosts,
            "timeout_seconds": timeout_seconds,
            "max_retries": 3,
            "transport": transport,
        }
        if self._dns_resolver is not None:
            kwargs["dns_resolver"] = self._dns_resolver
        return SafeVendorHttpClient(**kwargs)

    @classmethod
    def _extract_sources(cls, config: Mapping[str, Any]) -> list[str]:
        raw = config.get("_override_sources")
        if raw is None:
            raw = config.get("sources")
        if raw is None:
            return list(SUPPORTED_DEFENDER_SOURCES)
        if not isinstance(raw, list) or not raw:
            raise ConnectorError(
                "Microsoft Defender config.sources must be a non-empty list of "
                "'defender_cloud' and/or 'defender_endpoint'.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=400,
            )
        selected: list[str] = []
        for item in raw:
            val = str(item or "").strip().lower()
            if val not in SUPPORTED_DEFENDER_SOURCES:
                raise ConnectorError(
                    f"Unsupported Microsoft Defender source '{val}'. "
                    f"Allowed: {', '.join(SUPPORTED_DEFENDER_SOURCES)}.",
                    code=ErrorCode.CONNECTOR_AUTH_FAILED,
                    status_code=400,
                )
            if val not in selected:
                selected.append(val)
        return selected

    @classmethod
    def _extract_security_base_url(cls, config: Mapping[str, Any]) -> tuple[str, str]:
        """Validate optional regional Defender security API base URL and derive its OAuth scope."""
        raw = (
            str(config.get("security_api_base_url") or DEFAULT_SECURITY_API_BASE_URL)
            .strip()
            .rstrip("/")
        )
        parsed = urlsplit(raw)
        host = (parsed.hostname or "").strip().lower()
        if parsed.scheme.lower() != "https" or host not in ALLOWED_DEFENDER_SECURITY_HOSTS:
            raise ConnectorError(
                f"Microsoft Defender security_api_base_url must use https:// with an allowlisted host: "
                f"{', '.join(ALLOWED_DEFENDER_SECURITY_HOSTS)}.",
                code=ErrorCode.CONNECTOR_HOST_NOT_ALLOWED,
                status_code=400,
            )
        if host == "api.securitycenter.microsoft.com":
            scope = "https://api.securitycenter.microsoft.com/.default"
        else:
            scope = "https://api.security.microsoft.com/.default"
        return f"https://{host}", scope

    @classmethod
    def _extract_endpoint_mode(cls, config: Mapping[str, Any]) -> str:
        raw = str(config.get("endpoint_api_mode") or ENDPOINT_MODE_EXPORT).strip().lower()
        if raw not in SUPPORTED_ENDPOINT_MODES:
            raise ConnectorError(
                f"Unsupported endpoint_api_mode '{raw}'. Allowed: {', '.join(SUPPORTED_ENDPOINT_MODES)}.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=400,
            )
        return raw

    @classmethod
    def _extract_explicit_subscriptions(cls, config: Mapping[str, Any]) -> list[str] | None:
        raw = config.get("subscription_ids")
        if raw is None:
            return None
        if not isinstance(raw, list):
            raise ConnectorError(
                "Microsoft Defender config.subscription_ids must be a list of Azure subscription UUIDs.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=400,
            )
        cleaned: list[str] = []
        for item in raw:
            sub = _validate_uuid(str(item or ""), field_name="subscription_id")
            if sub not in cleaned:
                cleaned.append(sub)
        return cleaned or None

    def validate_credentials_and_config(
        self,
        credentials: Mapping[str, Any] | None,
        config: Mapping[str, Any] | None,
    ) -> None:
        if credentials is not None:
            _validate_uuid(str(credentials.get("tenant_id") or ""), field_name="tenant_id")
            _validate_uuid(str(credentials.get("client_id") or ""), field_name="client_id")
            if not str(credentials.get("client_secret") or "").strip():
                raise ConnectorError(
                    "Entra ID client_secret is required.",
                    code=ErrorCode.CONNECTOR_AUTH_FAILED,
                    status_code=400,
                )
        if config is not None:
            self._extract_sources(config)
            self._extract_security_base_url(config)
            self._extract_endpoint_mode(config)
            self._extract_explicit_subscriptions(config)

    async def _authorized_request(
        self,
        *,
        http_client: SafeVendorHttpClient,
        token_provider: EntraTokenProvider,
        scope: str,
        method: str,
        url: str,
        json_body: Any | None = None,
        deadline_monotonic: float | None = None,
    ) -> httpx.Response:
        """Issue an authenticated Microsoft API call with automatic 1-time bearer token refresh on HTTP 401."""
        for attempt in range(2):
            token = await token_provider.get_token(
                scope,
                force_refresh=(attempt == 1),
                deadline_monotonic=deadline_monotonic,
            )
            response = await http_client.request(
                method,
                url,
                headers={
                    "Accept": "application/json",
                    "Authorization": f"Bearer {token}",
                },
                json_body=json_body,
                deadline_monotonic=deadline_monotonic,
            )
            if response.status_code == 401 and attempt == 0:
                continue
            return response
        return response  # pragma: no cover

    async def _discover_subscriptions(
        self,
        *,
        http_client: SafeVendorHttpClient,
        token_provider: EntraTokenProvider,
        deadline_monotonic: float | None = None,
    ) -> list[str]:
        """List all Enabled Azure subscriptions readable by the Entra ID service principal."""
        url: str | None = (
            f"https://{AZURE_MANAGEMENT_HOST}/subscriptions?api-version={ARM_SUBSCRIPTIONS_API_VERSION}"
        )
        subscriptions: list[str] = []
        seen: set[str] = set()
        pages = 0
        while url and pages < 20:
            pages += 1
            resp = await self._authorized_request(
                http_client=http_client,
                token_provider=token_provider,
                scope="https://management.azure.com/.default",
                method="GET",
                url=url,
                deadline_monotonic=deadline_monotonic,
            )
            if resp.status_code in (401, 403):
                raise ConnectorError(
                    f"Azure Resource Manager rejected subscription listing (HTTP {resp.status_code}). "
                    "Assign 'Security Reader' / 'Reader' RBAC role to the Entra ID app registration.",
                    code=ErrorCode.CONNECTOR_AUTH_FAILED,
                    status_code=502,
                )
            if resp.status_code != 200:
                raise ConnectorError(
                    f"Azure subscription discovery failed with HTTP {resp.status_code}.",
                    code=ErrorCode.CONNECTOR_SYNC_FAILED,
                    status_code=502,
                )
            try:
                body = resp.json()
            except ValueError as exc:
                raise ConnectorError(
                    "Azure subscription discovery returned invalid JSON.",
                    code=ErrorCode.CONNECTOR_SYNC_FAILED,
                    status_code=502,
                ) from exc
            for item in body.get("value", []) if isinstance(body, Mapping) else []:
                if not isinstance(item, Mapping):
                    continue
                state = str(item.get("state") or "Enabled").strip().lower()
                sub_id = str(item.get("subscriptionId") or "").strip().lower()
                if state == "enabled" and sub_id and sub_id not in seen:
                    seen.add(sub_id)
                    subscriptions.append(sub_id)
            next_link = body.get("nextLink") if isinstance(body, Mapping) else None
            url = str(next_link).strip() if next_link else None
        return subscriptions

    async def validate_credentials(
        self,
        credentials: Mapping[str, Any],
        config: Mapping[str, Any],
        *,
        timeout_seconds: float = 10.0,
    ) -> ConnectorValidationResult:
        """Verify Entra ID token acquisition and read-only access for each enabled Defender source."""
        started = time.monotonic()
        self.validate_credentials_and_config(credentials, config)
        sources = self._extract_sources(config)
        security_base, security_scope = self._extract_security_base_url(config)
        http_client = self._get_http_client(timeout_seconds=timeout_seconds)
        token_provider = EntraTokenProvider(
            tenant_id=str(credentials["tenant_id"]),
            client_id=str(credentials["client_id"]),
            client_secret=str(credentials["client_secret"]),
            http_client=http_client,
        )
        cache_key = (
            str(credentials["tenant_id"]).strip().lower(),
            str(credentials["client_id"]).strip().lower(),
        )
        token_provider._cache = self._token_cache.setdefault(cache_key, {})

        verified_parts: list[str] = []
        last_host = ENTRA_LOGIN_HOST

        try:
            if DEFENDER_SOURCE_CLOUD in sources:
                last_host = AZURE_MANAGEMENT_HOST
                explicit_subs = self._extract_explicit_subscriptions(config)
                subs = (
                    explicit_subs
                    if explicit_subs is not None
                    else await self._discover_subscriptions(
                        http_client=http_client,
                        token_provider=token_provider,
                    )
                )
                if not subs:
                    return ConnectorValidationResult(
                        ok=False,
                        message=(
                            "Entra ID authentication succeeded, but no readable Enabled Azure subscriptions "
                            "were found. Assign 'Security Reader' on at least one subscription or management group."
                        ),
                        checked_host=AZURE_MANAGEMENT_HOST,
                        latency_ms=int((time.monotonic() - started) * 1000),
                    )
                # Lightweight Resource Graph smoke check ($top=1)
                arg_url = (
                    f"https://{AZURE_MANAGEMENT_HOST}/providers/Microsoft.ResourceGraph/resources"
                    f"?api-version={AZURE_RESOURCE_GRAPH_API_VERSION}"
                )
                arg_resp = await self._authorized_request(
                    http_client=http_client,
                    token_provider=token_provider,
                    scope="https://management.azure.com/.default",
                    method="POST",
                    url=arg_url,
                    json_body={
                        "subscriptions": subs[:ARG_MAX_SUBSCRIPTIONS_PER_QUERY],
                        "query": (
                            "securityresources "
                            "| where type == 'microsoft.security/assessments/subassessments' "
                            "| take 1"
                        ),
                        "options": {"$top": 1, "resultFormat": "objectArray"},
                    },
                )
                if arg_resp.status_code != 200:
                    return ConnectorValidationResult(
                        ok=False,
                        message=(
                            f"Azure Resource Graph check failed (HTTP {arg_resp.status_code}). "
                            "Verify 'Security Reader' permission on target subscriptions."
                        ),
                        checked_host=AZURE_MANAGEMENT_HOST,
                        latency_ms=int((time.monotonic() - started) * 1000),
                    )
                verified_parts.append(f"Defender for Cloud ({len(subs)} subscription(s))")

            if DEFENDER_SOURCE_ENDPOINT in sources:
                last_host = urlsplit(security_base).hostname or "api.security.microsoft.com"
                probe_url = f"{security_base}/api/vulnerabilities/machinesVulnerabilities?$top=1"
                mde_resp = await self._authorized_request(
                    http_client=http_client,
                    token_provider=token_provider,
                    scope=security_scope,
                    method="GET",
                    url=probe_url,
                )
                if mde_resp.status_code in (401, 403):
                    return ConnectorValidationResult(
                        ok=False,
                        message=(
                            f"Microsoft Defender for Endpoint API rejected authorization (HTTP {mde_resp.status_code}). "
                            "Grant WindowsDefenderATP Application permissions 'Vulnerability.Read.All' and 'Machine.Read.All' with admin consent."
                        ),
                        checked_host=last_host,
                        latency_ms=int((time.monotonic() - started) * 1000),
                    )
                if mde_resp.status_code != 200:
                    return ConnectorValidationResult(
                        ok=False,
                        message=f"Microsoft Defender for Endpoint API probe failed with HTTP {mde_resp.status_code}.",
                        checked_host=last_host,
                        latency_ms=int((time.monotonic() - started) * 1000),
                    )
                verified_parts.append("Defender Vulnerability Management / Endpoint")

        except ConnectorError as exc:
            return ConnectorValidationResult(
                ok=False,
                message=exc.message,
                checked_host=last_host,
                latency_ms=int((time.monotonic() - started) * 1000),
            )

        return ConnectorValidationResult(
            ok=True,
            message=f"Verified Microsoft Defender read-only access: {', '.join(verified_parts)}.",
            checked_host=last_host,
            latency_ms=int((time.monotonic() - started) * 1000),
        )

    async def start_or_resume(
        self,
        cursor: dict[str, Any] | None,
        credentials: Mapping[str, Any],
        config: Mapping[str, Any],
        *,
        deadline_monotonic: float,
    ) -> ConnectorBatch:
        """Fetch one resumable normalized page across independent Defender sources within serverless budget."""
        self.validate_credentials_and_config(credentials, config)
        sources = self._extract_sources(config)
        security_base, security_scope = self._extract_security_base_url(config)
        endpoint_mode = self._extract_endpoint_mode(config)

        state = self._init_or_load_cursor(cursor, sources)
        active_idx = int(state.get("active_source_index", 0) or 0)
        ordered_sources: list[str] = list(state.get("sources", sources))

        if active_idx >= len(ordered_sources):
            return ConnectorBatch(has_more=False, next_cursor=None)

        if remaining_budget_seconds(deadline_monotonic) <= 0.1:
            raise TimeoutError(
                "Serverless time budget exhausted before Microsoft Defender page fetch."
            )

        http_client = self._get_http_client(
            timeout_seconds=min(15.0, max(2.0, remaining_budget_seconds(deadline_monotonic)))
        )
        token_provider = EntraTokenProvider(
            tenant_id=str(credentials["tenant_id"]),
            client_id=str(credentials["client_id"]),
            client_secret=str(credentials["client_secret"]),
            http_client=http_client,
        )
        cache_key = (
            str(credentials["tenant_id"]).strip().lower(),
            str(credentials["client_id"]).strip().lower(),
        )
        token_provider._cache = self._token_cache.setdefault(cache_key, {})

        active_source = ordered_sources[active_idx]
        if active_source == DEFENDER_SOURCE_CLOUD:
            return await self._pull_defender_cloud_page(
                state=state,
                ordered_sources=ordered_sources,
                active_idx=active_idx,
                config=config,
                http_client=http_client,
                token_provider=token_provider,
                deadline_monotonic=deadline_monotonic,
            )

        return await self._pull_defender_endpoint_page(
            state=state,
            ordered_sources=ordered_sources,
            active_idx=active_idx,
            config=config,
            security_base=security_base,
            security_scope=security_scope,
            endpoint_mode=endpoint_mode,
            http_client=http_client,
            token_provider=token_provider,
            deadline_monotonic=deadline_monotonic,
        )

    @classmethod
    def _init_or_load_cursor(
        cls,
        cursor: dict[str, Any] | None,
        configured_sources: list[str],
    ) -> dict[str, Any]:
        if isinstance(cursor, dict) and cursor.get("connector") == cls.connector_type:
            copied = dict(cursor)
            copied.setdefault("sources", list(configured_sources))
            copied.setdefault("active_source_index", 0)
            copied[DEFENDER_SOURCE_CLOUD] = dict(copied.get(DEFENDER_SOURCE_CLOUD) or {})
            copied[DEFENDER_SOURCE_ENDPOINT] = dict(copied.get(DEFENDER_SOURCE_ENDPOINT) or {})
            return copied
        return {
            "connector": cls.connector_type,
            "sources": list(configured_sources),
            "active_source_index": 0,
            DEFENDER_SOURCE_CLOUD: {
                "status": "pending",
                "subscriptions": None,
                "sub_batch_index": 0,
                "skip_token": None,
            },
            DEFENDER_SOURCE_ENDPOINT: {
                "status": "pending",
                "next_link": None,
                "page": 0,
            },
        }

    async def _pull_defender_cloud_page(
        self,
        *,
        state: dict[str, Any],
        ordered_sources: list[str],
        active_idx: int,
        config: Mapping[str, Any],
        http_client: SafeVendorHttpClient,
        token_provider: EntraTokenProvider,
        deadline_monotonic: float,
    ) -> ConnectorBatch:
        cloud_state = dict(state.get(DEFENDER_SOURCE_CLOUD) or {})
        subscriptions = cloud_state.get("subscriptions")
        if subscriptions is None:
            explicit_subs = self._extract_explicit_subscriptions(config)
            subscriptions = (
                explicit_subs
                if explicit_subs is not None
                else await self._discover_subscriptions(
                    http_client=http_client,
                    token_provider=token_provider,
                    deadline_monotonic=deadline_monotonic,
                )
            )
            cloud_state["subscriptions"] = subscriptions
            cloud_state["sub_batch_index"] = 0
            cloud_state["skip_token"] = None

        sub_batches = [
            subscriptions[i : i + ARG_MAX_SUBSCRIPTIONS_PER_QUERY]
            for i in range(0, len(subscriptions), ARG_MAX_SUBSCRIPTIONS_PER_QUERY)
        ]
        batch_idx = int(cloud_state.get("sub_batch_index", 0) or 0)

        if not sub_batches or batch_idx >= len(sub_batches):
            cloud_state["status"] = "completed"
            cloud_state["skip_token"] = None
            state[DEFENDER_SOURCE_CLOUD] = cloud_state
            return self._advance_source_cursor(
                state=state,
                ordered_sources=ordered_sources,
                active_idx=active_idx,
                findings=(),
                failed_count=0,
                errors=(),
                source_tag=DEFENDER_SOURCE_CLOUD,
            )

        page_size_raw = config.get("arg_page_size", ARG_DEFAULT_PAGE_SIZE)
        try:
            page_size = max(1, min(int(page_size_raw), ARG_MAX_PAGE_SIZE))
        except (TypeError, ValueError):
            page_size = ARG_DEFAULT_PAGE_SIZE

        options: dict[str, Any] = {
            "$top": page_size,
            "resultFormat": "objectArray",
        }
        skip_token = cloud_state.get("skip_token")
        if skip_token:
            options["$skipToken"] = str(skip_token)

        arg_url = (
            f"https://{AZURE_MANAGEMENT_HOST}/providers/Microsoft.ResourceGraph/resources"
            f"?api-version={AZURE_RESOURCE_GRAPH_API_VERSION}"
        )
        response = await self._authorized_request(
            http_client=http_client,
            token_provider=token_provider,
            scope="https://management.azure.com/.default",
            method="POST",
            url=arg_url,
            json_body={
                "subscriptions": sub_batches[batch_idx],
                "query": DEFENDER_CLOUD_SUBASSESSMENTS_KQL,
                "options": options,
            },
            deadline_monotonic=deadline_monotonic,
        )

        if response.status_code in (401, 403):
            raise ConnectorError(
                f"Azure Resource Graph rejected Defender for Cloud query (HTTP {response.status_code}).",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=502,
            )
        if response.status_code != 200:
            raise ConnectorError(
                f"Azure Resource Graph query failed with HTTP {response.status_code}.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
                status_code=502,
            )

        try:
            body = response.json()
        except ValueError as exc:
            raise ConnectorError(
                "Azure Resource Graph returned malformed JSON.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
                status_code=502,
            ) from exc

        rows = body.get("data", []) if isinstance(body, Mapping) else []
        if not isinstance(rows, list):
            raise ConnectorError(
                "Azure Resource Graph response 'data' must be an objectArray list.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
                status_code=502,
            )

        findings: list[NormalizedFinding] = []
        failed_count = 0
        errors: list[str] = []
        for idx, row in enumerate(rows):
            if not isinstance(row, Mapping):
                failed_count += 1
                errors.append(f"defender_cloud[{idx}]: item is not a JSON object")
                continue
            try:
                findings.append(normalize_defender_cloud_subassessment(row, config=config))
            except Exception as exc:
                failed_count += 1
                errors.append(f"defender_cloud[{idx}]: {exc}")

        next_skip = body.get("$skipToken") if isinstance(body, Mapping) else None
        cleaned_skip = str(next_skip).strip() if next_skip else None

        if cleaned_skip:
            cloud_state["status"] = "in_progress"
            cloud_state["skip_token"] = cleaned_skip
            state[DEFENDER_SOURCE_CLOUD] = cloud_state
            state["active_source_index"] = active_idx
            return ConnectorBatch(
                findings=tuple(findings),
                next_cursor=state,
                has_more=True,
                failed_count=failed_count,
                errors=tuple(errors[:10]),
                batch_payload_sha256=compute_payload_sha256(
                    {
                        "source": DEFENDER_SOURCE_CLOUD,
                        "sub_batch_index": batch_idx,
                        "finding_hashes": [f.payload_sha256 for f in findings],
                        "skip_token": cleaned_skip,
                    }
                ),
            )

        if batch_idx + 1 < len(sub_batches):
            cloud_state["status"] = "in_progress"
            cloud_state["sub_batch_index"] = batch_idx + 1
            cloud_state["skip_token"] = None
            state[DEFENDER_SOURCE_CLOUD] = cloud_state
            state["active_source_index"] = active_idx
            return ConnectorBatch(
                findings=tuple(findings),
                next_cursor=state,
                has_more=True,
                failed_count=failed_count,
                errors=tuple(errors[:10]),
                batch_payload_sha256=compute_payload_sha256(
                    {
                        "source": DEFENDER_SOURCE_CLOUD,
                        "sub_batch_index": batch_idx,
                        "finding_hashes": [f.payload_sha256 for f in findings],
                    }
                ),
            )

        cloud_state["status"] = "completed"
        cloud_state["skip_token"] = None
        state[DEFENDER_SOURCE_CLOUD] = cloud_state
        return self._advance_source_cursor(
            state=state,
            ordered_sources=ordered_sources,
            active_idx=active_idx,
            findings=tuple(findings),
            failed_count=failed_count,
            errors=tuple(errors[:10]),
            source_tag=DEFENDER_SOURCE_CLOUD,
        )

    async def _pull_defender_endpoint_page(
        self,
        *,
        state: dict[str, Any],
        ordered_sources: list[str],
        active_idx: int,
        config: Mapping[str, Any],
        security_base: str,
        security_scope: str,
        endpoint_mode: str,
        http_client: SafeVendorHttpClient,
        token_provider: EntraTokenProvider,
        deadline_monotonic: float,
    ) -> ConnectorBatch:
        ep_state = dict(state.get(DEFENDER_SOURCE_ENDPOINT) or {})
        next_link = ep_state.get("next_link")
        page_num = int(ep_state.get("page", 0) or 0) + 1

        if next_link:
            request_url = str(next_link).strip()
        elif endpoint_mode == ENDPOINT_MODE_ODATA:
            top_raw = config.get("endpoint_page_size")
            if top_raw is not None:
                try:
                    top = max(1, min(int(top_raw), 10000))
                    request_url = (
                        f"{security_base}/api/vulnerabilities/machinesVulnerabilities?$top={top}"
                    )
                except (TypeError, ValueError):
                    request_url = f"{security_base}/api/vulnerabilities/machinesVulnerabilities"
            else:
                request_url = f"{security_base}/api/vulnerabilities/machinesVulnerabilities"
        else:
            # Official Defender Vulnerability Management per-machine software vulnerabilities export API
            request_url = f"{security_base}/api/machines/SoftwareVulnerabilitiesByMachine"

        response = await self._authorized_request(
            http_client=http_client,
            token_provider=token_provider,
            scope=security_scope,
            method="GET",
            url=request_url,
            deadline_monotonic=deadline_monotonic,
        )

        if response.status_code in (401, 403):
            raise ConnectorError(
                f"Microsoft Defender for Endpoint API rejected authorization (HTTP {response.status_code}). "
                "Verify 'Vulnerability.Read.All' and 'Machine.Read.All' Application permissions with admin consent.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=502,
            )
        if response.status_code != 200:
            raise ConnectorError(
                f"Microsoft Defender for Endpoint API failed with HTTP {response.status_code}.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
                status_code=502,
            )

        try:
            body = response.json()
        except ValueError as exc:
            raise ConnectorError(
                "Microsoft Defender for Endpoint API returned malformed JSON.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
                status_code=502,
            ) from exc

        items = body.get("value", []) if isinstance(body, Mapping) else []
        if not isinstance(items, list):
            raise ConnectorError(
                "Microsoft Defender for Endpoint API response 'value' must be a list.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
                status_code=502,
            )

        findings: list[NormalizedFinding] = []
        failed_count = 0
        errors: list[str] = []
        for idx, item in enumerate(items):
            if not isinstance(item, Mapping):
                failed_count += 1
                errors.append(f"defender_endpoint[p{page_num}:{idx}]: item is not a JSON object")
                continue
            try:
                findings.append(normalize_defender_endpoint_vulnerability(item, config=config))
            except Exception as exc:
                failed_count += 1
                errors.append(f"defender_endpoint[p{page_num}:{idx}]: {exc}")

        raw_next_link = body.get("@odata.nextLink") if isinstance(body, Mapping) else None
        cleaned_next = str(raw_next_link).strip() if raw_next_link else None

        if cleaned_next:
            ep_state["status"] = "in_progress"
            ep_state["next_link"] = cleaned_next
            ep_state["page"] = page_num
            state[DEFENDER_SOURCE_ENDPOINT] = ep_state
            state["active_source_index"] = active_idx
            return ConnectorBatch(
                findings=tuple(findings),
                next_cursor=state,
                has_more=True,
                failed_count=failed_count,
                errors=tuple(errors[:10]),
                batch_payload_sha256=compute_payload_sha256(
                    {
                        "source": DEFENDER_SOURCE_ENDPOINT,
                        "page": page_num,
                        "finding_hashes": [f.payload_sha256 for f in findings],
                        "has_next": True,
                    }
                ),
            )

        ep_state["status"] = "completed"
        ep_state["next_link"] = None
        ep_state["page"] = page_num
        state[DEFENDER_SOURCE_ENDPOINT] = ep_state
        return self._advance_source_cursor(
            state=state,
            ordered_sources=ordered_sources,
            active_idx=active_idx,
            findings=tuple(findings),
            failed_count=failed_count,
            errors=tuple(errors[:10]),
            source_tag=DEFENDER_SOURCE_ENDPOINT,
        )

    @staticmethod
    def _advance_source_cursor(
        *,
        state: dict[str, Any],
        ordered_sources: list[str],
        active_idx: int,
        findings: tuple[NormalizedFinding, ...],
        failed_count: int,
        errors: tuple[str, ...],
        source_tag: str,
    ) -> ConnectorBatch:
        batch_hash = compute_payload_sha256(
            {
                "source": source_tag,
                "finding_hashes": [f.payload_sha256 for f in findings],
                "completed_source": True,
            }
        )
        if active_idx + 1 < len(ordered_sources):
            state["active_source_index"] = active_idx + 1
            return ConnectorBatch(
                findings=findings,
                next_cursor=state,
                has_more=True,
                failed_count=failed_count,
                errors=errors,
                batch_payload_sha256=batch_hash,
            )
        return ConnectorBatch(
            findings=findings,
            next_cursor=None,
            has_more=False,
            failed_count=failed_count,
            errors=errors,
            batch_payload_sha256=batch_hash,
        )
