from __future__ import annotations

import ipaddress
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

# Official CrowdStrike Falcon cloud regions & explicit SSRF host allowlist (no wildcards).
FALCON_CLOUD_BASE_URLS: dict[str, str] = {
    "us-1": "https://api.crowdstrike.com",
    "us-2": "https://api.us-2.crowdstrike.com",
    "eu-1": "https://api.eu-1.crowdstrike.com",
    "us-gov-1": "https://api.laggar.gcw.crowdstrike.com",
}
ALLOWED_FALCON_HOSTS: tuple[str, ...] = (
    "api.crowdstrike.com",
    "api.us-2.crowdstrike.com",
    "api.eu-1.crowdstrike.com",
    "api.laggar.gcw.crowdstrike.com",
)
ALLOWED_FALCON_BASE_URL_BY_HOST: dict[str, str] = {
    urlsplit(url).hostname or "": url for url in FALCON_CLOUD_BASE_URLS.values()
}

# Official CrowdStrike Falcon Spotlight API endpoints
FALCON_OAUTH2_TOKEN_PATH = "/oauth2/token"  # noqa: S105
FALCON_SPOTLIGHT_COMBINED_VULNS_PATH = "/spotlight/combined/vulnerabilities/v1"

# Official Spotlight combined query facets (`host_info`, `cve`, `remediation`).
# Note: Verify against your CrowdStrike tenant OpenAPI spec if `evaluation_logic` facet is ever needed
# for custom patch-detection evidence; currently we request host_info, cve, and remediation.
FALCON_SPOTLIGHT_DEFAULT_FACETS: tuple[str, ...] = ("host_info", "cve", "remediation")
FALCON_SPOTLIGHT_DEFAULT_SORT = "updated_timestamp|asc"
FALCON_SPOTLIGHT_DEFAULT_LIMIT = 400
FALCON_SPOTLIGHT_MAX_LIMIT = 5000
FALCON_EPOCH_FLOOR_ISO = "1970-01-01T00:00:00Z"

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


@dataclass(slots=True)
class _CachedFalconToken:
    access_token: str
    expires_at_monotonic: float


class FalconTokenProvider:
    """In-memory OAuth 2.0 Client Credentials token provider for CrowdStrike Falcon.

    Requests ``POST {base_url}/oauth2/token`` using ``application/x-www-form-urlencoded``,
    caches the bearer token until 60 seconds prior to ``expires_in`` expiry, and supports
    forced one-time re-authentication when upstream rejects an expired/revoked token.
    Never logs client secrets or bearer tokens.
    """

    def __init__(
        self,
        *,
        base_url: str,
        client_id: str,
        client_secret: str,
        http_client: SafeVendorHttpClient,
        shared_cache: dict[tuple[str, str], _CachedFalconToken] | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._client_id = client_id.strip()
        self._client_secret = client_secret.strip()
        if not self._client_id or not self._client_secret:
            raise ConnectorError(
                "CrowdStrike Falcon OAuth2 client_id and client_secret are required.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=400,
            )
        self._http = http_client
        self._cache = shared_cache if shared_cache is not None else {}

    @property
    def _cache_key(self) -> tuple[str, str]:
        return (self._base_url, self._client_id)

    async def get_token(
        self,
        *,
        force_refresh: bool = False,
        deadline_monotonic: float | None = None,
    ) -> str:
        cached = self._cache.get(self._cache_key)
        now = time.monotonic()
        if not force_refresh and cached is not None and now < cached.expires_at_monotonic:
            return cached.access_token

        token_url = f"{self._base_url}{FALCON_OAUTH2_TOKEN_PATH}"
        form_bytes = urlencode(
            {
                "client_id": self._client_id,
                "client_secret": self._client_secret,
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

        if response.status_code not in (200, 201):
            err_detail = f"HTTP {response.status_code}"
            try:
                body = response.json()
                if (
                    isinstance(body, Mapping)
                    and isinstance(body.get("errors"), list)
                    and body["errors"]
                ):
                    first_err = body["errors"][0]
                    if isinstance(first_err, Mapping):
                        err_msg = str(
                            first_err.get("message") or first_err.get("code") or ""
                        ).strip()
                        if err_msg:
                            err_detail = f"HTTP {response.status_code}: {err_msg}"
            except Exception:  # noqa: S110
                pass
            raise ConnectorError(
                f"CrowdStrike Falcon OAuth2 token acquisition failed ({err_detail}). "
                "Verify client_id, client_secret, and selected Falcon cloud region.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=502,
            )

        try:
            payload = response.json()
        except ValueError as exc:
            raise ConnectorError(
                "CrowdStrike Falcon OAuth2 token endpoint returned malformed JSON.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=502,
            ) from exc

        access_token = (
            str(payload.get("access_token") or "").strip() if isinstance(payload, Mapping) else ""
        )
        if not access_token:
            raise ConnectorError(
                "CrowdStrike Falcon OAuth2 response was missing 'access_token'.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=502,
            )

        raw_expires = payload.get("expires_in", 1799) if isinstance(payload, Mapping) else 1799
        try:
            expires_in = max(120, int(raw_expires))
        except (TypeError, ValueError):
            expires_in = 1799

        # Refresh 60 seconds before expiration so requests never race token TTL
        self._cache[self._cache_key] = _CachedFalconToken(
            access_token=access_token,
            expires_at_monotonic=time.monotonic() + max(30, expires_in - 60),
        )
        return access_token

    def invalidate(self) -> None:
        self._cache.pop(self._cache_key, None)


def build_crowdstrike_falcon_setup_guide() -> dict[str, Any]:
    """Return read-only Falcon API client scope guidance and architecture note for UI/docs."""
    return {
        "architecture_note": (
            "CrowdStrike Falcon sensors deployed on your endpoints act as the collection agent. "
            "Kavach never installs an agent and only reads vulnerability results via the Falcon Spotlight API."
        ),
        "clouds": [
            {
                "id": "us-1",
                "label": "US-1 (Commercial)",
                "base_url": FALCON_CLOUD_BASE_URLS["us-1"],
            },
            {
                "id": "us-2",
                "label": "US-2 (Commercial)",
                "base_url": FALCON_CLOUD_BASE_URLS["us-2"],
            },
            {"id": "eu-1", "label": "EU-1 (Europe)", "base_url": FALCON_CLOUD_BASE_URLS["eu-1"]},
            {
                "id": "us-gov-1",
                "label": "US-GovCloud (US-GOV-1)",
                "base_url": FALCON_CLOUD_BASE_URLS["us-gov-1"],
            },
        ],
        "required_scopes": [
            {
                "scope": "Vulnerabilities (Spotlight vulnerabilities)",
                "access": "Read",
                "write": False,
                "required": True,
                "purpose": "Query /spotlight/combined/vulnerabilities/v1 with host_info, cve, and remediation facets.",
            },
            {
                "scope": "Hosts",
                "access": "Read",
                "write": False,
                "required": False,
                "purpose": "Optional read-only scope if host detail enrichment is enabled; no write scopes are ever needed.",
            },
        ],
    }


def resolve_falcon_base_url(config: Mapping[str, Any]) -> str:
    """Resolve and strictly allowlist the CrowdStrike Falcon cloud base URL."""
    raw_base_url = str(config.get("base_url") or "").strip().rstrip("/")
    raw_cloud = str(config.get("cloud") or "").strip().lower()

    if raw_base_url:
        parsed = urlsplit(raw_base_url)
        host = (parsed.hostname or "").lower().rstrip(".")
        if parsed.scheme.lower() != "https" or host not in ALLOWED_FALCON_BASE_URL_BY_HOST:
            allowed_list = ", ".join(FALCON_CLOUD_BASE_URLS.values())
            raise ConnectorError(
                f"CrowdStrike Falcon base_url '{raw_base_url}' is not allowlisted. "
                f"Select one of: {allowed_list}.",
                code=ErrorCode.CONNECTOR_SSRF_BLOCKED,
                status_code=400,
            )
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ConnectorError(
                "CrowdStrike Falcon base_url must not contain a path, query string, or fragment.",
                code=ErrorCode.CONNECTOR_SSRF_BLOCKED,
                status_code=400,
            )
        return ALLOWED_FALCON_BASE_URL_BY_HOST[host]

    if raw_cloud:
        if raw_cloud not in FALCON_CLOUD_BASE_URLS:
            raise ConnectorError(
                f"Unsupported CrowdStrike Falcon cloud '{raw_cloud}'. "
                f"Allowed values: {', '.join(FALCON_CLOUD_BASE_URLS.keys())}.",
                code=ErrorCode.VALIDATION_ERROR,
                status_code=400,
            )
        return FALCON_CLOUD_BASE_URLS[raw_cloud]

    return FALCON_CLOUD_BASE_URLS["us-1"]


def _parse_iso_timestamp(value: Any, *, fallback: datetime) -> datetime:
    if isinstance(value, str):
        cleaned = value.strip()
        if cleaned:
            try:
                parsed = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
                return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
            except ValueError:
                return fallback
    return fallback


def _format_fql_timestamp(value: datetime | str) -> str:
    if isinstance(value, datetime):
        return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    parsed = _parse_iso_timestamp(value, fallback=datetime(1970, 1, 1, tzinfo=UTC))
    return parsed.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _map_falcon_severity(raw_severity: Any, *, fallback_exprt: Any = None) -> tuple[Severity, str]:
    label = str(raw_severity or "").strip()
    if not label or label.upper() in ("UNKNOWN", "NONE", "N/A"):
        label = str(fallback_exprt or "UNKNOWN").strip()
    upper = label.upper()
    mapping = {
        "CRITICAL": Severity.CRITICAL,
        "HIGH": Severity.HIGH,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
        "INFO": Severity.INFO,
        "INFORMATIONAL": Severity.INFO,
        "NONE": Severity.INFO,
        "UNKNOWN": Severity.INFO,
    }
    return mapping.get(upper, Severity.INFO), (label[:32] or "UNKNOWN")


def _map_falcon_status(raw_status: Any) -> tuple[FindingSourceState, str]:
    """Map CrowdStrike Spotlight lifecycle status to canonical FindingSourceState.

    - ``open`` -> ``OPEN``
    - ``reopen`` / ``reopened`` -> ``REOPENED``
    - ``closed`` -> ``FIXED``
    - ``expired`` -> ``STALE`` (host stopped reporting; NEVER treated as fixed!)
    """
    cleaned = str(raw_status or "open").strip().lower()
    if cleaned == "closed":
        return FindingSourceState.FIXED, "closed"
    if cleaned in ("reopen", "reopened", "re-opened"):
        return FindingSourceState.REOPENED, "reopen"
    if cleaned == "expired":
        return FindingSourceState.STALE, "expired"
    return FindingSourceState.OPEN, cleaned or "open"


def _map_criticality(raw_criticality: Any) -> int | None:
    if raw_criticality is None:
        return None
    if isinstance(raw_criticality, int | float):
        return max(1, min(5, int(round(float(raw_criticality)))))
    cleaned = str(raw_criticality).strip().lower()
    mapping = {
        "critical": 5,
        "high": 4,
        "medium": 3,
        "low": 2,
        "unassigned": 3,
    }
    return mapping.get(cleaned)


def _is_valid_ip(candidate: str) -> bool:
    try:
        ipaddress.ip_address(candidate.strip())
        return True
    except ValueError:
        return False


def _infer_environment(tags: Mapping[str, str], default_env: Environment) -> Environment:
    for key, val in tags.items():
        lowered_key = key.lower()
        lowered_val = val.strip().lower()
        if lowered_key in ("env", "environment", "stage") or "env" in lowered_key:
            if any(tok in lowered_val for tok in ("prod", "production")):
                return Environment.PROD
            if any(tok in lowered_val for tok in ("stag", "uat", "preprod")):
                return Environment.STAGING
            if any(tok in lowered_val for tok in ("dev", "sandbox", "test")):
                return Environment.DEV
        if lowered_key == "falcon_tags":
            if any(tok in lowered_val for tok in ("/prod", "production")):
                return Environment.PROD
            if any(tok in lowered_val for tok in ("/staging", "/stage", "/uat")):
                return Environment.STAGING
            if any(tok in lowered_val for tok in ("/dev", "/sandbox", "/test")):
                return Environment.DEV
    return default_env


def _parse_falcon_tags(raw_tags: Any) -> dict[str, str]:
    """Normalize CrowdStrike host tags (e.g. ``SensorGroupingTags/prod`` or ``key=val``) into canonical tags."""
    result: dict[str, str] = {}
    if isinstance(raw_tags, Mapping):
        for k, v in raw_tags.items():
            ck = str(k).strip()[:64]
            cv = str(v).strip()[:160]
            if ck and cv:
                result[ck] = cv
        return result

    if isinstance(raw_tags, list):
        raw_entries: list[str] = []
        for idx, item in enumerate(raw_tags[:20]):
            text = str(item or "").strip()
            if not text:
                continue
            raw_entries.append(text)
            # Parse common Falcon tag formats: "FalconGroupingTags/env=prod" or "SensorGroupingTags/prod"
            leaf = text.split("/", 1)[1] if "/" in text else text
            if "=" in leaf:
                k, v = leaf.split("=", 1)
                ck, cv = k.strip()[:64], v.strip()[:160]
                if ck and cv:
                    result[ck] = cv
            elif ":" in leaf:
                k, v = leaf.split(":", 1)
                ck, cv = k.strip()[:64], v.strip()[:160]
                if ck and cv:
                    result[ck] = cv
            else:
                result[f"tag_{idx + 1}"] = leaf[:160]
        if raw_entries:
            result["falcon_tags"] = ",".join(raw_entries)[:160]
    return result


def normalize_spotlight_vulnerability(
    record: Mapping[str, Any],
    *,
    config: Mapping[str, Any] | None = None,
) -> NormalizedFinding:
    """Normalize a CrowdStrike Falcon Spotlight combined vulnerability record without raw payload storage."""
    vuln_id = str(record.get("id") or "").strip()
    aid = str(record.get("aid") or "").strip()
    if not vuln_id or not aid:
        raise ValueError("CrowdStrike Spotlight vulnerability record is missing 'id' or 'aid'.")

    host_info = record.get("host_info") if isinstance(record.get("host_info"), Mapping) else {}
    cve_obj = record.get("cve") if isinstance(record.get("cve"), Mapping) else {}
    remediation_obj = (
        record.get("remediation") if isinstance(record.get("remediation"), Mapping) else {}
    )
    apps_raw = record.get("apps") if isinstance(record.get("apps"), list) else []

    # 1. Host / Asset correlation & identifiers
    hostname_raw = str(host_info.get("hostname") or "").strip()
    machine_domain = str(host_info.get("machine_domain") or "").strip()
    local_ip = str(host_info.get("local_ip") or "").strip()
    external_ip = str(host_info.get("external_ip") or "").strip()
    platform = str(host_info.get("platform") or host_info.get("platform_name") or "").strip()
    os_version = str(host_info.get("os_version") or "").strip()
    os_build = str(host_info.get("os_build") or "").strip()
    site_name = str(host_info.get("site_name") or "").strip()
    instance_id = str(host_info.get("instance_id") or "").strip()
    internet_exposure = str(host_info.get("internet_exposure") or "").strip()
    criticality = _map_criticality(host_info.get("asset_criticality"))

    identifiers: list[NormalizedAssetIdentifier] = [
        NormalizedAssetIdentifier(
            kind=AssetIdentifierKind.CROWDSTRIKE_AID,
            value=aid[:255],
        )
    ]

    fqdn: str | None = None
    if hostname_raw:
        if "." in hostname_raw:
            fqdn = hostname_raw.lower()[:255]
            identifiers.append(NormalizedAssetIdentifier(kind=AssetIdentifierKind.FQDN, value=fqdn))
            short_host = hostname_raw.split(".", 1)[0].strip().lower()
            if short_host:
                identifiers.append(
                    NormalizedAssetIdentifier(
                        kind=AssetIdentifierKind.HOSTNAME, value=short_host[:255]
                    )
                )
        else:
            identifiers.append(
                NormalizedAssetIdentifier(
                    kind=AssetIdentifierKind.HOSTNAME,
                    value=hostname_raw.lower()[:255],
                )
            )
            if machine_domain and "." in machine_domain:
                fqdn = f"{hostname_raw}.{machine_domain}".lower()[:255]
                identifiers.append(
                    NormalizedAssetIdentifier(kind=AssetIdentifierKind.FQDN, value=fqdn)
                )

    collected_ips: list[str] = []
    for candidate_ip in (local_ip, external_ip):
        if candidate_ip and _is_valid_ip(candidate_ip) and candidate_ip not in collected_ips:
            collected_ips.append(candidate_ip)
    raw_ips = host_info.get("ips")
    if isinstance(raw_ips, list):
        for candidate in raw_ips:
            ip_str = str(candidate or "").strip()
            if ip_str and _is_valid_ip(ip_str) and ip_str not in collected_ips:
                collected_ips.append(ip_str)

    for ip_val in collected_ips:
        identifiers.append(
            NormalizedAssetIdentifier(kind=AssetIdentifierKind.IP, value=ip_val[:64])
        )

    if instance_id:
        identifiers.append(
            NormalizedAssetIdentifier(
                kind=AssetIdentifierKind.CLOUD_INSTANCE_ID,
                value=instance_id[:255],
            )
        )

    clean_tags: dict[str, str] = {"sensor": "crowdstrike_falcon"}
    clean_tags.update(_parse_falcon_tags(host_info.get("tags")))
    if platform:
        clean_tags["platform"] = platform[:64]
    if os_version:
        clean_tags["os_version"] = os_version[:128]
    if os_build:
        clean_tags["os_build"] = os_build[:64]
    if site_name:
        clean_tags["site_name"] = site_name[:128]
    if internet_exposure:
        clean_tags["internet_exposure"] = internet_exposure[:32]
    if external_ip and _is_valid_ip(external_ip):
        clean_tags["external_ip"] = external_ip[:64]
    groups_raw = host_info.get("groups")
    if isinstance(groups_raw, list):
        group_names: list[str] = []
        for grp in groups_raw[:8]:
            if isinstance(grp, Mapping):
                gn = str(grp.get("name") or grp.get("id") or "").strip()
            else:
                gn = str(grp or "").strip()
            if gn:
                group_names.append(gn)
        if group_names:
            clean_tags["falcon_groups"] = ",".join(group_names)[:160]

    default_env_raw = str((config or {}).get("default_environment") or "prod").strip().lower()
    default_env = (
        Environment(default_env_raw)
        if default_env_raw in {e.value for e in Environment}
        else Environment.PROD
    )

    asset = NormalizedAsset(
        name=(hostname_raw or f"falcon-{aid}")[:160],
        asset_type=AssetType.HOST,
        environment=_infer_environment(clean_tags, default_env),
        hostname=(fqdn or hostname_raw or None),
        ip_address=(collected_ips[0] if collected_ips else None),
        criticality=criticality,
        tags=tuple(sorted(clean_tags.items())),
        identifiers=tuple(identifiers),
    )

    # 2. CVE, CVSS, Severity, ExPRT rating
    cve_id_raw = str(cve_obj.get("id") or "").strip().upper()
    if not cve_id_raw:
        match = CVE_RE.search(vuln_id)
        if match:
            cve_id_raw = match.group(0).upper()
    cve_id = cve_id_raw if cve_id_raw.startswith("CVE-") else None
    cve_list: tuple[str, ...] = (cve_id,) if cve_id else ()

    cvss_score: float | None = None
    raw_cvss = cve_obj.get("base_score")
    if raw_cvss is not None:
        try:
            cvss_score = round(float(raw_cvss), 1)
        except (TypeError, ValueError):
            cvss_score = None

    exprt_rating = str(cve_obj.get("exprt_rating") or "").strip().upper() or None
    severity, source_severity = _map_falcon_severity(
        cve_obj.get("severity"),
        fallback_exprt=exprt_rating,
    )
    description = str(cve_obj.get("description") or "").strip() or None

    # 3. Affected applications / products and versions
    # Note: CrowdStrike Spotlight `apps[]` objects vary across OS/app sensors
    # (`product_name_version`, `product_name_normalized`, `product_version`, `vendor_normalized`);
    # inspect all documented keys defensively.
    app_labels: list[str] = []
    for app in apps_raw[:8]:
        if not isinstance(app, Mapping):
            continue
        pnv = str(app.get("product_name_version") or "").strip()
        p_name = str(app.get("product_name_normalized") or app.get("product_name") or "").strip()
        p_ver = str(app.get("product_version") or app.get("version") or "").strip()
        p_vendor = str(app.get("vendor_normalized") or app.get("vendor") or "").strip()
        if pnv:
            label = (
                f"{p_vendor}:{pnv}"
                if (p_vendor and not pnv.lower().startswith(p_vendor.lower()))
                else pnv
            )
        elif p_name:
            base_label = f"{p_vendor}:{p_name}" if p_vendor else p_name
            label = f"{base_label}@{p_ver}" if p_ver else base_label
        else:
            continue
        if label not in app_labels:
            app_labels.append(label)

    # 4. Remediation entities
    remediation_parts: list[str] = []
    remediation_links: list[str] = []
    entities = remediation_obj.get("entities")
    if isinstance(entities, list):
        for ent in entities[:5]:
            if not isinstance(ent, Mapping):
                continue
            action = str(ent.get("action") or ent.get("title") or "").strip()
            ref = str(ent.get("reference") or "").strip()
            link = str(ent.get("link") or ent.get("vendor_url") or "").strip()
            min_os = str(ent.get("minimum_os_version") or "").strip()
            piece_parts: list[str] = []
            if action:
                piece_parts.append(action)
            if ref:
                piece_parts.append(f"Ref: {ref}")
            if min_os:
                piece_parts.append(f"Min OS: {min_os}")
            if piece_parts:
                remediation_parts.append(" - ".join(piece_parts))
            if link and link not in remediation_links:
                remediation_links.append(link)
    remediation_text = " | ".join(remediation_parts)[:2000] if remediation_parts else None

    # 5. Lifecycle status & timestamps
    state, raw_status_label = _map_falcon_status(record.get("status"))
    now = datetime.now(UTC)
    created_at = _parse_iso_timestamp(record.get("created_timestamp"), fallback=now)
    updated_at = _parse_iso_timestamp(
        record.get("updated_timestamp") or record.get("closed_timestamp"),
        fallback=created_at,
    )

    source_finding_id = f"cs:{vuln_id}"[:255]
    primary_app = app_labels[0] if app_labels else None
    title = (
        f"{cve_id} - {primary_app}"
        if (cve_id and primary_app)
        else (cve_id or f"CrowdStrike Spotlight {vuln_id}")
    )

    extra_refs: list[str] = [f"spotlight_status:{raw_status_label}"]
    if exprt_rating:
        extra_refs.append(f"exprt_rating:{exprt_rating}")
    if state == FindingSourceState.STALE:
        extra_refs.append("stale_reason:falcon_host_expired_stopped_reporting")
    for app_lbl in app_labels[:5]:
        extra_refs.append(f"app:{app_lbl}")
    for link in remediation_links[:3]:
        extra_refs.append(link[:160])

    evidence_parts = [
        f"aid={aid}",
        f"spotlight_status={raw_status_label}",
    ]
    if state == FindingSourceState.STALE:
        evidence_parts.append("state_note=host_stopped_reporting_not_fixed")
    if exprt_rating:
        evidence_parts.append(f"exprt_rating={exprt_rating}")
    if app_labels:
        evidence_parts.append(f"affected_apps={', '.join(app_labels[:5])}")
    if platform or os_version:
        evidence_parts.append(f"os={platform} {os_version}".strip())
    if collected_ips:
        evidence_parts.append(f"ips={','.join(collected_ips[:4])}")
    evidence_summary = " | ".join(evidence_parts)[:2000]

    hash_basis: dict[str, Any] = {
        "source_finding_id": source_finding_id,
        "aid": aid,
        "cve_id": cve_id,
        "cvss_score": cvss_score,
        "severity": severity.value,
        "exprt_rating": exprt_rating,
        "status": raw_status_label,
        "state": state.value,
        "apps": app_labels,
        "updated_timestamp": updated_at.isoformat(),
    }

    return NormalizedFinding(
        source_finding_id=source_finding_id,
        asset=asset,
        title=title[:300],
        severity=severity,
        source_severity=source_severity,
        first_seen=created_at,
        last_seen=updated_at,
        payload_sha256=compute_payload_sha256(hash_basis),
        cve_id=cve_id,
        cve_list=cve_list,
        description=description[:4000] if description else None,
        source_score=cvss_score,
        cvss_score=cvss_score,
        remediation=remediation_text,
        location=(primary_app[:255] if primary_app else None),
        evidence=evidence_summary,
        extra_references=tuple(extra_refs),
        state=state,
    )


class CrowdStrikeFalconConnector(BaseConnector):
    """CrowdStrike Falcon Spotlight read-only connector.

    - Authenticates with OAuth 2.0 Client Credentials (``POST {base_url}/oauth2/token``)
      against an allowlisted Falcon cloud host (US-1, US-2, EU-1, or US-GovCloud).
    - Caches bearer tokens until 60s before expiry and re-authenticates once on token errors.
    - Pulls incremental vulnerabilities from ``GET /spotlight/combined/vulnerabilities/v1``
      using an FQL filter on ``updated_timestamp``, sorted ascending (``updated_timestamp|asc``),
      with ``after`` pagination tokens and ``host_info``, ``cve``, and ``remediation`` facets.
    - Treats ``closed`` as ``fixed`` and ``expired`` as ``stale`` (host stopped reporting, NOT fixed).
    - Persists ``after`` pagination token and ``last_updated_timestamp`` watermark in ``sync_runs.cursor``.
    """

    connector_type = "crowdstrike_falcon"
    display_name = "CrowdStrike Falcon (Spotlight)"
    description = (
        "Reads endpoint vulnerability findings from CrowdStrike Falcon Spotlight via OAuth2 "
        "read-only API scopes. Falcon sensors act as the endpoint agent; Kavach only reads results via API."
    )
    allowed_hosts = ALLOWED_FALCON_HOSTS
    required_credential_fields = ("client_id", "client_secret")
    optional_config_fields = (
        "cloud",
        "base_url",
        "page_size",
        "updated_since",
        "fql_filter",
        "default_environment",
    )
    read_only_guidance = (
        "Create a CrowdStrike Falcon API client with ONLY 'Vulnerabilities (Spotlight vulnerabilities): Read' "
        "(and optionally 'Hosts: Read' if needed) with zero write scopes. Falcon sensors are the endpoint agent; "
        "Kavach only reads results via API."
    )

    def __init__(
        self,
        *,
        transport_factory: Callable[[], httpx.AsyncBaseTransport] | None = None,
        dns_resolver: Callable[[str], list[str]] | None = None,
        sleep_fn: Callable[[float], Any] | None = None,
        token_cache: dict[tuple[str, str], _CachedFalconToken] | None = None,
    ) -> None:
        self._transport_factory = transport_factory
        self._dns_resolver = dns_resolver
        self._sleep_fn = sleep_fn
        self._token_cache: dict[tuple[str, str], _CachedFalconToken] = (
            token_cache if token_cache is not None else {}
        )

    def validate_credentials_and_config(
        self,
        credentials: Mapping[str, Any] | None,
        config: Mapping[str, Any] | None,
    ) -> None:
        if credentials is not None:
            cid = str(credentials.get("client_id") or "").strip()
            csec = str(credentials.get("client_secret") or "").strip()
            if not cid or not csec:
                raise ConnectorError(
                    "CrowdStrike Falcon requires non-empty OAuth2 'client_id' and 'client_secret'.",
                    code=ErrorCode.CONNECTOR_AUTH_FAILED,
                    status_code=400,
                )
        if config is not None:
            resolve_falcon_base_url(config)
            if "page_size" in config and config["page_size"] is not None:
                try:
                    ps = int(config["page_size"])
                except (TypeError, ValueError) as exc:
                    raise ConnectorError(
                        "CrowdStrike Falcon 'page_size' must be an integer between 1 and 5000.",
                        code=ErrorCode.VALIDATION_ERROR,
                        status_code=400,
                    ) from exc
                if ps < 1 or ps > FALCON_SPOTLIGHT_MAX_LIMIT:
                    raise ConnectorError(
                        f"CrowdStrike Falcon 'page_size' must be between 1 and {FALCON_SPOTLIGHT_MAX_LIMIT}.",
                        code=ErrorCode.VALIDATION_ERROR,
                        status_code=400,
                    )
            extra_fql = str(config.get("fql_filter") or "")
            if any(ch in extra_fql for ch in ("\r", "\n", "\x00")):
                raise ConnectorError(
                    "Invalid control characters in CrowdStrike fql_filter.",
                    code=ErrorCode.VALIDATION_ERROR,
                    status_code=400,
                )

    def _build_http_client(self) -> SafeVendorHttpClient:
        kwargs: dict[str, Any] = {
            "allowed_hosts": self.allowed_hosts,
            "timeout_seconds": 15.0,
            "max_retries": 3,
            "backoff_base_seconds": 0.5,
            "max_retry_wait_seconds": 8.0,
        }
        if self._transport_factory is not None:
            kwargs["transport"] = self._transport_factory()
            # When using mocked in-memory transport in tests, bypass live DNS lookups unless explicitly provided
            kwargs["dns_resolver"] = self._dns_resolver
        elif self._dns_resolver is not None:
            kwargs["dns_resolver"] = self._dns_resolver
        if self._sleep_fn is not None:
            kwargs["sleep_fn"] = self._sleep_fn
        return SafeVendorHttpClient(**kwargs)

    def _build_token_provider(
        self,
        *,
        base_url: str,
        credentials: Mapping[str, Any],
        http_client: SafeVendorHttpClient,
    ) -> FalconTokenProvider:
        client_id = str(credentials.get("client_id") or "").strip()
        client_secret = str(credentials.get("client_secret") or "").strip()
        return FalconTokenProvider(
            base_url=base_url,
            client_id=client_id,
            client_secret=client_secret,
            http_client=http_client,
            shared_cache=self._token_cache,
        )

    @staticmethod
    def _is_token_error_response(response: httpx.Response) -> bool:
        """Detect expired or invalid CrowdStrike bearer token errors (HTTP 401 or token-specific 403)."""
        if response.status_code == 401:
            return True
        if response.status_code == 403:
            try:
                body = response.json()
                errors = body.get("errors") if isinstance(body, Mapping) else None
                if isinstance(errors, list):
                    for err in errors:
                        if not isinstance(err, Mapping):
                            continue
                        code = str(err.get("code") or "")
                        msg = str(err.get("message") or "").lower()
                        if code in ("1001", "1002") or "expired" in msg or "invalid bearer" in msg:
                            return True
            except Exception:  # noqa: S110
                pass
        return False

    async def _authorized_get(
        self,
        *,
        http_client: SafeVendorHttpClient,
        token_provider: FalconTokenProvider,
        url: str,
        params: Mapping[str, Any],
        deadline_monotonic: float | None,
    ) -> httpx.Response:
        """Perform an authenticated GET, re-authenticating once on expired/invalid token errors."""
        token = await token_provider.get_token(deadline_monotonic=deadline_monotonic)
        response = await http_client.request(
            "GET",
            url,
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {token}",
            },
            params=params,
            deadline_monotonic=deadline_monotonic,
        )
        if self._is_token_error_response(response):
            # Re-authenticate once and retry the request
            token_provider.invalidate()
            refreshed = await token_provider.get_token(
                force_refresh=True,
                deadline_monotonic=deadline_monotonic,
            )
            response = await http_client.request(
                "GET",
                url,
                headers={
                    "Accept": "application/json",
                    "Authorization": f"Bearer {refreshed}",
                },
                params=params,
                deadline_monotonic=deadline_monotonic,
            )
        return response

    @staticmethod
    def _build_fql_filter(filter_since: str, extra_filter: str | None = None) -> str:
        """Construct FQL filter on ``updated_timestamp`` for incremental Spotlight syncs."""
        cleaned_since = _format_fql_timestamp(filter_since)
        if cleaned_since == FALCON_EPOCH_FLOOR_ISO:
            base = f"updated_timestamp:>'{cleaned_since}'"
        else:
            base = f"updated_timestamp:>='{cleaned_since}'"
        if extra_filter:
            cleaned_extra = extra_filter.strip()
            if any(ch in cleaned_extra for ch in ("\r", "\n", "\x00")):
                raise ConnectorError(
                    "Invalid control characters in CrowdStrike fql_filter.",
                    code=ErrorCode.VALIDATION_ERROR,
                    status_code=400,
                )
            if cleaned_extra:
                return f"{base}+({cleaned_extra})"
        return base

    async def validate_credentials(
        self,
        credentials: Mapping[str, Any],
        config: Mapping[str, Any],
        *,
        timeout_seconds: float = 10.0,
        deadline_monotonic: float | None = None,
    ) -> ConnectorValidationResult:
        started = time.monotonic()
        effective_deadline = (
            deadline_monotonic
            if deadline_monotonic is not None
            else started + max(1.0, float(timeout_seconds))
        )
        base_url = resolve_falcon_base_url(config)
        host = urlsplit(base_url).hostname or "api.crowdstrike.com"
        http_client = self._build_http_client()
        token_provider = self._build_token_provider(
            base_url=base_url,
            credentials=credentials,
            http_client=http_client,
        )

        try:
            # Force fresh OAuth2 authentication during explicit credential test
            await token_provider.get_token(
                force_refresh=True, deadline_monotonic=effective_deadline
            )
            probe_url = f"{base_url}{FALCON_SPOTLIGHT_COMBINED_VULNS_PATH}"
            response = await self._authorized_get(
                http_client=http_client,
                token_provider=token_provider,
                url=probe_url,
                params={
                    "filter": f"updated_timestamp:>'{FALCON_EPOCH_FLOOR_ISO}'",
                    "limit": 1,
                    "sort": FALCON_SPOTLIGHT_DEFAULT_SORT,
                    "facet": list(FALCON_SPOTLIGHT_DEFAULT_FACETS),
                },
                deadline_monotonic=effective_deadline,
            )
        except ConnectorError as exc:
            return ConnectorValidationResult(
                ok=False,
                message=exc.message,
                checked_host=host,
                latency_ms=int((time.monotonic() - started) * 1000),
            )

        latency_ms = int((time.monotonic() - started) * 1000)
        if response.status_code in (401, 403):
            return ConnectorValidationResult(
                ok=False,
                message=(
                    f"CrowdStrike Falcon rejected Spotlight read access (HTTP {response.status_code}). "
                    "Ensure the API client has the 'Vulnerabilities (Spotlight vulnerabilities): Read' scope."
                ),
                checked_host=host,
                latency_ms=latency_ms,
            )
        if response.status_code != 200:
            return ConnectorValidationResult(
                ok=False,
                message=f"CrowdStrike Falcon Spotlight probe returned unexpected HTTP {response.status_code}.",
                checked_host=host,
                latency_ms=latency_ms,
            )

        return ConnectorValidationResult(
            ok=True,
            message=(
                f"CrowdStrike Falcon OAuth2 credentials and Spotlight Read scope verified against {host}."
            ),
            checked_host=host,
            latency_ms=latency_ms,
        )

    async def start_or_resume(
        self,
        cursor: Mapping[str, Any] | None,
        credentials: Mapping[str, Any],
        config: Mapping[str, Any],
        *,
        deadline_monotonic: float,
    ) -> ConnectorBatch:
        if remaining_budget_seconds(deadline_monotonic) <= 0.1:
            raise TimeoutError("CrowdStrike Falcon connector invocation time budget exhausted.")

        base_url = resolve_falcon_base_url(config)
        http_client = self._build_http_client()
        token_provider = self._build_token_provider(
            base_url=base_url,
            credentials=credentials,
            http_client=http_client,
        )

        # Resolve cursor state & incremental updated_timestamp filter
        prior_cursor = dict(cursor) if cursor else {}
        after_token = str(prior_cursor.get("after") or "").strip() or None
        page_num = int(prior_cursor.get("page", 0) or 0) + 1

        filter_since = str(
            prior_cursor.get("filter_since")
            or config.get("_last_updated_timestamp")
            or config.get("updated_since")
            or config.get("_last_success_iso")
            or FALCON_EPOCH_FLOOR_ISO
        ).strip()
        high_watermark: str | None = (
            str(prior_cursor.get("last_updated_timestamp") or "").strip() or None
        )

        raw_limit = config.get("page_size", FALCON_SPOTLIGHT_DEFAULT_LIMIT)
        try:
            limit = max(1, min(int(raw_limit), FALCON_SPOTLIGHT_MAX_LIMIT))
        except (TypeError, ValueError):
            limit = FALCON_SPOTLIGHT_DEFAULT_LIMIT

        extra_fql = str(config.get("fql_filter") or "").strip() or None
        fql_filter = self._build_fql_filter(filter_since, extra_fql)

        params: dict[str, Any] = {
            "filter": fql_filter,
            "limit": limit,
            "sort": FALCON_SPOTLIGHT_DEFAULT_SORT,
            "facet": list(FALCON_SPOTLIGHT_DEFAULT_FACETS),
        }
        if after_token:
            params["after"] = after_token

        url = f"{base_url}{FALCON_SPOTLIGHT_COMBINED_VULNS_PATH}"
        response = await self._authorized_get(
            http_client=http_client,
            token_provider=token_provider,
            url=url,
            params=params,
            deadline_monotonic=deadline_monotonic,
        )

        if response.status_code in (401, 403):
            raise ConnectorError(
                f"CrowdStrike Falcon Spotlight rejected authorization (HTTP {response.status_code}). "
                "Verify API client credentials and 'Vulnerabilities: Read' scope.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=502,
            )
        if response.status_code != 200:
            raise ConnectorError(
                f"CrowdStrike Falcon Spotlight query failed with HTTP {response.status_code}.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
                status_code=502,
            )

        try:
            body = response.json()
        except ValueError as exc:
            raise ConnectorError(
                "CrowdStrike Falcon Spotlight returned malformed JSON.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
                status_code=502,
            ) from exc

        resources = body.get("resources", []) if isinstance(body, Mapping) else []
        if not isinstance(resources, list):
            raise ConnectorError(
                "CrowdStrike Falcon Spotlight response 'resources' must be a list.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
                status_code=502,
            )

        findings: list[NormalizedFinding] = []
        failed_count = 0
        errors: list[str] = []
        high_watermark_dt: datetime | None = (
            _parse_iso_timestamp(high_watermark, fallback=datetime(1970, 1, 1, tzinfo=UTC))
            if high_watermark
            else None
        )

        for idx, item in enumerate(resources):
            if not isinstance(item, Mapping):
                failed_count += 1
                errors.append(f"spotlight[p{page_num}:{idx}]: item is not a JSON object")
                continue
            try:
                norm = normalize_spotlight_vulnerability(item, config=config)
                findings.append(norm)
                raw_updated = item.get("updated_timestamp")
                if isinstance(raw_updated, str) and raw_updated.strip():
                    item_dt = _parse_iso_timestamp(raw_updated, fallback=norm.last_seen)
                    if high_watermark_dt is None or item_dt > high_watermark_dt:
                        high_watermark_dt = item_dt
                        high_watermark = _format_fql_timestamp(item_dt)
            except Exception as exc:
                failed_count += 1
                errors.append(f"spotlight[p{page_num}:{idx}]: {exc}")

        meta = body.get("meta") if isinstance(body, Mapping) else {}
        pagination = meta.get("pagination") if isinstance(meta, Mapping) else {}
        raw_next_after = pagination.get("after") if isinstance(pagination, Mapping) else None
        next_after = str(raw_next_after).strip() if raw_next_after else None

        # Only continue pagination if CrowdStrike returned a non-empty `after` token AND non-empty page
        has_more = bool(next_after and resources)
        batch_hash = compute_payload_sha256(
            {
                "source": self.connector_type,
                "page": page_num,
                "finding_hashes": [f.payload_sha256 for f in findings],
                "has_more": has_more,
                "last_updated_timestamp": high_watermark,
            }
        )

        if has_more:
            next_cursor: dict[str, Any] = {
                "after": next_after,
                "last_updated_timestamp": high_watermark or filter_since,
                "filter_since": filter_since,
                "page": page_num,
            }
            return ConnectorBatch(
                findings=tuple(findings),
                next_cursor=next_cursor,
                has_more=True,
                failed_count=failed_count,
                errors=tuple(errors[:10]),
                batch_payload_sha256=batch_hash,
            )

        # Preserve final high-watermark in sync_runs.cursor for subsequent incremental syncs
        final_cursor: dict[str, Any] | None = (
            {
                "after": None,
                "last_updated_timestamp": high_watermark,
            }
            if high_watermark
            else None
        )
        return ConnectorBatch(
            findings=tuple(findings),
            next_cursor=final_cursor,
            has_more=False,
            failed_count=failed_count,
            errors=tuple(errors[:10]),
            batch_payload_sha256=batch_hash,
        )
