from __future__ import annotations

import base64
import contextlib
import csv
import io
import ipaddress
import json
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
from app.connectors.http_client import (
    BLOCKED_HOST_SUFFIXES,
    SafeVendorHttpClient,
    validate_outbound_url,
)
from app.connectors.safe_jsonpath import (
    compile_safe_jsonpath,
    evaluate_safe_jsonpath,
    extract_first,
    extract_scalar_str,
    extract_str_list,
)
from app.core.errors import ConnectorError, ConnectorHostNotAllowedError, ErrorCode
from app.models.asset import AssetType, Environment
from app.models.connector import AssetIdentifierKind, FindingSourceState
from app.models.scan import Severity

# ---------------------------------------------------------------------------
# Generic Connector Constants & Allowlists
# ---------------------------------------------------------------------------

GENERIC_MODE_REST_PULL = "rest_pull"
GENERIC_MODE_WEBHOOK = "webhook"
GENERIC_MODE_FILE_FETCH = "file_fetch"
ALLOWED_GENERIC_MODES: frozenset[str] = frozenset(
    {GENERIC_MODE_REST_PULL, GENERIC_MODE_WEBHOOK, GENERIC_MODE_FILE_FETCH}
)

AUTH_NONE = "none"
AUTH_API_KEY_HEADER = "api_key_header"
AUTH_BEARER = "bearer"
AUTH_BASIC = "basic"
AUTH_OAUTH_CLIENT_CREDENTIALS = "oauth_client_credentials"
ALLOWED_AUTH_TYPES: frozenset[str] = frozenset(
    {
        AUTH_NONE,
        AUTH_API_KEY_HEADER,
        AUTH_BEARER,
        AUTH_BASIC,
        AUTH_OAUTH_CLIENT_CREDENTIALS,
    }
)

PAGINATION_NONE = "none"
PAGINATION_CURSOR = "cursor"
PAGINATION_PAGE_NUMBER = "page_number"
PAGINATION_OFFSET = "offset"
PAGINATION_NEXT_URL = "next_url"
PAGINATION_LINK_HEADER = "link_header"
ALLOWED_PAGINATION_STYLES: frozenset[str] = frozenset(
    {
        PAGINATION_NONE,
        PAGINATION_CURSOR,
        PAGINATION_PAGE_NUMBER,
        PAGINATION_OFFSET,
        PAGINATION_NEXT_URL,
        PAGINATION_LINK_HEADER,
    }
)

ALLOWED_FILE_FORMATS: frozenset[str] = frozenset({"json", "csv"})
ALLOWED_CSV_DELIMITERS: frozenset[str] = frozenset({",", ";", "\t", "|"})

MAX_ALLOWED_HOSTS = 10
MAX_GENERIC_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB ceiling per scheduled CSV/JSON fetch
MAX_PREVIEW_RECORDS = 25
MAX_FILE_BATCH_SIZE = 1000
DEFAULT_FILE_BATCH_SIZE = 250
DEFAULT_PAGE_SIZE = 100
MAX_PAGE_SIZE = 1000
MIN_WEBHOOK_SECRET_LEN = 24

# Strict allowlist of canonical target fields supported in field_mapping
ALLOWED_MAPPING_FIELDS: frozenset[str] = frozenset(
    {
        "source_finding_id",
        "title",
        "severity",
        "status",
        "cve_id",
        "cve_list",
        "plugin_id",
        "description",
        "cvss_score",
        "source_score",
        "remediation",
        "port",
        "protocol",
        "location",
        "evidence",
        "first_seen",
        "last_seen",
        "asset_name",
        "hostname",
        "fqdn",
        "ip_address",
        "asset_type",
        "environment",
        "criticality",
        "tags",
    }
)

FORBIDDEN_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "upgrade",
        "cookie",
        "proxy-authorization",
        "x-forwarded-for",
        "x-forwarded-host",
    }
)

_HEADER_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,63}$")
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_LINK_NEXT_RE = re.compile(r'<([^>]+)>\s*;\s*[^,]*\brel\s*=\s*"?next"?', re.IGNORECASE)

ALLOWED_IDENTIFIER_KINDS: frozenset[str] = frozenset(k.value for k in AssetIdentifierKind)


@dataclass(slots=True)
class _CachedOAuthToken:
    access_token: str
    expires_at_monotonic: float


class GenericOAuthTokenProvider:
    """In-memory OAuth 2.0 Client Credentials token provider for generic REST/file connectors."""

    def __init__(
        self,
        *,
        token_url: str,
        client_id: str,
        client_secret: str,
        scope: str | None = None,
        audience: str | None = None,
        client_auth_method: str = "body",
        http_client: SafeVendorHttpClient,
        shared_cache: dict[tuple[str, str, str], _CachedOAuthToken] | None = None,
    ) -> None:
        self._token_url = token_url.strip()
        self._client_id = client_id.strip()
        self._client_secret = client_secret.strip()
        self._scope = (scope or "").strip() or None
        self._audience = (audience or "").strip() or None
        self._client_auth_method = client_auth_method.strip().lower() or "body"
        if not self._client_id or not self._client_secret:
            raise ConnectorError(
                "OAuth client credentials require non-empty oauth_client_id and oauth_client_secret.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=400,
            )
        self._http = http_client
        self._cache = shared_cache if shared_cache is not None else {}

    @property
    def _cache_key(self) -> tuple[str, str, str]:
        return (self._token_url, self._client_id, self._scope or "")

    async def get_token(
        self,
        *,
        force_refresh: bool = False,
        deadline_monotonic: float | None = None,
    ) -> str:
        cached = self._cache.get(self._cache_key)
        if (
            not force_refresh
            and cached is not None
            and time.monotonic() < cached.expires_at_monotonic
        ):
            return cached.access_token

        form_data: dict[str, str] = {"grant_type": "client_credentials"}
        headers: dict[str, str] = {
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
        }
        if self._client_auth_method == "basic":
            encoded = base64.b64encode(f"{self._client_id}:{self._client_secret}".encode()).decode(
                "ascii"
            )
            headers["Authorization"] = f"Basic {encoded}"
        else:
            form_data["client_id"] = self._client_id
            form_data["client_secret"] = self._client_secret
        if self._scope:
            form_data["scope"] = self._scope
        if self._audience:
            form_data["audience"] = self._audience

        response = await self._http.request(
            "POST",
            self._token_url,
            headers=headers,
            content=urlencode(form_data).encode("utf-8"),
            deadline_monotonic=deadline_monotonic,
        )
        if response.status_code not in (200, 201):
            raise ConnectorError(
                f"Generic connector OAuth2 token acquisition failed (HTTP {response.status_code}).",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=502,
            )
        try:
            body = response.json()
        except ValueError as exc:
            raise ConnectorError(
                "OAuth2 token endpoint returned malformed JSON.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=502,
            ) from exc

        token = str(body.get("access_token") or "").strip() if isinstance(body, Mapping) else ""
        if not token:
            raise ConnectorError(
                "OAuth2 token response was missing 'access_token'.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=502,
            )
        try:
            expires_in = max(120, int(body.get("expires_in", 3600)))
        except (TypeError, ValueError):
            expires_in = 3600

        self._cache[self._cache_key] = _CachedOAuthToken(
            access_token=token,
            expires_at_monotonic=time.monotonic() + max(30, expires_in - 60),
        )
        return token

    def invalidate(self) -> None:
        self._cache.pop(self._cache_key, None)


# ---------------------------------------------------------------------------
# Strict Validation Helpers (SSRF, Headers, Safe JSONPath Mapping)
# ---------------------------------------------------------------------------


def validate_generic_allowed_hosts(raw_hosts: Any) -> tuple[str, ...]:
    """Validate an explicit, non-wildcard list of public DNS vendor hostnames."""
    if not isinstance(raw_hosts, list) or not raw_hosts:
        raise ConnectorHostNotAllowedError(
            "Generic connector requires a non-empty 'allowed_hosts' list of explicit public vendor hostnames."
        )
    if len(raw_hosts) > MAX_ALLOWED_HOSTS:
        raise ConnectorError(
            f"Generic connector supports at most {MAX_ALLOWED_HOSTS} allowed_hosts.",
            code=ErrorCode.VALIDATION_ERROR,
            status_code=400,
        )
    cleaned: list[str] = []
    for raw in raw_hosts:
        if not isinstance(raw, str):
            raise ConnectorHostNotAllowedError(
                "Each allowed_hosts entry must be a hostname string."
            )
        host = raw.strip().lower().rstrip(".")
        if not host:
            raise ConnectorHostNotAllowedError("allowed_hosts cannot contain blank entries.")
        if "*" in host or "/" in host or ":" in host or "@" in host or " " in host:
            raise ConnectorHostNotAllowedError(
                f"Host '{raw}' is invalid: wildcards, ports, schemes, and paths are disallowed in allowed_hosts."
            )
        if host == "localhost" or any(host.endswith(sfx) for sfx in BLOCKED_HOST_SUFFIXES):
            raise ConnectorHostNotAllowedError(
                f"Internal or loopback host '{host}' is blocked in allowed_hosts."
            )
        try:
            ipaddress.ip_address(host)
            raise ConnectorHostNotAllowedError(
                f"Direct IP address '{host}' is blocked; specify an explicit public DNS hostname."
            )
        except ValueError:
            pass
        if not _HOSTNAME_RE.match(host):
            raise ConnectorHostNotAllowedError(
                f"Hostname '{host}' is not a valid public DNS domain name."
            )
        if host not in cleaned:
            cleaned.append(host)
    return tuple(cleaned)


def _validate_https_url_against_hosts(
    url: str,
    *,
    allowed_hosts: tuple[str, ...],
    field_name: str,
) -> str:
    """Validate URL scheme, credentials, host allowlist, and literal-IP/internal SSRF blocks."""
    cleaned = str(url or "").strip()
    if not cleaned:
        raise ConnectorError(
            f"Generic connector requires '{field_name}'.",
            code=ErrorCode.VALIDATION_ERROR,
            status_code=400,
        )
    # Use validate_outbound_url without live DNS during static config validation
    return validate_outbound_url(cleaned, allowed_hosts=allowed_hosts, dns_resolver=None)


def _validate_header_name(name: str) -> str:
    cleaned = name.strip()
    if not _HEADER_NAME_RE.match(cleaned):
        raise ConnectorError(
            f"Invalid HTTP header name '{name}'.",
            code=ErrorCode.VALIDATION_ERROR,
            status_code=400,
        )
    if cleaned.lower() in FORBIDDEN_HEADER_NAMES:
        raise ConnectorError(
            f"Header '{cleaned}' is restricted and cannot be configured by a connector.",
            code=ErrorCode.VALIDATION_ERROR,
            status_code=400,
        )
    return cleaned


def _validate_header_value(value: str, *, field_name: str) -> str:
    if any(ch in value for ch in ("\r", "\n", "\x00")):
        raise ConnectorError(
            f"Control characters are not allowed in '{field_name}'.",
            code=ErrorCode.VALIDATION_ERROR,
            status_code=400,
        )
    return value.strip()


def validate_generic_mapping_config(mapping: Any) -> dict[str, Any]:
    """Validate records_path, field_mapping, identifier_mappings, and severity/status maps."""
    if not isinstance(mapping, Mapping):
        raise ConnectorError(
            "Generic connector 'mapping' configuration must be a JSON object.",
            code=ErrorCode.VALIDATION_ERROR,
            status_code=400,
        )

    records_path = str(mapping.get("records_path") or "$").strip() or "$"
    compile_safe_jsonpath(records_path)

    field_mapping = mapping.get("field_mapping")
    if not isinstance(field_mapping, Mapping) or not field_mapping:
        raise ConnectorError(
            "Generic connector 'mapping.field_mapping' must map canonical fields to safe JSONPath expressions.",
            code=ErrorCode.VALIDATION_ERROR,
            status_code=400,
        )

    validated_fields: dict[str, str] = {}
    for target_field, raw_expr in field_mapping.items():
        key = str(target_field).strip()
        if key not in ALLOWED_MAPPING_FIELDS:
            allowed = ", ".join(sorted(ALLOWED_MAPPING_FIELDS))
            raise ConnectorError(
                f"Unknown canonical mapping target '{key}'. Allowed targets: {allowed}.",
                code=ErrorCode.VALIDATION_ERROR,
                status_code=400,
            )
        if raw_expr is None or (isinstance(raw_expr, str) and not raw_expr.strip()):
            continue
        compiled = compile_safe_jsonpath(str(raw_expr))
        validated_fields[key] = compiled.expression

    if "source_finding_id" not in validated_fields:
        raise ConnectorError(
            "mapping.field_mapping must define 'source_finding_id' (e.g. '$.id').",
            code=ErrorCode.VALIDATION_ERROR,
            status_code=400,
        )
    if "title" not in validated_fields:
        raise ConnectorError(
            "mapping.field_mapping must define 'title' (e.g. '$.title').",
            code=ErrorCode.VALIDATION_ERROR,
            status_code=400,
        )
    if not any(k in validated_fields for k in ("asset_name", "hostname", "fqdn", "ip_address")):
        raise ConnectorError(
            "mapping.field_mapping must define at least one asset field ('asset_name', 'hostname', 'fqdn', or 'ip_address').",
            code=ErrorCode.VALIDATION_ERROR,
            status_code=400,
        )

    identifier_mappings_raw = mapping.get("identifier_mappings")
    validated_identifiers: dict[str, str] = {}
    if identifier_mappings_raw is not None:
        if not isinstance(identifier_mappings_raw, Mapping):
            raise ConnectorError(
                "mapping.identifier_mappings must be an object mapping identifier kind to JSONPath.",
                code=ErrorCode.VALIDATION_ERROR,
                status_code=400,
            )
        for kind_key, raw_expr in identifier_mappings_raw.items():
            cleaned_kind = str(kind_key).strip().lower()
            if cleaned_kind not in ALLOWED_IDENTIFIER_KINDS:
                raise ConnectorError(
                    f"Unsupported asset identifier kind '{kind_key}'.",
                    code=ErrorCode.VALIDATION_ERROR,
                    status_code=400,
                )
            if raw_expr is None or (isinstance(raw_expr, str) and not raw_expr.strip()):
                continue
            compiled = compile_safe_jsonpath(str(raw_expr))
            validated_identifiers[cleaned_kind] = compiled.expression

    severity_map: dict[str, str] = {}
    raw_sev_map = mapping.get("severity_map")
    if raw_sev_map is not None:
        if not isinstance(raw_sev_map, Mapping):
            raise ConnectorError(
                "mapping.severity_map must be an object.",
                code=ErrorCode.VALIDATION_ERROR,
                status_code=400,
            )
        valid_sevs = {s.value for s in Severity}
        for k, v in raw_sev_map.items():
            cv = str(v).strip().lower()
            if cv not in valid_sevs:
                raise ConnectorError(
                    f"Invalid canonical severity '{v}' in severity_map.",
                    code=ErrorCode.VALIDATION_ERROR,
                    status_code=400,
                )
            severity_map[str(k).strip().lower()] = cv

    status_map: dict[str, str] = {}
    raw_status_map = mapping.get("status_map")
    if raw_status_map is not None:
        if not isinstance(raw_status_map, Mapping):
            raise ConnectorError(
                "mapping.status_map must be an object.",
                code=ErrorCode.VALIDATION_ERROR,
                status_code=400,
            )
        valid_states = {s.value for s in FindingSourceState}
        for k, v in raw_status_map.items():
            cv = str(v).strip().lower()
            if cv not in valid_states:
                raise ConnectorError(
                    f"Invalid canonical finding state '{v}' in status_map.",
                    code=ErrorCode.VALIDATION_ERROR,
                    status_code=400,
                )
            status_map[str(k).strip().lower()] = cv

    default_env = str(mapping.get("default_environment") or "prod").strip().lower()
    if default_env not in {e.value for e in Environment}:
        default_env = Environment.PROD.value

    default_asset_type = str(mapping.get("default_asset_type") or "host").strip().lower()
    if default_asset_type not in {a.value for a in AssetType}:
        default_asset_type = AssetType.HOST.value

    return {
        "records_path": records_path,
        "field_mapping": validated_fields,
        "identifier_mappings": validated_identifiers,
        "severity_map": severity_map,
        "status_map": status_map,
        "default_environment": default_env,
        "default_asset_type": default_asset_type,
    }


def validate_generic_connector_config(
    config: Mapping[str, Any],
    *,
    credentials: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate full generic connector config across REST pull, signed webhook, and file fetch modes."""
    mode = str(config.get("mode") or GENERIC_MODE_REST_PULL).strip().lower()
    if mode not in ALLOWED_GENERIC_MODES:
        raise ConnectorError(
            f"Unsupported generic connector mode '{mode}'. Allowed: {', '.join(sorted(ALLOWED_GENERIC_MODES))}.",
            code=ErrorCode.VALIDATION_ERROR,
            status_code=400,
        )

    mapping_validated = validate_generic_mapping_config(config.get("mapping"))

    auth_cfg = config.get("auth") if isinstance(config.get("auth"), Mapping) else {}
    auth_type = (
        str(auth_cfg.get("type") or (AUTH_NONE if mode == GENERIC_MODE_WEBHOOK else AUTH_BEARER))
        .strip()
        .lower()
    )
    if auth_type not in ALLOWED_AUTH_TYPES:
        raise ConnectorError(
            f"Unsupported generic auth type '{auth_type}'. Allowed: {', '.join(sorted(ALLOWED_AUTH_TYPES))}.",
            code=ErrorCode.VALIDATION_ERROR,
            status_code=400,
        )

    allowed_hosts: tuple[str, ...] = ()
    if mode in (GENERIC_MODE_REST_PULL, GENERIC_MODE_FILE_FETCH):
        allowed_hosts = validate_generic_allowed_hosts(config.get("allowed_hosts"))

    if mode == GENERIC_MODE_REST_PULL:
        if auth_type == AUTH_NONE:
            raise ConnectorError(
                "REST pull mode requires an authentication type: api_key_header, bearer, basic, or oauth_client_credentials.",
                code=ErrorCode.VALIDATION_ERROR,
                status_code=400,
            )
        base_url = _validate_https_url_against_hosts(
            str(config.get("base_url") or ""),
            allowed_hosts=allowed_hosts,
            field_name="base_url",
        ).rstrip("/")
        endpoint_path = str(config.get("endpoint_path") or "/").strip()
        if not endpoint_path.startswith("/") or "://" in endpoint_path or "\\" in endpoint_path:
            raise ConnectorError(
                "REST pull 'endpoint_path' must be a relative path starting with '/' without schemes.",
                code=ErrorCode.CONNECTOR_SSRF_BLOCKED,
                status_code=400,
            )
        if any(ch in endpoint_path for ch in ("\r", "\n", "\x00")):
            raise ConnectorError(
                "Invalid control characters in 'endpoint_path'.",
                code=ErrorCode.VALIDATION_ERROR,
                status_code=400,
            )
        # Validate pagination configuration
        pag_cfg = config.get("pagination") if isinstance(config.get("pagination"), Mapping) else {}
        pag_style = str(pag_cfg.get("style") or PAGINATION_NONE).strip().lower()
        if pag_style not in ALLOWED_PAGINATION_STYLES:
            raise ConnectorError(
                f"Unsupported pagination style '{pag_style}'. Allowed: {', '.join(sorted(ALLOWED_PAGINATION_STYLES))}.",
                code=ErrorCode.VALIDATION_ERROR,
                status_code=400,
            )
        if pag_style == PAGINATION_CURSOR:
            cursor_path = str(pag_cfg.get("cursor_path") or "").strip()
            if not cursor_path:
                raise ConnectorError(
                    "Cursor pagination requires 'pagination.cursor_path' (safe JSONPath).",
                    code=ErrorCode.VALIDATION_ERROR,
                    status_code=400,
                )
            compile_safe_jsonpath(cursor_path)
        elif pag_style == PAGINATION_NEXT_URL:
            next_url_path = str(pag_cfg.get("next_url_path") or "").strip()
            if not next_url_path:
                raise ConnectorError(
                    "next_url pagination requires 'pagination.next_url_path' (safe JSONPath).",
                    code=ErrorCode.VALIDATION_ERROR,
                    status_code=400,
                )
            compile_safe_jsonpath(next_url_path)
        elif pag_style == PAGINATION_PAGE_NUMBER and pag_cfg.get("total_pages_path"):
            compile_safe_jsonpath(str(pag_cfg["total_pages_path"]))
        elif pag_style == PAGINATION_OFFSET and pag_cfg.get("total_path"):
            compile_safe_jsonpath(str(pag_cfg["total_path"]))

        # Validate extra_headers if provided
        extra_headers = config.get("extra_headers")
        if extra_headers is not None:
            if not isinstance(extra_headers, Mapping):
                raise ConnectorError(
                    "extra_headers must be a JSON object.",
                    code=ErrorCode.VALIDATION_ERROR,
                    status_code=400,
                )
            for hk, hv in extra_headers.items():
                _validate_header_name(str(hk))
                _validate_header_value(str(hv), field_name=f"extra_headers.{hk}")

        # Validate query_params if provided
        query_params = config.get("query_params")
        if query_params is not None and not isinstance(query_params, Mapping):
            raise ConnectorError(
                "query_params must be a JSON object.",
                code=ErrorCode.VALIDATION_ERROR,
                status_code=400,
            )

        _ = base_url  # validated above

    elif mode == GENERIC_MODE_FILE_FETCH:
        _validate_https_url_against_hosts(
            str(config.get("file_url") or ""),
            allowed_hosts=allowed_hosts,
            field_name="file_url",
        )
        file_format = str(config.get("file_format") or "json").strip().lower()
        if file_format not in ALLOWED_FILE_FORMATS:
            raise ConnectorError(
                f"Unsupported file_format '{file_format}'. Allowed: json, csv.",
                code=ErrorCode.VALIDATION_ERROR,
                status_code=400,
            )
        delimiter = str(config.get("csv_delimiter") or ",")
        if file_format == "csv" and delimiter not in ALLOWED_CSV_DELIMITERS:
            raise ConnectorError(
                "csv_delimiter must be one of ',', ';', '\\t', or '|'.",
                code=ErrorCode.VALIDATION_ERROR,
                status_code=400,
            )

    # Validate auth-specific config
    if auth_type == AUTH_API_KEY_HEADER:
        header_name = str(auth_cfg.get("header_name") or "X-API-Key")
        _validate_header_name(header_name)
        if auth_cfg.get("prefix"):
            _validate_header_value(str(auth_cfg["prefix"]), field_name="auth.prefix")
    elif auth_type == AUTH_OAUTH_CLIENT_CREDENTIALS:
        if mode not in (GENERIC_MODE_REST_PULL, GENERIC_MODE_FILE_FETCH):
            raise ConnectorError(
                "oauth_client_credentials is only valid for rest_pull or file_fetch modes.",
                code=ErrorCode.VALIDATION_ERROR,
                status_code=400,
            )
        _validate_https_url_against_hosts(
            str(auth_cfg.get("token_url") or ""),
            allowed_hosts=allowed_hosts,
            field_name="auth.token_url",
        )

    # Validate credentials when provided
    if credentials is not None:
        if mode == GENERIC_MODE_WEBHOOK:
            secret = str(credentials.get("webhook_secret") or "").strip()
            if len(secret) < MIN_WEBHOOK_SECRET_LEN:
                raise ConnectorError(
                    f"Signed webhook mode requires 'webhook_secret' with at least {MIN_WEBHOOK_SECRET_LEN} characters.",
                    code=ErrorCode.CONNECTOR_AUTH_FAILED,
                    status_code=400,
                )
        else:
            if (
                auth_type == AUTH_API_KEY_HEADER
                and not str(credentials.get("api_key") or "").strip()
            ):
                raise ConnectorError(
                    "auth.type='api_key_header' requires non-empty credential 'api_key'.",
                    code=ErrorCode.CONNECTOR_AUTH_FAILED,
                    status_code=400,
                )
            elif (
                auth_type == AUTH_BEARER and not str(credentials.get("bearer_token") or "").strip()
            ):
                raise ConnectorError(
                    "auth.type='bearer' requires non-empty credential 'bearer_token'.",
                    code=ErrorCode.CONNECTOR_AUTH_FAILED,
                    status_code=400,
                )
            elif auth_type == AUTH_BASIC:
                if (
                    not str(credentials.get("basic_username") or "").strip()
                    or not str(credentials.get("basic_password") or "").strip()
                ):
                    raise ConnectorError(
                        "auth.type='basic' requires non-empty 'basic_username' and 'basic_password'.",
                        code=ErrorCode.CONNECTOR_AUTH_FAILED,
                        status_code=400,
                    )
            elif auth_type == AUTH_OAUTH_CLIENT_CREDENTIALS:
                if (
                    not str(credentials.get("oauth_client_id") or "").strip()
                    or not str(credentials.get("oauth_client_secret") or "").strip()
                ):
                    raise ConnectorError(
                        "auth.type='oauth_client_credentials' requires 'oauth_client_id' and 'oauth_client_secret'.",
                        code=ErrorCode.CONNECTOR_AUTH_FAILED,
                        status_code=400,
                    )

    return {
        "mode": mode,
        "auth_type": auth_type,
        "allowed_hosts": allowed_hosts,
        "mapping": mapping_validated,
    }


# ---------------------------------------------------------------------------
# Record Extraction & Canonical Normalization (JSON + CSV)
# ---------------------------------------------------------------------------


def _parse_iso_dt(raw: Any, fallback: datetime) -> datetime:
    if isinstance(raw, datetime):
        return raw.astimezone(UTC) if raw.tzinfo else raw.replace(tzinfo=UTC)
    if isinstance(raw, int | float) and raw > 0:
        try:
            ts = float(raw)
            if ts > 1e12:
                ts = ts / 1000.0
            return datetime.fromtimestamp(ts, tz=UTC)
        except (OverflowError, OSError, ValueError):
            return fallback
    if isinstance(raw, str) and raw.strip():
        cleaned = raw.strip()
        try:
            dt = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
            return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)
        except ValueError:
            return fallback
    return fallback


def _map_severity(raw: str | None, severity_map: Mapping[str, str]) -> tuple[Severity, str]:
    label = (raw or "info").strip()
    lowered = label.lower()
    if lowered in severity_map:
        return Severity(severity_map[lowered]), label[:32] or "info"
    aliases = {
        "critical": Severity.CRITICAL,
        "crit": Severity.CRITICAL,
        "sev1": Severity.CRITICAL,
        "p0": Severity.CRITICAL,
        "4": Severity.CRITICAL,
        "high": Severity.HIGH,
        "sev2": Severity.HIGH,
        "p1": Severity.HIGH,
        "3": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "med": Severity.MEDIUM,
        "moderate": Severity.MEDIUM,
        "sev3": Severity.MEDIUM,
        "2": Severity.MEDIUM,
        "low": Severity.LOW,
        "sev4": Severity.LOW,
        "1": Severity.LOW,
        "info": Severity.INFO,
        "informational": Severity.INFO,
        "none": Severity.INFO,
        "0": Severity.INFO,
    }
    return aliases.get(lowered, Severity.INFO), (label[:32] or "info")


def _map_state(raw: str | None, status_map: Mapping[str, str]) -> FindingSourceState:
    lowered = (raw or "open").strip().lower()
    if lowered in status_map:
        return FindingSourceState(status_map[lowered])
    aliases = {
        "open": FindingSourceState.OPEN,
        "active": FindingSourceState.OPEN,
        "new": FindingSourceState.OPEN,
        "detected": FindingSourceState.OPEN,
        "unhealthy": FindingSourceState.OPEN,
        "reopen": FindingSourceState.REOPENED,
        "reopened": FindingSourceState.REOPENED,
        "fixed": FindingSourceState.FIXED,
        "remediated": FindingSourceState.FIXED,
        "resolved": FindingSourceState.FIXED,
        "patched": FindingSourceState.FIXED,
        "healthy": FindingSourceState.FIXED,
        "closed": FindingSourceState.CLOSED,
        "suppressed": FindingSourceState.SUPPRESSED,
        "ignored": FindingSourceState.SUPPRESSED,
        "accepted_risk": FindingSourceState.SUPPRESSED,
        "false_positive": FindingSourceState.SUPPRESSED,
        "stale": FindingSourceState.STALE,
        "expired": FindingSourceState.STALE,
    }
    return aliases.get(lowered, FindingSourceState.OPEN)


def _is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def _sanitize_text(value: str | None, max_len: int) -> str | None:
    if value is None:
        return None
    cleaned = value.replace("\x00", "").strip()
    if not cleaned:
        return None
    return cleaned[:max_len]


def extract_records_from_json(payload: Any, records_path: str) -> list[dict[str, Any]]:
    """Extract a list of JSON object records from a parsed payload using safe JSONPath."""
    matches = evaluate_safe_jsonpath(payload, records_path, max_matches=MAX_FILE_BATCH_SIZE * 4)
    records: list[dict[str, Any]] = []
    for item in matches:
        if isinstance(item, list):
            for sub in item:
                if isinstance(sub, Mapping):
                    records.append(dict(sub))
        elif isinstance(item, Mapping):
            records.append(dict(item))
    return records


def parse_csv_records(csv_text: str, *, delimiter: str = ",") -> list[dict[str, Any]]:
    """Parse CSV text into a list of flat dict rows keyed by header column name."""
    if delimiter not in ALLOWED_CSV_DELIMITERS:
        raise ConnectorError(
            "Unsupported CSV delimiter.",
            code=ErrorCode.VALIDATION_ERROR,
            status_code=400,
        )
    cleaned_text = csv_text.lstrip("\ufeff")
    reader = csv.DictReader(io.StringIO(cleaned_text), delimiter=delimiter)
    if not reader.fieldnames:
        raise ConnectorError(
            "CSV payload is missing a header row.",
            code=ErrorCode.VALIDATION_ERROR,
            status_code=400,
        )
    rows: list[dict[str, Any]] = []
    for raw_row in reader:
        if not raw_row:
            continue
        cleaned_row = {
            str(k).strip(): (v.strip() if isinstance(v, str) else v)
            for k, v in raw_row.items()
            if k is not None and str(k).strip()
        }
        if any(val not in (None, "") for val in cleaned_row.values()):
            rows.append(cleaned_row)
    return rows


def normalize_generic_record(
    record: Mapping[str, Any],
    *,
    validated_mapping: Mapping[str, Any],
    source_prefix: str = "generic",
) -> NormalizedFinding:
    """Transform one extracted dict record into a canonical NormalizedFinding via safe JSONPath."""
    fm: Mapping[str, str] = validated_mapping["field_mapping"]
    id_maps: Mapping[str, str] = validated_mapping.get("identifier_mappings", {})
    sev_map: Mapping[str, str] = validated_mapping.get("severity_map", {})
    status_map: Mapping[str, str] = validated_mapping.get("status_map", {})

    raw_id = extract_scalar_str(record, fm.get("source_finding_id"))
    raw_title = extract_scalar_str(record, fm.get("title"))
    if not raw_id:
        raise ValueError(
            f"Record did not match required source_finding_id path '{fm.get('source_finding_id')}'."
        )
    if not raw_title:
        raise ValueError(f"Record did not match required title path '{fm.get('title')}'.")

    asset_name = extract_scalar_str(record, fm.get("asset_name"))
    hostname = extract_scalar_str(record, fm.get("hostname"))
    fqdn = extract_scalar_str(record, fm.get("fqdn"))
    ip_raw = extract_scalar_str(record, fm.get("ip_address"))
    ip_address = ip_raw if (ip_raw and _is_valid_ip(ip_raw)) else None

    resolved_asset_name = asset_name or fqdn or hostname or ip_address
    if not resolved_asset_name:
        raise ValueError(
            "Record did not match any asset identifier (asset_name/hostname/fqdn/ip_address)."
        )

    raw_asset_type = (
        extract_scalar_str(record, fm.get("asset_type"))
        or str(validated_mapping.get("default_asset_type") or "host")
    ).lower()
    asset_type = (
        AssetType(raw_asset_type)
        if raw_asset_type in {a.value for a in AssetType}
        else AssetType.HOST
    )

    raw_env = (
        extract_scalar_str(record, fm.get("environment"))
        or str(validated_mapping.get("default_environment") or "prod")
    ).lower()
    env_aliases = {
        "prod": Environment.PROD,
        "production": Environment.PROD,
        "staging": Environment.STAGING,
        "stage": Environment.STAGING,
        "uat": Environment.STAGING,
        "dev": Environment.DEV,
        "development": Environment.DEV,
        "test": Environment.DEV,
    }
    environment = env_aliases.get(raw_env, Environment.PROD)

    criticality: int | None = None
    raw_crit = extract_first(record, fm.get("criticality"))
    if raw_crit is not None:
        try:
            criticality = max(1, min(5, int(round(float(raw_crit)))))
        except (TypeError, ValueError):
            crit_map = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
            criticality = crit_map.get(str(raw_crit).strip().lower())

    identifiers: list[NormalizedAssetIdentifier] = []
    seen_ids: set[tuple[AssetIdentifierKind, str]] = set()

    def _add_ident(kind: AssetIdentifierKind, val: str | None) -> None:
        if not val:
            return
        cleaned_val = val.strip()[:255]
        if not cleaned_val:
            return
        pair = (kind, cleaned_val)
        if pair not in seen_ids:
            seen_ids.add(pair)
            identifiers.append(NormalizedAssetIdentifier(kind=kind, value=cleaned_val))

    if fqdn:
        _add_ident(AssetIdentifierKind.FQDN, fqdn.lower())
        if "." in fqdn:
            _add_ident(AssetIdentifierKind.HOSTNAME, fqdn.split(".", 1)[0].lower())
    if hostname:
        if "." in hostname:
            _add_ident(AssetIdentifierKind.FQDN, hostname.lower())
            _add_ident(AssetIdentifierKind.HOSTNAME, hostname.split(".", 1)[0].lower())
        else:
            _add_ident(AssetIdentifierKind.HOSTNAME, hostname.lower())
    if ip_address:
        _add_ident(AssetIdentifierKind.IP, ip_address)

    for kind_str, expr in id_maps.items():
        kind_enum = AssetIdentifierKind(kind_str)
        for val in extract_str_list(record, expr, limit=10):
            if kind_enum == AssetIdentifierKind.IP and not _is_valid_ip(val):
                continue
            _add_ident(kind_enum, val)

    tags_dict: dict[str, str] = {"connector_engine": "generic"}
    raw_tags = extract_first(record, fm.get("tags"))
    if isinstance(raw_tags, Mapping):
        for tk, tv in list(raw_tags.items())[:20]:
            ck = _sanitize_text(str(tk), 64)
            cv = _sanitize_text(str(tv), 160)
            if ck and cv:
                tags_dict[ck] = cv
    elif isinstance(raw_tags, list):
        clean_tag_list = [t for t in (_sanitize_text(str(x), 64) for x in raw_tags[:15]) if t]
        if clean_tag_list:
            tags_dict["tags"] = ",".join(clean_tag_list)[:160]
    elif isinstance(raw_tags, str) and raw_tags.strip():
        tags_dict["tags"] = _sanitize_text(raw_tags, 160) or ""

    asset = NormalizedAsset(
        name=_sanitize_text(resolved_asset_name, 160) or "unnamed-asset",
        asset_type=asset_type,
        environment=environment,
        hostname=_sanitize_text(fqdn or hostname, 255),
        ip_address=ip_address,
        criticality=criticality,
        tags=tuple(sorted((k, v) for k, v in tags_dict.items() if v)),
        identifiers=tuple(identifiers),
    )

    # Vulnerability / Finding fields
    raw_sev = extract_scalar_str(record, fm.get("severity"))
    severity, source_severity = _map_severity(raw_sev, sev_map)
    raw_status = extract_scalar_str(record, fm.get("status"))
    state = _map_state(raw_status, status_map)

    cves: list[str] = []
    raw_cve = extract_scalar_str(record, fm.get("cve_id"))
    if raw_cve:
        for match in _CVE_RE.findall(raw_cve):
            up = match.upper()
            if up not in cves:
                cves.append(up)
    for item in extract_str_list(record, fm.get("cve_list"), limit=25):
        for match in _CVE_RE.findall(item):
            up = match.upper()
            if up not in cves:
                cves.append(up)
    cve_id = cves[0] if cves else None

    cvss_score: float | None = None
    raw_cvss = extract_first(record, fm.get("cvss_score"))
    if raw_cvss is not None:
        try:
            cvss_val = round(float(str(raw_cvss)), 1)
            if 0.0 <= cvss_val <= 10.0:
                cvss_score = cvss_val
        except (TypeError, ValueError):
            pass

    source_score = cvss_score
    raw_source_score = extract_first(record, fm.get("source_score"))
    if raw_source_score is not None:
        with contextlib.suppress(TypeError, ValueError):
            source_score = round(float(str(raw_source_score)), 2)

    port: int | None = None
    raw_port = extract_first(record, fm.get("port"))
    if raw_port is not None:
        try:
            p_int = int(raw_port)
            if 0 <= p_int <= 65535:
                port = p_int
        except (TypeError, ValueError):
            pass

    now = datetime.now(UTC)
    first_seen = _parse_iso_dt(extract_first(record, fm.get("first_seen")), now)
    last_seen = _parse_iso_dt(extract_first(record, fm.get("last_seen")), first_seen)

    source_finding_id = f"{source_prefix}:{raw_id}"[:255]
    title = _sanitize_text(raw_title, 300) or f"Finding {raw_id}"
    description = _sanitize_text(extract_scalar_str(record, fm.get("description")), 4000)
    remediation = _sanitize_text(extract_scalar_str(record, fm.get("remediation")), 2000)
    protocol = _sanitize_text(extract_scalar_str(record, fm.get("protocol")), 16)
    location = _sanitize_text(extract_scalar_str(record, fm.get("location")), 255)
    evidence = _sanitize_text(extract_scalar_str(record, fm.get("evidence")), 2000)
    plugin_id = _sanitize_text(extract_scalar_str(record, fm.get("plugin_id")), 128)

    hash_basis: dict[str, Any] = {
        "source_finding_id": source_finding_id,
        "asset": asset.name,
        "title": title,
        "severity": severity.value,
        "state": state.value,
        "cve_id": cve_id,
        "cvss_score": cvss_score,
        "location": location,
        "last_seen": last_seen.isoformat(),
    }

    return NormalizedFinding(
        source_finding_id=source_finding_id,
        asset=asset,
        title=title,
        severity=severity,
        source_severity=source_severity,
        first_seen=first_seen,
        last_seen=last_seen,
        payload_sha256=compute_payload_sha256(hash_basis),
        cve_id=cve_id,
        cve_list=tuple(cves),
        plugin_id=plugin_id,
        description=description,
        source_score=source_score,
        cvss_score=cvss_score,
        remediation=remediation,
        port=port,
        protocol=protocol,
        location=location,
        evidence=evidence,
        state=state,
    )


def preview_generic_mapping(
    *,
    mapping: Mapping[str, Any],
    sample_payload: Any,
    payload_format: str = "json",
    csv_delimiter: str = ",",
) -> dict[str, Any]:
    """Dry-run a generic mapping against sample JSON or CSV data with zero network/DB side effects."""
    validated_mapping = validate_generic_mapping_config(mapping)
    fmt = payload_format.strip().lower()
    if fmt not in ALLOWED_FILE_FORMATS:
        raise ConnectorError(
            "payload_format must be 'json' or 'csv'.",
            code=ErrorCode.VALIDATION_ERROR,
            status_code=400,
        )

    if fmt == "csv":
        if not isinstance(sample_payload, str):
            raise ConnectorError(
                "For payload_format='csv', sample_payload must be CSV text.",
                code=ErrorCode.VALIDATION_ERROR,
                status_code=400,
            )
        raw_records = parse_csv_records(sample_payload, delimiter=csv_delimiter)
    else:
        parsed_json: Any
        if isinstance(sample_payload, str):
            try:
                parsed_json = json.loads(sample_payload)
            except ValueError as exc:
                raise ConnectorError(
                    "sample_payload is not valid JSON.",
                    code=ErrorCode.VALIDATION_ERROR,
                    status_code=400,
                ) from exc
        else:
            parsed_json = sample_payload
        raw_records = extract_records_from_json(parsed_json, validated_mapping["records_path"])

    normalized_items: list[dict[str, Any]] = []
    errors: list[str] = []
    for idx, rec in enumerate(raw_records[:MAX_PREVIEW_RECORDS]):
        try:
            nf = normalize_generic_record(
                rec,
                validated_mapping=validated_mapping,
                source_prefix="generic",
            )
            normalized_items.append(
                {
                    "source_finding_id": nf.source_finding_id,
                    "title": nf.title,
                    "severity": nf.severity.value,
                    "source_severity": nf.source_severity,
                    "state": nf.state.value,
                    "cve_id": nf.cve_id,
                    "cve_list": list(nf.cve_list),
                    "cvss_score": nf.cvss_score,
                    "description": nf.description,
                    "remediation": nf.remediation,
                    "location": nf.location,
                    "port": nf.port,
                    "protocol": nf.protocol,
                    "asset": {
                        "name": nf.asset.name,
                        "asset_type": nf.asset.asset_type.value,
                        "environment": nf.asset.environment.value,
                        "hostname": nf.asset.hostname,
                        "ip_address": nf.asset.ip_address,
                        "criticality": nf.asset.criticality,
                        "tags": dict(nf.asset.tags),
                        "identifiers": [
                            {"kind": i.kind.value, "value": i.value} for i in nf.asset.identifiers
                        ],
                    },
                    "payload_sha256": nf.payload_sha256,
                }
            )
        except Exception as exc:
            errors.append(f"record[{idx}]: {exc}")

    return {
        "total_extracted": len(raw_records),
        "preview_count": len(normalized_items),
        "failed_count": len(errors),
        "findings": normalized_items,
        "errors": errors[:15],
        "payload_sha256": compute_payload_sha256(
            {"preview_hashes": [item["payload_sha256"] for item in normalized_items]}
        ),
    }


# ---------------------------------------------------------------------------
# Generic Connector Implementation (REST Pull, Signed Webhook, CSV/JSON Fetch)
# ---------------------------------------------------------------------------


class GenericConnector(BaseConnector):
    """Configurable no-code connector supporting REST pull, signed webhook, and scheduled CSV/JSON fetch.

    Security invariants:
    - Outbound requests strictly require HTTPS + explicit public DNS ``allowed_hosts`` (no wildcards,
      no private/loopback/metadata IPs, no redirects).
    - Field mappings use ``safe_jsonpath`` read-only traversal only (zero code execution).
    - Auth credentials and webhook secrets are encrypted at rest and never logged or returned.
    - Resumable pagination / row-chunking cursors respect the 40s serverless invocation budget.
    """

    connector_type = "generic"
    display_name = "Generic Connector (REST / Webhook / File)"
    description = (
        "Integrate any security scanner, CMDB, or findings feed without new code using safe JSONPath "
        "field mappings across REST pull (4 auth types, 6 pagination styles), signed webhooks, or "
        "scheduled CSV/JSON file fetches."
    )
    allowed_hosts = ()  # Dynamic per-connector explicit public DNS allowlist enforced in config
    required_credential_fields = ()  # Validated dynamically per mode & auth.type
    optional_config_fields = (
        "mode",
        "allowed_hosts",
        "base_url",
        "endpoint_path",
        "query_params",
        "extra_headers",
        "file_url",
        "file_format",
        "csv_delimiter",
        "batch_size",
        "auth",
        "pagination",
        "mapping",
    )
    read_only_guidance = (
        "Provide read-only credentials scoped only to findings/asset export endpoints. Restrict "
        "allowed_hosts to the exact public vendor API hostnames (no wildcards or internal hosts)."
    )

    def __init__(
        self,
        *,
        transport_factory: Callable[[], httpx.AsyncBaseTransport] | None = None,
        dns_resolver: Callable[[str], list[str]] | None = None,
        sleep_fn: Callable[[float], Any] | None = None,
        token_cache: dict[tuple[str, str, str], _CachedOAuthToken] | None = None,
    ) -> None:
        self._transport_factory = transport_factory
        self._dns_resolver = dns_resolver
        self._sleep_fn = sleep_fn
        self._token_cache: dict[tuple[str, str, str], _CachedOAuthToken] = (
            token_cache if token_cache is not None else {}
        )

    def validate_credentials_and_config(
        self,
        credentials: Mapping[str, Any] | None,
        config: Mapping[str, Any] | None,
    ) -> None:
        if config is not None:
            validate_generic_connector_config(config, credentials=credentials)
        elif credentials is not None:
            # Partial credential rotation without config update: reject empty values on known keys
            for k, v in credentials.items():
                if k == "webhook_secret" and len(str(v or "").strip()) < MIN_WEBHOOK_SECRET_LEN:
                    raise ConnectorError(
                        f"webhook_secret must be at least {MIN_WEBHOOK_SECRET_LEN} characters.",
                        code=ErrorCode.CONNECTOR_AUTH_FAILED,
                        status_code=400,
                    )

    def _build_scoped_http_client(self, allowed_hosts: tuple[str, ...]) -> SafeVendorHttpClient:
        kwargs: dict[str, Any] = {
            "allowed_hosts": allowed_hosts,
            "timeout_seconds": 15.0,
            "max_retries": 3,
            "backoff_base_seconds": 0.5,
            "max_retry_wait_seconds": 8.0,
        }
        if self._transport_factory is not None:
            kwargs["transport"] = self._transport_factory()
            kwargs["dns_resolver"] = self._dns_resolver
        elif self._dns_resolver is not None:
            kwargs["dns_resolver"] = self._dns_resolver
        if self._sleep_fn is not None:
            kwargs["sleep_fn"] = self._sleep_fn
        return SafeVendorHttpClient(**kwargs)

    async def _build_auth_headers(
        self,
        *,
        auth_cfg: Mapping[str, Any],
        credentials: Mapping[str, Any],
        http_client: SafeVendorHttpClient,
        deadline_monotonic: float | None,
        force_oauth_refresh: bool = False,
    ) -> tuple[dict[str, str], GenericOAuthTokenProvider | None]:
        auth_type = str(auth_cfg.get("type") or AUTH_NONE).strip().lower()
        if auth_type == AUTH_NONE:
            return {}, None

        if auth_type == AUTH_API_KEY_HEADER:
            header_name = _validate_header_name(str(auth_cfg.get("header_name") or "X-API-Key"))
            api_key = _validate_header_value(
                str(credentials.get("api_key") or ""),
                field_name="credentials.api_key",
            )
            if not api_key:
                raise ConnectorError(
                    "Missing 'api_key' credential for api_key_header authentication.",
                    code=ErrorCode.CONNECTOR_AUTH_FAILED,
                    status_code=400,
                )
            prefix = str(auth_cfg.get("prefix") or "")
            value = f"{prefix}{api_key}" if prefix else api_key
            return {header_name: value}, None

        if auth_type == AUTH_BEARER:
            token = _validate_header_value(
                str(credentials.get("bearer_token") or ""),
                field_name="credentials.bearer_token",
            )
            if not token:
                raise ConnectorError(
                    "Missing 'bearer_token' credential for bearer authentication.",
                    code=ErrorCode.CONNECTOR_AUTH_FAILED,
                    status_code=400,
                )
            return {"Authorization": f"Bearer {token}"}, None

        if auth_type == AUTH_BASIC:
            username = str(credentials.get("basic_username") or "").strip()
            password = str(credentials.get("basic_password") or "").strip()
            if not username or not password:
                raise ConnectorError(
                    "Missing 'basic_username' or 'basic_password' for basic authentication.",
                    code=ErrorCode.CONNECTOR_AUTH_FAILED,
                    status_code=400,
                )
            encoded = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
            return {"Authorization": f"Basic {encoded}"}, None

        if auth_type == AUTH_OAUTH_CLIENT_CREDENTIALS:
            provider = GenericOAuthTokenProvider(
                token_url=str(auth_cfg.get("token_url") or ""),
                client_id=str(credentials.get("oauth_client_id") or ""),
                client_secret=str(credentials.get("oauth_client_secret") or ""),
                scope=str(auth_cfg.get("scope") or "") or None,
                audience=str(auth_cfg.get("audience") or "") or None,
                client_auth_method=str(auth_cfg.get("client_auth_method") or "body"),
                http_client=http_client,
                shared_cache=self._token_cache,
            )
            access_token = await provider.get_token(
                force_refresh=force_oauth_refresh,
                deadline_monotonic=deadline_monotonic,
            )
            return {"Authorization": f"Bearer {access_token}"}, provider

        raise ConnectorError(
            f"Unsupported auth type '{auth_type}'.",
            code=ErrorCode.VALIDATION_ERROR,
            status_code=400,
        )

    async def _authorized_get(
        self,
        *,
        http_client: SafeVendorHttpClient,
        auth_cfg: Mapping[str, Any],
        credentials: Mapping[str, Any],
        extra_headers: Mapping[str, Any] | None,
        url: str,
        params: Mapping[str, Any] | None,
        deadline_monotonic: float | None,
        accept: str = "application/json",
    ) -> httpx.Response:
        base_headers: dict[str, str] = {"Accept": accept}
        if isinstance(extra_headers, Mapping):
            for hk, hv in extra_headers.items():
                base_headers[_validate_header_name(str(hk))] = _validate_header_value(
                    str(hv), field_name=f"extra_headers.{hk}"
                )

        auth_headers, oauth_provider = await self._build_auth_headers(
            auth_cfg=auth_cfg,
            credentials=credentials,
            http_client=http_client,
            deadline_monotonic=deadline_monotonic,
        )
        headers = {**base_headers, **auth_headers}

        response = await http_client.request(
            "GET",
            url,
            headers=headers,
            params=params,
            deadline_monotonic=deadline_monotonic,
        )
        if response.status_code == 401 and oauth_provider is not None:
            oauth_provider.invalidate()
            refreshed = await oauth_provider.get_token(
                force_refresh=True,
                deadline_monotonic=deadline_monotonic,
            )
            retry_headers = {**base_headers, "Authorization": f"Bearer {refreshed}"}
            response = await http_client.request(
                "GET",
                url,
                headers=retry_headers,
                params=params,
                deadline_monotonic=deadline_monotonic,
            )
        return response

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

        try:
            validated = validate_generic_connector_config(config, credentials=credentials)
        except ConnectorError as exc:
            return ConnectorValidationResult(
                ok=False,
                message=exc.message,
                checked_host=None,
                latency_ms=int((time.monotonic() - started) * 1000),
            )

        mode = validated["mode"]
        if mode == GENERIC_MODE_WEBHOOK:
            return ConnectorValidationResult(
                ok=True,
                message=(
                    "Signed webhook secret and safe JSONPath mapping verified. Ready to receive "
                    "HMAC-SHA256 signed POST deliveries."
                ),
                checked_host="webhook-receiver",
                latency_ms=int((time.monotonic() - started) * 1000),
            )

        allowed_hosts = validated["allowed_hosts"]
        http_client = self._build_scoped_http_client(allowed_hosts)
        auth_cfg = config.get("auth") if isinstance(config.get("auth"), Mapping) else {}
        extra_headers = (
            config.get("extra_headers")
            if isinstance(config.get("extra_headers"), Mapping)
            else None
        )

        if mode == GENERIC_MODE_REST_PULL:
            base_url = str(config.get("base_url") or "").strip().rstrip("/")
            endpoint_path = str(config.get("endpoint_path") or "/").strip()
            target_url = f"{base_url}{endpoint_path}"
            host = urlsplit(target_url).hostname or allowed_hosts[0]
            params = (
                dict(config.get("query_params") or {})
                if isinstance(config.get("query_params"), Mapping)
                else {}
            )
            pag_cfg = (
                config.get("pagination") if isinstance(config.get("pagination"), Mapping) else {}
            )
            pag_style = str(pag_cfg.get("style") or PAGINATION_NONE).strip().lower()
            if pag_style == PAGINATION_PAGE_NUMBER:
                params[str(pag_cfg.get("page_param") or "page")] = int(
                    pag_cfg.get("start_page") or 1
                )
                if pag_cfg.get("page_size_param"):
                    params[str(pag_cfg["page_size_param"])] = 1
            elif pag_style == PAGINATION_OFFSET:
                params[str(pag_cfg.get("offset_param") or "offset")] = 0
                params[str(pag_cfg.get("limit_param") or "limit")] = 1
            elif pag_style == PAGINATION_CURSOR and pag_cfg.get("page_size_param"):
                params[str(pag_cfg["page_size_param"])] = 1
            accept = "application/json"
        else:
            target_url = str(config.get("file_url") or "").strip()
            host = urlsplit(target_url).hostname or allowed_hosts[0]
            params = None
            file_format = str(config.get("file_format") or "json").strip().lower()
            accept = (
                "text/csv, text/plain;q=0.9, */*;q=0.5"
                if file_format == "csv"
                else "application/json"
            )

        try:
            response = await self._authorized_get(
                http_client=http_client,
                auth_cfg=auth_cfg,
                credentials=credentials,
                extra_headers=extra_headers,
                url=target_url,
                params=params,
                deadline_monotonic=effective_deadline,
                accept=accept,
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
                message=f"Vendor endpoint rejected credentials (HTTP {response.status_code}).",
                checked_host=host,
                latency_ms=latency_ms,
            )
        if response.status_code != 200:
            return ConnectorValidationResult(
                ok=False,
                message=f"Vendor endpoint returned unexpected HTTP {response.status_code}.",
                checked_host=host,
                latency_ms=latency_ms,
            )

        # Verify payload parses and matches the configured safe JSONPath mapping
        try:
            if (
                mode == GENERIC_MODE_FILE_FETCH
                and str(config.get("file_format") or "json").lower() == "csv"
            ):
                rows = parse_csv_records(
                    response.text[:MAX_GENERIC_FILE_BYTES],
                    delimiter=str(config.get("csv_delimiter") or ","),
                )
                sample_count = len(rows)
            else:
                body = response.json()
                rows = extract_records_from_json(body, validated["mapping"]["records_path"])
                sample_count = len(rows)
        except Exception as exc:
            return ConnectorValidationResult(
                ok=False,
                message=f"Connected to {host} (HTTP 200) but payload failed mapping check: {exc}",
                checked_host=host,
                latency_ms=latency_ms,
            )

        return ConnectorValidationResult(
            ok=True,
            message=(
                f"Verified read-only access to {host} ({mode}, auth={validated['auth_type']}); "
                f"extracted {sample_count} sample record(s)."
            ),
            checked_host=host,
            latency_ms=latency_ms,
        )

    @staticmethod
    def _extract_next_link_header(link_header: str | None) -> str | None:
        if not link_header:
            return None
        match = _LINK_NEXT_RE.search(link_header)
        if match:
            return match.group(1).strip()
        return None

    async def start_or_resume(
        self,
        cursor: dict[str, Any] | None,
        credentials: Mapping[str, Any],
        config: Mapping[str, Any],
        *,
        deadline_monotonic: float,
    ) -> ConnectorBatch:
        if remaining_budget_seconds(deadline_monotonic) <= 0.1:
            raise TimeoutError("Generic connector invocation time budget exhausted.")

        validated = validate_generic_connector_config(config, credentials=credentials)
        mode = validated["mode"]
        validated_mapping = validated["mapping"]

        if mode == GENERIC_MODE_WEBHOOK:
            return ConnectorBatch(
                findings=(),
                next_cursor=None,
                has_more=False,
                batch_payload_sha256=compute_payload_sha256(
                    {"mode": GENERIC_MODE_WEBHOOK, "noop": True}
                ),
            )

        allowed_hosts = validated["allowed_hosts"]
        http_client = self._build_scoped_http_client(allowed_hosts)
        auth_cfg = config.get("auth") if isinstance(config.get("auth"), Mapping) else {}
        extra_headers = (
            config.get("extra_headers")
            if isinstance(config.get("extra_headers"), Mapping)
            else None
        )

        if mode == GENERIC_MODE_FILE_FETCH:
            return await self._run_file_fetch_batch(
                cursor=cursor,
                config=config,
                credentials=credentials,
                auth_cfg=auth_cfg,
                extra_headers=extra_headers,
                validated_mapping=validated_mapping,
                http_client=http_client,
                deadline_monotonic=deadline_monotonic,
            )

        return await self._run_rest_pull_batch(
            cursor=cursor,
            config=config,
            credentials=credentials,
            auth_cfg=auth_cfg,
            extra_headers=extra_headers,
            allowed_hosts=allowed_hosts,
            validated_mapping=validated_mapping,
            http_client=http_client,
            deadline_monotonic=deadline_monotonic,
        )

    async def _run_rest_pull_batch(
        self,
        *,
        cursor: dict[str, Any] | None,
        config: Mapping[str, Any],
        credentials: Mapping[str, Any],
        auth_cfg: Mapping[str, Any],
        extra_headers: Mapping[str, Any] | None,
        allowed_hosts: tuple[str, ...],
        validated_mapping: Mapping[str, Any],
        http_client: SafeVendorHttpClient,
        deadline_monotonic: float,
    ) -> ConnectorBatch:
        prior = dict(cursor) if cursor else {}
        base_url = str(config.get("base_url") or "").strip().rstrip("/")
        endpoint_path = str(config.get("endpoint_path") or "/").strip()
        default_url = f"{base_url}{endpoint_path}"

        pag_cfg = config.get("pagination") if isinstance(config.get("pagination"), Mapping) else {}
        pag_style = str(pag_cfg.get("style") or PAGINATION_NONE).strip().lower()
        try:
            page_size = max(
                1, min(int(pag_cfg.get("page_size") or DEFAULT_PAGE_SIZE), MAX_PAGE_SIZE)
            )
        except (TypeError, ValueError):
            page_size = DEFAULT_PAGE_SIZE

        base_params: dict[str, Any] = (
            dict(config.get("query_params") or {})
            if isinstance(config.get("query_params"), Mapping)
            else {}
        )
        request_url = default_url
        request_params: dict[str, Any] | None = dict(base_params)
        page_num = int(prior.get("page", int(pag_cfg.get("start_page") or 1)))
        offset_val = int(prior.get("offset", 0))

        if pag_style == PAGINATION_CURSOR:
            cursor_param = str(pag_cfg.get("cursor_param") or "cursor").strip()
            if prior.get("cursor_token"):
                request_params[cursor_param] = str(prior["cursor_token"])
            if pag_cfg.get("page_size_param"):
                request_params[str(pag_cfg["page_size_param"])] = page_size
        elif pag_style == PAGINATION_PAGE_NUMBER:
            page_param = str(pag_cfg.get("page_param") or "page").strip()
            request_params[page_param] = page_num
            if pag_cfg.get("page_size_param"):
                request_params[str(pag_cfg["page_size_param"])] = page_size
        elif pag_style == PAGINATION_OFFSET:
            offset_param = str(pag_cfg.get("offset_param") or "offset").strip()
            limit_param = str(pag_cfg.get("limit_param") or "limit").strip()
            request_params[offset_param] = offset_val
            request_params[limit_param] = page_size
        elif pag_style in (PAGINATION_NEXT_URL, PAGINATION_LINK_HEADER):
            if prior.get("next_url"):
                next_candidate = str(prior["next_url"]).strip()
                # Strictly validate vendor-supplied next_url against allowed_hosts & SSRF rules
                request_url = validate_outbound_url(
                    next_candidate,
                    allowed_hosts=allowed_hosts,
                    dns_resolver=self._dns_resolver,
                )
                request_params = None  # next_url already carries its own query parameters

        response = await self._authorized_get(
            http_client=http_client,
            auth_cfg=auth_cfg,
            credentials=credentials,
            extra_headers=extra_headers,
            url=request_url,
            params=request_params or None,
            deadline_monotonic=deadline_monotonic,
            accept="application/json",
        )
        if response.status_code in (401, 403):
            raise ConnectorError(
                f"Generic REST pull rejected authentication (HTTP {response.status_code}).",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=502,
            )
        if response.status_code != 200:
            raise ConnectorError(
                f"Generic REST pull failed with HTTP {response.status_code}.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
                status_code=502,
            )

        try:
            body = response.json()
        except ValueError as exc:
            raise ConnectorError(
                "Generic REST pull response was not valid JSON.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
                status_code=502,
            ) from exc

        raw_records = extract_records_from_json(body, validated_mapping["records_path"])
        findings: list[NormalizedFinding] = []
        failed_count = 0
        errors: list[str] = []
        for idx, rec in enumerate(raw_records):
            try:
                findings.append(
                    normalize_generic_record(
                        rec,
                        validated_mapping=validated_mapping,
                        source_prefix="generic",
                    )
                )
            except Exception as exc:
                failed_count += 1
                errors.append(f"rest[{idx}]: {exc}")

        # Determine next resumable cursor based on configured pagination style
        next_cursor: dict[str, Any] | None = None
        has_more = False

        if pag_style == PAGINATION_CURSOR and raw_records:
            next_tok = extract_scalar_str(body, str(pag_cfg.get("cursor_path") or ""))
            if next_tok and next_tok != str(prior.get("cursor_token") or ""):
                has_more = True
                next_cursor = {"style": PAGINATION_CURSOR, "cursor_token": next_tok}
        elif pag_style == PAGINATION_PAGE_NUMBER and raw_records:
            total_pages_raw = (
                extract_first(body, str(pag_cfg["total_pages_path"]))
                if pag_cfg.get("total_pages_path")
                else None
            )
            if total_pages_raw is not None:
                try:
                    total_pages = int(total_pages_raw)
                    if page_num < total_pages:
                        has_more = True
                        next_cursor = {"style": PAGINATION_PAGE_NUMBER, "page": page_num + 1}
                except (TypeError, ValueError):
                    pass
            elif len(raw_records) >= page_size:
                has_more = True
                next_cursor = {"style": PAGINATION_PAGE_NUMBER, "page": page_num + 1}
        elif pag_style == PAGINATION_OFFSET and raw_records:
            next_offset = offset_val + len(raw_records)
            total_raw = (
                extract_first(body, str(pag_cfg["total_path"]))
                if pag_cfg.get("total_path")
                else None
            )
            if total_raw is not None:
                try:
                    if next_offset < int(total_raw):
                        has_more = True
                        next_cursor = {"style": PAGINATION_OFFSET, "offset": next_offset}
                except (TypeError, ValueError):
                    pass
            elif len(raw_records) >= page_size:
                has_more = True
                next_cursor = {"style": PAGINATION_OFFSET, "offset": next_offset}
        elif pag_style == PAGINATION_NEXT_URL and raw_records:
            next_url_raw = extract_scalar_str(body, str(pag_cfg.get("next_url_path") or ""))
            if next_url_raw:
                # Immediately validate next_url against allowed_hosts to fail fast on SSRF redirect tricks
                validated_next = validate_outbound_url(
                    next_url_raw,
                    allowed_hosts=allowed_hosts,
                    dns_resolver=self._dns_resolver,
                )
                has_more = True
                next_cursor = {"style": PAGINATION_NEXT_URL, "next_url": validated_next}
        elif pag_style == PAGINATION_LINK_HEADER and raw_records:
            next_link = self._extract_next_link_header(response.headers.get("Link"))
            if next_link:
                validated_next = validate_outbound_url(
                    next_link,
                    allowed_hosts=allowed_hosts,
                    dns_resolver=self._dns_resolver,
                )
                has_more = True
                next_cursor = {"style": PAGINATION_LINK_HEADER, "next_url": validated_next}

        batch_hash = compute_payload_sha256(
            {
                "mode": GENERIC_MODE_REST_PULL,
                "pagination": pag_style,
                "finding_hashes": [f.payload_sha256 for f in findings],
                "has_more": has_more,
            }
        )
        return ConnectorBatch(
            findings=tuple(findings),
            next_cursor=next_cursor,
            has_more=has_more,
            failed_count=failed_count,
            errors=tuple(errors[:10]),
            batch_payload_sha256=batch_hash,
        )

    async def _run_file_fetch_batch(
        self,
        *,
        cursor: dict[str, Any] | None,
        config: Mapping[str, Any],
        credentials: Mapping[str, Any],
        auth_cfg: Mapping[str, Any],
        extra_headers: Mapping[str, Any] | None,
        validated_mapping: Mapping[str, Any],
        http_client: SafeVendorHttpClient,
        deadline_monotonic: float,
    ) -> ConnectorBatch:
        prior = dict(cursor) if cursor else {}
        row_offset = max(0, int(prior.get("row_offset", 0)))
        try:
            batch_size = max(
                1,
                min(int(config.get("batch_size") or DEFAULT_FILE_BATCH_SIZE), MAX_FILE_BATCH_SIZE),
            )
        except (TypeError, ValueError):
            batch_size = DEFAULT_FILE_BATCH_SIZE

        file_url = str(config.get("file_url") or "").strip()
        file_format = str(config.get("file_format") or "json").strip().lower()
        accept = (
            "text/csv, text/plain;q=0.9, */*;q=0.5" if file_format == "csv" else "application/json"
        )

        response = await self._authorized_get(
            http_client=http_client,
            auth_cfg=auth_cfg,
            credentials=credentials,
            extra_headers=extra_headers,
            url=file_url,
            params=None,
            deadline_monotonic=deadline_monotonic,
            accept=accept,
        )
        if response.status_code in (401, 403):
            raise ConnectorError(
                f"Scheduled file fetch rejected authentication (HTTP {response.status_code}).",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=502,
            )
        if response.status_code != 200:
            raise ConnectorError(
                f"Scheduled file fetch failed with HTTP {response.status_code}.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
                status_code=502,
            )
        if len(response.content) > MAX_GENERIC_FILE_BYTES:
            raise ConnectorError(
                f"Fetched file exceeds maximum allowed size of {MAX_GENERIC_FILE_BYTES} bytes.",
                code=ErrorCode.VALIDATION_ERROR,
                status_code=413,
            )

        if file_format == "csv":
            all_records = parse_csv_records(
                response.text,
                delimiter=str(config.get("csv_delimiter") or ","),
            )
        else:
            try:
                parsed = response.json()
            except ValueError as exc:
                raise ConnectorError(
                    "Fetched JSON file is malformed.",
                    code=ErrorCode.CONNECTOR_SYNC_FAILED,
                    status_code=502,
                ) from exc
            all_records = extract_records_from_json(parsed, validated_mapping["records_path"])

        slice_records = all_records[row_offset : row_offset + batch_size]
        findings: list[NormalizedFinding] = []
        failed_count = 0
        errors: list[str] = []
        for idx, rec in enumerate(slice_records):
            try:
                findings.append(
                    normalize_generic_record(
                        rec,
                        validated_mapping=validated_mapping,
                        source_prefix="generic",
                    )
                )
            except Exception as exc:
                failed_count += 1
                errors.append(f"file[{row_offset + idx}]: {exc}")

        next_offset = row_offset + len(slice_records)
        has_more = next_offset < len(all_records) and len(slice_records) > 0
        next_cursor = (
            {
                "mode": GENERIC_MODE_FILE_FETCH,
                "row_offset": next_offset,
                "total_rows": len(all_records),
            }
            if has_more
            else None
        )
        batch_hash = compute_payload_sha256(
            {
                "mode": GENERIC_MODE_FILE_FETCH,
                "file_format": file_format,
                "row_offset": row_offset,
                "finding_hashes": [f.payload_sha256 for f in findings],
                "has_more": has_more,
            }
        )
        return ConnectorBatch(
            findings=tuple(findings),
            next_cursor=next_cursor,
            has_more=has_more,
            failed_count=failed_count,
            errors=tuple(errors[:10]),
            batch_payload_sha256=batch_hash,
        )
