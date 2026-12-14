from __future__ import annotations

import asyncio
import math
import re
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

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

DEFAULT_TENABLE_BASE_URL = "https://cloud.tenable.com"
_EXPORT_UUID_RE = re.compile(r"^[A-Za-z0-9-]{8,64}$")

_SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
    "none": Severity.INFO,
}
_STATE_MAP: dict[str, FindingSourceState] = {
    "open": FindingSourceState.OPEN,
    "new": FindingSourceState.OPEN,
    "active": FindingSourceState.OPEN,
    "reopened": FindingSourceState.REOPENED,
    "resurfaced": FindingSourceState.REOPENED,
    "fixed": FindingSourceState.FIXED,
}


def _validate_export_uuid(raw: Any, *, phase: str) -> str:
    """Validate export_uuid strictly so untrusted data can never inject path segments or queries."""
    value = str(raw or "").strip()
    if not _EXPORT_UUID_RE.fullmatch(value):
        raise ConnectorError(
            f"Tenable {phase} export returned an invalid 'export_uuid' format.",
            code=ErrorCode.CONNECTOR_SYNC_FAILED,
        )
    return value


def _parse_chunk_id_list(raw: Any) -> list[int]:
    if not isinstance(raw, list):
        return []
    out: set[int] = set()
    for item in raw:
        parsed = _safe_int(item)
        if parsed is not None and parsed >= 0:
            out.add(parsed)
    return sorted(out)


def _parse_iso_datetime(value: Any, *, fallback: datetime) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=UTC)
    if isinstance(value, str):
        cleaned = value.strip()
        if cleaned:
            try:
                parsed = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
                return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
            except ValueError:
                pass
    return fallback


def _safe_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        num = float(value)
        return num if math.isfinite(num) else None
    except (TypeError, ValueError):
        return None


def _safe_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_str_list(value: Any) -> list[str]:
    if isinstance(value, str):
        cleaned = value.strip()
        return [cleaned] if cleaned else []
    if isinstance(value, list):
        out: list[str] = []
        for item in value:
            if isinstance(item, str) and item.strip():
                out.append(item.strip())
        return out
    return []


def _dedupe_str_list(items: list[str], *, lower: bool = False) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in items:
        cleaned = raw.strip()
        if not cleaned:
            continue
        val = cleaned.lower() if lower else cleaned
        key = val.lower()
        if key not in seen:
            seen.add(key)
            out.append(val)
    return out


def _acr_to_kavach_criticality(acr_score: Any) -> int | None:
    """Map Tenable ACR (1-10) onto Kavach's 1-5 asset criticality scale."""
    num = _safe_float(acr_score)
    if num is None or num <= 0:
        return None
    return max(1, min(5, math.ceil(num / 2.0)))


def _resolve_environment(config: Mapping[str, Any], tags_dict: Mapping[str, str]) -> Environment:
    for tag_key in ("tag:env", "tag:environment"):
        tag_val = tags_dict.get(tag_key, "").strip().lower()
        if tag_val in ("prod", "production"):
            return Environment.PROD
        if tag_val in ("staging", "stage"):
            return Environment.STAGING
        if tag_val in ("dev", "development"):
            return Environment.DEV
    raw_env = str(config.get("environment", Environment.PROD.value)).strip().lower()
    if raw_env in {env.value for env in Environment}:
        return Environment(raw_env)
    return Environment.PROD


class TenableConnector(BaseConnector):
    """Tenable Vulnerability Management (Tenable.io) asynchronous export API connector.

    Follows Tenable's official Developer Portal export endpoints:
    - Auth: ``X-ApiKeys: accessKey=<ACCESS_KEY>; secretKey=<SECRET_KEY>;``
      (Use a dedicated service account with least-privilege export access: Basic [16] or a custom
      role granting ``VM.VM_EXPLORE.VM_EXPLORE.EXPORT`` + ``Can View``; built-in Read-Only [0]
      cannot start export jobs.)
    - Credential check: ``GET /server/status`` (``GET /session`` is deprecated/removed).
    - Assets export: ``POST /assets/v2/export`` -> ``GET /assets/export/{export_uuid}/status`` ->
      ``GET /assets/export/{export_uuid}/chunks/{chunk_id}`` (chunks expire after 24h, so each
      available chunk is downloaded and ingested immediately).
    - Vulns export: ``POST /vulns/export`` (incremental via ``filters.since`` and uppercase
      ``filters.state: ["OPEN", "REOPENED", "FIXED"]``) -> ``GET /vulns/export/{export_uuid}/status``
      -> ``GET /vulns/export/{export_uuid}/chunks/{chunk_id}``.
    """

    connector_type = "tenable"
    display_name = "Tenable.io (Vulnerability Management)"
    description = (
        "Async export integration for Tenable Vulnerability Management assets, ACR criticality, "
        "tags, and incremental plugin findings (CVE, CVSS, VPR, solution, open/reopened/fixed)."
    )
    allowed_hosts = ("cloud.tenable.com", "fedcloud.tenable.com")
    required_credential_fields = ("access_key", "secret_key")
    optional_config_fields = (
        "base_url",
        "environment",
        "asset_chunk_size",
        "include_resource_tags",
        "vuln_num_assets",
        "include_unlicensed",
        "since_timestamp",
        "incremental_assets",
        "poll_interval_seconds",
        "severity_filter",
    )
    read_only_guidance = (
        "Use a dedicated Tenable service account with least-privilege read/export permissions "
        "(Basic [16] or a custom role with VM.VM_EXPLORE.VM_EXPLORE.EXPORT and 'Can View' asset "
        "access; Tenable's Read-Only [0] role cannot start exports). Generate dedicated API keys."
    )

    def __init__(
        self,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        dns_resolver: Callable[[str], list[str]] | None = None,
        sleep_fn: Callable[[float], Any] = asyncio.sleep,
    ) -> None:
        self._transport = transport
        self._dns_resolver = dns_resolver
        self._sleep_fn = sleep_fn

    def build_http_client(
        self,
        *,
        timeout_seconds: float = 15.0,
        max_retries: int = 3,
    ) -> SafeVendorHttpClient:
        kwargs: dict[str, Any] = {
            "allowed_hosts": self.allowed_hosts,
            "timeout_seconds": timeout_seconds,
            "max_retries": max_retries,
            "transport": self._transport,
            "sleep_fn": self._sleep_fn,
        }
        if self._dns_resolver is not None:
            kwargs["dns_resolver"] = self._dns_resolver
        return SafeVendorHttpClient(**kwargs)

    @staticmethod
    def _auth_headers(credentials: Mapping[str, Any]) -> dict[str, str]:
        access_key = str(credentials.get("access_key", "")).strip()
        secret_key = str(credentials.get("secret_key", "")).strip()
        if not access_key or not secret_key:
            raise ConnectorError(
                "Tenable connector requires both 'access_key' and 'secret_key' credentials.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=400,
            )
        return {
            "X-ApiKeys": f"accessKey={access_key}; secretKey={secret_key};",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    @staticmethod
    def _base_url(config: Mapping[str, Any]) -> str:
        raw = str(config.get("base_url", DEFAULT_TENABLE_BASE_URL)).strip().rstrip("/")
        return raw or DEFAULT_TENABLE_BASE_URL

    async def validate_credentials(
        self,
        credentials: Mapping[str, Any],
        config: Mapping[str, Any],
        *,
        timeout_seconds: float = 10.0,
    ) -> ConnectorValidationResult:
        started = time.monotonic()
        base_url = self._base_url(config)
        checked_host = urlsplit(base_url).hostname or self.allowed_hosts[0]
        try:
            headers = self._auth_headers(credentials)
        except ConnectorError as exc:
            return ConnectorValidationResult(
                ok=False,
                message=exc.message,
                checked_host=checked_host,
                latency_ms=int((time.monotonic() - started) * 1000),
            )

        client = self.build_http_client(timeout_seconds=timeout_seconds, max_retries=1)
        try:
            # TODO(tenable-custom-roles): Verify if minimal custom export roles lacking /server/status
            # should fall back to GET /vulns/export/status in environments with strict RBAC.
            resp = await client.request("GET", f"{base_url}/server/status", headers=headers)
        except ConnectorError as exc:
            return ConnectorValidationResult(
                ok=False,
                message=exc.message,
                checked_host=checked_host,
                latency_ms=max(1, int((time.monotonic() - started) * 1000)),
            )

        latency_ms = max(1, int((time.monotonic() - started) * 1000))
        if resp.status_code == 200:
            return ConnectorValidationResult(
                ok=True,
                message="Tenable.io API keys validated via read-only /server/status.",
                checked_host=checked_host,
                latency_ms=latency_ms,
            )
        if resp.status_code in (401, 403):
            return ConnectorValidationResult(
                ok=False,
                message=(
                    f"Tenable.io rejected credentials or permissions (HTTP {resp.status_code}). "
                    "Ensure the dedicated user has Basic [16] or export permissions."
                ),
                checked_host=checked_host,
                latency_ms=latency_ms,
            )
        return ConnectorValidationResult(
            ok=False,
            message=f"Tenable.io validation failed with HTTP {resp.status_code}.",
            checked_host=checked_host,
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
        headers = self._auth_headers(credentials)
        base_url = self._base_url(config)
        client = self.build_http_client(timeout_seconds=15.0, max_retries=3)

        state = self._init_cursor_state(cursor, config)

        if remaining_budget_seconds(deadline_monotonic) <= 1.0:
            return ConnectorBatch(
                next_cursor=state,
                has_more=True,
                batch_payload_sha256=compute_payload_sha256({"status": "budget_paused", **state}),
            )

        try:
            return await self._advance_one_step(
                client=client,
                headers=headers,
                base_url=base_url,
                state=state,
                config=config,
                deadline_monotonic=deadline_monotonic,
            )
        except TimeoutError:
            # Preserve exact export_uuid + processed_chunks in sync_runs.cursor so the next call resumes.
            return ConnectorBatch(
                next_cursor=state,
                has_more=True,
                batch_payload_sha256=compute_payload_sha256({"status": "budget_paused", **state}),
            )

    def _init_cursor_state(
        self,
        cursor: dict[str, Any] | None,
        config: Mapping[str, Any],
    ) -> dict[str, Any]:
        if cursor and cursor.get("connector") == self.connector_type:
            phase = str(cursor.get("phase", "assets"))
            raw_uuid = cursor.get("export_uuid")
            validated_uuid = (
                _validate_export_uuid(raw_uuid, phase=phase) if raw_uuid is not None else None
            )
            return {
                "connector": self.connector_type,
                "phase": phase,
                "export_uuid": validated_uuid,
                "processed_chunks": _parse_chunk_id_list(cursor.get("processed_chunks")),
                "available_chunks": _parse_chunk_id_list(cursor.get("available_chunks")),
                "expired_chunks": _parse_chunk_id_list(cursor.get("expired_chunks")),
                "malformed_chunks": _parse_chunk_id_list(cursor.get("malformed_chunks")),
                "failed_chunks": _parse_chunk_id_list(cursor.get("failed_chunks")),
                "cancelled_chunks": _parse_chunk_id_list(cursor.get("cancelled_chunks")),
                "export_status": cursor.get("export_status"),
                "since": cursor.get("since"),
            }

        since_raw = config.get("since_timestamp")
        if since_raw is None:
            since_raw = config.get("_last_success_epoch")
        since_epoch = _safe_int(since_raw)
        if since_epoch is not None and since_epoch <= 0:
            since_epoch = None

        return {
            "connector": self.connector_type,
            "phase": "assets",
            "export_uuid": None,
            "processed_chunks": [],
            "available_chunks": [],
            "expired_chunks": [],
            "malformed_chunks": [],
            "failed_chunks": [],
            "cancelled_chunks": [],
            "export_status": None,
            "since": since_epoch,
        }

    async def _advance_one_step(
        self,
        *,
        client: SafeVendorHttpClient,
        headers: Mapping[str, str],
        base_url: str,
        state: dict[str, Any],
        config: Mapping[str, Any],
        deadline_monotonic: float,
    ) -> ConnectorBatch:
        phase = state["phase"]
        if phase not in ("assets", "vulns"):
            raise ConnectorError(f"Invalid Tenable cursor phase '{phase}'.")

        # 1. Start an export if none is active for the current phase (never run both concurrently)
        if not state.get("export_uuid"):
            export_uuid = await self._start_export(
                client=client,
                headers=headers,
                base_url=base_url,
                phase=phase,
                since=state.get("since"),
                config=config,
                deadline_monotonic=deadline_monotonic,
            )
            state["export_uuid"] = export_uuid
            state["processed_chunks"] = []
            state["available_chunks"] = []
            state["export_status"] = "QUEUED"

        export_uuid = _validate_export_uuid(state["export_uuid"], phase=phase)
        poll_interval = max(0.05, min(float(config.get("poll_interval_seconds", 1.5)), 5.0))

        # 2. Poll export status until an un-processed chunk is available, export finishes, or budget runs low
        while True:
            status_payload = await self._get_export_status(
                client=client,
                headers=headers,
                base_url=base_url,
                phase=phase,
                export_uuid=export_uuid,
                deadline_monotonic=deadline_monotonic,
            )
            export_status = str(status_payload.get("status", "")).upper()
            available_chunks = _parse_chunk_id_list(status_payload.get("chunks_available"))
            reported_failed = _parse_chunk_id_list(status_payload.get("chunks_failed"))
            reported_cancelled = _parse_chunk_id_list(status_payload.get("chunks_cancelled"))

            state["export_status"] = export_status
            state["available_chunks"] = available_chunks

            status_errors: list[str] = []
            status_failed_delta = 0

            known_failed = set(state["failed_chunks"])
            for cid in reported_failed:
                if cid not in known_failed:
                    known_failed.add(cid)
                    status_failed_delta += 1
                    status_errors.append(
                        f"Tenable {phase} export '{export_uuid}' reported failed chunk {cid}."
                    )
            state["failed_chunks"] = sorted(known_failed)

            known_cancelled = set(state["cancelled_chunks"])
            for cid in reported_cancelled:
                if cid not in known_cancelled:
                    known_cancelled.add(cid)
                    status_failed_delta += 1
                    status_errors.append(
                        f"Tenable {phase} export '{export_uuid}' reported cancelled chunk {cid}."
                    )
            state["cancelled_chunks"] = sorted(known_cancelled)

            if export_status in ("CANCELLED", "ERROR"):
                reason = str(status_payload.get("reason") or "").strip()
                detail = f": {reason}" if reason else ""
                raise ConnectorError(
                    f"Tenable {phase} export '{export_uuid}' ended with status {export_status}{detail}.",
                    code=ErrorCode.CONNECTOR_SYNC_FAILED,
                )

            processed_set = set(state["processed_chunks"])
            pending_chunks = [cid for cid in available_chunks if cid not in processed_set]

            # Ingest each chunk as soon as it becomes available (chunks expire after 24h)
            if pending_chunks:
                next_chunk_id = pending_chunks[0]
                batch = await self._download_and_ingest_chunk(
                    client=client,
                    headers=headers,
                    base_url=base_url,
                    phase=phase,
                    export_uuid=export_uuid,
                    chunk_id=next_chunk_id,
                    state=state,
                    config=config,
                    deadline_monotonic=deadline_monotonic,
                )
                if status_failed_delta > 0:
                    return ConnectorBatch(
                        assets=batch.assets,
                        findings=batch.findings,
                        closed_source_finding_ids=batch.closed_source_finding_ids,
                        next_cursor=batch.next_cursor,
                        has_more=batch.has_more,
                        failed_count=batch.failed_count + status_failed_delta,
                        errors=tuple((*status_errors, *batch.errors))[:10],
                        batch_payload_sha256=batch.batch_payload_sha256,
                    )
                return batch

            if export_status == "FINISHED":
                if phase == "assets":
                    # Assets export is completely drained; advance cursor sequentially to vulns export
                    next_state = {
                        "connector": self.connector_type,
                        "phase": "vulns",
                        "export_uuid": None,
                        "processed_chunks": [],
                        "available_chunks": [],
                        "expired_chunks": list(state["expired_chunks"]),
                        "malformed_chunks": list(state["malformed_chunks"]),
                        "failed_chunks": list(state["failed_chunks"]),
                        "cancelled_chunks": list(state["cancelled_chunks"]),
                        "export_status": None,
                        "since": state.get("since"),
                    }
                    return ConnectorBatch(
                        next_cursor=next_state,
                        has_more=True,
                        failed_count=status_failed_delta,
                        errors=tuple(status_errors[:10]),
                        batch_payload_sha256=compute_payload_sha256(
                            {"phase_completed": "assets", "export_uuid": export_uuid}
                        ),
                    )
                # Vulns export finished with all chunks processed
                return ConnectorBatch(
                    next_cursor=None,
                    has_more=False,
                    failed_count=status_failed_delta,
                    errors=tuple(status_errors[:10]),
                    batch_payload_sha256=compute_payload_sha256(
                        {"phase_completed": "vulns", "export_uuid": export_uuid}
                    ),
                )

            if status_failed_delta > 0:
                return ConnectorBatch(
                    next_cursor=dict(state),
                    has_more=True,
                    failed_count=status_failed_delta,
                    errors=tuple(status_errors[:10]),
                    batch_payload_sha256=compute_payload_sha256(
                        {"status": "chunks_failed_reported", **state}
                    ),
                )

            remaining = remaining_budget_seconds(deadline_monotonic)
            if remaining <= 2.0:
                return ConnectorBatch(
                    next_cursor=state,
                    has_more=True,
                    batch_payload_sha256=compute_payload_sha256(
                        {"status": "polling_paused", **state}
                    ),
                )
            await self._sleep_fn(min(poll_interval, remaining - 1.5))

    async def _start_export(
        self,
        *,
        client: SafeVendorHttpClient,
        headers: Mapping[str, str],
        base_url: str,
        phase: str,
        since: int | None,
        config: Mapping[str, Any],
        deadline_monotonic: float,
    ) -> str:
        if phase == "assets":
            url = f"{base_url}/assets/v2/export"
            include_resource_tags = bool(config.get("include_resource_tags", False))
            # Tenable docs cap chunk_size at 1000 when include_resource_tags is true (else 100..10000).
            max_chunk = 1000 if include_resource_tags else 10000
            chunk_size = max(100, min(int(config.get("asset_chunk_size", 1000)), max_chunk))
            body: dict[str, Any] = {"chunk_size": chunk_size}
            if include_resource_tags:
                body["include_resource_tags"] = True
            if since is not None and bool(config.get("incremental_assets", True)):
                body["filters"] = {"updated_at": since}
        else:
            url = f"{base_url}/vulns/export"
            num_assets = max(50, min(int(config.get("vuln_num_assets", 200)), 5000))
            filters: dict[str, Any] = {"state": ["OPEN", "REOPENED", "FIXED"]}
            if since is not None:
                filters["since"] = since
            sev_filter = config.get("severity_filter")
            if isinstance(sev_filter, list) and sev_filter:
                filters["severity"] = [str(s).strip().lower() for s in sev_filter if str(s).strip()]
            body = {"num_assets": num_assets, "filters": filters}
            if bool(config.get("include_unlicensed", False)):
                body["include_unlicensed"] = True

        resp = await client.request(
            "POST",
            url,
            headers=headers,
            json_body=body,
            deadline_monotonic=deadline_monotonic,
        )
        if resp.status_code in (401, 403):
            raise ConnectorError(
                f"Tenable rejected {phase} export request (HTTP {resp.status_code}). "
                "Verify API keys and export permissions.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=502,
            )
        if resp.status_code >= 400:
            raise ConnectorError(
                f"Tenable failed to start {phase} export (HTTP {resp.status_code}).",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
            )

        try:
            payload = resp.json()
        except ValueError as exc:
            raise ConnectorError(
                f"Tenable returned invalid JSON when starting {phase} export.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
            ) from exc

        if not isinstance(payload, Mapping):
            raise ConnectorError(
                f"Tenable {phase} export response did not return a JSON object.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
            )

        return _validate_export_uuid(payload.get("export_uuid"), phase=phase)

    async def _get_export_status(
        self,
        *,
        client: SafeVendorHttpClient,
        headers: Mapping[str, str],
        base_url: str,
        phase: str,
        export_uuid: str,
        deadline_monotonic: float,
    ) -> dict[str, Any]:
        endpoint = "assets" if phase == "assets" else "vulns"
        url = f"{base_url}/{endpoint}/export/{export_uuid}/status"
        resp = await client.request(
            "GET",
            url,
            headers=headers,
            deadline_monotonic=deadline_monotonic,
        )
        if resp.status_code in (401, 403):
            raise ConnectorError(
                f"Tenable rejected status poll for {phase} export '{export_uuid}' (HTTP {resp.status_code}).",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=502,
            )
        if resp.status_code in (404, 410):
            raise ConnectorError(
                f"Tenable {phase} export '{export_uuid}' expired or was not found (HTTP {resp.status_code}). "
                "Start a new sync run.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
            )
        if resp.status_code >= 400:
            raise ConnectorError(
                f"Tenable status poll for {phase} export '{export_uuid}' failed (HTTP {resp.status_code}).",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
            )
        try:
            payload = resp.json()
        except ValueError as exc:
            raise ConnectorError(
                f"Tenable status poll returned malformed JSON for export '{export_uuid}'.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
            ) from exc
        if not isinstance(payload, dict):
            raise ConnectorError(
                f"Tenable status poll returned unexpected payload type for export '{export_uuid}'.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
            )
        return payload

    async def _download_and_ingest_chunk(
        self,
        *,
        client: SafeVendorHttpClient,
        headers: Mapping[str, str],
        base_url: str,
        phase: str,
        export_uuid: str,
        chunk_id: int,
        state: dict[str, Any],
        config: Mapping[str, Any],
        deadline_monotonic: float,
    ) -> ConnectorBatch:
        endpoint = "assets" if phase == "assets" else "vulns"
        url = f"{base_url}/{endpoint}/export/{export_uuid}/chunks/{chunk_id}"
        resp = await client.request(
            "GET",
            url,
            headers=headers,
            deadline_monotonic=deadline_monotonic,
        )

        processed = list(state["processed_chunks"])
        if chunk_id not in processed:
            processed.append(chunk_id)
        state["processed_chunks"] = sorted(processed)

        # Handle expired chunk (Tenable returns HTTP 404 after 24 hours; 410 handled identically)
        if resp.status_code in (404, 410):
            expired = list(state["expired_chunks"])
            if chunk_id not in expired:
                expired.append(chunk_id)
            state["expired_chunks"] = sorted(expired)
            err_msg = (
                f"Tenable {phase} export '{export_uuid}' chunk {chunk_id} expired "
                f"(HTTP {resp.status_code}); 24-hour download window elapsed."
            )
            next_cursor, has_more = self._finalize_chunk_cursor(state, phase)
            return ConnectorBatch(
                failed_count=1,
                errors=(err_msg,),
                next_cursor=next_cursor,
                has_more=has_more,
                batch_payload_sha256=compute_payload_sha256(
                    {"expired_chunk": chunk_id, "phase": phase, "export_uuid": export_uuid}
                ),
            )

        if resp.status_code in (401, 403):
            raise ConnectorError(
                f"Tenable denied download of {phase} chunk {chunk_id} (HTTP {resp.status_code}).",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=502,
            )
        if resp.status_code >= 400:
            raise ConnectorError(
                f"Tenable failed to download {phase} chunk {chunk_id} (HTTP {resp.status_code}).",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
            )

        try:
            records = resp.json()
        except ValueError:
            malformed = list(state["malformed_chunks"])
            if chunk_id not in malformed:
                malformed.append(chunk_id)
            state["malformed_chunks"] = sorted(malformed)
            err_msg = f"Tenable {phase} export '{export_uuid}' chunk {chunk_id} contained malformed JSON."
            next_cursor, has_more = self._finalize_chunk_cursor(state, phase)
            return ConnectorBatch(
                failed_count=1,
                errors=(err_msg,),
                next_cursor=next_cursor,
                has_more=has_more,
                batch_payload_sha256=compute_payload_sha256(
                    {"malformed_chunk": chunk_id, "phase": phase, "export_uuid": export_uuid}
                ),
            )

        if not isinstance(records, list):
            malformed = list(state["malformed_chunks"])
            if chunk_id not in malformed:
                malformed.append(chunk_id)
            state["malformed_chunks"] = sorted(malformed)
            err_msg = (
                f"Tenable {phase} export '{export_uuid}' chunk {chunk_id} payload was malformed "
                "(expected JSON array)."
            )
            next_cursor, has_more = self._finalize_chunk_cursor(state, phase)
            return ConnectorBatch(
                failed_count=1,
                errors=(err_msg,),
                next_cursor=next_cursor,
                has_more=has_more,
                batch_payload_sha256=compute_payload_sha256(
                    {"malformed_chunk": chunk_id, "phase": phase, "export_uuid": export_uuid}
                ),
            )

        assets: list[NormalizedAsset] = []
        findings: list[NormalizedFinding] = []
        item_errors: list[str] = []
        failed_count = 0
        digest_inputs: list[dict[str, Any]] = []

        if phase == "assets":
            for idx, item in enumerate(records):
                try:
                    norm_asset, digest_obj = self._normalize_asset_record(item, config)
                    assets.append(norm_asset)
                    digest_inputs.append(digest_obj)
                except ValueError as exc:
                    failed_count += 1
                    item_errors.append(f"asset chunk {chunk_id}[{idx}]: {exc}")
        else:
            for idx, item in enumerate(records):
                try:
                    norm_finding, digest_obj = self._normalize_vuln_record(item, config)
                    findings.append(norm_finding)
                    digest_inputs.append(digest_obj)
                except ValueError as exc:
                    failed_count += 1
                    item_errors.append(f"vuln chunk {chunk_id}[{idx}]: {exc}")

        next_cursor, has_more = self._finalize_chunk_cursor(state, phase)
        batch_sha = compute_payload_sha256(
            {
                "phase": phase,
                "export_uuid": export_uuid,
                "chunk_id": chunk_id,
                "records": digest_inputs,
            }
        )
        return ConnectorBatch(
            assets=tuple(assets),
            findings=tuple(findings),
            next_cursor=next_cursor,
            has_more=has_more,
            failed_count=failed_count,
            errors=tuple(item_errors[:10]),
            batch_payload_sha256=batch_sha,
        )

    def _finalize_chunk_cursor(
        self,
        state: dict[str, Any],
        phase: str,
    ) -> tuple[dict[str, Any] | None, bool]:
        """Determine whether the current export is finished after this chunk and build next cursor."""
        processed_set = set(state["processed_chunks"])
        available_set = set(state.get("available_chunks") or [])
        all_known_drained = available_set.issubset(processed_set)
        is_export_finished = state.get("export_status") == "FINISHED" and all_known_drained

        if is_export_finished and phase == "assets":
            return (
                {
                    "connector": self.connector_type,
                    "phase": "vulns",
                    "export_uuid": None,
                    "processed_chunks": [],
                    "available_chunks": [],
                    "expired_chunks": list(state["expired_chunks"]),
                    "malformed_chunks": list(state["malformed_chunks"]),
                    "failed_chunks": list(state["failed_chunks"]),
                    "cancelled_chunks": list(state["cancelled_chunks"]),
                    "export_status": None,
                    "since": state.get("since"),
                },
                True,
            )

        if is_export_finished and phase == "vulns":
            return None, False

        return dict(state), True

    @staticmethod
    def _normalize_asset_record(
        record: Any,
        config: Mapping[str, Any],
    ) -> tuple[NormalizedAsset, dict[str, Any]]:
        if not isinstance(record, Mapping):
            raise ValueError("Expected asset object")

        asset_uuid = str(record.get("id") or record.get("uuid") or "").strip()
        if not asset_uuid:
            raise ValueError("Missing required asset 'id'")

        # Support both flat Assets Export v2 fields and nested v2 object groups (network, ratings, aws, azure)
        network_obj = record.get("network") if isinstance(record.get("network"), Mapping) else {}
        aws_obj = record.get("aws") if isinstance(record.get("aws"), Mapping) else {}
        azure_obj = record.get("azure") if isinstance(record.get("azure"), Mapping) else {}
        agent_obj = record.get("agent") if isinstance(record.get("agent"), Mapping) else {}
        scan_obj = record.get("scan") if isinstance(record.get("scan"), Mapping) else {}
        ratings_obj = record.get("ratings") if isinstance(record.get("ratings"), Mapping) else {}

        raw_fqdns: list[str] = [
            *_as_str_list(record.get("fqdns")),
            *_as_str_list(record.get("fqdn")),
            *_as_str_list(network_obj.get("fqdns")),
        ]
        raw_hostnames: list[str] = [
            *_as_str_list(record.get("hostnames")),
            *_as_str_list(record.get("hostname")),
            *_as_str_list(record.get("netbios_names")),
            *_as_str_list(record.get("netbios_name")),
            *_as_str_list(network_obj.get("hostnames")),
        ]
        raw_ipv4s: list[str] = [
            *_as_str_list(record.get("ipv4s")),
            *_as_str_list(record.get("ipv4")),
            *_as_str_list(network_obj.get("ipv4s")),
        ]
        raw_ipv6s: list[str] = [
            *_as_str_list(record.get("ipv6s")),
            *_as_str_list(record.get("ipv6")),
            *_as_str_list(network_obj.get("ipv6s")),
        ]
        raw_macs: list[str] = [
            *_as_str_list(record.get("mac_addresses")),
            *_as_str_list(record.get("mac_address")),
            *_as_str_list(network_obj.get("mac_addresses")),
        ]

        interfaces = network_obj.get("network_interfaces") or record.get("network_interfaces")
        if isinstance(interfaces, list):
            for iface in interfaces:
                if isinstance(iface, Mapping):
                    raw_fqdns.extend(_as_str_list(iface.get("fqdns")))
                    raw_ipv4s.extend(_as_str_list(iface.get("ipv4s")))
                    raw_ipv6s.extend(_as_str_list(iface.get("ipv6s")))
                    raw_macs.extend(_as_str_list(iface.get("mac_addresses")))

        fqdns = _dedupe_str_list(raw_fqdns, lower=True)
        hostnames = _dedupe_str_list(raw_hostnames, lower=False)
        ipv4s = _dedupe_str_list(raw_ipv4s, lower=False)
        ipv6s = _dedupe_str_list(raw_ipv6s, lower=True)
        macs = _dedupe_str_list(raw_macs, lower=True)

        agent_uuid = str(
            record.get("agent_uuid")
            or agent_obj.get("uuid")
            or scan_obj.get("agent_uuid")
            or ""
        ).strip()
        aws_instance_id = str(
            record.get("aws_ec2_instance_id") or aws_obj.get("ec2_instance_id") or ""
        ).strip()
        azure_resource_id = str(
            record.get("azure_resource_id")
            or record.get("azure_vm_id")
            or azure_obj.get("resource_id")
            or azure_obj.get("vm_id")
            or ""
        ).strip()

        identifiers: list[NormalizedAssetIdentifier] = [
            NormalizedAssetIdentifier(AssetIdentifierKind.TENABLE_ASSET_UUID, asset_uuid)
        ]
        for fqdn in fqdns:
            identifiers.append(NormalizedAssetIdentifier(AssetIdentifierKind.FQDN, fqdn))
        for hostname in hostnames:
            identifiers.append(NormalizedAssetIdentifier(AssetIdentifierKind.HOSTNAME, hostname))
        for ip in [*ipv4s, *ipv6s]:
            identifiers.append(NormalizedAssetIdentifier(AssetIdentifierKind.IP, ip))
        for mac in macs:
            identifiers.append(NormalizedAssetIdentifier(AssetIdentifierKind.MAC, mac))
        if agent_uuid:
            identifiers.append(NormalizedAssetIdentifier(AssetIdentifierKind.AGENT_ID, agent_uuid))
        if aws_instance_id:
            identifiers.append(
                NormalizedAssetIdentifier(AssetIdentifierKind.CLOUD_INSTANCE_ID, aws_instance_id)
            )
        if azure_resource_id:
            identifiers.append(
                NormalizedAssetIdentifier(
                    AssetIdentifierKind.AZURE_RESOURCE_ID, azure_resource_id
                )
            )

        tags_items: list[tuple[str, str]] = []
        tags_map: dict[str, str] = {}
        raw_tags = record.get("tags")
        if isinstance(raw_tags, list):
            for tag in raw_tags:
                if isinstance(tag, Mapping):
                    t_key = str(tag.get("key") or tag.get("category") or "").strip()
                    t_val = str(tag.get("value") or "").strip()
                    if t_key and t_val:
                        norm_key = f"tag:{t_key[:56]}"
                        tags_items.append((norm_key, t_val[:160]))
                        tags_map[norm_key] = t_val[:160]

        acr_nested = ratings_obj.get("acr") if isinstance(ratings_obj.get("acr"), Mapping) else {}
        acr_raw = (
            record.get("acr_score")
            if record.get("acr_score") is not None
            else (
                record.get("acr")
                if record.get("acr") is not None
                else acr_nested.get("score")
            )
        )
        acr_float = _safe_float(acr_raw)
        criticality = _acr_to_kavach_criticality(acr_float)
        if acr_float is not None:
            acr_str = str(int(acr_float)) if acr_float.is_integer() else f"{acr_float:.1f}"
            tags_items.append(("tenable_acr_score", acr_str))
            tags_map["tenable_acr_score"] = acr_str
        if "has_agent" in record:
            has_agent_str = "true" if bool(record.get("has_agent")) else "false"
            tags_items.append(("tenable_has_agent", has_agent_str))

        primary_hostname = hostnames[0] if hostnames else (fqdns[0] if fqdns else None)
        primary_ip = ipv4s[0] if ipv4s else (ipv6s[0] if ipv6s else None)
        asset_name = (
            (fqdns[0] if fqdns else None)
            or primary_hostname
            or primary_ip
            or f"tenable-{asset_uuid[:12]}"
        )
        environment = _resolve_environment(config, tags_map)

        normalized = NormalizedAsset(
            name=asset_name[:160],
            asset_type=AssetType.HOST,
            environment=environment,
            ip_address=primary_ip,
            hostname=primary_hostname,
            criticality=criticality,
            tags=tuple(tags_items),
            identifiers=tuple(identifiers),
        )
        digest_obj = {
            "tenable_asset_uuid": asset_uuid,
            "name": normalized.name,
            "ip": primary_ip,
            "hostname": primary_hostname,
            "criticality": criticality,
            "acr_score": acr_float,
            "tags": sorted(tags_items),
        }
        return normalized, digest_obj

    @staticmethod
    def _normalize_vuln_record(
        record: Any,
        config: Mapping[str, Any],
    ) -> tuple[NormalizedFinding, dict[str, Any]]:
        if not isinstance(record, Mapping):
            raise ValueError("Expected vulnerability finding object")

        asset_obj = record.get("asset")
        plugin_obj = record.get("plugin")
        if not isinstance(asset_obj, Mapping) or not isinstance(plugin_obj, Mapping):
            raise ValueError("Missing required 'asset' or 'plugin' object")

        asset_uuid = str(asset_obj.get("uuid") or asset_obj.get("id") or "").strip()
        plugin_id_raw = plugin_obj.get("id")
        plugin_id = str(plugin_id_raw).strip() if plugin_id_raw is not None else ""
        if not asset_uuid or not plugin_id:
            raise ValueError("Missing required 'asset.uuid' or 'plugin.id'")

        hostname = str(asset_obj.get("hostname") or "").strip() or None
        fqdn = str(asset_obj.get("fqdn") or "").strip().lower() or None
        ipv4 = str(asset_obj.get("ipv4") or "").strip() or None
        ipv6 = str(asset_obj.get("ipv6") or "").strip() or None
        mac = str(asset_obj.get("mac_address") or "").strip().lower() or None
        agent_uuid = str(asset_obj.get("agent_uuid") or "").strip() or None
        primary_ip = ipv4 or ipv6

        asset_identifiers: list[NormalizedAssetIdentifier] = [
            NormalizedAssetIdentifier(AssetIdentifierKind.TENABLE_ASSET_UUID, asset_uuid)
        ]
        if fqdn:
            asset_identifiers.append(NormalizedAssetIdentifier(AssetIdentifierKind.FQDN, fqdn))
        if hostname:
            asset_identifiers.append(
                NormalizedAssetIdentifier(AssetIdentifierKind.HOSTNAME, hostname)
            )
        if primary_ip:
            asset_identifiers.append(NormalizedAssetIdentifier(AssetIdentifierKind.IP, primary_ip))
        if mac:
            asset_identifiers.append(NormalizedAssetIdentifier(AssetIdentifierKind.MAC, mac))
        if agent_uuid:
            asset_identifiers.append(
                NormalizedAssetIdentifier(AssetIdentifierKind.AGENT_ID, agent_uuid)
            )

        asset_name = fqdn or hostname or primary_ip or f"tenable-{asset_uuid[:12]}"
        env_raw = str(config.get("environment", Environment.PROD.value)).strip().lower()
        environment = (
            Environment(env_raw) if env_raw in {e.value for e in Environment} else Environment.PROD
        )
        asset = NormalizedAsset(
            name=asset_name[:160],
            asset_type=AssetType.HOST,
            environment=environment,
            ip_address=primary_ip,
            hostname=hostname or fqdn,
            identifiers=tuple(asset_identifiers),
        )

        # Plugin metadata: CVEs, CVSS (v3 -> v4 -> v2), VPR / VPR v2 if present, solution, plugin id
        cve_list = tuple(cve.upper() for cve in _as_str_list(plugin_obj.get("cve")))
        primary_cve = cve_list[0] if cve_list else None

        cvss3 = _safe_float(plugin_obj.get("cvss3_base_score"))
        cvss4 = _safe_float(plugin_obj.get("cvss4_base_score"))
        cvss2 = _safe_float(plugin_obj.get("cvss_base_score"))
        cvss_score = (
            cvss3
            if cvss3 is not None
            else (cvss4 if cvss4 is not None else cvss2)
        )

        vpr_obj = plugin_obj.get("vpr")
        vpr_v2_obj = plugin_obj.get("vpr_v2")
        vpr_score: float | None = None
        if isinstance(vpr_obj, Mapping):
            vpr_score = _safe_float(vpr_obj.get("score"))
        if vpr_score is None and isinstance(vpr_v2_obj, Mapping):
            vpr_score = _safe_float(vpr_v2_obj.get("score"))
        if vpr_score is None:
            vpr_score = _safe_float(plugin_obj.get("vpr_score"))

        source_score = vpr_score if vpr_score is not None else cvss_score

        raw_severity = str(record.get("severity") or plugin_obj.get("risk_factor") or "info").strip().lower()
        severity = _SEVERITY_MAP.get(raw_severity, Severity.INFO)

        raw_state = str(record.get("state") or "OPEN").strip().lower()
        state = _STATE_MAP.get(raw_state, FindingSourceState.OPEN)

        port_obj = record.get("port")
        port_num: int | None = None
        protocol: str | None = None
        if isinstance(port_obj, Mapping):
            parsed_port = _safe_int(port_obj.get("port"))
            if parsed_port is not None and 0 <= parsed_port <= 65535:
                port_num = parsed_port
            raw_proto = str(port_obj.get("protocol") or "").strip().lower()
            if raw_proto:
                protocol = raw_proto[:16]

        now = datetime.now(UTC)
        first_seen = _parse_iso_datetime(record.get("first_found"), fallback=now)
        last_found = _parse_iso_datetime(record.get("last_found"), fallback=first_seen)
        last_fixed_raw = record.get("last_fixed")
        last_seen = (
            max(last_found, _parse_iso_datetime(last_fixed_raw, fallback=last_found))
            if last_fixed_raw
            else last_found
        )

        title = str(
            plugin_obj.get("name") or plugin_obj.get("synopsis") or f"Tenable Plugin {plugin_id}"
        ).strip()[:300]
        description = (
            str(plugin_obj.get("description") or plugin_obj.get("synopsis") or "").strip() or None
        )
        solution = str(plugin_obj.get("solution") or "").strip() or None
        location = f"{protocol or 'tcp'}/{port_num}" if port_num is not None else None

        source_finding_id = (
            f"{asset_uuid}:{plugin_id}:{port_num if port_num is not None else 0}:{protocol or 'any'}"
        )[:255]

        normalized_snapshot = {
            "source_finding_id": source_finding_id,
            "asset_uuid": asset_uuid,
            "plugin_id": plugin_id,
            "cve_list": list(cve_list),
            "cvss_score": cvss_score,
            "vpr_score": vpr_score,
            "severity": severity.value,
            "state": state.value,
            "port": port_num,
            "protocol": protocol,
            "last_seen": last_seen.isoformat(),
        }

        finding = NormalizedFinding(
            source_finding_id=source_finding_id,
            asset=asset,
            title=title,
            severity=severity,
            source_severity=raw_severity[:32] or severity.value,
            first_seen=first_seen,
            last_seen=last_seen,
            payload_sha256=compute_payload_sha256(normalized_snapshot),
            cve_id=primary_cve,
            cve_list=cve_list,
            plugin_id=plugin_id,
            description=description,
            source_score=source_score,
            cvss_score=cvss_score,
            vpr_score=vpr_score,
            remediation=solution,
            port=port_num,
            protocol=protocol,
            location=location,
            state=state,
        )
        return finding, normalized_snapshot
