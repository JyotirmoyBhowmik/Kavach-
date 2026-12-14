from __future__ import annotations

import hashlib
import json
import logging
import os
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

logger = logging.getLogger("kavach.collector.local_runner")

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_VALID_SEVERITIES: frozenset[str] = frozenset({"critical", "high", "medium", "low", "info"})
_VALID_STATES: frozenset[str] = frozenset({"open", "fixed", "reopened", "suppressed", "closed", "stale"})


def extract_safe_path(obj: Any, path: str | None) -> Any:
    """Safe dotted-path JSON extractor (e.g. ``$.items`` or ``host.ip``); zero eval/exec."""
    if not path:
        return None
    cleaned = path.strip()
    if cleaned == "$":
        return obj
    if cleaned.startswith("$."):
        cleaned = cleaned[2:]
    current = obj
    for part in cleaned.split("."):
        if not part or not _SAFE_SEGMENT_RE.match(part):
            return None
        if isinstance(current, dict):
            if part not in current:
                return None
            current = current[part]
        elif isinstance(current, list) and part.isdigit():
            idx = int(part)
            if idx < 0 or idx >= len(current):
                return None
            current = current[idx]
        else:
            return None
    return current


def normalize_local_record(record: dict[str, Any], mapping: dict[str, Any]) -> dict[str, Any]:
    """Convert a single private-network scanner record into Kavach's canonical batch finding schema."""
    fields = mapping.get("fields") if isinstance(mapping.get("fields"), dict) else mapping
    if not isinstance(fields, dict):
        fields = {}

    source_finding_id = str(
        extract_safe_path(record, fields.get("source_finding_id") or "id") or ""
    ).strip()
    if not source_finding_id:
        source_finding_id = hashlib.sha256(
            json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:32]

    title = str(
        extract_safe_path(record, fields.get("title") or "title") or "Untitled Finding"
    ).strip()[:300]

    raw_sev = str(extract_safe_path(record, fields.get("severity") or "severity") or "info").strip().lower()
    severity = raw_sev if raw_sev in _VALID_SEVERITIES else "info"

    raw_state = str(extract_safe_path(record, fields.get("state") or "status") or "open").strip().lower()
    state = raw_state if raw_state in _VALID_STATES else "open"

    raw_cve = extract_safe_path(record, fields.get("cve_id") or "cve")
    cve_ids: list[str] = []
    if isinstance(raw_cve, list):
        cve_ids = [str(item).strip().upper() for item in raw_cve if str(item).strip()]
    elif raw_cve is not None and str(raw_cve).strip():
        cve_ids = [str(raw_cve).strip().upper()]

    vuln_ext = str(
        extract_safe_path(record, fields.get("vulnerability_external_id") or "plugin_id")
        or (cve_ids[0] if cve_ids else source_finding_id)
    ).strip()[:160]

    raw_cvss = extract_safe_path(record, fields.get("cvss_score") or "cvss")
    cvss_score: float | None = None
    if raw_cvss is not None:
        try:
            cvss_score = max(0.0, min(10.0, float(raw_cvss)))
        except (TypeError, ValueError):
            cvss_score = None

    asset_name = str(
        extract_safe_path(record, fields.get("asset_name") or "asset.name")
        or extract_safe_path(record, fields.get("hostname") or "hostname")
        or extract_safe_path(record, fields.get("ip") or "ip")
        or "private-asset"
    ).strip()[:255]
    hostname = extract_safe_path(record, fields.get("hostname") or "hostname")
    ip_addr = extract_safe_path(record, fields.get("ip") or "ip")

    identifiers: list[dict[str, str]] = []
    if hostname and str(hostname).strip():
        identifiers.append({"kind": "hostname", "value": str(hostname).strip()[:255]})
    if ip_addr and str(ip_addr).strip():
        identifiers.append({"kind": "ip", "value": str(ip_addr).strip()[:64]})

    now_iso = datetime.now(UTC).isoformat()
    return {
        "source_finding_id": source_finding_id[:255],
        "vulnerability_external_id": vuln_ext,
        "title": title,
        "description": (
            str(extract_safe_path(record, fields.get("description") or "description"))[:4000]
            if extract_safe_path(record, fields.get("description") or "description")
            else None
        ),
        "severity": severity,
        "cvss_score": cvss_score,
        "cve_ids": cve_ids[:32],
        "solution": (
            str(extract_safe_path(record, fields.get("solution") or "remediation"))[:4000]
            if extract_safe_path(record, fields.get("solution") or "remediation")
            else None
        ),
        "source_severity": raw_sev[:32] or severity,
        "state": state,
        "first_seen": now_iso,
        "last_seen": now_iso,
        "asset": {
            "name": asset_name,
            "asset_type": "host",
            "hostname": str(hostname).strip()[:255] if hostname else None,
            "ip": str(ip_addr).strip()[:64] if ip_addr else None,
            "environment": "prod",
            "criticality": 3,
            "internet_exposed": False,
            "tags": {},
            "identifiers": identifiers,
        },
    }


def build_normalized_batch_payload(
    *,
    job_id: str,
    raw_json: Any,
    mapping: dict[str, Any],
    max_batch_size: int = 200,
) -> list[tuple[str, bytes]]:
    """Extract & normalize private-network records into chunked canonical payloads + idempotency keys."""
    records_path = mapping.get("records_path") if isinstance(mapping, dict) else None
    extracted = extract_safe_path(raw_json, records_path) if records_path else raw_json
    if isinstance(extracted, dict):
        records = [extracted]
    elif isinstance(extracted, list):
        records = [item for item in extracted if isinstance(item, dict)]
    else:
        records = []

    if not records:
        return []

    chunk_size = max(1, min(max_batch_size, 500))
    batches: list[tuple[str, bytes]] = []
    for start in range(0, len(records), chunk_size):
        chunk = records[start : start + chunk_size]
        normalized = [normalize_local_record(rec, mapping) for rec in chunk]
        payload_bytes = json.dumps(
            {"source": job_id[:48], "findings": normalized},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        digest = hashlib.sha256(payload_bytes).hexdigest()[:32]
        idempotency_key = f"batch:{job_id[:32]}:{digest}"
        batches.append((idempotency_key, payload_bytes))
    return batches


class LocalConnectorRunner:
    """Executes server-signed private-network connector jobs and produces canonical Kavach batches."""

    def __init__(self, *, http_client: httpx.Client | None = None) -> None:
        self._http = http_client or httpx.Client(timeout=30.0, follow_redirects=False)

    def run_job(
        self,
        job: dict[str, Any],
        *,
        max_batch_size: int = 200,
    ) -> list[tuple[str, bytes]]:
        if not job.get("enabled", True):
            return []
        job_id = str(job.get("job_id", "")).strip()
        base_url = str(job.get("base_url", "")).strip()
        endpoint_path = str(job.get("endpoint_path", "/")).strip() or "/"
        mapping = job.get("mapping") if isinstance(job.get("mapping"), dict) else {}

        parsed = urlsplit(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"Local connector job '{job_id}' has invalid base_url.")

        target_url = urljoin(base_url.rstrip("/") + "/", endpoint_path.lstrip("/"))
        headers: dict[str, str] = {"Accept": "application/json"}
        auth_env_var = job.get("auth_env_var")
        if isinstance(auth_env_var, str) and auth_env_var.strip():
            token = os.environ.get(auth_env_var.strip(), "").strip()
            if token:
                header_name = str(job.get("auth_header") or "Authorization").strip()
                headers[header_name] = token

        response = self._http.get(target_url, headers=headers)
        response.raise_for_status()
        raw_json = response.json()
        return build_normalized_batch_payload(
            job_id=job_id or "local",
            raw_json=raw_json,
            mapping=mapping,
            max_batch_size=max_batch_size,
        )
