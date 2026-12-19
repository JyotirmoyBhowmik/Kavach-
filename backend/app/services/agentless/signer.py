"""Canonical HMAC-SHA256 signing & verification for server-dispatched collector scan jobs."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime
from typing import Any


def canonicalize_scan_job_payload(payload: dict[str, Any]) -> bytes:
    """Serialize the deterministic signed scan-job payload (excluding algorithm/signature)."""
    unsigned = {
        "job_id": str(payload["job_id"]),
        "tenant_id": str(payload["tenant_id"]),
        "collector_id": str(payload["collector_id"]),
        "scope_id": str(payload["scope_id"]),
        "engine": str(payload["engine"]),
        "targets": payload["targets"],
        "options": payload.get("options") or {},
        "allow_intrusive": bool(payload.get("allow_intrusive", False)),
        "rate_limit_rps": int(payload["rate_limit_rps"]),
        "concurrency": int(payload["concurrency"]),
        "scope_policy": payload["scope_policy"],
        "job_nonce": str(payload["job_nonce"]),
        "issued_at": str(payload["issued_at"]),
        "expires_at": str(payload["expires_at"]),
    }
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")


def build_signed_scan_job_envelope(
    *,
    config_verification_key: str,
    job_id: str,
    tenant_id: str,
    collector_id: str,
    scope_id: str,
    engine: str,
    targets: dict[str, Any],
    options: dict[str, Any],
    allow_intrusive: bool,
    rate_limit_rps: int,
    concurrency: int,
    scope_policy: dict[str, Any],
    job_nonce: str,
    issued_at: datetime,
    expires_at: datetime,
) -> dict[str, Any]:
    """Produce an HMAC-SHA256 signed scan-job envelope verifiable by the target collector."""
    issued_iso = issued_at.astimezone(UTC).replace(microsecond=0).isoformat()
    expires_iso = expires_at.astimezone(UTC).replace(microsecond=0).isoformat()

    envelope: dict[str, Any] = {
        "job_id": str(job_id),
        "tenant_id": str(tenant_id),
        "collector_id": str(collector_id),
        "scope_id": str(scope_id),
        "engine": str(engine),
        "targets": targets,
        "options": options,
        "allow_intrusive": bool(allow_intrusive),
        "rate_limit_rps": int(rate_limit_rps),
        "concurrency": int(concurrency),
        "scope_policy": scope_policy,
        "job_nonce": str(job_nonce),
        "issued_at": issued_iso,
        "expires_at": expires_iso,
    }
    canonical = canonicalize_scan_job_payload(envelope)
    sig = hmac.new(config_verification_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    envelope["algorithm"] = "hmac-sha256"
    envelope["signature"] = f"sha256={sig}"
    return envelope


def verify_signed_scan_job_envelope(
    envelope: dict[str, Any],
    *,
    config_verification_key: str,
    expected_collector_id: str,
    expected_tenant_id: str,
) -> tuple[bool, str | None]:
    """Verify HMAC-SHA256 signature and identity bindings on a signed scan-job envelope."""
    if not isinstance(envelope, dict):
        return False, "Envelope must be a JSON object."
    if envelope.get("algorithm") != "hmac-sha256":
        return False, "Unsupported scan-job signature algorithm."
    if str(envelope.get("collector_id", "")) != str(expected_collector_id):
        return False, "Scan job collector_id does not match."
    if str(envelope.get("tenant_id", "")) != str(expected_tenant_id):
        return False, "Scan job tenant_id does not match."
    sig = str(envelope.get("signature", ""))
    if not sig.startswith("sha256="):
        return False, "Missing sha256= job signature."

    try:
        canonical = canonicalize_scan_job_payload(envelope)
    except (KeyError, TypeError, ValueError) as exc:
        return False, f"Malformed signed job payload: {exc}"

    expected_sig = (
        "sha256="
        + hmac.new(config_verification_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    )
    if not hmac.compare_digest(sig, expected_sig):
        return False, "Scan job HMAC-SHA256 signature verification failed."
    return True, None
