from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any


class ConfigVerificationError(ValueError):
    """Raised when a remote collector configuration fails signature, identity, or rollback checks."""


def compute_request_signature(
    *,
    signing_secret: str,
    timestamp: str,
    idempotency_key: str,
    raw_body: bytes,
) -> str:
    """Compute ``sha256=<hex>`` HMAC over ``f"{timestamp}.{idempotency_key}." + raw_body``."""
    prefix = f"{timestamp}.{idempotency_key}.".encode("utf-8")
    digest = hmac.new(signing_secret.encode("utf-8"), prefix + raw_body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def build_signed_headers(
    *,
    collector_id: str,
    api_key: str,
    signing_secret: str,
    raw_body: bytes,
    idempotency_key: str = "",
    timestamp: int | None = None,
) -> dict[str, str]:
    ts = str(int(timestamp if timestamp is not None else time.time()))
    signature = compute_request_signature(
        signing_secret=signing_secret,
        timestamp=ts,
        idempotency_key=idempotency_key,
        raw_body=raw_body,
    )
    headers: dict[str, str] = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "X-Kavach-Collector-Id": collector_id,
        "X-Kavach-Timestamp": ts,
        "X-Kavach-Signature": signature,
    }
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key
    return headers


def verify_signed_config(
    envelope: dict[str, Any],
    *,
    expected_collector_id: str,
    expected_tenant_id: str,
    config_verification_key: str,
    min_version: int = 1,
) -> dict[str, Any]:
    """Verify server-signed collector config HMAC, tenant/collector binding, and monotonic version."""
    if not isinstance(envelope, dict):
        raise ConfigVerificationError("Signed config envelope must be a JSON object.")

    collector_id = str(envelope.get("collector_id", ""))
    tenant_id = str(envelope.get("tenant_id", ""))
    issued_at = str(envelope.get("issued_at", ""))
    signature = str(envelope.get("signature", ""))
    algorithm = str(envelope.get("algorithm", ""))
    config = envelope.get("config")

    try:
        config_version = int(envelope.get("config_version", 0))
    except (TypeError, ValueError) as exc:
        raise ConfigVerificationError("Invalid config_version in signed config envelope.") from exc

    if algorithm != "hmac-sha256":
        raise ConfigVerificationError(f"Unsupported config signature algorithm: {algorithm}")
    if collector_id != expected_collector_id or tenant_id != expected_tenant_id:
        raise ConfigVerificationError("Signed config collector_id or tenant_id does not match.")
    if config_version < min_version:
        raise ConfigVerificationError(
            f"Rejected downgraded config_version {config_version} (< {min_version})."
        )
    if not isinstance(config, dict):
        raise ConfigVerificationError("Signed config payload must be a JSON object.")

    # Normalize Z suffix to +00:00 if serialized with Z by JSON encoders
    normalized_issued_at = issued_at[:-1] + "+00:00" if issued_at.endswith("Z") else issued_at
    canonical = json.dumps(
        {
            "collector_id": collector_id,
            "tenant_id": tenant_id,
            "config_version": config_version,
            "issued_at": normalized_issued_at,
            "config": config,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    expected_sig = (
        "sha256="
        + hmac.new(config_verification_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    )
    if not hmac.compare_digest(signature, expected_sig):
        raise ConfigVerificationError("Signed config HMAC verification failed (possible tampering).")

    return dict(config)
