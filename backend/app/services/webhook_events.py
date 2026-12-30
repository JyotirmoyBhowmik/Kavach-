"""Outbound webhook event catalog, HMAC-SHA256 signing, retry schedule & delivery log builder."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime
from typing import Any

WEBHOOK_EVENT_TYPES: tuple[str, ...] = (
    "finding.created",
    "finding.updated",
    "finding.closed",
    "asset.discovered",
    "agent.online",
    "agent.offline",
    "sla.approaching",
    "sla.breached",
)

RETRY_BACKOFF_SECONDS: tuple[int, ...] = (30, 120, 600, 3600, 21600)


def sign_outbound_webhook(
    *,
    secret: str,
    event_type: str,
    payload: dict[str, Any],
    timestamp: int | None = None,
) -> dict[str, Any]:
    """Produce canonical body, HMAC-SHA256 signature header, and delivery-log envelope."""
    ts = timestamp if timestamp is not None else int(datetime.now(UTC).timestamp())
    body = json.dumps(
        {"event": event_type, "timestamp": ts, "data": payload},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return {
        "body": body,
        "headers": {
            "Content-Type": "application/json",
            "X-Kavach-Event": event_type,
            "X-Kavach-Timestamp": str(ts),
            "X-Kavach-Signature": f"sha256={digest}",
        },
    }


def next_retry_delay_seconds(attempt: int) -> int | None:
    """Return exponential backoff delay in seconds, or None when retries are exhausted."""
    if attempt < 0 or attempt >= len(RETRY_BACKOFF_SECONDS):
        return None
    return RETRY_BACKOFF_SECONDS[attempt]
