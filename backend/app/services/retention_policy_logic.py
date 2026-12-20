"""Pure-Python helpers for per-tenant data retention policy validation and cutoff math.

Kept free of ORM, FastAPI, and Pydantic imports so policy invariants can be unit-tested
directly in any Python runtime.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

# Minimum and maximum retention bounds in days (mirroring DB CheckConstraints).
RETENTION_BOUNDS_DAYS: dict[str, tuple[int, int]] = {
    "audit_logs_days": (90, 3650),
    "agent_snapshots_days": (7, 730),
    "scan_raw_artifacts_days": (7, 730),
    "report_exports_days": (1, 365),
    "sync_runs_days": (14, 730),
    "revoked_sessions_days": (7, 365),
    "notifications_days": (7, 365),
}

BOOLEAN_POLICY_FIELDS: frozenset[str] = frozenset(
    {
        "legal_hold_enabled",
        "auto_purge_enabled",
        "pseudonymize_erased_users",
    }
)

DEFAULT_RETENTION_POLICY: dict[str, Any] = {
    "audit_logs_days": 365,
    "agent_snapshots_days": 90,
    "scan_raw_artifacts_days": 90,
    "report_exports_days": 7,
    "sync_runs_days": 90,
    "revoked_sessions_days": 30,
    "notifications_days": 90,
    "legal_hold_enabled": False,
    "auto_purge_enabled": True,
    "pseudonymize_erased_users": True,
}

# Maps purge category names to the policy field that governs their window.
CATEGORY_TO_POLICY_FIELD: dict[str, str] = {
    "inventory_snapshots": "agent_snapshots_days",
    "collector_batches": "scan_raw_artifacts_days",
    "report_exports": "report_exports_days",
    "sync_runs": "sync_runs_days",
    "refresh_tokens": "revoked_sessions_days",
    "in_app_notifications": "notifications_days",
    "audit_logs": "audit_logs_days",
}


def default_policy_values() -> dict[str, Any]:
    """Return a fresh copy of the baseline retention policy defaults."""
    return dict(DEFAULT_RETENTION_POLICY)


def validate_retention_bounds(updates: dict[str, Any]) -> dict[str, Any]:
    """Validate partial policy updates against statutory floors and allowed keys.

    Raises ValueError on unknown fields, wrong types, or out-of-range durations.
    """
    allowed = set(RETENTION_BOUNDS_DAYS) | set(BOOLEAN_POLICY_FIELDS)
    validated: dict[str, Any] = {}

    for key, value in updates.items():
        if key not in allowed:
            raise ValueError(f"Unknown retention policy field: {key}")
        if value is None:
            continue
        if key in RETENTION_BOUNDS_DAYS:
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{key} must be an integer number of days")
            min_days, max_days = RETENTION_BOUNDS_DAYS[key]
            if value < min_days or value > max_days:
                raise ValueError(
                    f"{key} must be between {min_days} and {max_days} days (got {value})"
                )
            validated[key] = value
        elif key in BOOLEAN_POLICY_FIELDS:
            if not isinstance(value, bool):
                raise ValueError(f"{key} must be a boolean")
            validated[key] = value

    return validated


def compute_retention_cutoffs(
    policy: dict[str, Any],
    now: datetime | None = None,
) -> dict[str, datetime]:
    """Compute UTC expiration cutoff timestamps for each managed data category."""
    ref = now if now is not None else datetime.now(UTC)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=UTC)
    else:
        ref = ref.astimezone(UTC)

    cutoffs: dict[str, datetime] = {}
    for category, field in CATEGORY_TO_POLICY_FIELD.items():
        raw_days = policy.get(field, DEFAULT_RETENTION_POLICY[field])
        min_days, max_days = RETENTION_BOUNDS_DAYS[field]
        if isinstance(raw_days, bool) or not isinstance(raw_days, int):
            raise ValueError(f"{field} must be an integer number of days")
        if raw_days < min_days or raw_days > max_days:
            raise ValueError(
                f"{field} must be between {min_days} and {max_days} days (got {raw_days})"
            )
        cutoffs[category] = ref - timedelta(days=raw_days)
    return cutoffs


def should_skip_purge(
    policy: dict[str, Any],
    *,
    is_scheduled: bool = False,
) -> tuple[bool, str | None]:
    """Return whether purge execution must be skipped and the machine-readable reason."""
    if bool(policy.get("legal_hold_enabled", False)):
        return True, "legal_hold_enabled"
    if is_scheduled and not bool(policy.get("auto_purge_enabled", True)):
        return True, "auto_purge_disabled"
    return False, None


def build_purge_summary_payload(
    *,
    dry_run: bool,
    skipped: bool,
    skip_reason: str | None,
    categories: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build a bounded, redacted JSONB summary safe for persistence and audit logs."""
    return {
        "dry_run": dry_run,
        "skipped": skipped,
        "skip_reason": skip_reason,
        "total_eligible": sum(int(item.get("eligible_count", 0)) for item in categories),
        "total_deleted": sum(int(item.get("deleted_count", 0)) for item in categories),
        "categories": {
            str(item["category"]): {
                "eligible": int(item.get("eligible_count", 0)),
                "deleted": int(item.get("deleted_count", 0)),
                "action": str(item.get("action", "none")),
            }
            for item in categories
        },
    }
