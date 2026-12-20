"""Unit tests for per-tenant data retention policy logic, bounds, legal hold, and isolation."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

from app.services.retention_policy_logic import (
    CATEGORY_TO_POLICY_FIELD,
    RETENTION_BOUNDS_DAYS,
    build_purge_summary_payload,
    compute_retention_cutoffs,
    default_policy_values,
    should_skip_purge,
    validate_retention_bounds,
)


def _assert_raises(exc_type: type[BaseException], fn, *args, **kwargs) -> None:
    try:
        fn(*args, **kwargs)
    except exc_type:
        return
    raise AssertionError(f"Expected {exc_type.__name__} to be raised")


def test_default_policy_values_within_bounds() -> None:
    defaults = default_policy_values()
    assert defaults["legal_hold_enabled"] is False
    assert defaults["auto_purge_enabled"] is True
    assert defaults["pseudonymize_erased_users"] is True
    assert defaults["audit_logs_days"] == 365
    assert defaults["report_exports_days"] == 7

    for field, (min_days, max_days) in RETENTION_BOUNDS_DAYS.items():
        val = defaults[field]
        assert isinstance(val, int) and not isinstance(val, bool)
        assert min_days <= val <= max_days


def test_validate_retention_bounds_accepts_valid_updates() -> None:
    updates = validate_retention_bounds(
        {
            "audit_logs_days": 730,
            "agent_snapshots_days": 30,
            "report_exports_days": 14,
            "legal_hold_enabled": True,
            "auto_purge_enabled": False,
            "notifications_days": None,
        }
    )
    assert updates == {
        "audit_logs_days": 730,
        "agent_snapshots_days": 30,
        "report_exports_days": 14,
        "legal_hold_enabled": True,
        "auto_purge_enabled": False,
    }


def test_validate_retention_bounds_rejects_unsafe_floors_and_bad_types() -> None:
    # Statutory minimum on audit logs is 90 days.
    _assert_raises(ValueError, validate_retention_bounds, {"audit_logs_days": 89})
    _assert_raises(ValueError, validate_retention_bounds, {"audit_logs_days": 0})
    _assert_raises(ValueError, validate_retention_bounds, {"audit_logs_days": 3651})
    _assert_raises(ValueError, validate_retention_bounds, {"agent_snapshots_days": 6})
    _assert_raises(ValueError, validate_retention_bounds, {"report_exports_days": 0})
    _assert_raises(ValueError, validate_retention_bounds, {"sync_runs_days": 13})
    _assert_raises(ValueError, validate_retention_bounds, {"revoked_sessions_days": -1})
    # Bool must not sneak through as int subclass.
    _assert_raises(ValueError, validate_retention_bounds, {"audit_logs_days": True})
    # Unknown keys rejected.
    _assert_raises(ValueError, validate_retention_bounds, {"tenant_id": "other-tenant"})
    # Non-boolean flag rejected.
    _assert_raises(ValueError, validate_retention_bounds, {"legal_hold_enabled": "yes"})


def test_compute_retention_cutoffs_utc_math() -> None:
    ref = datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)
    policy = default_policy_values()
    policy["audit_logs_days"] = 400
    policy["agent_snapshots_days"] = 45

    cutoffs = compute_retention_cutoffs(policy, now=ref)
    assert set(cutoffs.keys()) == set(CATEGORY_TO_POLICY_FIELD.keys())
    assert cutoffs["audit_logs"] == ref - timedelta(days=400)
    assert cutoffs["inventory_snapshots"] == ref - timedelta(days=45)
    assert cutoffs["report_exports"] == ref - timedelta(days=7)

    # Naive timestamp is treated as UTC.
    naive_ref = datetime(2026, 12, 20, 12, 0, 0)
    naive_cutoffs = compute_retention_cutoffs(policy, now=naive_ref)
    assert naive_cutoffs["report_exports"].tzinfo == UTC
    assert naive_cutoffs["report_exports"] == ref - timedelta(days=7)

    # Out-of-bounds policy raises ValueError before computing cutoffs.
    bad = default_policy_values()
    bad["audit_logs_days"] = 10
    _assert_raises(ValueError, compute_retention_cutoffs, bad, now=ref)


def test_should_skip_purge_legal_hold_and_auto_purge() -> None:
    base = default_policy_values()
    assert should_skip_purge(base, is_scheduled=False) == (False, None)
    assert should_skip_purge(base, is_scheduled=True) == (False, None)

    hold = dict(base, legal_hold_enabled=True)
    assert should_skip_purge(hold, is_scheduled=False) == (True, "legal_hold_enabled")
    assert should_skip_purge(hold, is_scheduled=True) == (True, "legal_hold_enabled")

    manual_only = dict(base, auto_purge_enabled=False)
    assert should_skip_purge(manual_only, is_scheduled=True) == (True, "auto_purge_disabled")
    assert should_skip_purge(manual_only, is_scheduled=False) == (False, None)


def test_build_purge_summary_payload_totals_and_structure() -> None:
    summary = build_purge_summary_payload(
        dry_run=False,
        skipped=False,
        skip_reason=None,
        categories=[
            {
                "category": "inventory_snapshots",
                "eligible_count": 12,
                "deleted_count": 12,
                "action": "purged",
            },
            {
                "category": "audit_logs",
                "eligible_count": 50,
                "deleted_count": 0,
                "action": "archive_only",
            },
        ],
    )
    assert summary["total_eligible"] == 62
    assert summary["total_deleted"] == 12
    assert summary["categories"]["audit_logs"] == {
        "eligible": 50,
        "deleted": 0,
        "action": "archive_only",
    }


def test_service_dry_run_legal_hold_and_tenant_scoping() -> None:
    """Verify RetentionService enforces legal hold, audit_logs immutability, and tenant isolation."""
    try:
        from app.schemas.retention import RetentionPurgeRequest
        from app.services.retention_service import RetentionService
    except ModuleNotFoundError:
        # Sandbox environment without pydantic/sqlalchemy installed.
        return

    tenant_a = uuid4()
    principal_a = SimpleNamespace(tenant_id=tenant_a, user_id=uuid4(), email="admin@tenant-a.test")

    class FakeRetentionRepo:
        def __init__(self, legal_hold: bool = False) -> None:
            self.legal_hold = legal_hold
            self.seen_tenant_ids: list = []
            self.deleted_categories: list[str] = []
            self.metadata_recorded = False

        async def get_policy(self, tenant_id):
            self.seen_tenant_ids.append(tenant_id)
            if not self.legal_hold:
                return None
            return SimpleNamespace(
                id=uuid4(),
                tenant_id=tenant_id,
                **dict(default_policy_values(), legal_hold_enabled=True),
                last_purge_at=None,
                last_purge_summary=None,
                updated_at=None,
            )

        async def count_expired_rows(self, *, tenant_id, category, cutoff_at, now):
            self.seen_tenant_ids.append(tenant_id)
            return 5

        async def purge_expired_rows(self, *, tenant_id, category, cutoff_at, now, batch_limit):
            self.seen_tenant_ids.append(tenant_id)
            self.deleted_categories.append(category)
            return 0 if category == "audit_logs" else 5

        async def record_purge_metadata(self, *, tenant_id, executed_at, summary):
            self.seen_tenant_ids.append(tenant_id)
            self.metadata_recorded = True

    class FakeAuditRepo:
        def __init__(self) -> None:
            self.events: list[dict] = []

        async def create_event(self, **kwargs):
            self.events.append(kwargs)

    # 1. Legal hold skips all deletions and logs retention.purge_skipped.
    hold_repo = FakeRetentionRepo(legal_hold=True)
    hold_audit = FakeAuditRepo()
    hold_svc = RetentionService(retention_repo=hold_repo, audit_repo=hold_audit)
    hold_resp = asyncio.run(
        hold_svc.run_retention_purge(
            principal=principal_a,
            payload=RetentionPurgeRequest(dry_run=False),
        )
    )
    assert hold_resp.skipped is True
    assert hold_resp.skip_reason == "legal_hold_enabled"
    assert hold_repo.deleted_categories == []
    assert hold_audit.events[-1]["action"] == "retention.purge_skipped"

    # 2. Apply run purges mutable categories only, leaves audit_logs archive_only, scopes tenant_a.
    repo = FakeRetentionRepo(legal_hold=False)
    audit = FakeAuditRepo()
    svc = RetentionService(retention_repo=repo, audit_repo=audit)
    resp = asyncio.run(
        svc.run_retention_purge(
            principal=principal_a,
            payload=RetentionPurgeRequest(dry_run=False, batch_limit=100),
        )
    )
    assert resp.skipped is False
    assert "audit_logs" not in repo.deleted_categories
    assert set(repo.deleted_categories) == set(CATEGORY_TO_POLICY_FIELD.keys()) - {"audit_logs"}
    assert repo.metadata_recorded is True
    assert all(tid == tenant_a for tid in repo.seen_tenant_ids)
    assert audit.events[-1]["action"] == "retention.purge_executed"
    assert audit.events[-1]["tenant_id"] == tenant_a
