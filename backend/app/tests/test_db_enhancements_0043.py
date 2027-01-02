from __future__ import annotations

import ast
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from app.services.db_rollups import (
    FindingRollupSample,
    build_group_daily_rollup,
    classify_finding_aging_bucket,
    normalize_fts_query,
)

MIGRATION_0043 = (
    Path(__file__).resolve().parents[2]
    / "alembic"
    / "versions"
    / "0043_db_rollups_fts_and_indexes.py"
)


def test_migration_0043_symmetry_rls_fts_and_index_hygiene() -> None:
    src = MIGRATION_0043.read_text(encoding="utf-8")
    tree = ast.parse(src)
    fn_names = {node.name for node in tree.body if isinstance(node, ast.FunctionDef)}
    assert {"upgrade", "downgrade"}.issubset(fn_names)

    # RLS + FORCE RLS + kavach_app grant helper wired for both rollup tables.
    assert '_enable_tenant_rls_and_grants("group_daily_rollups")' in src
    assert '_enable_tenant_rls_and_grants("package_patch_rollups")' in src
    assert "ENABLE ROW LEVEL SECURITY" in src
    assert "FORCE ROW LEVEL SECURITY" in src
    assert "fk_group_daily_rollups_tenant_group" in src

    # Duplicate index from 0042 dropped on upgrade and restored cleanly on downgrade.
    assert "DROP INDEX IF EXISTS ix_findings_tenant_status_risk;" in src
    assert "CREATE INDEX IF NOT EXISTS ix_findings_tenant_status_risk" in src

    # Immutable 2-arg to_tsvector('english', ...) for generated stored column.
    assert "to_tsvector(\n                'english'," in src
    assert "GENERATED ALWAYS AS" in src
    assert "USING GIN (search_vector)" in src
    assert "DROP COLUMN IF EXISTS search_vector;" in src

    # BRIN and partial indexes present.
    assert "USING BRIN (created_at)" in src
    assert "USING BRIN (taken_at)" in src
    assert "ix_findings_tenant_open_unassigned" in src
    assert "assigned_to_user_id IS NULL" in src
    assert "ix_vulnerabilities_tenant_kev_only" in src
    assert "autovacuum_vacuum_scale_factor = 0.02" in src


def test_aging_buckets_and_group_daily_rollup_aggregation() -> None:
    now = datetime(2027, 1, 2, 12, 0, tzinfo=UTC)
    assert classify_finding_aging_bucket(now - timedelta(days=3), as_of=now) == "age_0_7d"
    assert classify_finding_aging_bucket(now - timedelta(days=15), as_of=now) == "age_8_30d"
    assert classify_finding_aging_bucket(now - timedelta(days=45), as_of=now) == "age_31_90d"
    assert classify_finding_aging_bucket(now - timedelta(days=120), as_of=now) == "age_90_plus_d"

    tid = uuid4()
    gid = uuid4()
    row = build_group_daily_rollup(
        tenant_id=tid,
        owner_group_id=gid,
        bucket_date=date(2027, 1, 2),
        as_of=now,
        samples=[
            FindingRollupSample(
                status="open",
                severity="critical",
                is_kev=True,
                is_overdue=True,
                risk_score=95.0,
                first_seen_at=now - timedelta(days=10),
            ),
            FindingRollupSample(
                status="in_progress",
                severity="high",
                is_kev=False,
                is_overdue=False,
                risk_score=75.0,
                first_seen_at=now - timedelta(days=2),
            ),
            FindingRollupSample(
                status="fixed",
                severity="low",
                is_kev=False,
                is_overdue=False,
                risk_score=20.0,
                first_seen_at=now - timedelta(days=100),
            ),
        ],
    )
    assert row["tenant_id"] == tid
    assert row["owner_group_id"] == gid
    assert row["open_critical"] == 1
    assert row["open_high"] == 1
    assert row["open_medium"] == 0
    assert row["open_low"] == 0
    assert row["open_kev"] == 1
    assert row["overdue_count"] == 1
    assert row["closed_count"] == 1
    assert row["avg_risk_score"] == 85.0
    assert row["age_0_7d"] == 1
    assert row["age_8_30d"] == 1
    assert row["age_31_90d"] == 0
    assert row["age_90_plus_d"] == 0


def test_normalize_fts_query_collapses_whitespace_and_bounds_length() -> None:
    assert normalize_fts_query("  openssl   buffer\noverflow  ") == "openssl buffer overflow"
    assert len(normalize_fts_query("a" * 500)) == 200


def test_rollup_upsert_helpers_reference_exact_0043_constraints() -> None:
    service_src = (Path(__file__).resolve().parents[1] / "services" / "db_rollups.py").read_text(
        encoding="utf-8"
    )
    assert 'constraint="uq_group_daily_rollups_tenant_group_day"' in service_src
    assert 'constraint="uq_package_patch_rollups_tenant_eco_pkg"' in service_src
    assert 'payload = {**row, "id": row.get("id") or uuid4()' in service_src
