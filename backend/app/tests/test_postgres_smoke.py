from __future__ import annotations

import os
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import Settings
from app.core.database import build_async_engine, set_rls_context
from app.main import app, create_app
from app.models.iam import Domain, Group, RoleModel, Tenant

RUN_PG_TESTS = os.environ.get("RUN_PG_TESTS") == "1"


def test_app_main_import_smoke() -> None:
    """Smoke-test that FastAPI app imports and mounts v1 + probe routes."""
    assert app.title
    route_paths = {getattr(route, "path", "") for route in app.routes}
    assert "/live" in route_paths
    assert "/health" in route_paths
    assert "/ready" in route_paths
    assert any(path.startswith("/api/v1/") for path in route_paths)

    fresh = create_app(Settings())
    assert fresh.title == app.title


@pytest.mark.pg
@pytest.mark.skipif(
    not RUN_PG_TESTS,
    reason="Set RUN_PG_TESTS=1 with DATABASE_URL pointing at PostgreSQL to run DB smoke checks.",
)
@pytest.mark.asyncio
async def test_postgresql_migrations_rls_and_roundtrip() -> None:
    """Verify Alembic head schema, transaction-local RLS GUCs, and real Postgres persistence."""
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    alembic_cfg = Config(
        os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "alembic.ini")
    )
    expected_heads = set(ScriptDirectory.from_config(alembic_cfg).get_heads())
    assert len(expected_heads) == 1, f"Expected 1 Alembic head, found {expected_heads}"
    expected_head = next(iter(expected_heads))

    settings = Settings()
    engine = build_async_engine(settings)
    tenant_id = uuid4()
    domain_id = uuid4()
    group_id = uuid4()
    slug_suffix = tenant_id.hex[:10]

    try:
        async with engine.begin() as conn:
            version_row = (
                await conn.execute(text("SELECT version_num FROM alembic_version"))
            ).scalar_one()
            assert isinstance(version_row, str)
            assert version_row == expected_head

        session_factory = async_sessionmaker(
            bind=engine, class_=AsyncSession, expire_on_commit=False
        )
        async with session_factory() as session:
            await set_rls_context(session, tenant_id=tenant_id, bypass_rls=True)
            gucs = (
                await session.execute(
                    text(
                        "SELECT "
                        "current_setting('app.tenant_id', true), "
                        "current_setting('app.bypass_rls', true), "
                        "current_setting('app.auth_lookup', true)"
                    )
                )
            ).one()
            assert gucs[0] == str(tenant_id)
            assert gucs[1] == "on"
            assert gucs[2] == "off"

            now = datetime.now(UTC)
            tenant = Tenant(
                id=tenant_id,
                name=f"PG Smoke Tenant {slug_suffix}",
                slug=f"pg-smoke-{slug_suffix}",
                is_active=True,
                settings={},
                created_at=now,
                updated_at=now,
            )
            domain = Domain(
                id=domain_id,
                tenant_id=tenant_id,
                name="Default Domain",
                slug="default",
                created_at=now,
                updated_at=now,
            )
            group = Group(
                id=group_id,
                tenant_id=tenant_id,
                domain_id=domain_id,
                name="Default Group",
                slug="default-group",
                created_at=now,
                updated_at=now,
            )
            session.add_all([tenant, domain, group])
            await session.flush()

            fetched = (
                await session.execute(select(Tenant).where(Tenant.id == tenant_id))
            ).scalar_one()
            assert fetched.slug == f"pg-smoke-{slug_suffix}"

            roles_count = len((await session.execute(select(RoleModel))).scalars().all())
            assert roles_count >= 0

            await session.rollback()
    finally:
        await engine.dispose()
