from __future__ import annotations

from collections.abc import AsyncGenerator
from typing import Any
from uuid import UUID

from fastapi import Depends
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.config import Settings, get_settings
from app.core.security import Principal, get_current_principal

_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def build_async_engine(settings: Settings | None = None) -> AsyncEngine:
    """Construct a serverless-safe async SQLAlchemy engine for Neon pooled PostgreSQL.

    Uses ``NullPool`` and ``statement_cache_size=0`` for Neon PgBouncer transaction pooling.
    Production connects as the non-owner ``kavach_app`` role so PostgreSQL RLS cannot be bypassed.
    """
    cfg = settings or get_settings()
    connect_args: dict[str, Any] = {}
    if cfg.database_url.startswith("postgresql+asyncpg://"):
        connect_args["statement_cache_size"] = 0

    return create_async_engine(
        cfg.database_url,
        poolclass=NullPool,
        connect_args=connect_args,
        future=True,
    )


def get_engine() -> AsyncEngine:
    """Lazily initialize and return the SQLAlchemy 2.0 async engine."""
    global _engine
    if _engine is None:
        _engine = build_async_engine()
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """Return the async session factory bound to the shared engine."""
    global _session_factory
    if _session_factory is None:
        _session_factory = async_sessionmaker(
            bind=get_engine(),
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    return _session_factory


async def set_rls_context(
    session: AsyncSession,
    *,
    tenant_id: UUID | None = None,
    bypass_rls: bool = False,
    auth_lookup: bool = False,
) -> None:
    """Bind transaction-local PostgreSQL RLS GUCs using ``set_config(..., is_local=true)``.

    Equivalent to ``SET LOCAL app.tenant_id = ...`` while using parameterized SQL compatible
    with Neon's PgBouncer transaction pooler (resets automatically at COMMIT/ROLLBACK).
    """
    await session.execute(
        text(
            "SELECT "
            "set_config('app.tenant_id', :tenant_id, true), "
            "set_config('app.bypass_rls', :bypass_rls, true), "
            "set_config('app.auth_lookup', :auth_lookup, true)"
        ),
        {
            "tenant_id": str(tenant_id) if tenant_id is not None else "",
            "bypass_rls": "on" if bypass_rls else "off",
            "auth_lookup": "on" if auth_lookup else "off",
        },
    )


async def get_db_session() -> AsyncGenerator[AsyncSession, None]:
    """Yield an AsyncSession (used by unauthenticated auth routes with explicit RLS lookup GUC)."""
    session_factory = get_session_factory()
    async with session_factory() as session:
        yield session


async def get_auth_db_session() -> AsyncGenerator[AsyncSession, None]:
    """Yield a transaction-scoped AsyncSession with ``app.auth_lookup = 'on'`` for login/refresh/invite."""
    session_factory = get_session_factory()
    async with session_factory() as session:
        await set_rls_context(session, tenant_id=None, bypass_rls=False, auth_lookup=True)
        yield session


async def get_tenant_db_session(
    principal: Principal = Depends(get_current_principal),
) -> AsyncGenerator[AsyncSession, None]:
    """Yield an AsyncSession locked to ``principal.tenant_id`` via PostgreSQL ``SET LOCAL`` RLS."""
    session_factory = get_session_factory()
    async with session_factory() as session:
        await set_rls_context(
            session,
            tenant_id=principal.tenant_id,
            bypass_rls=False,
            auth_lookup=False,
        )
        yield session


async def get_platform_db_session(
    principal: Principal = Depends(get_current_principal),
) -> AsyncGenerator[AsyncSession, None]:
    """Yield an AsyncSession with platform-admin RLS context for tenant provisioning routes only."""
    session_factory = get_session_factory()
    async with session_factory() as session:
        await set_rls_context(
            session,
            tenant_id=principal.tenant_id,
            bypass_rls=principal.is_platform_admin,
            auth_lookup=False,
        )
        yield session


async def dispose_engine() -> None:
    """Cleanly dispose database resources on application shutdown."""
    global _engine, _session_factory
    if _engine is not None:
        await _engine.dispose()
        _engine = None
        _session_factory = None
