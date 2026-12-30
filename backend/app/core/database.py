from __future__ import annotations

import contextlib
import logging
from collections.abc import AsyncGenerator
from typing import Any
from uuid import UUID

from fastapi import Depends, Request
from sqlalchemy import event, inspect, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.config import Settings, get_settings
from app.core.db_retry import run_with_cold_start_retry
from app.core.errors import AuthorizationError
from app.core.security import Principal, get_current_principal

logger = logging.getLogger("kavach.database")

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
    retry_on_cold_start: bool = True,
) -> None:
    """Bind transaction-local PostgreSQL RLS GUCs using ``set_config(..., is_local=true)``.

    Equivalent to ``SET LOCAL app.tenant_id = ...`` while using parameterized SQL compatible
    with Neon's PgBouncer transaction pooler (resets automatically at COMMIT/ROLLBACK).
    Retries transient cold-start connection errors when waking a sleeping serverless DB.
    """
    stmt = text(
        "SELECT "
        "set_config('app.tenant_id', :tenant_id, true), "
        "set_config('app.bypass_rls', :bypass_rls, true), "
        "set_config('app.auth_lookup', :auth_lookup, true)"
    )
    params = {
        "tenant_id": str(tenant_id) if tenant_id is not None else "",
        "bypass_rls": "on" if bypass_rls else "off",
        "auth_lookup": "on" if auth_lookup else "off",
    }

    async def _execute_set_config() -> None:
        await session.execute(stmt, params)

    if not retry_on_cold_start:
        await _execute_set_config()
        return

    async def _reset_before_retry(attempt: int, exc: BaseException, delay: float) -> None:
        logger.warning(
            "Transient database connection error while setting RLS context; retrying",
            extra={
                "attempt": attempt,
                "retry_delay_seconds": round(delay, 3),
                "error_type": type(exc).__name__,
            },
        )
        with contextlib.suppress(Exception):
            await session.rollback()

    await run_with_cold_start_retry(
        _execute_set_config,
        max_attempts=3,
        base_delay_seconds=0.35,
        max_delay_seconds=2.5,
        max_elapsed_seconds=8.0,
        on_retry=_reset_before_retry,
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


def _attach_acting_fk_guard(session: AsyncSession, principal: Principal) -> None:
    """Clear nullable cross-tenant actor_user_id/*_by_user_id columns when acting across tenants."""
    if not principal.is_acting or principal.actor_tenant_id == principal.tenant_id:
        return

    actor_uid = principal.user_id

    @event.listens_for(session.sync_session, "before_flush")
    def _clear_cross_tenant_actor_fks(sync_session: Any, _flush_ctx: Any, _instances: Any) -> None:
        for obj in (*sync_session.new, *sync_session.dirty):
            mapper = inspect(type(obj), raiseerr=False)
            if mapper is None:
                continue
            for col in mapper.columns:
                if (
                    col.nullable
                    and (
                        col.key == "actor_user_id"
                        or col.key == "author_user_id"
                        or col.key.endswith("_by_user_id")
                    )
                    and getattr(obj, col.key, None) == actor_uid
                ):
                    setattr(obj, col.key, None)


async def get_self_db_session(
    principal: Principal = Depends(get_current_principal),
) -> AsyncGenerator[AsyncSession, None]:
    """Yield an AsyncSession bound strictly to caller's own home tenant (for /auth/* self routes & /sessions/*)."""
    session_factory = get_session_factory()
    async with session_factory() as session:
        await set_rls_context(
            session,
            tenant_id=principal.home_tenant_id,
            bypass_rls=False,
            auth_lookup=False,
        )
        yield session


async def get_tenant_db_session(
    request: Request,
    principal: Principal = Depends(get_current_principal),
) -> AsyncGenerator[AsyncSession, None]:
    """Yield an AsyncSession locked to ``principal.tenant_id`` via PostgreSQL ``SET LOCAL`` RLS.

    Platform admins without an active acting session cannot open a tenant workspace session.
    Read-only acting sessions reject non-safe HTTP methods before executing tenant mutations.
    """
    if principal.is_platform_admin and not principal.is_acting:
        raise AuthorizationError(
            "Platform administrators must start an acting session (POST /api/v1/platform/act-as) to access tenant data."
        )
    if (
        principal.is_acting
        and principal.acting_read_only
        and request.method.upper() not in ("GET", "HEAD", "OPTIONS")
    ):
        raise AuthorizationError(
            "Acting session is read-only. Start a write-enabled acting session with a reason to modify data."
        )

    session_factory = get_session_factory()
    async with session_factory() as session:
        _attach_acting_fk_guard(session, principal)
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
    """Yield an AsyncSession with platform-admin RLS context for tenant provisioning and platform console routes."""
    session_factory = get_session_factory()
    async with session_factory() as session:
        await set_rls_context(
            session,
            tenant_id=principal.home_tenant_id,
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
