from __future__ import annotations

import asyncio
import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import pool, text
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config

from app.core.config import get_settings, normalize_database_url
import app.models  # noqa: F401 - register all ORM models on Base.metadata
from app.models.base import Base

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def get_database_url() -> str:
    """Resolve and normalize the migration URL (preferring owner/unpooled Neon URLs)."""
    for env_var in ("MIGRATION_DATABASE_URL", "DATABASE_URL_UNPOOLED", "DATABASE_URL"):
        candidate = os.environ.get(env_var)
        if candidate and candidate.strip():
            return normalize_database_url(candidate)
    settings = get_settings()
    if settings.migration_database_url:
        return normalize_database_url(settings.migration_database_url)
    return normalize_database_url(settings.database_url)


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode without a live DB connection."""
    url = get_database_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        compare_type=True,
        compare_server_default=True,
        dialect_opts={"paramstyle": "named"},
    )

    with context.begin_transaction():
        context.run_migrations()


def _ensure_wide_alembic_version_column(connection: Connection) -> None:
    """Ensure alembic_version.version_num accepts descriptive revision IDs (>32 chars)."""
    if connection.dialect.name != "postgresql":
        return
    connection.execute(
        text(
            """
            CREATE TABLE IF NOT EXISTS alembic_version (
                version_num VARCHAR(128) NOT NULL,
                CONSTRAINT alembic_version_pkc PRIMARY KEY (version_num)
            );
            """
        )
    )
    connection.execute(
        text(
            """
            DO $$
            BEGIN
                IF EXISTS (
                    SELECT 1
                    FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'alembic_version'
                      AND column_name = 'version_num'
                      AND character_maximum_length IS NOT NULL
                      AND character_maximum_length < 128
                ) THEN
                    ALTER TABLE alembic_version ALTER COLUMN version_num TYPE VARCHAR(128);
                END IF;
            END $$;
            """
        )
    )


def do_run_migrations(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
        compare_server_default=True,
    )

    with context.begin_transaction():
        _ensure_wide_alembic_version_column(connection)
        context.run_migrations()


async def run_async_migrations() -> None:
    configuration = config.get_section(config.config_ini_section, {})
    url = get_database_url()
    configuration["sqlalchemy.url"] = url

    connect_args = {"statement_cache_size": 0} if url.startswith("postgresql+asyncpg://") else {}
    connectable = async_engine_from_config(
        configuration,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
        connect_args=connect_args,
    )

    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)

    await connectable.dispose()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode using an async engine."""
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
