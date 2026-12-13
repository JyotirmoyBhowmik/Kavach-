from __future__ import annotations

import pytest

from app.core.config import Settings, normalize_database_url


@pytest.mark.parametrize(
    ("raw_url", "expected_url"),
    [
        (
            "postgresql://kavach:secret@db.internal:5432/kavach",
            "postgresql+asyncpg://kavach:secret@db.internal:5432/kavach",
        ),
        (
            "postgres://kavach:secret@db.internal:5432/kavach",
            "postgresql+asyncpg://kavach:secret@db.internal:5432/kavach",
        ),
        (
            "postgresql+asyncpg://kavach:p%40ss%2Fword@db.internal:5432/kavach",
            "postgresql+asyncpg://kavach:p%40ss%2Fword@db.internal:5432/kavach",
        ),
        (
            "postgresql://user:pass@ep-cool.neon.tech/neondb?sslmode=require",
            "postgresql+asyncpg://user:pass@ep-cool.neon.tech/neondb?ssl=require",
        ),
        (
            "postgres://user:pass@ep-cool.neon.tech:5432/neondb?sslmode=require&channel_binding=require",
            "postgresql+asyncpg://user:pass@ep-cool.neon.tech:5432/neondb?ssl=require",
        ),
        (
            (
                "postgresql://user:pass@host:5432/kavach"
                "?sslmode=require&channel_binding=require&connect_timeout=10"
                "&application_name=kavach&options=-c%20search_path%3Dpublic"
                "&timeout=15&command_timeout=30&statement_cache_size=0"
            ),
            (
                "postgresql+asyncpg://user:pass@host:5432/kavach"
                "?ssl=require&timeout=15&command_timeout=30&statement_cache_size=0"
            ),
        ),
        (
            "postgresql+asyncpg://user:pass@host:5432/kavach?channel_binding=require&gssencmode=disable",
            "postgresql+asyncpg://user:pass@host:5432/kavach",
        ),
        (
            "postgresql://user:pass@host:5432/kavach?ssl=verify-full&sslmode=require",
            "postgresql+asyncpg://user:pass@host:5432/kavach?ssl=verify-full",
        ),
        (
            "  postgres://user:pass@host:5432/kavach?sslmode=require  ",
            "postgresql+asyncpg://user:pass@host:5432/kavach?ssl=require",
        ),
    ],
)
def test_normalize_database_url_conversions(raw_url: str, expected_url: str) -> None:
    assert normalize_database_url(raw_url) == expected_url


def test_settings_normalizes_database_url_automatically() -> None:
    settings = Settings(
        secret_key="x" * 48,
        database_url="postgres://kavach:pw@ep-host.neon.tech/kavach?sslmode=require&channel_binding=require&connect_timeout=5",
        redis_url="redis://localhost:6379/0",
        celery_broker_url="redis://localhost:6379/1",
        celery_result_backend="redis://localhost:6379/2",
    )
    assert settings.database_url == "postgresql+asyncpg://kavach:pw@ep-host.neon.tech/kavach?ssl=require"
