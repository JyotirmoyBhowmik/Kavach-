from __future__ import annotations

import importlib.util
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from app.core.config import (
    ConfigurationError,
    Settings,
    normalize_database_url,
    normalize_redis_url,
    validate_production_env,
)

BACKEND_ROOT = Path(__file__).resolve().parents[2]
ALEMBIC_ENV_PATH = BACKEND_ROOT / "alembic" / "env.py"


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
            "POSTGRESQL://kavach:secret@db.internal:5432/kavach?sslmode=require",
            "postgresql+asyncpg://kavach:secret@db.internal:5432/kavach?ssl=require",
        ),
        # Percent-encoded special characters in password must be preserved verbatim (no double-encoding)
        (
            "postgresql://kavach:p%40ss%2Fword%23%3F%25%3A%2B%3D@ep-cool.neon.tech:5432/neondb"
            "?sslmode=require&channel_binding=require",
            "postgresql+asyncpg://kavach:p%40ss%2Fword%23%3F%25%3A%2B%3D@ep-cool.neon.tech:5432/neondb"
            "?ssl=require",
        ),
        # Unencoded URL-safe punctuation in password
        (
            "postgres://kavach:S3cr!t$*()_+=-~.@ep-cool.neon.tech/neondb?sslmode=require&channel_binding=require",
            "postgresql+asyncpg://kavach:S3cr!t$*()_+=-~.@ep-cool.neon.tech/neondb?ssl=require",
        ),
        # Stray unencoded '@' in password is safely percent-encoded to '%40'
        (
            "postgresql://kavach:my@secret@pass@ep-cool.neon.tech:5432/kavach?sslmode=require",
            "postgresql+asyncpg://kavach:my%40secret%40pass@ep-cool.neon.tech:5432/kavach?ssl=require",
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


@pytest.mark.parametrize(
    ("raw_url", "expected_url"),
    [
        (
            "redis://localhost:6379/0",
            "redis://localhost:6379/0",
        ),
        (
            "redis://default:token@calm-cat-12345.upstash.io:6379",
            "rediss://default:token@calm-cat-12345.upstash.io:6379",
        ),
        (
            '"rediss://default:token@calm-cat-12345.upstash.io:6379?ssl_cert_reqs=CERT_REQUIRED"',
            "rediss://default:token@calm-cat-12345.upstash.io:6379?ssl_cert_reqs=required",
        ),
        (
            "rediss://default:p@ss@calm-cat-12345.upstash.io:6379",
            "rediss://default:p%40ss@calm-cat-12345.upstash.io:6379",
        ),
    ],
)
def test_normalize_redis_url_conversions(raw_url: str, expected_url: str) -> None:
    assert normalize_redis_url(raw_url) == expected_url


def test_settings_normalizes_database_url_without_requiring_celery() -> None:
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="test",
        secret_key="x" * 48,
        database_url=(
            "postgres://kavach:p%40ss%23word!%251@ep-host-pooler.ap-southeast-1.aws.neon.tech/kavach"
            "?sslmode=require&channel_binding=require&connect_timeout=5"
        ),
        redis_url=None,
    )
    assert (
        settings.database_url
        == "postgresql+asyncpg://kavach:p%40ss%23word!%251@ep-host-pooler.ap-southeast-1.aws.neon.tech/kavach?ssl=require"
    )
    assert settings.jobs_mode == "inline"
    assert settings.celery_broker_url is None
    assert settings.celery_result_backend is None
    assert settings.scan_max_upload_bytes == 2 * 1024 * 1024


def test_production_config_validation_lists_every_missing_variable() -> None:
    with pytest.raises(ConfigurationError) as exc_info:
        validate_production_env({"APP_ENV": "production"})

    err = exc_info.value
    assert err.missing_vars == (
        "SECRET_KEY",
        "ENCRYPTION_KEY",
        "DATABASE_URL",
        "REDIS_URL",
        "CORS_ORIGINS",
        "FRONTEND_URL",
    )
    message = str(err)
    for var_name in (
        "SECRET_KEY",
        "ENCRYPTION_KEY",
        "DATABASE_URL",
        "REDIS_URL",
        "CORS_ORIGINS",
        "FRONTEND_URL",
    ):
        assert var_name in message


def test_production_config_validation_reports_conditional_and_invalid_vars_together() -> None:
    with pytest.raises(ConfigurationError) as exc_info:
        validate_production_env(
            {
                "APP_ENV": "production",
                "SECRET_KEY": "too-short",
                "DATABASE_URL": "",
                "REDIS_URL": "",
                "CORS_ORIGINS": "*",
                "FRONTEND_URL": "",
                "JOBS_MODE": "celery",
                "AUTH_PROVIDER": "oidc",
                "REFRESH_COOKIE_SECURE": "false",
            }
        )

    err = exc_info.value
    assert set(err.missing_vars) == {
        "ENCRYPTION_KEY",
        "DATABASE_URL",
        "REDIS_URL",
        "FRONTEND_URL",
        "CELERY_BROKER_URL",
        "CELERY_RESULT_BACKEND",
        "OIDC_ISSUER_URL",
        "OIDC_CLIENT_ID",
        "OIDC_JWKS_URL",
    }
    message = str(err)
    assert "SECRET_KEY must be at least 32 characters" in message
    assert "CORS_ORIGINS" in message
    assert "REFRESH_COOKIE_SECURE must be true in production" in message


def test_production_config_validation_passes_for_valid_serverless_env() -> None:
    validate_production_env(
        {
            "APP_ENV": "production",
            "SECRET_KEY": "p" * 48,
            "ENCRYPTION_KEY": "k1:" + "e" * 48,
            "DATABASE_URL": "postgresql://kavach_app:pass@ep-pooler.ap-southeast-1.aws.neon.tech/neondb?sslmode=require",
            "REDIS_URL": "rediss://default:token@demo.upstash.io:6379",
            "CORS_ORIGINS": "https://kavach.jyotirmoyb.com",
            "FRONTEND_URL": "https://kavach.jyotirmoyb.com",
            "JOBS_MODE": "inline",
            "REFRESH_COOKIE_SECURE": "true",
        }
    )


def test_settings_loads_comma_separated_and_json_cors_origins_from_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", "p" * 48)
    monkeypatch.setenv("ENCRYPTION_KEY", "k1:" + "e" * 48)
    monkeypatch.setenv("ENCRYPTION_PREVIOUS_KEYS", "")
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql://kavach_app:pass@ep-pooler.ap-southeast-1.aws.neon.tech/neondb?sslmode=require",
    )
    monkeypatch.setenv("REDIS_URL", "rediss://default:token@demo.upstash.io:6379")
    monkeypatch.setenv(
        "CORS_ORIGINS", "https://kavach.jyotirmoyb.com, https://admin.kavach.jyotirmoyb.com/"
    )
    monkeypatch.setenv("FRONTEND_URL", "https://kavach.jyotirmoyb.com/")
    monkeypatch.setenv("OIDC_REDIRECT_URIS", "")
    monkeypatch.setenv("TRUSTED_MTLS_PROXY_SECRET", "")
    monkeypatch.setenv("REFRESH_COOKIE_SECURE", "true")
    monkeypatch.setenv("REFRESH_COOKIE_SAMESITE", "lax")
    monkeypatch.setenv("REFRESH_COOKIE_PATH", "/api/v1/auth")

    cfg_csv = Settings(_env_file=None)  # type: ignore[call-arg]
    assert cfg_csv.cors_origins == [
        "https://kavach.jyotirmoyb.com",
        "https://admin.kavach.jyotirmoyb.com",
    ]
    assert cfg_csv.encryption_previous_keys == []
    assert cfg_csv.oidc_redirect_uris == []
    assert cfg_csv.trusted_mtls_proxy_secret is None

    monkeypatch.setenv("CORS_ORIGINS", '["https://kavach.jyotirmoyb.com"]')
    cfg_json = Settings(_env_file=None)  # type: ignore[call-arg]
    assert cfg_json.cors_origins == ["https://kavach.jyotirmoyb.com"]


def test_alembic_env_get_database_url_applies_same_normalization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_offline_url: dict[str, str] = {}

    class _DummyConfig:
        config_file_name = None
        config_ini_section = "alembic"

        def get_section(self, _name: str, default: dict[str, Any] | None = None) -> dict[str, Any]:
            return dict(default or {})

    class _DummyTx:
        def __enter__(self) -> None:
            return None

        def __exit__(self, *_args: object) -> None:
            return None

    dummy_context = types.SimpleNamespace(
        config=_DummyConfig(),
        is_offline_mode=lambda: True,
        configure=lambda **kwargs: captured_offline_url.setdefault("url", kwargs["url"]),
        begin_transaction=lambda: _DummyTx(),
        run_migrations=lambda: None,
    )
    dummy_alembic = types.ModuleType("alembic")
    dummy_alembic.context = dummy_context  # type: ignore[attr-defined]

    raw_neon_url = (
        "postgres://neondb_owner:p%40ss%2F%23%25!@ep-calm-meadow.us-east-2.aws.neon.tech/neondb"
        "?sslmode=require&channel_binding=require&application_name=kavach"
    )
    expected_url = (
        "postgresql+asyncpg://neondb_owner:p%40ss%2F%23%25!@ep-calm-meadow.us-east-2.aws.neon.tech/neondb"
        "?ssl=require"
    )

    monkeypatch.delenv("MIGRATION_DATABASE_URL", raising=False)
    monkeypatch.delenv("DATABASE_URL_UNPOOLED", raising=False)
    monkeypatch.setenv("DATABASE_URL", raw_neon_url)
    monkeypatch.setitem(sys.modules, "alembic", dummy_alembic)

    spec = importlib.util.spec_from_file_location("test_alembic_env_module", ALEMBIC_ENV_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert module.get_database_url() == expected_url
    assert captured_offline_url["url"] == expected_url

    # Neon's Vercel integration sets DATABASE_URL_UNPOOLED; alembic prefers it over pooled DATABASE_URL
    unpooled_raw = "postgresql://owner:pass@ep-unpooled.aws.neon.tech/neondb?sslmode=require"
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", unpooled_raw)
    assert (
        module.get_database_url()
        == "postgresql+asyncpg://owner:pass@ep-unpooled.aws.neon.tech/neondb?ssl=require"
    )

    # When MIGRATION_DATABASE_URL is set (owner role for DDL), alembic prefers it over everything else
    migration_raw = "postgresql://owner:pass@ep-direct.aws.neon.tech/neondb?sslmode=require"
    monkeypatch.setenv("MIGRATION_DATABASE_URL", migration_raw)
    assert (
        module.get_database_url()
        == "postgresql+asyncpg://owner:pass@ep-direct.aws.neon.tech/neondb?ssl=require"
    )

    # Verify PostgreSQL connections widen alembic_version.version_num to VARCHAR(128)
    executed_sql: list[str] = []

    class _FakePgConn:
        dialect = types.SimpleNamespace(name="postgresql")

        def execute(self, stmt: Any) -> None:
            executed_sql.append(str(stmt))

    module._ensure_wide_alembic_version_column(_FakePgConn())
    joined_sql = "\n".join(executed_sql)
    assert "VARCHAR(128)" in joined_sql
    assert "ALTER TABLE alembic_version ALTER COLUMN version_num TYPE VARCHAR(128)" in joined_sql
