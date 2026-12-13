from __future__ import annotations

from functools import lru_cache
from typing import Literal
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ASYNCPG_ALLOWED_QUERY_PARAMS: frozenset[str] = frozenset(
    {
        "ssl",
        "timeout",
        "command_timeout",
        "statement_cache_size",
        "prepared_statement_cache_size",
        "max_cached_statement_lifetime",
        "max_cacheable_statement_size",
        "direct_tls",
        "target_session_attrs",
        "passfile",
        "service",
        "servicefile",
    }
)


def normalize_database_url(url: str) -> str:
    """Normalize PostgreSQL URLs for SQLAlchemy's asyncpg dialect.

    - Rewrites ``postgresql://`` and ``postgres://`` schemes to ``postgresql+asyncpg://``.
    - Converts ``sslmode=<value>`` (e.g. ``sslmode=require``) to ``ssl=<value>`` when ``ssl``
      is not already explicitly set.
    - Strips ``channel_binding`` and any other query parameters unsupported by ``asyncpg``.
    """
    cleaned = url.strip()
    if not cleaned:
        return cleaned

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme in ("postgres", "postgresql"):
        scheme = "postgresql+asyncpg"
    else:
        scheme = parsed.scheme

    if scheme.lower() != "postgresql+asyncpg":
        return urlunsplit((scheme, parsed.netloc, parsed.path, parsed.query, parsed.fragment))

    raw_params = parse_qsl(parsed.query, keep_blank_values=True)
    has_explicit_ssl = any(key.lower() == "ssl" and value.strip() for key, value in raw_params)

    normalized_params: list[tuple[str, str]] = []
    for key, value in raw_params:
        lower_key = key.lower()
        if lower_key == "sslmode":
            if not has_explicit_ssl and value.strip():
                normalized_params.append(("ssl", value.strip()))
                has_explicit_ssl = True
            continue
        if lower_key == "channel_binding":
            continue
        if lower_key in ASYNCPG_ALLOWED_QUERY_PARAMS:
            normalized_params.append((lower_key, value))

    new_query = urlencode(normalized_params)
    return urlunsplit((scheme, parsed.netloc, parsed.path, new_query, parsed.fragment))


class Settings(BaseSettings):
    """Application settings loaded strictly from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = Field(default="Kavach")
    app_version: str = Field(default="0.1.0")
    app_env: Literal["development", "staging", "production", "test"] = Field(default="development")
    api_v1_prefix: str = Field(default="/api/v1")
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(default="INFO")

    secret_key: SecretStr = Field(min_length=32)
    database_url: str = Field(min_length=1)
    redis_url: str = Field(min_length=1)
    celery_broker_url: str = Field(min_length=1)
    celery_result_backend: str = Field(min_length=1)

    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:5173"])
    db_pool_size: int = Field(default=10, ge=1, le=100)
    db_max_overflow: int = Field(default=20, ge=0, le=100)
    readiness_timeout_seconds: float = Field(default=2.0, gt=0.1, le=30.0)

    jwt_issuer: str = Field(default="kavach-api")
    access_token_expire_minutes: int = Field(default=15, ge=1, le=60)
    mfa_challenge_expire_minutes: int = Field(default=5, ge=1, le=15)
    refresh_token_expire_days: int = Field(default=7, ge=1, le=30)
    refresh_cookie_name: str = Field(default="kavach_refresh_token")
    refresh_cookie_secure: bool = Field(default=True)
    refresh_cookie_samesite: Literal["lax", "strict", "none"] = Field(default="lax")
    refresh_cookie_path: str = Field(default="/api/v1/auth")

    max_failed_login_attempts: int = Field(default=5, ge=3, le=20)
    account_lockout_minutes: int = Field(default=15, ge=1, le=120)
    auth_rate_limit_requests: int = Field(default=10, ge=1, le=200)
    auth_rate_limit_window_seconds: int = Field(default=60, ge=10, le=3600)

    # Pluggable OIDC (Keycloak / Auth0) settings
    auth_provider: Literal["local", "oidc"] = Field(default="local")
    oidc_issuer_url: str | None = Field(default=None)
    oidc_client_id: str | None = Field(default=None)
    oidc_audience: str | None = Field(default=None)
    oidc_jwks_url: str | None = Field(default=None)

    # Scan ingestion storage (must be strictly outside web root)
    scan_storage_dir: str = Field(default="/var/lib/kavach/scans", min_length=1)
    scan_max_upload_bytes: int = Field(
        default=10 * 1024 * 1024,
        ge=1024,
        le=50 * 1024 * 1024,
    )

    @field_validator("database_url", mode="before")
    @classmethod
    def normalize_db_url(cls, value: object) -> object:
        if isinstance(value, str):
            return normalize_database_url(value)
        return value

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: str | list[str]) -> list[str]:
        if isinstance(value, str):
            origins = [item.strip() for item in value.split(",") if item.strip()]
        else:
            origins = [item.strip() for item in value if item.strip()]
        if "*" in origins:
            raise ValueError("Wildcard '*' CORS origin is disallowed; specify explicit origins.")
        return origins


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()  # type: ignore[call-arg]
