from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from functools import lru_cache
from typing import Annotated, Literal
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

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

PRODUCTION_REQUIRED_ENV_VARS: tuple[str, ...] = (
    "SECRET_KEY",
    "ENCRYPTION_KEY",
    "DATABASE_URL",
    "REDIS_URL",
    "CORS_ORIGINS",
    "FRONTEND_URL",
)


class ConfigurationError(RuntimeError):
    """Raised on startup when required environment configuration is missing or invalid."""

    def __init__(
        self,
        message: str,
        *,
        missing_vars: tuple[str, ...] = (),
        invalid_vars: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message)
        self.missing_vars = missing_vars
        self.invalid_vars = invalid_vars


def _normalize_netloc(netloc: str) -> str:
    """Preserve percent-encoded credentials verbatim and escape any stray raw '@' in userinfo."""
    if "@" not in netloc:
        return netloc
    userinfo, hostport = netloc.rsplit("@", 1)
    if "@" in userinfo:
        userinfo = userinfo.replace("@", "%40")
    return f"{userinfo}@{hostport}"


def normalize_database_url(url: str) -> str:
    """Normalize PostgreSQL URLs for SQLAlchemy's asyncpg dialect.

    - Rewrites ``postgresql://`` and ``postgres://`` schemes to ``postgresql+asyncpg://``.
    - Converts ``sslmode=<value>`` (e.g. ``sslmode=require``) to ``ssl=<value>`` when ``ssl``
      is not already explicitly set.
    - Strips ``channel_binding`` and any other query parameters unsupported by ``asyncpg``.
    - Preserves percent-encoded special characters in passwords and escapes stray raw ``@``.
    """
    cleaned = url.strip()
    if not cleaned:
        return cleaned

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    scheme = "postgresql+asyncpg" if scheme in ("postgres", "postgresql") else parsed.scheme

    if scheme.lower() != "postgresql+asyncpg":
        return urlunsplit((scheme, parsed.netloc, parsed.path, parsed.query, parsed.fragment))

    netloc = _normalize_netloc(parsed.netloc)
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
    return urlunsplit((scheme, netloc, parsed.path, new_query, parsed.fragment))


def normalize_redis_url(url: str) -> str:
    """Normalize Redis/Upstash URIs for redis.asyncio.

    - Strips surrounding whitespace and accidental quotes.
    - Automatically upgrades ``redis://`` to ``rediss://`` for ``*.upstash.io`` hosts.
    - Normalizes Celery-style ``ssl_cert_reqs=CERT_REQUIRED`` values to ``redis-py``'s
      expected lowercase values (``required``, ``optional``, ``none``).
    - Escapes stray unencoded ``@`` in credentials via ``_normalize_netloc``.
    """
    cleaned = url.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ("'", '"'):
        cleaned = cleaned[1:-1].strip()
    if not cleaned:
        return cleaned

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("redis", "rediss", "unix"):
        return cleaned

    hostname = (parsed.hostname or "").lower()
    if scheme == "redis" and hostname.endswith(".upstash.io"):
        scheme = "rediss"

    netloc = _normalize_netloc(parsed.netloc)
    raw_params = parse_qsl(parsed.query, keep_blank_values=True)
    cert_map = {
        "cert_required": "required",
        "cert_optional": "optional",
        "cert_none": "none",
    }
    normalized_params: list[tuple[str, str]] = []
    for key, value in raw_params:
        if key.lower() == "ssl_cert_reqs":
            mapped = cert_map.get(value.strip().lower(), value.strip())
            normalized_params.append(("ssl_cert_reqs", mapped))
        else:
            normalized_params.append((key, value))

    new_query = urlencode(normalized_params)
    return urlunsplit((scheme, netloc, parsed.path, new_query, parsed.fragment))


def _format_config_error(missing: list[str], invalid: list[str], *, env_name: str) -> str:
    lines = [f"Kavach {env_name} configuration validation failed:"]
    if missing:
        lines.append(
            f"  Missing required environment variables ({len(missing)}): {', '.join(missing)}"
        )
    if invalid:
        lines.append(f"  Invalid environment variables ({len(invalid)}): {'; '.join(invalid)}")
    lines.append("Set all required variables in your Vercel project settings (see .env.example).")
    return "\n".join(lines)


def parse_and_validate_cors_origins(value: str | list[str]) -> list[str]:
    """Parse comma-separated, JSON-array, or list CORS origins, rejecting wildcards and non-origin URLs."""
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            try:
                parsed_json = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON array for CORS_ORIGINS: {exc}") from exc
            if not isinstance(parsed_json, list):
                raise ValueError("CORS_ORIGINS JSON value must be a list of origin strings.")
            raw_items = [str(item) for item in parsed_json]
        else:
            raw_items = stripped.split(",")
    else:
        raw_items = list(value)
    normalized: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        candidate = item.strip().rstrip("/")
        if not candidate:
            continue
        if "*" in candidate:
            raise ValueError("Wildcard '*' CORS origin is disallowed; specify explicit origins.")
        parsed = urlsplit(candidate)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.netloc
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(
                f"Invalid CORS origin '{candidate}'; expected explicit scheme://host[:port] origin."
            )
        origin = f"{parsed.scheme.lower()}://{parsed.netloc}"
        if origin not in seen:
            seen.add(origin)
            normalized.append(origin)
    return normalized


def validate_production_env(env: Mapping[str, str] | None = None) -> None:
    """Fail fast in production by checking EVERY required variable before constructing Settings."""
    source: Mapping[str, str] = os.environ if env is None else env
    app_env = source.get("APP_ENV", "development").strip().lower()
    if app_env != "production":
        return

    jobs_mode = source.get("JOBS_MODE", "inline").strip().lower() or "inline"
    auth_provider = source.get("AUTH_PROVIDER", "local").strip().lower() or "local"

    required: list[str] = list(PRODUCTION_REQUIRED_ENV_VARS)
    if jobs_mode == "celery":
        required.extend(["CELERY_BROKER_URL", "CELERY_RESULT_BACKEND"])
    if auth_provider == "oidc":
        required.extend(["OIDC_ISSUER_URL", "OIDC_CLIENT_ID", "OIDC_JWKS_URL"])

    missing: list[str] = []
    invalid: list[str] = []

    for var in required:
        raw_value = source.get(var, "").strip()
        if not raw_value:
            missing.append(var)

    secret_key = source.get("SECRET_KEY", "").strip()
    if secret_key and len(secret_key) < 32:
        invalid.append("SECRET_KEY must be at least 32 characters")

    encryption_key = source.get("ENCRYPTION_KEY", "").strip()
    if encryption_key:
        secret_part = (
            encryption_key.split(":", 1)[1].strip() if ":" in encryption_key else encryption_key
        )
        if len(secret_part) < 32:
            invalid.append("ENCRYPTION_KEY secret must be at least 32 characters")

    cors_raw = source.get("CORS_ORIGINS", "").strip()
    if cors_raw:
        try:
            origins = parse_and_validate_cors_origins(cors_raw)
        except ValueError as exc:
            invalid.append(f"CORS_ORIGINS: {exc}")
        else:
            if not origins:
                missing.append("CORS_ORIGINS")
            elif any(not origin.startswith("https://") for origin in origins):
                invalid.append("CORS_ORIGINS entries must use https:// in production")

    frontend_url = source.get("FRONTEND_URL", "").strip().rstrip("/")
    if frontend_url and not frontend_url.startswith("https://"):
        invalid.append("FRONTEND_URL must start with https:// in production")

    if jobs_mode not in ("inline", "celery"):
        invalid.append("JOBS_MODE must be 'inline' or 'celery'")

    refresh_cookie_secure = source.get("REFRESH_COOKIE_SECURE", "true").strip().lower()
    if refresh_cookie_secure in ("0", "false", "no", "off"):
        invalid.append("REFRESH_COOKIE_SECURE must be true in production")

    refresh_cookie_samesite = source.get("REFRESH_COOKIE_SAMESITE", "lax").strip().lower() or "lax"
    if refresh_cookie_samesite not in ("lax", "strict"):
        invalid.append("REFRESH_COOKIE_SAMESITE must be 'lax' or 'strict' in production")

    api_v1_prefix = source.get("API_V1_PREFIX", "/api/v1").strip().rstrip("/") or "/api/v1"
    refresh_cookie_path = source.get("REFRESH_COOKIE_PATH", f"{api_v1_prefix}/auth").strip()
    if not refresh_cookie_path.startswith(f"{api_v1_prefix}/auth"):
        invalid.append(f"REFRESH_COOKIE_PATH must be scoped under '{api_v1_prefix}/auth'")

    if missing or invalid:
        raise ConfigurationError(
            _format_config_error(missing, invalid, env_name="production"),
            missing_vars=tuple(missing),
            invalid_vars=tuple(invalid),
        )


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
    api_version: str = Field(default="2026-12-01")
    app_env: Literal["development", "staging", "production", "test"] = Field(default="development")
    api_v1_prefix: str = Field(default="/api/v1")
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(default="INFO")

    secret_key: SecretStr = Field(min_length=32)
    encryption_key: SecretStr | None = Field(default=None)
    encryption_previous_keys: Annotated[list[str], NoDecode] = Field(default_factory=list)
    connector_time_budget_seconds: float = Field(default=40.0, ge=5.0, le=55.0)
    # Optional platform AWS STS credentials used to AssumeRole into customer cross-account IAM roles
    aws_access_key_id: SecretStr | None = Field(default=None)
    aws_secret_access_key: SecretStr | None = Field(default=None)
    aws_session_token: SecretStr | None = Field(default=None)
    aws_kavach_principal_arn: str | None = Field(default=None)
    aws_sts_default_region: str = Field(default="ap-southeast-1")
    database_url: str = Field(min_length=1)
    # Optional owner-role DB URL used exclusively by manual Alembic migrations (app connects as non-owner RLS role)
    migration_database_url: str | None = Field(default=None)

    # Public frontend origin used to build tenant onboarding / admin invite links
    frontend_url: str = Field(default="http://localhost:5173", min_length=1)
    tenant_invite_expire_hours: int = Field(default=48, ge=1, le=168)

    # Redis is used exclusively for rate limiting and caching; resilient if briefly unreachable
    redis_url: str | None = Field(default=None)

    # Job execution mode: inline runs jobs directly inside serverless requests; celery hooks an external worker
    jobs_mode: Literal["inline", "celery"] = Field(default="inline")
    celery_broker_url: str | None = Field(default=None)
    celery_result_backend: str | None = Field(default=None)

    cors_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://localhost:5173"]
    )
    readiness_timeout_seconds: float = Field(default=2.0, gt=0.1, le=10.0)

    jwt_issuer: str = Field(default="kavach-api")
    access_token_expire_minutes: int = Field(default=15, ge=1, le=60)
    mfa_challenge_expire_minutes: int = Field(default=5, ge=1, le=15)
    refresh_token_expire_days: int = Field(default=7, ge=1, le=30)
    refresh_cookie_name: str = Field(default="kavach_refresh_token")
    csrf_cookie_name: str = Field(default="kavach_csrf_token")
    refresh_cookie_secure: bool = Field(default=True)
    refresh_cookie_samesite: Literal["lax", "strict", "none"] = Field(default="lax")
    refresh_cookie_path: str = Field(default="/api/v1/auth")

    max_failed_login_attempts: int = Field(default=5, ge=3, le=20)
    account_lockout_minutes: int = Field(default=15, ge=1, le=120)
    auth_rate_limit_requests: int = Field(default=10, ge=1, le=200)
    auth_rate_limit_window_seconds: int = Field(default=60, ge=10, le=3600)
    tenant_api_rate_limit_requests: int = Field(default=120, ge=10, le=5000)
    tenant_api_rate_limit_window_seconds: int = Field(default=60, ge=10, le=3600)
    ip_api_rate_limit_requests: int = Field(default=240, ge=10, le=10000)
    ip_api_rate_limit_window_seconds: int = Field(default=60, ge=10, le=3600)

    # HTTP hardening & reverse proxy trust controls
    enable_api_docs: bool = Field(default=False)
    trust_proxy_headers: bool = Field(default=False)
    trusted_mtls_proxy_secret: SecretStr | None = Field(default=None)
    max_request_body_bytes: int = Field(default=1 * 1024 * 1024, ge=4096, le=4_500_000)
    max_upload_request_body_bytes: int = Field(default=4_500_000, ge=65536, le=4_500_000)

    # Pluggable OIDC (Keycloak / Auth0) & Authorization Code + PKCE (S256) settings
    auth_provider: Literal["local", "oidc"] = Field(default="local")
    oidc_issuer_url: str | None = Field(default=None)
    oidc_client_id: str | None = Field(default=None)
    oidc_audience: str | None = Field(default=None)
    oidc_jwks_url: str | None = Field(default=None)
    oidc_authorize_url: str | None = Field(default=None)
    oidc_token_url: str | None = Field(default=None)
    oidc_redirect_uris: Annotated[list[str], NoDecode] = Field(default_factory=list)
    oidc_scopes: str = Field(default="openid email profile")
    oidc_pkce_state_expire_minutes: int = Field(default=10, ge=1, le=30)

    # In-request scan ingestion limit (kept small for Vercel serverless 4.5 MB body ceiling)
    scan_max_upload_bytes: int = Field(
        default=2 * 1024 * 1024,
        ge=1024,
        le=4 * 1024 * 1024,
    )

    # Kavach Collector (private-network Docker agent) settings
    collector_offline_threshold_seconds: int = Field(default=180, ge=60, le=3600)
    collector_enrollment_ttl_hours: int = Field(default=24, ge=1, le=168)
    collector_credential_ttl_days: int = Field(default=30, ge=1, le=90)
    collector_rotation_grace_minutes: int = Field(default=15, ge=0, le=120)
    collector_default_rate_limit_per_minute: int = Field(default=60, ge=1, le=1000)
    collector_config_signing_key: SecretStr | None = Field(default=None)

    # Kavach Endpoint Agent (/agent/v1/*) settings
    agent_enrollment_default_ttl_minutes: int = Field(default=15, ge=5, le=1440)
    agent_enrollment_max_ttl_hours: int = Field(default=24, ge=1, le=168)
    agent_cert_ttl_days: int = Field(default=7, ge=1, le=30)
    agent_rotation_grace_minutes: int = Field(default=15, ge=0, le=120)
    agent_offline_threshold_seconds: int = Field(default=300, ge=60, le=3600)
    agent_max_retained_snapshots: int = Field(default=5, ge=1, le=50)
    agent_config_signing_key: SecretStr | None = Field(default=None)
    agent_release_signing_private_key: SecretStr | None = Field(default=None)
    agent_release_signing_public_keys: Annotated[list[str], NoDecode] = Field(default_factory=list)
    agent_release_allowed_download_hosts: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: [
            "github.com",
            "objects.githubusercontent.com",
            "releases.kavach.jyotirmoyb.com",
        ]
    )
    agent_min_supported_version: str | None = Field(default=None)
    agent_release_repo: str = Field(
        default="JyotirmoyBhowmik/Kavach-", min_length=3, max_length=120
    )

    # Serverless sync scheduler (/internal/jobs/run) settings (no Celery required)
    internal_job_secret: SecretStr | None = Field(default=None)
    scheduler_invocation_budget_seconds: float = Field(default=40.0, ge=5.0, le=55.0)
    scheduler_max_connectors_per_call: int = Field(default=5, ge=1, le=50)
    scheduler_stuck_run_timeout_seconds: int = Field(default=600, ge=60, le=7200)
    scheduler_failure_alert_threshold: int = Field(default=3, ge=1, le=20)
    scheduler_backoff_base_minutes: int = Field(default=15, ge=1, le=120)
    scheduler_backoff_max_hours: int = Field(default=24, ge=1, le=168)
    scheduler_replay_window_seconds: int = Field(default=300, ge=30, le=900)

    # Threat-intelligence vulnerability enrichment feeds (NVD, CISA KEV, FIRST EPSS)
    nvd_api_key: SecretStr | None = Field(default=None)
    enrichment_nvd_sync_interval_hours: int = Field(default=6, ge=1, le=168)
    enrichment_kev_sync_interval_hours: int = Field(default=12, ge=1, le=168)
    enrichment_epss_sync_interval_hours: int = Field(default=24, ge=1, le=168)

    # Vulnerability Knowledge Base (KB) multi-source ingestion settings
    kb_auto_discover_from_inventory: bool = Field(default=True)
    kb_enabled_sources: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: [
            "osv",
            "nvd",
            "cisa_kev",
            "epss",
            "debian",
            "ubuntu",
            "redhat",
            "rocky",
            "alpine",
            "msrc",
        ]
    )
    kb_enabled_ecosystems: Annotated[list[str], NoDecode] = Field(default_factory=list)
    kb_enabled_distros: Annotated[list[str], NoDecode] = Field(default_factory=list)
    kb_prune_unused_ranges: bool = Field(default=True)
    kb_epss_store_all: bool = Field(default=False)
    kb_drop_raw_payloads: bool = Field(default=True)
    kb_db_size_limit_mb: int = Field(default=1024, ge=64, le=102400)
    kb_db_warn_percent: float = Field(default=70.0, ge=10.0, le=95.0)
    kb_db_block_percent: float = Field(default=92.0, ge=50.0, le=99.0)
    kb_failure_alert_threshold: int = Field(default=3, ge=1, le=20)
    kb_osv_sync_interval_hours: int = Field(default=2, ge=1, le=168)
    kb_distro_sync_interval_hours: int = Field(default=6, ge=1, le=168)
    kb_msrc_sync_interval_hours: int = Field(default=12, ge=1, le=168)
    kb_max_download_bytes: int = Field(
        default=32 * 1024 * 1024, ge=1024 * 1024, le=128 * 1024 * 1024
    )
    kb_max_decompressed_bytes: int = Field(
        default=96 * 1024 * 1024, ge=1024 * 1024, le=256 * 1024 * 1024
    )

    # Vulnerability matching engine incremental budgets
    matching_invocation_budget_seconds: float = Field(default=8.0, ge=0.5, le=45.0)
    matching_asset_batch_size: int = Field(default=25, ge=1, le=200)
    matching_auto_match_on_ingest: bool = Field(default=True)

    # Remediation workflow attachments & outbound email notifications (optional SMTP)
    remediation_attachment_max_bytes: int = Field(
        default=2 * 1024 * 1024,
        ge=1024,
        le=4 * 1024 * 1024,
    )
    smtp_host: str | None = Field(default=None)
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_username: str | None = Field(default=None)
    smtp_password: SecretStr | None = Field(default=None)
    smtp_from_email: str = Field(default="alerts@kavach.local")
    smtp_use_tls: bool = Field(default=True)

    # Dashboards & serverless report exports
    dashboard_cache_ttl_seconds: int = Field(default=120, ge=10, le=3600)
    report_export_ttl_hours: int = Field(default=168, ge=1, le=720)
    report_download_link_ttl_hours: int = Field(default=24, ge=1, le=168)

    # Observability & error tracking (Sentry Developer free tier: keep traces_sample_rate conservative)
    sentry_dsn: SecretStr | None = Field(default=None)
    sentry_environment: str | None = Field(default=None)
    sentry_release: str | None = Field(default=None)
    sentry_traces_sample_rate: float = Field(default=0.05, ge=0.0, le=1.0)
    sentry_profiles_sample_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    metrics_enabled: bool = Field(default=True)
    metrics_auth_token: SecretStr | None = Field(default=None)
    otel_exporter_otlp_endpoint: str | None = Field(default=None)
    otel_service_name: str = Field(default="kavach-api")
    otel_traces_sample_rate: float = Field(default=0.05, ge=0.0, le=1.0)

    @field_validator("database_url", "migration_database_url", mode="before")
    @classmethod
    def normalize_db_url(cls, value: object) -> object:
        if isinstance(value, str):
            cleaned = value.strip()
            if not cleaned:
                return None if value != "" else ""
            return normalize_database_url(cleaned)
        return value

    @field_validator("frontend_url", mode="before")
    @classmethod
    def normalize_frontend_url(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().rstrip("/")
        return value

    @field_validator("redis_url", mode="before")
    @classmethod
    def normalize_redis_setting(cls, value: object) -> object:
        if isinstance(value, str):
            normalized = normalize_redis_url(value)
            return normalized or None
        return value

    @field_validator(
        "migration_database_url",
        "celery_broker_url",
        "celery_result_backend",
        "oidc_issuer_url",
        "oidc_client_id",
        "oidc_audience",
        "oidc_jwks_url",
        "oidc_authorize_url",
        "oidc_token_url",
        "aws_kavach_principal_arn",
        "agent_min_supported_version",
        "smtp_host",
        "smtp_username",
        "sentry_environment",
        "sentry_release",
        "otel_exporter_otlp_endpoint",
        mode="before",
    )
    @classmethod
    def empty_str_to_none(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("agent_release_repo", mode="before")
    @classmethod
    def validate_agent_release_repo(cls, value: object) -> str:
        if not isinstance(value, str):
            raise ValueError("AGENT_RELEASE_REPO must be a string in 'owner/repo' format.")
        cleaned = value.strip().strip("/")
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", cleaned) or ".." in cleaned:
            raise ValueError(
                "AGENT_RELEASE_REPO must be a valid GitHub 'owner/repo' slug " f"(got {value!r})."
            )
        return cleaned

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: str | list[str]) -> list[str]:
        return parse_and_validate_cors_origins(value)

    @field_validator(
        "oidc_redirect_uris",
        "encryption_previous_keys",
        "agent_release_signing_public_keys",
        "agent_release_allowed_download_hosts",
        "kb_enabled_sources",
        "kb_enabled_ecosystems",
        "kb_enabled_distros",
        mode="before",
    )
    @classmethod
    def parse_comma_separated_list(cls, value: str | list[str] | None) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return []
            if stripped.startswith("[") and stripped.endswith("]"):
                try:
                    parsed_json = json.loads(stripped)
                except json.JSONDecodeError:
                    parsed_json = None
                if isinstance(parsed_json, list):
                    return [str(item).strip() for item in parsed_json if str(item).strip()]
            return [item.strip() for item in stripped.split(",") if item.strip()]
        return [item.strip() for item in value if item.strip()]

    @field_validator(
        "encryption_key",
        "aws_access_key_id",
        "aws_secret_access_key",
        "aws_session_token",
        "trusted_mtls_proxy_secret",
        "collector_config_signing_key",
        "agent_config_signing_key",
        "agent_release_signing_private_key",
        "internal_job_secret",
        "nvd_api_key",
        "smtp_password",
        "sentry_dsn",
        "metrics_auth_token",
        mode="before",
    )
    @classmethod
    def empty_encryption_key_to_none(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @model_validator(mode="after")
    def validate_production_constraints(self) -> Settings:
        if self.app_env != "production":
            return self

        missing: list[str] = []
        invalid: list[str] = []

        if self.encryption_key is None or not self.encryption_key.get_secret_value().strip():
            missing.append("ENCRYPTION_KEY")
        else:
            raw_enc = self.encryption_key.get_secret_value().strip()
            secret_part = raw_enc.split(":", 1)[1].strip() if ":" in raw_enc else raw_enc
            if len(secret_part) < 32:
                invalid.append("ENCRYPTION_KEY secret must be at least 32 characters")
        if not self.redis_url:
            missing.append("REDIS_URL")
        if not self.cors_origins:
            missing.append("CORS_ORIGINS")
        elif any(not origin.startswith("https://") for origin in self.cors_origins):
            invalid.append("CORS_ORIGINS entries must use https:// in production")
        if not self.frontend_url:
            missing.append("FRONTEND_URL")
        elif not self.frontend_url.startswith("https://"):
            invalid.append("FRONTEND_URL must start with https:// in production")
        if self.jobs_mode == "celery":
            if not self.celery_broker_url:
                missing.append("CELERY_BROKER_URL")
            if not self.celery_result_backend:
                missing.append("CELERY_RESULT_BACKEND")
        if self.auth_provider == "oidc":
            if not self.oidc_issuer_url:
                missing.append("OIDC_ISSUER_URL")
            if not self.oidc_client_id:
                missing.append("OIDC_CLIENT_ID")
            if not self.oidc_jwks_url:
                missing.append("OIDC_JWKS_URL")
        if not self.refresh_cookie_secure:
            invalid.append("REFRESH_COOKIE_SECURE must be true in production")
        if self.refresh_cookie_samesite not in ("lax", "strict"):
            invalid.append("REFRESH_COOKIE_SAMESITE must be 'lax' or 'strict' in production")
        expected_cookie_prefix = f"{self.api_v1_prefix.rstrip('/')}/auth"
        if not self.refresh_cookie_path.startswith(expected_cookie_prefix):
            invalid.append(f"REFRESH_COOKIE_PATH must be scoped under '{expected_cookie_prefix}'")

        if missing or invalid:
            raise ConfigurationError(
                _format_config_error(missing, invalid, env_name="production"),
                missing_vars=tuple(missing),
                invalid_vars=tuple(invalid),
            )
        return self


@lru_cache
def get_settings() -> Settings:
    """Validate runtime environment (fail-fast in production) and return cached Settings."""
    validate_production_env()
    return Settings()  # type: ignore[call-arg]
