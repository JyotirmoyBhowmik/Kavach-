from __future__ import annotations

import re
from typing import Any

from fastapi import FastAPI
from fastapi.openapi.utils import get_openapi
from fastapi.routing import APIRoute

from app.core.config import Settings
from app.core.errors import ErrorCode, ErrorEnvelope
from app.core.middleware import API_VERSION_HEADER

OPENAPI_TAGS: list[dict[str, str]] = [
    {"name": "health", "description": "Liveness and readiness probes."},
    {
        "name": "authentication",
        "description": "Web cookie auth, mobile token auth, TOTP MFA, and OIDC Authorization Code with PKCE (S256).",
    },
    {
        "name": "sessions",
        "description": "Active device session management and remote session revocation.",
    },
    {
        "name": "notifications",
        "description": "Mobile/web push token registration and per-user notification preferences.",
    },
    {"name": "tenants", "description": "Multi-tenant onboarding, domains, groups, and settings."},
    {"name": "iam", "description": "Tenant-scoped users, roles, teams, and immutable audit logs."},
    {"name": "assets", "description": "Technical asset inventory, search, bulk operations, and CSV import."},
    {"name": "scans", "description": "In-memory vulnerability scan ingestion and finding deduplication."},
    {
        "name": "connectors",
        "description": "Tenant-scoped external connectors with encrypted write-only credentials and resumable sync runs.",
    },
]

_NON_ALNUM_RE = re.compile(r"[^a-zA-Z0-9]+")


def generate_stable_operation_id(route: APIRoute) -> str:
    """Produce deterministic, SDK-friendly operationIds like ``auth_login`` or ``sessions_revoke``."""
    tag = str(route.tags[0]) if route.tags else "api"
    normalized_tag = _NON_ALNUM_RE.sub("_", tag.strip().lower()).strip("_") or "api"
    normalized_name = _NON_ALNUM_RE.sub("_", route.name.strip().lower()).strip("_") or "op"
    if normalized_name.startswith(f"{normalized_tag}_"):
        return normalized_name
    return f"{normalized_tag}_{normalized_name}"


def configure_openapi(app: FastAPI, settings: Settings) -> None:
    """Attach a deterministic OpenAPI 3.1 generator suitable for mobile & web SDK codegen."""

    def custom_openapi() -> dict[str, Any]:
        if app.openapi_schema is not None:
            return app.openapi_schema

        schema = get_openapi(
            title=f"{settings.app_name} API",
            version=settings.app_version,
            summary="Multi-tenant Vulnerability Management System API (web & mobile SDK contract).",
            description=(
                "Versioned REST API for Kavach web and future native mobile clients. "
                f"All responses include the `{API_VERSION_HEADER}: {settings.api_version}` header, "
                "use structured `ErrorEnvelope` responses with canonical `ErrorCode` values, "
                "support cursor-based pagination, and emit conditional `ETag` headers on GET routes."
            ),
            routes=app.routes,
            tags=OPENAPI_TAGS,
        )

        schema["info"]["x-api-version"] = settings.api_version
        schema["servers"] = [
            {"url": "https://api.kavach.jyotirmoyb.com", "description": "Production API"},
            {"url": "http://localhost:8000", "description": "Local development API"},
        ]

        components = schema.setdefault("components", {})
        security_schemes = components.setdefault("securitySchemes", {})
        security_schemes["BearerAuth"] = {
            "type": "http",
            "scheme": "bearer",
            "bearerFormat": "JWT",
            "description": "15-minute Kavach JWT access token with server-set tenant_id claim.",
        }

        schemas_map = components.setdefault("schemas", {})
        schemas_map["ErrorCode"] = {
            "title": "ErrorCode",
            "type": "string",
            "enum": [code.value for code in ErrorCode],
            "description": "Canonical machine-readable API error codes.",
        }
        if "ErrorEnvelope" not in schemas_map:
            schemas_map["ErrorEnvelope"] = ErrorEnvelope.model_json_schema()

        headers_map = components.setdefault("headers", {})
        headers_map["X-API-Version"] = {
            "description": "API contract version returned on every response.",
            "schema": {"type": "string", "example": settings.api_version},
        }
        headers_map["ETag"] = {
            "description": "Weak entity tag for conditional GET caching via If-None-Match.",
            "schema": {"type": "string", "example": 'W/"a1b2c3d4"'},
        }

        # Sort paths deterministically for clean diffs in generated SDK specs
        if "paths" in schema and isinstance(schema["paths"], dict):
            schema["paths"] = dict(sorted(schema["paths"].items()))

        app.openapi_schema = schema
        return schema

    app.openapi = custom_openapi  # type: ignore[method-assign]
