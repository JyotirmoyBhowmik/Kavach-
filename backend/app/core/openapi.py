from __future__ import annotations

import re
from typing import Any

from fastapi import FastAPI
from fastapi.openapi.utils import get_openapi
from fastapi.routing import APIRoute

from app.core.config import Settings
from app.core.errors import (
    PROBLEM_JSON_MEDIA_TYPE,
    ErrorCode,
    ProblemDetails,
    ProblemFieldError,
)
from app.core.middleware import API_VERSION_HEADER, DEPRECATION_HEADER, SUNSET_HEADER

OPENAPI_TAGS: list[dict[str, str]] = [
    {
        "name": "probes",
        "description": "Unprefixed container liveness, DB health, and readiness probes.",
    },
    {"name": "system", "description": "Tenant-scoped platform status under /api/v1/system."},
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
        "description": "Mobile/web push token registration, channel config, and per-user preferences.",
    },
    {"name": "tenants", "description": "Multi-tenant onboarding, domains, groups, and settings."},
    {"name": "iam", "description": "Tenant-scoped users, roles, teams, and immutable audit logs."},
    {
        "name": "assets",
        "description": "Technical asset inventory, search, bulk operations, and CSV import.",
    },
    {
        "name": "scans",
        "description": "In-memory vulnerability scan ingestion and finding deduplication.",
    },
    {
        "name": "connectors",
        "description": "Tenant-scoped external connectors with encrypted write-only credentials and resumable sync runs.",
    },
    {
        "name": "collectors",
        "description": "Endpoint collector enrollment, heartbeats, and batch ingestion.",
    },
    {
        "name": "agentless",
        "description": "Authorized agentless network/container scan scopes, signed jobs, and kill switches.",
    },
    {
        "name": "agents",
        "description": "Read-only Kavach endpoint agents (/agent/v1/*) and enrollment/policy admin APIs.",
    },
    {
        "name": "identity",
        "description": "Cross-source asset identity resolution, matches, and merges.",
    },
    {
        "name": "findings",
        "description": "Finding triage, remediation SLA workflow, comments, and exceptions.",
    },
    {
        "name": "vulnerabilities",
        "description": "Enriched CVE catalog and tenant risk-scoring policies.",
    },
    {
        "name": "integrations",
        "description": "Jira/ServiceNow ticketing, API keys, and outbound webhooks.",
    },
    {
        "name": "reporting",
        "description": "Executive/analyst dashboards and compliance report exports.",
    },
    {"name": "webhooks", "description": "Inbound signed vendor and ticketing webhooks."},
    {"name": "internal", "description": "HMAC-authenticated internal cron scheduler triggers."},
]

_NON_ALNUM_RE = re.compile(r"[^a-zA-Z0-9]+")


def generate_stable_operation_id(route: APIRoute) -> str:
    """Produce deterministic, SDK-friendly camelCase operationIds like ``listSessions``."""
    parts = [part for part in _NON_ALNUM_RE.split(route.name.strip()) if part]
    if not parts:
        tag = str(route.tags[0]) if route.tags else "api"
        parts = [part for part in _NON_ALNUM_RE.split(tag.strip()) if part] or ["op"]
    first = parts[0].lower()
    rest = "".join(part[:1].upper() + part[1:].lower() for part in parts[1:])
    return f"{first}{rest}"


def _rewrite_problem_responses(schema: dict[str, Any]) -> None:
    """Ensure every 4xx/5xx error response advertises application/problem+json with ProblemDetails."""
    problem_ref = {"$ref": "#/components/schemas/ProblemDetails"}
    for path_item in schema.get("paths", {}).values():
        if not isinstance(path_item, dict):
            continue
        for operation in path_item.values():
            if not isinstance(operation, dict):
                continue
            responses = operation.get("responses")
            if not isinstance(responses, dict):
                continue
            if "422" in responses and isinstance(responses["422"], dict):
                responses["422"]["description"] = "Validation Error (RFC 9457 Problem Details)"
                responses["422"]["content"] = {PROBLEM_JSON_MEDIA_TYPE: {"schema": problem_ref}}
            for status_key, response_obj in responses.items():
                if not isinstance(response_obj, dict):
                    continue
                if status_key.startswith(("4", "5")):
                    content = response_obj.get("content")
                    if isinstance(content, dict) and "application/json" in content:
                        json_media = content.pop("application/json")
                        content[PROBLEM_JSON_MEDIA_TYPE] = json_media


def configure_openapi(app: FastAPI, settings: Settings) -> None:
    """Attach a deterministic OpenAPI 3.1 generator as the single source of truth for SDKs."""

    def custom_openapi() -> dict[str, Any]:
        if app.openapi_schema is not None:
            return app.openapi_schema

        schema = get_openapi(
            title=f"{settings.app_name} API",
            version=settings.app_version,
            summary="Multi-tenant Vulnerability Management System API (single source of truth).",
            description=(
                "Versioned REST API under `/api/v1` for Kavach web, mobile, and automation clients. "
                f"Every response returns `{API_VERSION_HEADER}: {settings.api_version}`, "
                "all non-2xx errors return RFC 9457 `application/problem+json` payloads (`ProblemDetails`) "
                "with stable `ErrorCode` values, `request_id`, and field-level `errors`, "
                "and deprecated operations emit RFC 8594 `Deprecation`/`Sunset` headers. "
                "See `docs/api/VERSIONING-AND-DEPRECATION.md` for lifecycle guarantees."
            ),
            routes=app.routes,
            tags=OPENAPI_TAGS,
        )

        schema["info"]["x-api-version"] = settings.api_version
        schema["info"]["x-api-prefix"] = settings.api_v1_prefix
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
        security_schemes["ApiKeyAuth"] = {
            "type": "apiKey",
            "in": "header",
            "name": "X-API-Key",
            "description": "Tenant-scoped automation API key (`kvk_...`) with explicit permission scopes.",
        }
        security_schemes["AgentMtlsAuth"] = {
            "type": "apiKey",
            "in": "header",
            "name": "X-Client-Cert-SHA256",
            "description": "Verified TLS 1.3 client certificate SHA-256 fingerprint for enrolled endpoint agents.",
        }

        schemas_map = components.setdefault("schemas", {})
        schemas_map["ErrorCode"] = {
            "title": "ErrorCode",
            "type": "string",
            "enum": [code.value for code in ErrorCode],
            "description": "Canonical machine-readable API error codes.",
        }
        schemas_map["ProblemFieldError"] = ProblemFieldError.model_json_schema()
        schemas_map["ProblemDetails"] = ProblemDetails.model_json_schema()

        headers_map = components.setdefault("headers", {})
        headers_map["X-API-Version"] = {
            "description": "API contract version returned on every response.",
            "schema": {"type": "string", "example": settings.api_version},
        }
        headers_map["ETag"] = {
            "description": "Weak entity tag for conditional GET caching via If-None-Match.",
            "schema": {"type": "string", "example": 'W/"a1b2c3d4"'},
        }
        headers_map[DEPRECATION_HEADER] = {
            "description": "RFC 8594 deprecation indicator emitted on deprecated endpoints.",
            "schema": {"type": "string", "example": "true"},
        }
        headers_map[SUNSET_HEADER] = {
            "description": "RFC 8594 HTTP-date after which a deprecated endpoint may be removed.",
            "schema": {"type": "string", "example": "Wed, 30 Jun 2027 23:59:59 GMT"},
        }

        _rewrite_problem_responses(schema)

        if "paths" in schema and isinstance(schema["paths"], dict):
            schema["paths"] = dict(sorted(schema["paths"].items()))

        app.openapi_schema = schema
        return schema

    app.openapi = custom_openapi  # type: ignore[method-assign]
