from __future__ import annotations

import json
import logging
from uuid import UUID

import pytest
from fastapi import FastAPI
from httpx import AsyncClient

from app.core.security import Role
from app.tests.conftest import FakeHealthRepository, make_principal, override_principal


@pytest.mark.asyncio
async def test_health_checks_database_happy_path(client: AsyncClient) -> None:
    response = await client.get("/health", headers={"X-Request-ID": "req-health-001"})

    assert response.status_code == 200
    assert response.headers["X-Request-ID"] == "req-health-001"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "Kavach"
    assert body["environment"] == "test"
    assert body["database"]["status"] == "ok"
    assert body["database"]["latency_ms"] >= 0.0
    assert "timestamp" in body


@pytest.mark.asyncio
async def test_health_succeeds_even_when_redis_is_unreachable(
    client: AsyncClient,
    fake_health_repo: FakeHealthRepository,
) -> None:
    fake_health_repo.redis_ok = False
    response = await client.get("/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["database"]["status"] == "ok"


@pytest.mark.asyncio
async def test_health_returns_503_when_database_is_unavailable(
    client: AsyncClient,
    fake_health_repo: FakeHealthRepository,
) -> None:
    fake_health_repo.pg_ok = False
    response = await client.get("/health", headers={"X-Request-ID": "req-health-db-down"})

    assert response.status_code == 503
    body = response.json()
    assert body["error"]["code"] == "SERVICE_UNAVAILABLE"
    assert body["error"]["request_id"] == "req-health-db-down"
    assert body["error"]["details"][0]["dependency"] == "postgres"


@pytest.mark.asyncio
async def test_request_id_sanitizes_malicious_header_values(client: AsyncClient) -> None:
    malicious_id = "bad\r\ninjected-log-line"
    response = await client.get("/health", headers={"X-Request-ID": malicious_id})

    assert response.status_code == 200
    returned_id = response.headers["X-Request-ID"]
    assert returned_id != malicious_id
    assert "\n" not in returned_id
    assert len(returned_id) == 36


@pytest.mark.asyncio
async def test_readiness_happy_path(client: AsyncClient) -> None:
    response = await client.get("/ready")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ready"
    assert body["checks"]["postgres"]["status"] == "ok"
    assert body["checks"]["redis"]["status"] == "ok"


@pytest.mark.asyncio
async def test_readiness_returns_503_when_dependency_fails(
    client: AsyncClient,
    fake_health_repo: FakeHealthRepository,
) -> None:
    fake_health_repo.pg_ok = False
    response = await client.get("/ready", headers={"X-Request-ID": "req-db-down"})

    assert response.status_code == 503
    body = response.json()
    assert body["error"]["code"] == "SERVICE_UNAVAILABLE"
    assert body["error"]["request_id"] == "req-db-down"
    assert body["error"]["details"][0]["dependency"] == "postgres"


@pytest.mark.asyncio
async def test_organization_status_requires_authentication(
    client: AsyncClient,
    org_id: UUID,
) -> None:
    response = await client.get(f"/api/v1/system/organizations/{org_id}/status")

    assert response.status_code == 401
    body = response.json()
    assert body["error"]["code"] == "AUTHENTICATION_REQUIRED"
    assert body["error"]["request_id"] == response.headers["X-Request-ID"]


@pytest.mark.asyncio
async def test_organization_status_enforces_rbac_role(
    app: FastAPI,
    client: AsyncClient,
    org_id: UUID,
) -> None:
    executive = make_principal(role=Role.EXECUTIVE, organization_id=org_id)
    override_principal(app, executive)

    response = await client.get(f"/api/v1/system/organizations/{org_id}/status")

    assert response.status_code == 403
    body = response.json()
    assert body["error"]["code"] == "FORBIDDEN"


@pytest.mark.asyncio
async def test_organization_status_prevents_cross_tenant_idor(
    app: FastAPI,
    client: AsyncClient,
    org_id: UUID,
    other_org_id: UUID,
) -> None:
    analyst = make_principal(role=Role.ANALYST, organization_id=org_id)
    override_principal(app, analyst)

    response = await client.get(f"/api/v1/system/organizations/{other_org_id}/status")

    assert response.status_code == 403
    body = response.json()
    assert body["error"]["code"] == "FORBIDDEN"
    assert "outside your tenant" in body["error"]["message"]


@pytest.mark.asyncio
async def test_organization_status_happy_path_for_authorized_role(
    app: FastAPI,
    client: AsyncClient,
    org_id: UUID,
) -> None:
    auditor = make_principal(role=Role.AUDITOR, organization_id=org_id)
    override_principal(app, auditor)

    response = await client.get(f"/api/v1/system/organizations/{org_id}/status")

    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    body = response.json()
    assert body["organization_id"] == str(org_id)
    assert body["readiness"]["status"] == "ready"


@pytest.mark.asyncio
async def test_organization_status_validation_error_returns_consistent_envelope(
    app: FastAPI,
    client: AsyncClient,
    org_id: UUID,
) -> None:
    admin = make_principal(role=Role.ADMIN, organization_id=org_id)
    override_principal(app, admin)

    response = await client.get("/api/v1/system/organizations/not-a-valid-uuid/status")

    assert response.status_code == 422
    body = response.json()
    assert body["error"]["code"] == "VALIDATION_ERROR"
    assert body["error"]["request_id"] == response.headers["X-Request-ID"]
    assert len(body["error"]["details"]) >= 1


@pytest.mark.asyncio
async def test_structured_json_logging_includes_request_id(
    client: AsyncClient,
    caplog: pytest.LogCaptureFixture,
) -> None:
    from app.core.logging import JsonLogFormatter

    with caplog.at_level(logging.INFO, logger="kavach.http"):
        response = await client.get("/health", headers={"X-Request-ID": "req-log-42"})

    assert response.status_code == 200
    http_records = [r for r in caplog.records if r.name == "kavach.http"]
    assert len(http_records) >= 1
    formatted = json.loads(JsonLogFormatter().format(http_records[-1]))
    assert formatted["request_id"] == "req-log-42"
    assert formatted["path"] == "/health"
    assert formatted["status_code"] == 200
    assert "duration_ms" in formatted
