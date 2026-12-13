from __future__ import annotations

import os
from collections.abc import AsyncIterator
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

# Ensure test environment variables exist before Settings is instantiated.
os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("SECRET_KEY", "test-only-secret-key-with-at-least-32-chars!!")
os.environ.setdefault(
    "DATABASE_URL",
    "postgresql+asyncpg://kavach:test@localhost:5432/kavach_test",
)
os.environ.setdefault("REDIS_URL", "redis://localhost:6379/0")
os.environ.setdefault("CELERY_BROKER_URL", "redis://localhost:6379/1")
os.environ.setdefault("CELERY_RESULT_BACKEND", "redis://localhost:6379/2")
os.environ.setdefault("CORS_ORIGINS", "http://localhost:5173")

from app.api.health import get_health_service
from app.core.config import Settings, get_settings
from app.core.security import Principal, Role, get_current_principal
from app.main import create_app
from app.repositories.health_repository import ProbeResult
from app.services.health_service import HealthService


class FakeHealthRepository:
    """Deterministic in-memory repository double for testing readiness paths."""

    def __init__(self, *, pg_ok: bool = True, redis_ok: bool = True) -> None:
        self.pg_ok = pg_ok
        self.redis_ok = redis_ok

    async def check_postgres(self) -> ProbeResult:
        if self.pg_ok:
            return ProbeResult(ok=True, latency_ms=1.4)
        return ProbeResult(ok=False, latency_ms=25.0, detail="Database connectivity check failed.")

    async def check_redis(self) -> ProbeResult:
        if self.redis_ok:
            return ProbeResult(ok=True, latency_ms=0.8)
        return ProbeResult(
            ok=False,
            latency_ms=18.2,
            detail="Cache broker connectivity check failed.",
        )


@pytest.fixture
def test_settings() -> Settings:
    get_settings.cache_clear()
    return get_settings()


@pytest.fixture
def org_id() -> UUID:
    return uuid4()


@pytest.fixture
def other_org_id() -> UUID:
    return uuid4()


@pytest.fixture
def fake_health_repo() -> FakeHealthRepository:
    return FakeHealthRepository(pg_ok=True, redis_ok=True)


@pytest.fixture
def app(test_settings: Settings, fake_health_repo: FakeHealthRepository) -> FastAPI:
    application = create_app(settings=test_settings)

    def _override_health_service() -> HealthService:
        return HealthService(
            repository=fake_health_repo,  # type: ignore[arg-type]
            settings=test_settings,
        )

    application.dependency_overrides[get_health_service] = _override_health_service
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as async_client:
        yield async_client


def make_principal(*, role: Role, organization_id: UUID, team_ids: tuple[UUID, ...] = ()) -> Principal:
    return Principal(
        user_id=uuid4(),
        organization_id=organization_id,
        email=f"{role.value}@kavach.local",
        role=role,
        team_ids=team_ids,
    )


def override_principal(app: FastAPI, principal: Principal) -> None:
    async def _provider() -> Principal:
        return principal

    app.dependency_overrides[get_current_principal] = _provider
