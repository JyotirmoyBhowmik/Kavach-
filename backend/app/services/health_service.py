from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

from app.core.config import Settings
from app.core.errors import ServiceUnavailableError
from app.core.observability import resolve_release_version
from app.core.security import Principal, enforce_object_access
from app.repositories.health_repository import HealthRepository, ProbeResult
from app.schemas.health import (
    DependencyCheck,
    HealthResponse,
    LivenessResponse,
    OrganizationStatusResponse,
    ReadinessResponse,
)

_PROCESS_STARTED_AT = time.monotonic()


@dataclass(frozen=True, slots=True)
class _OrganizationTarget:
    organization_id: UUID
    owner_team_id: UUID | None = None


class HealthService:
    """Application service orchestrating liveness, DB health checks, readiness, and tenant status probes."""

    def __init__(self, *, repository: HealthRepository, settings: Settings) -> None:
        self._repository = repository
        self._settings = settings

    def get_liveness(self) -> LivenessResponse:
        """Zero-dependency liveness probe confirming the FastAPI worker process is responsive."""
        return LivenessResponse(
            status="ok",
            service=self._settings.app_name,
            version=self._settings.app_version,
            release=resolve_release_version(self._settings),
            environment=self._settings.app_env,
            uptime_seconds=round(max(0.0, time.monotonic() - _PROCESS_STARTED_AT), 2),
            timestamp=datetime.now(UTC),
        )

    async def get_health(self) -> HealthResponse:
        """Verify PostgreSQL connectivity quickly; does not fail if Redis is briefly unreachable."""
        pg_result = await self._repository.check_postgres()
        db_check = self._to_schema(pg_result)
        if not pg_result.ok:
            raise ServiceUnavailableError(
                message="Database health check failed.",
                details=[{"dependency": "postgres", "detail": db_check.detail}],
            )
        return HealthResponse(
            status="ok",
            service=self._settings.app_name,
            version=self._settings.app_version,
            release=resolve_release_version(self._settings),
            environment=self._settings.app_env,
            database=db_check,
            timestamp=datetime.now(UTC),
        )

    async def get_readiness(self, *, raise_on_degraded: bool = True) -> ReadinessResponse:
        pg_result, redis_result = await asyncio.gather(
            self._repository.check_postgres(),
            self._repository.check_redis(),
        )
        checks = {
            "postgres": self._to_schema(pg_result),
            "redis": self._to_schema(redis_result),
        }
        all_ok = all(item.status == "ok" for item in checks.values())
        response = ReadinessResponse(
            status="ready" if all_ok else "degraded",
            checks=checks,
            release=resolve_release_version(self._settings),
            timestamp=datetime.now(UTC),
        )
        if raise_on_degraded and not all_ok:
            failed = [
                {"dependency": name, "detail": check.detail}
                for name, check in checks.items()
                if check.status != "ok"
            ]
            raise ServiceUnavailableError(
                message="One or more backing services are not ready.",
                details=failed,
            )
        return response

    async def get_organization_status(
        self,
        *,
        organization_id: UUID,
        principal: Principal,
    ) -> OrganizationStatusResponse:
        enforce_object_access(
            principal,
            _OrganizationTarget(organization_id=organization_id),
            require_team_membership_for_remediator=False,
        )
        readiness = await self.get_readiness(raise_on_degraded=False)
        return OrganizationStatusResponse(
            organization_id=organization_id,
            environment=self._settings.app_env,
            version=self._settings.app_version,
            readiness=readiness,
        )

    @staticmethod
    def _to_schema(result: ProbeResult) -> DependencyCheck:
        return DependencyCheck(
            status="ok" if result.ok else "error",
            latency_ms=result.latency_ms,
            detail=result.detail,
        )
