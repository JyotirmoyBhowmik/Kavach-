from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

from app.core.config import Settings
from app.core.errors import ServiceUnavailableError
from app.core.security import Principal, enforce_object_access
from app.repositories.health_repository import HealthRepository, ProbeResult
from app.schemas.health import (
    DependencyCheck,
    HealthResponse,
    OrganizationStatusResponse,
    ReadinessResponse,
)


@dataclass(frozen=True, slots=True)
class _OrganizationTarget:
    organization_id: UUID
    owner_team_id: UUID | None = None


class HealthService:
    """Application service orchestrating liveness, readiness, and tenant status probes."""

    def __init__(self, *, repository: HealthRepository, settings: Settings) -> None:
        self._repository = repository
        self._settings = settings

    def get_liveness(self) -> HealthResponse:
        return HealthResponse(
            status="ok",
            service=self._settings.app_name,
            version=self._settings.app_version,
            environment=self._settings.app_env,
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
