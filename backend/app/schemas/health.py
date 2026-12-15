from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class DependencyCheck(BaseModel):
    """Individual backing dependency health/readiness result."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok", "error"]
    latency_ms: float = Field(ge=0.0)
    detail: str | None = None


class LivenessResponse(BaseModel):
    """Zero-dependency process liveness probe for serverless runtime & uptime checks."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    service: str
    version: str
    release: str
    environment: str
    uptime_seconds: float = Field(ge=0.0)
    timestamp: datetime


class HealthResponse(BaseModel):
    """Fast health check response verifying PostgreSQL database connectivity."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    service: str
    version: str
    release: str | None = None
    environment: str
    database: DependencyCheck
    timestamp: datetime


class ReadinessResponse(BaseModel):
    """Readiness probe aggregating PostgreSQL and Redis availability."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ready", "degraded"]
    checks: dict[str, DependencyCheck]
    release: str | None = None
    timestamp: datetime


class OrganizationStatusResponse(BaseModel):
    """Tenant-scoped system status demonstrating RBAC + object-level authorization."""

    model_config = ConfigDict(extra="forbid")

    organization_id: UUID
    environment: str
    version: str
    readiness: ReadinessResponse
