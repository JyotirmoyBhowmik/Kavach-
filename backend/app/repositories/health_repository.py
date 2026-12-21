from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass

from redis.asyncio import Redis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.core.db_retry import run_with_cold_start_retry

logger = logging.getLogger("kavach.health.repository")


@dataclass(frozen=True, slots=True)
class ProbeResult:
    ok: bool
    latency_ms: float
    detail: str | None = None


class HealthRepository:
    """Performs fast, bounded parameterized connectivity checks against PostgreSQL and Redis."""

    def __init__(
        self,
        *,
        db_engine: AsyncEngine,
        redis_client: Redis | None = None,
        timeout_seconds: float = 2.0,
        cold_start_max_attempts: int = 3,
    ) -> None:
        self._db_engine = db_engine
        self._redis_client = redis_client
        self._timeout_seconds = timeout_seconds
        self._cold_start_max_attempts = max(1, int(cold_start_max_attempts))

    async def check_postgres(self) -> ProbeResult:
        start = time.perf_counter()

        async def _ping_pg() -> None:
            async with asyncio.timeout(self._timeout_seconds), self._db_engine.connect() as conn:
                await conn.execute(text("SELECT 1"))

        try:
            await run_with_cold_start_retry(
                _ping_pg,
                max_attempts=self._cold_start_max_attempts,
                base_delay_seconds=0.3,
                max_delay_seconds=1.5,
                max_elapsed_seconds=min(10.0, max(self._timeout_seconds * 2.5, 5.0)),
            )
            latency = round((time.perf_counter() - start) * 1000, 2)
            return ProbeResult(ok=True, latency_ms=latency)
        except Exception:
            latency = round((time.perf_counter() - start) * 1000, 2)
            logger.warning("PostgreSQL health check failed", exc_info=True)
            return ProbeResult(
                ok=False,
                latency_ms=latency,
                detail="Database connectivity check failed.",
            )

    async def check_redis(self) -> ProbeResult:
        if self._redis_client is None:
            return ProbeResult(
                ok=False,
                latency_ms=0.0,
                detail="Redis is not configured; using degraded local fallback.",
            )

        start = time.perf_counter()
        try:
            async with asyncio.timeout(self._timeout_seconds):
                pong = await self._redis_client.ping()
            latency = round((time.perf_counter() - start) * 1000, 2)
            if not pong:
                return ProbeResult(
                    ok=False,
                    latency_ms=latency,
                    detail="Redis ping returned unexpected response.",
                )
            return ProbeResult(ok=True, latency_ms=latency)
        except Exception:
            latency = round((time.perf_counter() - start) * 1000, 2)
            logger.warning("Redis readiness check failed", exc_info=True)
            return ProbeResult(
                ok=False,
                latency_ms=latency,
                detail="Cache broker connectivity check failed.",
            )
