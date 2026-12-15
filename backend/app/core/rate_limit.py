from __future__ import annotations

import logging
import time
from collections import defaultdict, deque
from collections.abc import Callable
from uuid import UUID

from fastapi import Depends, Request
from redis.asyncio import Redis

from app.core.config import Settings, get_settings
from app.core.errors import RateLimitError
from app.core.redis import get_redis_client
from app.core.security import Principal, get_current_principal

logger = logging.getLogger("kavach.ratelimit")


class AuthRateLimiter:
    """Sliding-window rate limiter backed by Redis with an in-memory fallback and tenant isolation."""

    def __init__(self, *, redis_client: Redis | None = None) -> None:
        self._redis = redis_client
        self._memory_buckets: dict[str, deque[float]] = defaultdict(deque)

    async def check(
        self,
        *,
        key: str,
        max_requests: int,
        window_seconds: int,
        tenant_id: UUID | None = None,
    ) -> None:
        scoped_key = f"tenant:{tenant_id}:{key}" if tenant_id is not None else f"global:{key}"
        if self._redis is not None:
            try:
                redis_key = f"kavach:rl:{scoped_key}"
                current = await self._redis.incr(redis_key)
                if current == 1:
                    await self._redis.expire(redis_key, window_seconds)
                if current > max_requests:
                    ttl = await self._redis.ttl(redis_key)
                    retry_after = ttl if isinstance(ttl, int) and ttl > 0 else window_seconds
                    raise RateLimitError(retry_after_seconds=retry_after)
                return
            except RateLimitError:
                raise
            except Exception:
                logger.warning("Redis rate limiter unavailable; falling back to local memory bucket")

        now = time.monotonic()
        bucket = self._memory_buckets[scoped_key]
        cutoff = now - window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

        if len(bucket) >= max_requests:
            retry_after = max(1, int(window_seconds - (now - bucket[0])))
            raise RateLimitError(retry_after_seconds=retry_after)

        bucket.append(now)

    def reset_memory(self) -> None:
        self._memory_buckets.clear()


_default_limiter: AuthRateLimiter | None = None


def get_auth_rate_limiter() -> AuthRateLimiter:
    global _default_limiter
    if _default_limiter is None:
        _default_limiter = AuthRateLimiter(redis_client=get_redis_client())
    return _default_limiter


def reset_auth_rate_limiter() -> None:
    global _default_limiter
    _default_limiter = None


def extract_client_ip(request: Request, settings: Settings | None = None) -> str:
    """Extract client IP safely, honoring X-Forwarded-For only when TRUST_PROXY_HEADERS=true."""
    cfg = settings or get_settings()
    if cfg.trust_proxy_headers:
        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:
            candidate = forwarded_for.split(",", 1)[0].strip()
            if candidate:
                return candidate[:64]
        real_ip = request.headers.get("x-real-ip")
        if real_ip and real_ip.strip():
            return real_ip.strip()[:64]
    return request.client.host if request.client else "unknown"


def rate_limit_auth(scope: str) -> Callable[..., object]:
    """FastAPI dependency enforcing per-IP rate limits on unauthenticated auth endpoints."""

    async def _limiter(
        request: Request,
        settings: Settings = Depends(get_settings),
        limiter: AuthRateLimiter = Depends(get_auth_rate_limiter),
    ) -> None:
        client_ip = extract_client_ip(request, settings)
        await limiter.check(
            key=f"ip:{scope}:{client_ip}",
            max_requests=settings.auth_rate_limit_requests,
            window_seconds=settings.auth_rate_limit_window_seconds,
        )

    return _limiter


def rate_limit_ip(
    scope: str,
    *,
    max_requests_override: int | None = None,
    window_seconds_override: int | None = None,
) -> Callable[..., object]:
    """FastAPI dependency enforcing per-IP rate limits on machine/webhook/internal endpoints."""

    async def _limiter(
        request: Request,
        settings: Settings = Depends(get_settings),
        limiter: AuthRateLimiter = Depends(get_auth_rate_limiter),
    ) -> None:
        client_ip = extract_client_ip(request, settings)
        await limiter.check(
            key=f"ip:{scope}:{client_ip}",
            max_requests=max_requests_override or settings.ip_api_rate_limit_requests,
            window_seconds=window_seconds_override or settings.ip_api_rate_limit_window_seconds,
        )

    return _limiter


def rate_limit_tenant(
    scope: str,
    *,
    max_requests_override: int | None = None,
    window_seconds_override: int | None = None,
) -> Callable[..., object]:
    """FastAPI dependency enforcing BOTH per-tenant and per-IP rate limits.

    - The per-tenant bucket (tenant:{tenant_id}:{scope}) prevents a tenant from bypassing
      its quota across multiple IPs while ensuring Tenant A never starves Tenant B.
    - The per-IP bucket (ip:{scope}:{client_ip}) bounds abusive single-origin floods.
    """

    async def _limiter(
        request: Request,
        principal: Principal = Depends(get_current_principal),
        settings: Settings = Depends(get_settings),
        limiter: AuthRateLimiter = Depends(get_auth_rate_limiter),
    ) -> None:
        client_ip = extract_client_ip(request, settings)
        tenant_max = max_requests_override or settings.tenant_api_rate_limit_requests
        tenant_window = window_seconds_override or settings.tenant_api_rate_limit_window_seconds
        await limiter.check(
            key=f"scope:{scope}",
            tenant_id=principal.tenant_id,
            max_requests=tenant_max,
            window_seconds=tenant_window,
        )
        await limiter.check(
            key=f"ip:{scope}:{client_ip}",
            max_requests=max(tenant_max, settings.ip_api_rate_limit_requests),
            window_seconds=settings.ip_api_rate_limit_window_seconds,
        )

    return _limiter
