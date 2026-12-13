from __future__ import annotations

import logging
import time
from collections import defaultdict, deque
from collections.abc import Callable

from fastapi import Depends, Request
from redis.asyncio import Redis

from app.core.config import Settings, get_settings
from app.core.errors import RateLimitError
from app.core.redis import get_redis_client

logger = logging.getLogger("kavach.ratelimit")


class AuthRateLimiter:
    """Sliding-window rate limiter backed by Redis with an in-memory fallback for tests."""

    def __init__(self, *, redis_client: Redis | None = None) -> None:
        self._redis = redis_client
        self._memory_buckets: dict[str, deque[float]] = defaultdict(deque)

    async def check(self, *, key: str, max_requests: int, window_seconds: int) -> None:
        if self._redis is not None:
            try:
                redis_key = f"kavach:rl:{key}"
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
        bucket = self._memory_buckets[key]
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


def rate_limit_auth(scope: str) -> Callable[..., object]:
    """FastAPI dependency enforcing rate limits on sensitive authentication endpoints."""

    async def _limiter(
        request: Request,
        settings: Settings = Depends(get_settings),
        limiter: AuthRateLimiter = Depends(get_auth_rate_limiter),
    ) -> None:
        client_ip = request.client.host if request.client else "unknown"
        await limiter.check(
            key=f"{scope}:{client_ip}",
            max_requests=settings.auth_rate_limit_requests,
            window_seconds=settings.auth_rate_limit_window_seconds,
        )

    return _limiter
