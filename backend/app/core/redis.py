from __future__ import annotations

import logging

from redis.asyncio import Redis

from app.core.config import Settings, get_settings, normalize_redis_url

logger = logging.getLogger("kavach.redis")

_redis_client: Redis | None = None
_redis_initialized: bool = False


def get_redis_client(settings: Settings | None = None) -> Redis | None:
    """Return a lazily-initialized async Redis client for rate limiting and caching.

    Never connects eagerly on startup and returns ``None`` if ``REDIS_URL`` is unset
    or client creation fails, ensuring the app still starts when Upstash Redis is
    briefly unreachable.
    """
    global _redis_client, _redis_initialized
    if _redis_initialized:
        return _redis_client

    cfg = settings or get_settings()
    _redis_initialized = True
    if not cfg.redis_url:
        _redis_client = None
        return None

    try:
        _redis_client = Redis.from_url(
            normalize_redis_url(cfg.redis_url),
            decode_responses=True,
            socket_connect_timeout=cfg.readiness_timeout_seconds,
            socket_timeout=cfg.readiness_timeout_seconds,
            socket_keepalive=True,
            health_check_interval=30,
            retry_on_timeout=False,
        )
    except Exception:
        logger.warning(
            "Redis client initialization failed; continuing with degraded cache/rate-limit fallback",
            exc_info=True,
        )
        _redis_client = None
    return _redis_client


async def close_redis_client() -> None:
    """Close the shared Redis connection pool during shutdown without raising."""
    global _redis_client, _redis_initialized
    if _redis_client is not None:
        try:
            await _redis_client.aclose()
        except Exception:
            logger.warning("Error closing Redis client during shutdown", exc_info=True)
        _redis_client = None
    _redis_initialized = False


class CacheService:
    """Resilient Redis-backed cache that degrades cleanly to cache misses when Redis is unreachable."""

    def __init__(
        self, *, redis_client: Redis | None = None, key_prefix: str = "kavach:cache:"
    ) -> None:
        self._redis = redis_client
        self._prefix = key_prefix

    def _full_key(self, key: str) -> str:
        return f"{self._prefix}{key}"

    async def get(self, key: str) -> str | None:
        if self._redis is None:
            return None
        try:
            value = await self._redis.get(self._full_key(key))
            return str(value) if value is not None else None
        except Exception:
            logger.warning(
                "Redis cache GET failed; treating as cache miss", extra={"cache_key": key}
            )
            return None

    async def set(self, key: str, value: str, *, ttl_seconds: int = 300) -> bool:
        if self._redis is None:
            return False
        try:
            await self._redis.set(self._full_key(key), value, ex=ttl_seconds)
            return True
        except Exception:
            logger.warning(
                "Redis cache SET failed; continuing without cache write", extra={"cache_key": key}
            )
            return False

    async def delete(self, key: str) -> bool:
        if self._redis is None:
            return False
        try:
            await self._redis.delete(self._full_key(key))
            return True
        except Exception:
            logger.warning("Redis cache DELETE failed; continuing", extra={"cache_key": key})
            return False
