from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi import FastAPI
from sqlalchemy.pool import NullPool

from app.core.config import Settings
from app.core.database import build_async_engine
from app.core.rate_limit import AuthRateLimiter
from app.core.redis import CacheService, close_redis_client, get_redis_client
from app.main import create_app
from app.services.jobs import (
    CeleryScanTaskDispatcher,
    InlineScanTaskDispatcher,
    build_scan_task_dispatcher,
)

BACKEND_ROOT = Path(__file__).resolve().parents[2]


def test_vercel_config_targets_singapore_and_routes_to_fastapi_entrypoint() -> None:
    vercel_cfg = json.loads((BACKEND_ROOT / "vercel.json").read_text(encoding="utf-8"))
    assert vercel_cfg["regions"] == ["sin1"]
    assert "api/index.py" in vercel_cfg["functions"]
    assert vercel_cfg["rewrites"] == [{"source": "/(.*)", "destination": "/api/index.py"}]


def test_vercel_entrypoint_exposes_fastapi_app() -> None:
    entrypoint_path = BACKEND_ROOT / "api" / "index.py"
    spec = importlib.util.spec_from_file_location("kavach_vercel_entrypoint", entrypoint_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert isinstance(module.app, FastAPI)


def test_database_engine_uses_nullpool_and_disables_asyncpg_statement_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def _fake_create_async_engine(url: str, **kwargs: Any) -> object:
        captured["url"] = url
        captured["kwargs"] = kwargs
        return object()

    monkeypatch.setattr("app.core.database.create_async_engine", _fake_create_async_engine)

    cfg = Settings(
        _env_file=None,  # type: ignore[call-arg]
        secret_key="s" * 48,
        database_url=(
            "postgresql://neondb_owner:secret@ep-demo-pooler.ap-southeast-1.aws.neon.tech/neondb"
            "?sslmode=require&channel_binding=require"
        ),
        redis_url=None,
    )
    build_async_engine(cfg)

    assert (
        captured["url"]
        == "postgresql+asyncpg://neondb_owner:secret@ep-demo-pooler.ap-southeast-1.aws.neon.tech/neondb?ssl=require"
    )
    assert captured["kwargs"]["poolclass"] is NullPool
    assert captured["kwargs"]["connect_args"] == {"statement_cache_size": 0}
    assert "pool_size" not in captured["kwargs"]
    assert "max_overflow" not in captured["kwargs"]


@pytest.mark.asyncio
async def test_app_boots_and_degrades_gracefully_when_redis_is_unreachable() -> None:
    class _BrokenRedis:
        async def incr(self, _key: str) -> int:
            raise ConnectionError("Upstash Redis temporarily unreachable")

        async def get(self, _key: str) -> str | None:
            raise ConnectionError("Upstash Redis temporarily unreachable")

        async def set(self, _key: str, _val: str, **_kwargs: Any) -> bool:
            raise ConnectionError("Upstash Redis temporarily unreachable")

        async def delete(self, _key: str) -> int:
            raise ConnectionError("Upstash Redis temporarily unreachable")

    # App factory must boot cleanly with an unreachable Redis URL (no eager startup ping)
    cfg = Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="test",
        secret_key="s" * 48,
        database_url="postgresql+asyncpg://kavach:test@localhost:5432/kavach_test",
        redis_url="rediss://default:bad@127.0.0.1:1",
    )
    application = create_app(settings=cfg)
    assert isinstance(application, FastAPI)

    # Rate limiter falls back to in-memory bucket when Redis raises
    limiter = AuthRateLimiter(redis_client=_BrokenRedis())  # type: ignore[arg-type]
    await limiter.check(key="login:127.0.0.1", max_requests=5, window_seconds=60)

    # Cache degrades to cache miss / no-op write when Redis raises
    cache = CacheService(redis_client=_BrokenRedis())  # type: ignore[arg-type]
    assert await cache.get("k") is None
    assert await cache.set("k", "v", ttl_seconds=30) is False
    assert await cache.delete("k") is False

    # Unset REDIS_URL returns None cleanly
    await close_redis_client()
    cfg_no_redis = Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="test",
        secret_key="s" * 48,
        database_url="postgresql+asyncpg://kavach:test@localhost:5432/kavach_test",
        redis_url=None,
    )
    assert get_redis_client(cfg_no_redis) is None
    await close_redis_client()


@pytest.mark.asyncio
async def test_jobs_mode_dispatcher_factory_and_inline_execution() -> None:
    inline_dispatcher = build_scan_task_dispatcher("inline")
    celery_dispatcher = build_scan_task_dispatcher("celery")
    assert isinstance(inline_dispatcher, InlineScanTaskDispatcher)
    assert isinstance(celery_dispatcher, CeleryScanTaskDispatcher)

    seen_calls: list[tuple[str, bytes]] = []

    async def _runner(scan_id: Any, payload: bytes) -> Any:
        seen_calls.append((str(scan_id), payload))
        return {"ok": True}

    sample_id = uuid4()
    outcome = await inline_dispatcher.dispatch_scan_ingestion(
        sample_id,
        raw_bytes=b"hello",
        runner=_runner,
    )
    assert outcome.mode == "inline"
    assert outcome.job_id == f"inline-{sample_id}"
    assert seen_calls == [(str(sample_id), b"hello")]
