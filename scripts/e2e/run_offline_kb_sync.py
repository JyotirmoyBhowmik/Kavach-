#!/usr/bin/env python3
"""Run Kavach's real KbFeedSyncService against the loopback offline KB fixture server.

Executed inside the live `api` container via `docker compose exec` so it uses
the real PostgreSQL database, real KbRepository, real KbHttpClient (including
validate_kb_url SSRF checks), and real feed parsers with zero internet access.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from kb_fixture_server import make_kb_fixture_async_client, run_fixture_http_server  # noqa: E402

from app.core.config import get_settings  # noqa: E402
from app.core.database import build_async_engine, dispose_engine, set_rls_context  # noqa: E402
from app.models.knowledge_base import KbSource  # noqa: E402
from app.repositories.kb_repository import KbRepository  # noqa: E402
from app.repositories.matching_repository import MatchingRepository  # noqa: E402
from app.services.kb.http_client import KbHttpClient  # noqa: E402
from app.services.kb_sync_service import KbFeedSyncService  # noqa: E402

_TARGET_SOURCES = (
    KbSource.CISA_KEV,
    KbSource.NVD,
    KbSource.OSV,
    KbSource.DEBIAN,
    KbSource.EPSS,
)


async def _run_sync() -> dict[str, object]:
    settings = get_settings()
    if settings.app_env.lower() == "production":
        raise SystemExit("Refusing to run offline E2E KB sync when APP_ENV=production.")

    fixtures_dir = SCRIPT_DIR / "fixtures" / "kb"
    engine = build_async_engine(settings)
    factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    try:
        with run_fixture_http_server(fixtures_dir) as (base_url, requested_paths):
            async_client = make_kb_fixture_async_client(base_url)
            kb_http = KbHttpClient(
                http_client=async_client,  # type: ignore[arg-type]
                max_download_bytes=settings.kb_max_download_bytes,
                min_intervals_by_source={src.value: 0.0 for src in _TARGET_SOURCES},
            )
            try:
                async with factory() as session:
                    await set_rls_context(session, bypass_rls=True)
                    service = KbFeedSyncService(
                        kb_repo=KbRepository(session),
                        settings=settings,
                        http_client=kb_http,
                        matching_repo=MatchingRepository(session),
                    )
                    steps = await service.sync_all_due(
                        sources=_TARGET_SOURCES,
                        force=True,
                        prune_unused=False,
                    )
                    await session.commit()
            finally:
                await async_client.aclose()  # type: ignore[attr-defined]

            return {
                "fixture_server_requests": requested_paths,
                "steps": [
                    {
                        "feed_key": s.feed_key,
                        "source": s.source,
                        "scope": s.scope,
                        "status": s.status.value,
                        "items_processed": s.items_processed,
                        "items_upserted": s.items_upserted,
                        "records_malformed": s.records_malformed,
                        "error_message": s.error_message,
                    }
                    for s in steps
                ],
            }
    finally:
        await dispose_engine()


def main() -> None:
    report = asyncio.run(_run_sync())
    sys.stdout.write(json.dumps(report, indent=2) + "\n")
    failed = [s for s in report["steps"] if s["status"] == "failed"]  # type: ignore[index]
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
