"""Run Kavach Vulnerability KB feed sync directly against PostgreSQL (bypasses serverless 10s limits)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import get_settings
from app.core.database import get_session_factory, set_rls_context
from app.models.knowledge_base import KbSource
from app.repositories.kb_repository import KbRepository
from app.services.kb_sync_service import KbFeedSyncService


async def _run(sources: list[str] | None, force: bool, prune_unused: bool) -> int:
    settings = get_settings()
    target_sources = (
        [KbSource(s.strip().lower()) for s in sources]
        if sources
        else [KbSource.NVD, KbSource.EPSS, KbSource.CISA_KEV, KbSource.OSV]
    )
    factory = get_session_factory()
    failed = 0

    for src in target_sources:
        t0 = time.monotonic()
        print(f"[sync-kb] Starting source={src.value} ...", flush=True)
        try:
            async with factory() as session:
                await set_rls_context(session, tenant_id=None, bypass_rls=True, auth_lookup=False)
                svc = KbFeedSyncService(kb_repo=KbRepository(session), settings=settings)
                results = await svc.sync_all_due(
                    sources=[src],
                    force=force,
                    prune_unused=prune_unused,
                )
                await session.commit()
            elapsed = round(time.monotonic() - t0, 2)
            for step in results:
                status_str = step.status.value if hasattr(step.status, "value") else str(step.status)
                print(
                    json.dumps(
                        {
                            "feed_key": step.feed_key,
                            "source": step.source,
                            "status": status_str,
                            "elapsed_s": elapsed,
                            "items_processed": step.items_processed,
                            "items_upserted": step.items_upserted,
                            "ranges_pruned": step.ranges_pruned,
                            "error_message": step.error_message,
                        }
                    ),
                    flush=True,
                )
                if status_str == "failed":
                    failed += 1
        except Exception as exc:
            elapsed = round(time.monotonic() - t0, 2)
            print(f"[sync-kb] ERROR source={src.value} after {elapsed}s: {exc!r}", flush=True)
            failed += 1

    return 1 if failed > 0 else 0


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Sync Kavach Vulnerability KB feeds directly into PostgreSQL."
    )
    parser.add_argument(
        "--sources",
        default="nvd,epss,cisa_kev,osv",
        help="Comma-separated KB sources (default: nvd,epss,cisa_kev,osv)",
    )
    parser.add_argument("--force", action="store_true", help="Ignore freshness interval and sync now.")
    parser.add_argument("--no-prune", action="store_true", help="Skip pruning unused ranges after sync.")
    args = parser.parse_args()
    sources = [s.strip() for s in args.sources.split(",") if s.strip()]
    raise SystemExit(asyncio.run(_run(sources, force=args.force, prune_unused=not args.no_prune)))


if __name__ == "__main__":
    main()
