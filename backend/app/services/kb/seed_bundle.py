"""Offline KB/CVSS seed bundle parser and importer so the first scan is never empty."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from app.services.kb.parsers.debian import parse_debian_tracker_payload
from app.services.kb.parsers.nvd_kev_epss import (
    parse_cisa_kev_payload,
    parse_epss_csv_bytes,
    parse_nvd_cve_20_payload,
)
from app.services.kb.types import NormalizedAdvisory, ParseBatchResult

if TYPE_CHECKING:
    from app.repositories.kb_repository import KbRepository

DEFAULT_SEED_BUNDLE_PATH = Path(__file__).resolve().parents[2] / "data" / "cvss_seed_bundle.json"


@dataclass(frozen=True)
class SeedBundleImportSummary:
    """Result summary from importing an offline KB/CVSS seed bundle."""

    bundle_version: str
    advisories_parsed: int
    advisories_upserted: int
    epss_scores_applied: int
    malformed_count: int
    cvss_mismatch_count: int


def parse_seed_bundle(
    payload: Any,
    *,
    fetched_at: datetime | None = None,
) -> tuple[str, list[NormalizedAdvisory], dict[str, tuple[float, float]], int]:
    """Parse an offline seed bundle JSON payload into normalized advisories + EPSS scores.

    Supported sections:
    - ``nvd``: NVD CVE 2.0 JSON object (``{"vulnerabilities": [...]}``)
    - ``cisa_kev``: CISA KEV JSON catalog (``{"vulnerabilities": [...]}``)
    - ``debian``: Debian Security Tracker JSON map
    - ``epss_csv``: plain-text FIRST EPSS CSV string
    """
    if not isinstance(payload, dict):
        return "unknown", [], {}, 1

    ts = fetched_at or datetime.now(UTC)
    bundle_version = str(payload.get("bundle_version") or "1").strip()[:64]
    advisories: list[NormalizedAdvisory] = []
    malformed = 0

    def _absorb(batch: ParseBatchResult) -> None:
        nonlocal malformed
        advisories.extend(batch.advisories)
        malformed += batch.malformed_count

    if isinstance(payload.get("nvd"), dict):
        _absorb(
            parse_nvd_cve_20_payload(
                payload["nvd"],
                feed_key="seed:nvd",
                source_url="offline://seed-bundle/nvd",
                fetched_at=ts,
            )
        )
    if isinstance(payload.get("cisa_kev"), dict):
        _absorb(
            parse_cisa_kev_payload(
                payload["cisa_kev"],
                feed_key="seed:cisa_kev",
                source_url="offline://seed-bundle/cisa_kev",
                fetched_at=ts,
            )
        )
    if isinstance(payload.get("debian"), dict):
        _absorb(
            parse_debian_tracker_payload(
                payload["debian"],
                feed_key="seed:debian",
                source_url="offline://seed-bundle/debian",
                fetched_at=ts,
            )
        )

    epss_scores: dict[str, tuple[float, float]] = {}
    if isinstance(payload.get("epss_csv"), str) and payload["epss_csv"].strip():
        scores, _meta, epss_mal, _dups = parse_epss_csv_bytes(
            payload["epss_csv"].encode("utf-8"),
            is_gzip=False,
            feed_key="seed:epss",
            source_url="offline://seed-bundle/epss",
        )
        epss_scores = scores
        malformed += epss_mal

    return bundle_version, advisories, epss_scores, malformed


def load_default_seed_bundle(path: Path | None = None) -> dict[str, Any]:
    """Read the bundled offline CVSS/KB seed JSON file from disk."""
    target = path or DEFAULT_SEED_BUNDLE_PATH
    with target.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("Seed bundle root must be a JSON object.")
    return data


async def import_seed_bundle(
    *,
    kb_repo: KbRepository,
    payload: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> SeedBundleImportSummary:
    """Idempotently import an offline KB/CVSS seed bundle into the global KB catalog."""
    ts = now or datetime.now(UTC)
    bundle = payload if payload is not None else load_default_seed_bundle()
    version, advisories, epss_scores, malformed = parse_seed_bundle(bundle, fetched_at=ts)

    upserted = await kb_repo.upsert_normalized_advisories(advisories, now=ts)
    epss_applied = 0
    if epss_scores:
        epss_applied = await kb_repo.apply_epss_scores(
            scores_by_cve=epss_scores,
            feed_key="seed:epss",
            source_url="offline://seed-bundle/epss",
            store_all=False,
            now=ts,
        )
    mismatch_count = sum(1 for adv in advisories if adv.cvss_mismatch)
    return SeedBundleImportSummary(
        bundle_version=version,
        advisories_parsed=len(advisories),
        advisories_upserted=upserted,
        epss_scores_applied=epss_applied,
        malformed_count=malformed,
        cvss_mismatch_count=mismatch_count,
    )
