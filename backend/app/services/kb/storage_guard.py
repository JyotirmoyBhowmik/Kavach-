"""Pure Python stdlib helpers for KB storage limits, compaction, pruning, and feed freshness.

Designed for Neon Free (1 GB) and small PostgreSQL deployments:
- Database size guard: warns at 70% usage and blocks ingestion near the limit (default 92%).
- Compaction: drops verbose raw_events/raw_metadata payloads and bounds summary/references size.
- Pruning: removes unused ecosystem/distro ranges, rejected advisories, and superseded duplicates
  while preserving CISA KEV items and advisories referenced by active tenant findings.
- Freshness: computes per-feed lag against expected cadence and raises stale-feed alerts.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Literal

from app.services.kb.types import NormalizedAdvisory, NormalizedAffectedRange, NormalizedProvenance

DbGuardStatus = Literal["ok", "warning", "blocked"]
FeedFreshnessStatus = Literal["fresh", "stale", "failing", "never_synced"]

DEFAULT_DB_LIMIT_MB = 1024
DEFAULT_WARN_PERCENT = 70.0
DEFAULT_BLOCK_PERCENT = 92.0
DEFAULT_MAX_REFERENCES = 8
DEFAULT_MAX_SUMMARY_CHARS = 1200

EXPECTED_CADENCE_HOURS: dict[str, int] = {
    "osv": 2,
    "nvd": 6,
    "cisa_kev": 12,
    "epss": 24,
    "debian": 6,
    "ubuntu": 6,
    "redhat": 12,
    "rocky": 12,
    "alpine": 6,
    "msrc": 24,
}

_KEEP_PROVENANCE_META_KEYS: frozenset[str] = frozenset(
    {"vuln_status", "distroversion", "reponame", "model_version", "score_date"}
)


@dataclass(frozen=True)
class DbSizeGuardResult:
    """Evaluated PostgreSQL size headroom relative to configured limit."""

    used_bytes: int
    limit_bytes: int
    used_mb: float
    limit_mb: float
    usage_pct: float
    warn_pct: float
    block_pct: float
    status: DbGuardStatus
    ingestion_blocked: bool
    warning_message: str | None = None


@dataclass(frozen=True)
class PruningPlanResult:
    """Deterministic pruning selection for advisories and package ranges."""

    prune_range_ids: tuple[str, ...]
    prune_advisory_ids: tuple[str, ...]
    rejected_pruned: int
    superseded_pruned: int
    orphaned_pruned: int
    unused_ranges_pruned: int


@dataclass(frozen=True)
class FeedFreshnessItem:
    """Computed freshness, lag, record count, and storage footprint for one feed."""

    feed_key: str
    source: str
    scope: str
    status: str
    freshness_status: FeedFreshnessStatus
    last_sync_at: datetime | None
    last_success_at: datetime | None
    expected_interval_hours: int
    lag_hours: float | None
    record_count: int
    stored_bytes: int
    consecutive_failures: int
    is_stale: bool
    alert_message: str | None = None


def evaluate_db_size_guard(
    *,
    used_bytes: int,
    limit_bytes: int = DEFAULT_DB_LIMIT_MB * 1024 * 1024,
    warn_pct: float = DEFAULT_WARN_PERCENT,
    block_pct: float = DEFAULT_BLOCK_PERCENT,
) -> DbSizeGuardResult:
    """Classify database storage pressure and decide whether ingestion must pause."""
    safe_limit = max(1, int(limit_bytes))
    safe_used = max(0, int(used_bytes))
    pct = round((safe_used / safe_limit) * 100.0, 2)
    used_mb = round(safe_used / (1024 * 1024), 2)
    limit_mb = round(safe_limit / (1024 * 1024), 2)

    if pct >= block_pct:
        return DbSizeGuardResult(
            used_bytes=safe_used,
            limit_bytes=safe_limit,
            used_mb=used_mb,
            limit_mb=limit_mb,
            usage_pct=pct,
            warn_pct=warn_pct,
            block_pct=block_pct,
            status="blocked",
            ingestion_blocked=True,
            warning_message=(
                f"Database usage is {pct:.1f}% ({used_mb:.1f} / {limit_mb:.0f} MB), exceeding the "
                f"{block_pct:.0f}% safety block threshold. KB ingestion is paused until records are pruned."
            ),
        )
    if pct >= warn_pct:
        return DbSizeGuardResult(
            used_bytes=safe_used,
            limit_bytes=safe_limit,
            used_mb=used_mb,
            limit_mb=limit_mb,
            usage_pct=pct,
            warn_pct=warn_pct,
            block_pct=block_pct,
            status="warning",
            ingestion_blocked=False,
            warning_message=(
                f"Database usage is {pct:.1f}% ({used_mb:.1f} / {limit_mb:.0f} MB), above the "
                f"{warn_pct:.0f}% warning threshold. Consider pruning unused feeds or lowering pinned scope."
            ),
        )
    return DbSizeGuardResult(
        used_bytes=safe_used,
        limit_bytes=safe_limit,
        used_mb=used_mb,
        limit_mb=limit_mb,
        usage_pct=pct,
        warn_pct=warn_pct,
        block_pct=block_pct,
        status="ok",
        ingestion_blocked=False,
        warning_message=None,
    )


def compact_advisory_for_storage(
    adv: NormalizedAdvisory,
    *,
    max_references: int = DEFAULT_MAX_REFERENCES,
    max_summary_chars: int = DEFAULT_MAX_SUMMARY_CHARS,
    drop_raw_events: bool = True,
    drop_raw_metadata: bool = True,
) -> NormalizedAdvisory:
    """Drop bloated raw payloads and cap summary/reference lengths before DB storage."""
    summary = adv.summary
    if summary and len(summary) > max_summary_chars:
        summary = summary[: max_summary_chars - 3].rstrip() + "..."

    refs = tuple(adv.references[:max_references]) if max_references > 0 else ()

    compacted_ranges: list[NormalizedAffectedRange] = []
    for rng in adv.affected_ranges:
        if drop_raw_events and rng.raw_events:
            compacted_ranges.append(replace(rng, raw_events=()))
        else:
            compacted_ranges.append(rng)

    prov: NormalizedProvenance | None = adv.provenance
    if prov is not None and drop_raw_metadata and prov.raw_metadata:
        trimmed_meta = {
            k: v for k, v in prov.raw_metadata.items() if k in _KEEP_PROVENANCE_META_KEYS
        }
        prov = replace(prov, raw_metadata=trimmed_meta)

    return replace(
        adv,
        summary=summary,
        references=refs,
        affected_ranges=tuple(compacted_ranges),
        provenance=prov,
    )


def estimate_advisory_serialized_bytes(adv: NormalizedAdvisory) -> int:
    """Estimate compact JSON byte footprint of a normalized advisory and its ranges."""
    doc: dict[str, Any] = {
        "advisory_id": adv.advisory_id,
        "source": adv.source,
        "title": adv.title,
        "summary": adv.summary,
        "severity": adv.severity,
        "cvss_score": adv.cvss_score,
        "cvss_vector": adv.cvss_vector,
        "cvss_version": adv.cvss_version,
        "cvss_status": adv.cvss_status,
        "distro_severity": adv.distro_severity,
        "aliases": list(adv.aliases),
        "references": list(adv.references),
        "ranges": [
            {
                "eco": r.ecosystem,
                "distro": r.distro,
                "pkg": r.package_name,
                "intro": r.introduced_version,
                "fixed": r.fixed_version,
                "last": r.last_affected_version,
                "status": r.status,
                "kbs": list(r.kb_article_ids),
                "raw": list(r.raw_events),
            }
            for r in adv.affected_ranges
        ],
        "meta": adv.provenance.raw_metadata if adv.provenance else {},
    }
    return len(json.dumps(doc, separators=(",", ":"), default=str).encode("utf-8"))


def estimate_storage_by_feed(advisories: Iterable[NormalizedAdvisory]) -> dict[str, int]:
    """Sum estimated serialized bytes per advisory feed/ecosystem key."""
    totals: dict[str, int] = {}
    for adv in advisories:
        key = adv.provenance.feed_key if adv.provenance else adv.source
        totals[key] = totals.get(key, 0) + estimate_advisory_serialized_bytes(adv)
    return dict(sorted(totals.items()))


def select_records_to_prune(
    *,
    advisories: Sequence[Mapping[str, Any]],
    ranges: Sequence[Mapping[str, Any]],
    active_ecosystems: frozenset[str],
    active_distros: frozenset[str],
    protected_advisory_ids: frozenset[str] = frozenset(),
) -> PruningPlanResult:
    """Identify unused package ranges, rejected CVEs, superseded duplicates, and unreferenced orphans.

    Each advisory mapping expects keys: ``id``, ``advisory_id``, ``source``, ``cvss_status``,
    ``is_kev``, ``modified_at``, and optional ``superseded_by`` / ``aliases``.
    Each range mapping expects keys: ``id``, ``advisory_row_id``, ``ecosystem``, ``distro``.
    """
    active_eco_l = frozenset(e.lower() for e in active_ecosystems if e)
    active_dist_l = frozenset(d.lower() for d in active_distros if d)

    prune_range_ids: list[str] = []
    remaining_range_adv_ids: set[str] = set()
    for rng in ranges:
        eco = str(rng.get("ecosystem") or "").strip().lower()
        distro = str(rng.get("distro") or "").strip().lower()
        if active_eco_l or active_dist_l:
            eco_ok = bool(eco and eco in active_eco_l)
            distro_ok = bool(distro and distro in active_dist_l)
            if not eco_ok and not distro_ok:
                prune_range_ids.append(str(rng["id"]))
                continue
        remaining_range_adv_ids.add(str(rng["advisory_row_id"]))

    # Group non-rejected advisories by (source, canonical alias/CVE) to spot superseded duplicates.
    def _sort_ts(raw: Any) -> float:
        if isinstance(raw, datetime):
            dt = raw if raw.tzinfo else raw.replace(tzinfo=UTC)
            return dt.timestamp()
        return 0.0

    by_group: dict[tuple[str, str], list[Mapping[str, Any]]] = {}
    for adv in advisories:
        row_id = str(adv["id"])
        if row_id in protected_advisory_ids or adv.get("is_kev"):
            continue
        aliases = adv.get("aliases") or ()
        cve_key = next((str(a).upper() for a in aliases if str(a).upper().startswith("CVE-")), None)
        if not cve_key and str(adv.get("advisory_id") or "").upper().startswith("CVE-"):
            cve_key = str(adv["advisory_id"]).upper()
        if cve_key:
            grp = (str(adv.get("source") or "").lower(), cve_key)
            by_group.setdefault(grp, []).append(adv)

    superseded_ids: set[str] = set()
    for grp_rows in by_group.values():
        if len(grp_rows) > 1:
            ordered = sorted(
                grp_rows, key=lambda r: (_sort_ts(r.get("modified_at")), str(r["id"])), reverse=True
            )
            for stale in ordered[1:]:
                superseded_ids.add(str(stale["id"]))

    prune_adv_ids: list[str] = []
    rejected_count = 0
    superseded_count = 0
    orphaned_count = 0

    for adv in advisories:
        row_id = str(adv["id"])
        if row_id in protected_advisory_ids or adv.get("is_kev"):
            continue
        cvss_status = str(adv.get("cvss_status") or "").strip().lower()
        explicit_superseded = bool(adv.get("superseded_by"))

        if cvss_status == "rejected":
            prune_adv_ids.append(row_id)
            rejected_count += 1
        elif explicit_superseded or row_id in superseded_ids:
            prune_adv_ids.append(row_id)
            superseded_count += 1
        elif (
            (active_eco_l or active_dist_l)
            and row_id not in remaining_range_adv_ids
            and str(adv.get("source") or "").strip().lower() not in ("nvd", "cisa_kev", "epss")
        ):
            prune_adv_ids.append(row_id)
            orphaned_count += 1

    return PruningPlanResult(
        prune_range_ids=tuple(prune_range_ids),
        prune_advisory_ids=tuple(prune_adv_ids),
        rejected_pruned=rejected_count,
        superseded_pruned=superseded_count,
        orphaned_pruned=orphaned_count,
        unused_ranges_pruned=len(prune_range_ids),
    )


def evaluate_feed_freshness(
    *,
    feed_key: str,
    source: str,
    scope: str,
    status: str,
    last_sync_at: datetime | None,
    last_success_at: datetime | None,
    expected_interval_hours: int | None = None,
    record_count: int = 0,
    stored_bytes: int = 0,
    consecutive_failures: int = 0,
    failure_alert_threshold: int = 3,
    now: datetime | None = None,
) -> FeedFreshnessItem:
    """Compute lag vs expected cadence and flag stale or failing feeds."""
    ref_now = now or datetime.now(UTC)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=UTC)

    cadence = max(
        1,
        int(
            expected_interval_hours
            if expected_interval_hours is not None
            else EXPECTED_CADENCE_HOURS.get(source.lower(), 12)
        ),
    )

    lag_hours: float | None = None
    if last_success_at is not None:
        ts = last_success_at if last_success_at.tzinfo else last_success_at.replace(tzinfo=UTC)
        lag_hours = round(max(0.0, (ref_now - ts).total_seconds() / 3600.0), 2)

    # Grace buffer of 1.5x cadence before raising a stale alert.
    stale_threshold_hours = cadence * 1.5
    if consecutive_failures >= failure_alert_threshold:
        freshness_status: FeedFreshnessStatus = "failing"
        is_stale = True
        alert_msg = f"{feed_key} failed {consecutive_failures} consecutive times."
    elif last_success_at is None:
        freshness_status = "never_synced"
        is_stale = True
        alert_msg = f"{feed_key} has never completed a successful sync."
    elif lag_hours is not None and lag_hours > stale_threshold_hours:
        freshness_status = "stale"
        is_stale = True
        alert_msg = (
            f"{feed_key} last updated {lag_hours:.1f}h ago "
            f"(expected every {cadence}h, alert after {stale_threshold_hours:.1f}h)."
        )
    else:
        freshness_status = "fresh"
        is_stale = False
        alert_msg = None

    return FeedFreshnessItem(
        feed_key=feed_key,
        source=source,
        scope=scope,
        status=status,
        freshness_status=freshness_status,
        last_sync_at=last_sync_at,
        last_success_at=last_success_at,
        expected_interval_hours=cadence,
        lag_hours=lag_hours,
        record_count=max(0, int(record_count)),
        stored_bytes=max(0, int(stored_bytes)),
        consecutive_failures=max(0, int(consecutive_failures)),
        is_stale=is_stale,
        alert_message=alert_msg,
    )
