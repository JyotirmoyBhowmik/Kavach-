"""Endpoint collection coverage report & visibility matrix."""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime
from typing import Any

COLLECTION_VISIBILITY_MATRIX: dict[str, dict[str, list[str]]] = {
    "agent": {
        "can_see": [
            "OS packages & exact epoch/release versions",
            "Application dependencies (Python, Node, Java, Go, Ruby, PHP, .NET)",
            "Running services, listening ports & public interface binds",
            "Local security posture (FileVault, SIP, Gatekeeper, EDR, firewall)",
            "Windows third-party apps & WUA missing updates",
        ],
        "cannot_see": [
            "External internet reachability from outside the host",
            "Devices where agent installation is prohibited (e.g. network appliances)",
        ],
    },
    "authenticated": {
        "can_see": [
            "OS packages & installed versions via read-only SSH/WinRM",
            "Network device firmware/OS via SNMP/API connectors",
            "Basic listening port state",
        ],
        "cannot_see": [
            "Continuous real-time drift between scheduled polls",
            "Unreachable hosts behind firewalled jump networks",
            "In-process memory/runtime state",
        ],
    },
    "unauthenticated": {
        "can_see": [
            "Externally reachable open ports and service banners",
            "TLS certificate metadata & public-facing exposures",
        ],
        "cannot_see": [
            "Installed OS or library versions behind banners",
            "Backported vendor security patches",
            "Internal-only services and security posture",
        ],
    },
    "imported": {
        "can_see": [
            "Findings, SBOMs, or CSV inventories provided by external scanners",
        ],
        "cannot_see": [
            "Live freshness beyond the import timestamp",
            "Host runtime context unless enriched by an agent",
        ],
    },
}


def classify_freshness(last_seen_at: datetime | None, *, now: datetime | None = None) -> str:
    """Bucket an asset's inventory timestamp into freshness tiers."""
    if last_seen_at is None:
        return "never"
    ref = now or datetime.now(UTC)
    seen = last_seen_at if last_seen_at.tzinfo is not None else last_seen_at.replace(tzinfo=UTC)
    age_hours = (ref - seen).total_seconds() / 3600.0
    if age_hours <= 24.0:
        return "fresh_24h"
    if age_hours <= 24.0 * 7.0:
        return "aging_7d"
    return "stale_gt_7d"


def build_coverage_report(
    assets: list[dict[str, Any]],
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Summarize fleet assets by collection method and freshness plus visibility matrix."""
    ref = now or datetime.now(UTC)
    by_method: dict[str, int] = defaultdict(int)
    by_freshness: dict[str, int] = defaultdict(int)

    for asset in assets:
        method = str(asset.get("collection_method") or "imported").strip().lower()
        if method not in COLLECTION_VISIBILITY_MATRIX:
            method = "imported"
        by_method[method] += 1

        last_seen = asset.get("last_inventory_at")
        if isinstance(last_seen, str):
            try:
                last_seen = datetime.fromisoformat(last_seen.replace("Z", "+00:00"))
            except ValueError:
                last_seen = None
        freshness = classify_freshness(last_seen, now=ref)
        by_freshness[freshness] += 1

    return {
        "generated_at": ref.isoformat(),
        "total_assets": len(assets),
        "by_collection_method": {
            m: by_method[m] for m in ("agent", "authenticated", "unauthenticated", "imported")
        },
        "by_freshness": {
            f: by_freshness[f] for f in ("fresh_24h", "aging_7d", "stale_gt_7d", "never")
        },
        "visibility_matrix": COLLECTION_VISIBILITY_MATRIX,
    }
