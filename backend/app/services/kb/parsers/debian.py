"""Debian Security Tracker JSON feed parser."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.services.kb.types import (
    DEBIAN_VERSION_BY_CODENAME,
    NormalizedAdvisory,
    NormalizedAffectedRange,
    NormalizedProvenance,
    ParseBatchResult,
    canonical_cve,
    deduplicate_ranges,
    sanitize_http_urls,
    sha256_canonical_json,
)

_URGENCY_TO_SEVERITY: dict[str, str] = {
    "high": "high",
    "medium": "medium",
    "low": "low",
    "unimportant": "info",
    "end-of-life": "medium",
    "not yet assigned": "info",
}


def parse_debian_tracker_payload(
    payload: Any,
    *,
    allowed_codenames: frozenset[str] | None = None,
    feed_key: str = "debian:tracker",
    source_url: str = "https://security-tracker.debian.org/tracker/data/json",
    fetched_at: datetime | None = None,
) -> ParseBatchResult:
    """Parse Debian Security Tracker ``/tracker/data/json`` scoped strictly to active release codenames."""
    batch = ParseBatchResult()
    if not isinstance(payload, dict):
        batch.malformed_count += 1
        return batch

    ts = fetched_at or datetime.now(UTC)
    by_cve: dict[str, dict[str, Any]] = {}

    for pkg_name_raw, cves_map in payload.items():
        if (
            not isinstance(pkg_name_raw, str)
            or not pkg_name_raw.strip()
            or not isinstance(cves_map, dict)
        ):
            batch.malformed_count += 1
            continue
        pkg_name = pkg_name_raw.strip().lower()[:255]

        for cve_raw, cve_meta in cves_map.items():
            cve_id = canonical_cve(str(cve_raw or ""))
            if not cve_id or not isinstance(cve_meta, dict):
                batch.malformed_count += 1
                continue
            releases = cve_meta.get("releases")
            if not isinstance(releases, dict):
                batch.malformed_count += 1
                continue

            desc = str(cve_meta.get("description") or "").strip() or None
            for codename_raw, rel_data in releases.items():
                codename = str(codename_raw or "").strip().lower()
                if not codename or not isinstance(rel_data, dict):
                    batch.malformed_count += 1
                    continue
                if allowed_codenames is not None and codename not in allowed_codenames:
                    batch.skipped_scope_count += 1
                    continue

                rel_status = str(rel_data.get("status") or "").strip().lower()
                fixed_ver = (
                    str(rel_data.get("fixed_version")).strip()[:128]
                    if rel_data.get("fixed_version")
                    else None
                )
                urgency_raw = str(rel_data.get("urgency") or "").strip().lower()
                urgency = urgency_raw.split("*", 1)[0].strip()
                mapped_sev = _URGENCY_TO_SEVERITY.get(urgency, "medium")

                norm_ver = DEBIAN_VERSION_BY_CODENAME.get(codename, codename)
                distro = f"debian:{norm_ver}"
                eco = f"deb:{distro}"

                if rel_status == "resolved" and fixed_ver == "0":
                    pkg_status = "unaffected"
                elif rel_status == "resolved" and fixed_ver:
                    pkg_status = "fixed"
                elif rel_data.get("nodsa") or urgency in ("unimportant",):
                    pkg_status = "wont_fix"
                else:
                    pkg_status = "affected"

                rng = NormalizedAffectedRange(
                    ecosystem=eco,
                    distro=distro,
                    package_name=pkg_name,
                    range_type="DPKG",
                    introduced_version="0" if pkg_status in ("affected", "fixed") else None,
                    fixed_version=fixed_ver if pkg_status == "fixed" else None,
                    status=pkg_status,
                )

                bucket = by_cve.setdefault(
                    cve_id,
                    {
                        "description": desc,
                        "severity": mapped_sev,
                        "ranges": [],
                        "raw": {},
                    },
                )
                if not bucket["description"] and desc:
                    bucket["description"] = desc
                bucket["ranges"].append(rng)
                bucket["raw"][f"{pkg_name}:{codename}"] = rel_data

    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    for cve_id, bucket in sorted(by_cve.items()):
        deduped_ranges, dup_cnt = deduplicate_ranges(bucket["ranges"])
        batch.duplicate_count += dup_cnt
        if not deduped_ranges:
            continue
        desc = bucket["description"]
        title_base = desc.splitlines()[0].strip() if desc else cve_id
        title = title_base[:297] + "..." if len(title_base) > 300 else (title_base or cve_id)
        sev = bucket["severity"]
        raw_urgency: str | None = None
        # Track highest urgency seen across packages separately from CVSS.
        for rng_raw in bucket["raw"].values():
            urg = str(rng_raw.get("urgency") or "").split("*", 1)[0].strip().lower()
            cand = _URGENCY_TO_SEVERITY.get(urg, "info")
            if rank.get(cand, 0) > rank.get(sev, 0):
                sev = cand
                raw_urgency = urg or raw_urgency
            elif raw_urgency is None and urg:
                raw_urgency = urg

        ref_url = f"https://security-tracker.debian.org/tracker/{cve_id}"
        batch.advisories.append(
            NormalizedAdvisory(
                advisory_id=cve_id,
                source="debian",
                title=title,
                summary=desc,
                severity=sev,
                cvss_score=None,
                cvss_status="pending",
                distro_severity=raw_urgency[:32] if raw_urgency else None,
                distro_severity_source="debian_urgency" if raw_urgency else None,
                aliases=(cve_id,),
                cve_ids=(cve_id,),
                references=tuple(sanitize_http_urls([ref_url])),
                affected_ranges=deduped_ranges,
                provenance=NormalizedProvenance(
                    source="debian",
                    source_record_id=cve_id,
                    feed_key=feed_key,
                    source_url=source_url,
                    source_license="Debian-Security-Tracker-Open-Data",
                    payload_sha256=sha256_canonical_json(bucket["raw"]),
                    fetched_at=ts,
                    raw_metadata={"debian_urgency": raw_urgency or ""},
                ),
            )
        )
    return batch
