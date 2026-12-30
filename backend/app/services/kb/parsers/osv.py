"""OSV (Open Source Vulnerabilities) JSON, modified_id.csv, and bulk ZIP feed parser."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from app.services.kb.types import (
    NormalizedAdvisory,
    NormalizedAffectedRange,
    NormalizedProvenance,
    ParseBatchResult,
    deduplicate_ranges,
    extract_cve_list,
    parse_iso_datetime,
    safe_iter_zip_entries,
    sanitize_http_urls,
    severity_from_cvss,
    sha256_canonical_json,
)

OSV_TO_NORMALIZED_ECOSYSTEM: dict[str, str] = {
    "pypi": "pypi",
    "npm": "npm",
    "go": "go",
    "crates.io": "cargo",
    "maven": "maven",
    "nuget": "nuget",
    "rubygems": "gem",
}


def normalize_osv_ecosystem(raw_ecosystem: str) -> tuple[str, str | None, str]:
    """Map an OSV ecosystem string (e.g. ``PyPI``, ``Debian:12``, ``Ubuntu:22.04``) to ``(ecosystem, distro, range_type)``."""
    raw = (raw_ecosystem or "").strip()
    lower = raw.lower()
    if lower in OSV_TO_NORMALIZED_ECOSYSTEM:
        return OSV_TO_NORMALIZED_ECOSYSTEM[lower], None, "ECOSYSTEM"

    base, _, ver = raw.partition(":")
    base_l = base.strip().lower()
    ver_clean = ver.strip().lstrip("v").lower()
    if base_l == "debian":
        distro = f"debian:{ver_clean}" if ver_clean else "debian"
        return (f"deb:{distro}", distro, "DPKG")
    if base_l == "ubuntu":
        distro = f"ubuntu:{ver_clean}" if ver_clean else "ubuntu"
        return (f"deb:{distro}", distro, "DPKG")
    if base_l == "alpine":
        distro = f"alpine:{ver_clean}" if ver_clean else "alpine"
        return (f"apk:{distro}", distro, "APK")
    if base_l in ("rocky linux", "rocky"):
        distro = f"rocky:{ver_clean}" if ver_clean else "rocky"
        return (f"rpm:{distro}", distro, "RPM")
    if base_l in ("red hat", "rhel"):
        distro = f"rhel:{ver_clean}" if ver_clean else "rhel"
        return (f"rpm:{distro}", distro, "RPM")
    return lower[:64] or "unknown", None, "ECOSYSTEM"


def parse_osv_modified_csv(
    csv_text: str,
    *,
    since_watermark: datetime | None = None,
) -> tuple[list[tuple[datetime, str]], int]:
    """Parse OSV GCS ``modified_id.csv`` lines (``2026-04-01T12:00:00Z,PYSEC-2024-1.json``)."""
    items: list[tuple[datetime, str]] = []
    malformed = 0
    reader = csv.reader(io.StringIO(csv_text or ""))
    for row in reader:
        if not row or len(row) < 2:
            if row and any(c.strip() for c in row):
                malformed += 1
            continue
        ts_raw, path_raw = row[0].strip(), row[1].strip()
        if ts_raw.lower() in ("modified", "timestamp"):
            continue
        dt = parse_iso_datetime(ts_raw)
        if dt is None or not path_raw or ".." in path_raw or path_raw.startswith("/"):
            malformed += 1
            continue
        if since_watermark is not None and dt <= since_watermark:
            continue
        items.append((dt, path_raw))
    items.sort(key=lambda pair: pair[0])
    return items, malformed


def parse_osv_record(
    raw: Any,
    *,
    feed_key: str,
    source_url: str,
    allowed_ecosystems: frozenset[str] | None = None,
    fetched_at: datetime | None = None,
) -> tuple[NormalizedAdvisory | None, bool]:
    """Parse one OSV v1.x JSON advisory dict.

    Returns ``(NormalizedAdvisory | None, was_malformed)``.
    Returns ``(None, False)`` when valid but filtered out by ``allowed_ecosystems``.
    """
    if not isinstance(raw, dict):
        return None, True
    advisory_id = str(raw.get("id") or "").strip().upper()
    if not advisory_id or len(advisory_id) > 96:
        return None, True
    if raw.get("withdrawn"):
        # Track minimal record? Withdrawn entries carry withdrawn timestamp; skip active ranges
        pass

    aliases_raw = raw.get("aliases") or []
    aliases: list[str] = []
    if isinstance(aliases_raw, list):
        aliases = [str(a).strip().upper() for a in aliases_raw if isinstance(a, str) and a.strip()]
    cve_ids = tuple(extract_cve_list(advisory_id, aliases))

    summary_raw = str(raw.get("summary") or "").strip()
    details_raw = str(raw.get("details") or "").strip()
    title_base = summary_raw or (
        details_raw.splitlines()[0].strip() if details_raw else advisory_id
    )
    title = title_base[:297] + "..." if len(title_base) > 300 else (title_base or advisory_id)

    cvss_score: float | None = None
    cvss_vector: str | None = None
    severities = raw.get("severity") or []
    if isinstance(severities, list):
        for sev_entry in severities:
            if not isinstance(sev_entry, dict):
                continue
            score_val = str(sev_entry.get("score") or "").strip()
            if score_val.startswith("CVSS:"):
                cvss_vector = score_val[:128]
                break

    db_spec = raw.get("database_specific") if isinstance(raw.get("database_specific"), dict) else {}
    raw_sev = str(db_spec.get("severity") or "").strip() if db_spec else ""
    if db_spec.get("cvss_score") is not None:
        try:
            cvss_score = max(0.0, min(10.0, float(db_spec["cvss_score"])))
        except (TypeError, ValueError):
            cvss_score = None
    cwe_ids = db_spec.get("cwe_ids") if isinstance(db_spec, dict) else None
    cwe = (
        str(cwe_ids[0]).strip().upper()[:64]
        if isinstance(cwe_ids, list)
        and cwe_ids
        and str(cwe_ids[0]).strip().upper().startswith("CWE-")
        else None
    )
    source_license = (
        str(db_spec.get("license")).strip()[:128]
        if isinstance(db_spec, dict) and db_spec.get("license")
        else None
    )

    ranges_out: list[NormalizedAffectedRange] = []
    affected_items = raw.get("affected") or []
    saw_any_ecosystem = False
    matched_scope = allowed_ecosystems is None
    if isinstance(affected_items, list):
        for aff in affected_items:
            if not isinstance(aff, dict):
                continue
            pkg = aff.get("package") if isinstance(aff.get("package"), dict) else {}
            raw_eco = str(pkg.get("ecosystem") or "").strip()
            pkg_name = str(pkg.get("name") or "").strip().lower()
            if not raw_eco or not pkg_name:
                continue
            saw_any_ecosystem = True
            norm_eco, distro, default_range_type = normalize_osv_ecosystem(raw_eco)
            if allowed_ecosystems is not None:
                eco_match = (
                    raw_eco in allowed_ecosystems
                    or raw_eco.split(":", 1)[0] in allowed_ecosystems
                    or norm_eco in allowed_ecosystems
                    or (distro is not None and distro in allowed_ecosystems)
                )
                if not eco_match:
                    continue
            matched_scope = True
            purl = str(pkg.get("purl") or "").strip()
            targets = (purl,) if purl else ()

            pkg_ranges = aff.get("ranges") or []
            if isinstance(pkg_ranges, list) and pkg_ranges:
                for rng in pkg_ranges:
                    if not isinstance(rng, dict):
                        continue
                    r_type = str(rng.get("type") or default_range_type).strip().upper()
                    if r_type not in ("SEMVER", "ECOSYSTEM", "DPKG", "RPM", "APK", "GIT"):
                        r_type = default_range_type
                    events = rng.get("events") or []
                    if not isinstance(events, list):
                        continue
                    introduced: str | None = None
                    fixed: str | None = None
                    last_affected: str | None = None
                    for ev in events:
                        if not isinstance(ev, dict):
                            continue
                        if ev.get("introduced") is not None:
                            introduced = str(ev["introduced"]).strip()[:128]
                        if ev.get("fixed") is not None:
                            fixed = str(ev["fixed"]).strip()[:128]
                        if ev.get("last_affected") is not None:
                            last_affected = str(ev["last_affected"]).strip()[:128]
                    ranges_out.append(
                        NormalizedAffectedRange(
                            ecosystem=norm_eco,
                            distro=distro,
                            package_name=pkg_name[:255],
                            range_type=r_type,
                            introduced_version=introduced,
                            fixed_version=fixed,
                            last_affected_version=last_affected,
                            status="fixed" if fixed else "affected",
                            target_products=targets,
                            raw_events=tuple(e for e in events if isinstance(e, dict)),
                        )
                    )
            else:
                explicit_versions = aff.get("versions") or []
                if isinstance(explicit_versions, list) and explicit_versions:
                    first_v = str(explicit_versions[0]).strip()[:128]
                    last_v = str(explicit_versions[-1]).strip()[:128]
                    ranges_out.append(
                        NormalizedAffectedRange(
                            ecosystem=norm_eco,
                            distro=distro,
                            package_name=pkg_name[:255],
                            range_type=default_range_type,
                            introduced_version=first_v,
                            last_affected_version=last_v,
                            status="affected",
                            target_products=targets,
                        )
                    )

    if saw_any_ecosystem and not matched_scope:
        return None, False

    deduped_ranges, _ = deduplicate_ranges(ranges_out)
    refs_raw = [
        str(ref.get("url") or "")
        for ref in (raw.get("references") or [])
        if isinstance(ref, dict) and ref.get("url")
    ]
    safe_refs = tuple(sanitize_http_urls(refs_raw))
    pub_at = parse_iso_datetime(raw.get("published"))
    mod_at = parse_iso_datetime(raw.get("modified"))
    now = fetched_at or datetime.now(UTC)

    provenance = NormalizedProvenance(
        source="osv",
        source_record_id=advisory_id,
        feed_key=feed_key,
        source_url=source_url,
        source_license=source_license,
        payload_sha256=sha256_canonical_json(raw),
        source_published_at=pub_at,
        source_modified_at=mod_at,
        fetched_at=now,
        raw_metadata={"schema_version": str(raw.get("schema_version") or "1.6.0")},
    )
    return (
        NormalizedAdvisory(
            advisory_id=advisory_id,
            source="osv",
            title=title,
            summary=details_raw or summary_raw or None,
            severity=severity_from_cvss(cvss_score, raw_sev),
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            cvss_source="osv" if cvss_score is not None else None,
            cwe=cwe,
            aliases=tuple(aliases),
            cve_ids=cve_ids,
            published_at=pub_at,
            modified_at=mod_at,
            references=safe_refs,
            affected_ranges=deduped_ranges,
            provenance=provenance,
        ),
        False,
    )


def parse_osv_json_records(
    records: Iterable[Any],
    *,
    feed_key: str,
    source_url: str,
    allowed_ecosystems: frozenset[str] | None = None,
    fetched_at: datetime | None = None,
) -> ParseBatchResult:
    """Parse an iterable of OSV JSON records with deduplication and malformed tracking."""
    batch = ParseBatchResult()
    seen_ids: set[str] = set()
    ts = fetched_at or datetime.now(UTC)
    for rec in records:
        advisory, is_malformed = parse_osv_record(
            rec,
            feed_key=feed_key,
            source_url=source_url,
            allowed_ecosystems=allowed_ecosystems,
            fetched_at=ts,
        )
        if is_malformed:
            batch.malformed_count += 1
            continue
        if advisory is None:
            batch.skipped_scope_count += 1
            continue
        if advisory.advisory_id in seen_ids:
            batch.duplicate_count += 1
            continue
        seen_ids.add(advisory.advisory_id)
        batch.advisories.append(advisory)
    return batch


def parse_osv_zip_bytes(
    raw_zip: bytes,
    *,
    feed_key: str,
    source_url: str,
    allowed_ecosystems: frozenset[str] | None = None,
    target_ids: set[str] | None = None,
    max_decompressed_bytes: int = 96 * 1024 * 1024,
    fetched_at: datetime | None = None,
) -> ParseBatchResult:
    """Parse an OSV ecosystem ``all.zip`` archive safely with zip-bomb caps and deduplication."""
    batch = ParseBatchResult()
    seen_ids: set[str] = set()
    ts = fetched_at or datetime.now(UTC)
    for filename, raw_entry in safe_iter_zip_entries(
        raw_zip, max_total_uncompressed_bytes=max_decompressed_bytes
    ):
        if not filename.lower().endswith(".json"):
            continue
        if target_ids is not None:
            entry_stem = filename.rsplit("/", 1)[-1].removesuffix(".json")
            if filename not in target_ids and entry_stem not in target_ids:
                continue
        try:
            decoded = json.loads(raw_entry.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            batch.malformed_count += 1
            continue
        advisory, is_malformed = parse_osv_record(
            decoded,
            feed_key=feed_key,
            source_url=source_url,
            allowed_ecosystems=allowed_ecosystems,
            fetched_at=ts,
        )
        if is_malformed:
            batch.malformed_count += 1
            continue
        if advisory is None:
            batch.skipped_scope_count += 1
            continue
        if advisory.advisory_id in seen_ids:
            batch.duplicate_count += 1
            continue
        seen_ids.add(advisory.advisory_id)
        batch.advisories.append(advisory)
    return batch
