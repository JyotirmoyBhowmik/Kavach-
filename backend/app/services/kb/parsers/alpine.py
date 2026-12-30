"""Alpine Linux SecDB JSON feed parser."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.services.kb.types import (
    NormalizedAdvisory,
    NormalizedAffectedRange,
    NormalizedProvenance,
    ParseBatchResult,
    canonical_cve,
    deduplicate_ranges,
    sanitize_http_urls,
    sha256_canonical_json,
)


def parse_alpine_secdb_payload(
    payload: Any,
    *,
    allowed_branches: frozenset[str] | None = None,
    feed_key: str = "alpine:secdb",
    source_url: str = "https://secdb.alpinelinux.org/",
    fetched_at: datetime | None = None,
) -> ParseBatchResult:
    """Parse an Alpine SecDB ``v<MAJOR>.<MINOR>/<repo>.json`` feed safely."""
    batch = ParseBatchResult()
    if not isinstance(payload, dict) or not isinstance(payload.get("packages"), list):
        batch.malformed_count += 1
        return batch

    raw_distro_ver = str(payload.get("distroversion") or "").strip().lstrip("v").lower()
    reponame = str(payload.get("reponame") or "main").strip().lower()
    if not raw_distro_ver:
        batch.malformed_count += 1
        return batch
    if allowed_branches is not None and raw_distro_ver not in allowed_branches:
        batch.skipped_scope_count += len(payload["packages"])
        return batch

    ts = fetched_at or datetime.now(UTC)
    distro = f"alpine:{raw_distro_ver}"
    eco = f"apk:{distro}"
    batch.feed_metadata = {"distroversion": raw_distro_ver, "reponame": reponame}

    by_cve: dict[str, dict[str, Any]] = {}
    for entry in payload["packages"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("pkg"), dict):
            batch.malformed_count += 1
            continue
        pkg = entry["pkg"]
        pkg_name = str(pkg.get("name") or "").strip().lower()[:255]
        secfixes = pkg.get("secfixes")
        if not pkg_name or not isinstance(secfixes, dict):
            batch.malformed_count += 1
            continue

        for fixed_ver_raw, cve_list in secfixes.items():
            fixed_ver = str(fixed_ver_raw or "").strip()[:128]
            if not fixed_ver or not isinstance(cve_list, list):
                batch.malformed_count += 1
                continue
            for raw_cve in cve_list:
                # SecDB entries may occasionally append notes like "CVE-2024-1234 Note"
                cve_id = canonical_cve(str(raw_cve or ""))
                if not cve_id:
                    batch.malformed_count += 1
                    continue
                rng = NormalizedAffectedRange(
                    ecosystem=eco,
                    distro=distro,
                    package_name=pkg_name,
                    range_type="APK",
                    introduced_version="0",
                    fixed_version=fixed_ver,
                    status="fixed",
                    target_products=(f"{reponame}/{pkg_name}",),
                )
                bucket = by_cve.setdefault(cve_id, {"ranges": [], "raw": []})
                bucket["ranges"].append(rng)
                bucket["raw"].append({"pkg": pkg_name, "fixed": fixed_ver, "repo": reponame})

    for cve_id, bucket in sorted(by_cve.items()):
        deduped_ranges, dup_cnt = deduplicate_ranges(bucket["ranges"])
        batch.duplicate_count += dup_cnt
        if not deduped_ranges:
            continue
        batch.advisories.append(
            NormalizedAdvisory(
                advisory_id=cve_id,
                source="alpine",
                title=f"{cve_id} in Alpine Linux {raw_distro_ver} ({reponame})",
                severity="medium",
                cvss_score=None,
                cvss_status="pending",
                distro_severity=None,
                distro_severity_source=None,
                aliases=(cve_id,),
                cve_ids=(cve_id,),
                references=tuple(
                    sanitize_http_urls([f"https://nvd.nist.gov/vuln/detail/{cve_id}"])
                ),
                affected_ranges=deduped_ranges,
                provenance=NormalizedProvenance(
                    source="alpine",
                    source_record_id=cve_id,
                    feed_key=feed_key,
                    source_url=source_url,
                    source_license="MIT-Alpine-SecDB",
                    payload_sha256=sha256_canonical_json(bucket["raw"]),
                    fetched_at=ts,
                    raw_metadata={"reponame": reponame, "distroversion": raw_distro_ver},
                ),
            )
        )
    return batch
