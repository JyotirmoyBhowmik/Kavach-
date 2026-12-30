"""Microsoft Security Response Center (MSRC) Security Update Guide v3.0 CVRF/CSAF parser."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from app.services.cvss import vendor_cvss_metadata
from app.services.kb.types import (
    NormalizedAdvisory,
    NormalizedAffectedRange,
    NormalizedProvenance,
    ParseBatchResult,
    canonical_cve,
    deduplicate_ranges,
    parse_iso_datetime,
    sanitize_http_urls,
    severity_from_cvss,
    sha256_canonical_json,
)

_KB_PATTERN = re.compile(r"\b(?:KB)?(\d{6,8})\b", re.IGNORECASE)
_WIN_SLUG_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"Windows\s+11.*?(\d{2}H\d)", re.IGNORECASE), "windows:11_{}"),
    (re.compile(r"Windows\s+10.*?(\d{2}H\d)", re.IGNORECASE), "windows:10_{}"),
    (re.compile(r"Windows\s+Server\s+(\d{4}(?:\s+R2)?)", re.IGNORECASE), "windows:server_{}"),
    (re.compile(r"Windows\s+11", re.IGNORECASE), "windows:11"),
    (re.compile(r"Windows\s+10", re.IGNORECASE), "windows:10"),
)


def _normalize_windows_distro(product_name: str) -> str:
    for pat, template in _WIN_SLUG_RULES:
        m = pat.search(product_name)
        if m:
            if m.groups():
                slug = re.sub(r"\s+", "_", m.group(1).strip().lower())
                return template.format(slug)
            return template
    return "windows"


def _windows_distro_matches(distro: str, allowed: frozenset[str]) -> bool:
    if "windows" in allowed or distro in allowed:
        return True
    # Allow family-level scope entries (e.g. "windows:11") to match release-specific MSRC slugs
    # (e.g. "windows:11_24h2", "windows:11_25h2") while keeping explicit tags strict.
    for family in ("windows:11", "windows:10", "windows:server"):
        if family in allowed and distro.startswith(f"{family}_"):
            return True
    return False


def _extract_kb_id(raw_text: str) -> str | None:
    m = _KB_PATTERN.search(raw_text or "")
    return f"KB{m.group(1)}" if m else None


def parse_msrc_updates_index(
    payload: Any,
    *,
    since_modified: datetime | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Parse ``GET /cvrf/v3.0/updates`` JSON index returning ordered MSRC release entries."""
    items_raw = (
        payload.get("value")
        if isinstance(payload, dict) and isinstance(payload.get("value"), list)
        else payload if isinstance(payload, list) else None
    )
    if not isinstance(items_raw, list):
        return [], 1

    releases: list[dict[str, Any]] = []
    malformed = 0
    seen: set[str] = set()
    for row in items_raw:
        if not isinstance(row, dict):
            malformed += 1
            continue
        rid = str(row.get("ID") or "").strip()
        cur_dt = parse_iso_datetime(row.get("CurrentReleaseDate"))
        if not rid or len(rid) > 32:
            malformed += 1
            continue
        if rid in seen:
            continue
        seen.add(rid)
        if since_modified is not None and cur_dt is not None and cur_dt <= since_modified:
            continue
        releases.append(
            {
                "id": rid,
                "alias": str(row.get("Alias") or rid),
                "title": str(row.get("DocumentTitle") or rid),
                "current_release_date": cur_dt,
                "initial_release_date": parse_iso_datetime(row.get("InitialReleaseDate")),
                "cvrf_url": str(
                    row.get("CvrfUrl") or f"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{rid}"
                ),
            }
        )
    releases.sort(
        key=lambda r: (
            r["initial_release_date"]
            or r["current_release_date"]
            or datetime.min.replace(tzinfo=UTC),
            r["id"],
        )
    )
    return releases, malformed


def _collect_cvrf_product_names(product_tree: dict[str, Any]) -> dict[str, str]:
    mapping: dict[str, str] = {}

    def _walk_branch(node: Any) -> None:
        if not isinstance(node, dict):
            return
        for prod in node.get("FullProductName") or []:
            if isinstance(prod, dict) and prod.get("ProductID") and prod.get("Value"):
                mapping[str(prod["ProductID"]).strip()] = str(prod["Value"]).strip()
        for child in node.get("Branch") or []:
            _walk_branch(child)

    for fp in product_tree.get("FullProductName") or []:
        if isinstance(fp, dict) and fp.get("ProductID") and fp.get("Value"):
            mapping[str(fp["ProductID"]).strip()] = str(fp["Value"]).strip()
    for br in product_tree.get("Branch") or []:
        _walk_branch(br)
    return mapping


def parse_msrc_cvrf_json(
    payload: Any,
    *,
    allowed_windows_distros: frozenset[str] | None = None,
    feed_key: str = "msrc:cvrf",
    source_url: str = "https://api.msrc.microsoft.com/cvrf/v3.0/updates",
    fetched_at: datetime | None = None,
) -> ParseBatchResult:
    """Parse an MSRC v3.0 CVRF JSON document mapping CVEs -> Windows ProductTree + KB articles."""
    batch = ParseBatchResult()
    if not isinstance(payload, dict) or not isinstance(payload.get("Vulnerability"), list):
        batch.malformed_count += 1
        return batch

    doc_tracking = (
        payload.get("DocumentTracking") if isinstance(payload.get("DocumentTracking"), dict) else {}
    )
    release_id = (
        str(
            (doc_tracking.get("Identification") or {}).get("ID")
            if isinstance(doc_tracking.get("Identification"), dict)
            else ""
        ).strip()
        or "MSRC"
    )
    pub_at = parse_iso_datetime(doc_tracking.get("InitialReleaseDate"))
    mod_at = parse_iso_datetime(doc_tracking.get("CurrentReleaseDate")) or pub_at
    product_tree = (
        payload.get("ProductTree") if isinstance(payload.get("ProductTree"), dict) else {}
    )
    products_by_id = _collect_cvrf_product_names(product_tree)

    ts = fetched_at or datetime.now(UTC)
    seen_cves: set[str] = set()

    for vuln in payload["Vulnerability"]:
        if not isinstance(vuln, dict):
            batch.malformed_count += 1
            continue
        cve_id = canonical_cve(str(vuln.get("CVE") or ""))
        if not cve_id:
            batch.malformed_count += 1
            continue
        if cve_id in seen_cves:
            batch.duplicate_count += 1
            continue
        seen_cves.add(cve_id)

        title_obj = vuln.get("Title") if isinstance(vuln.get("Title"), dict) else {}
        title = str(title_obj.get("Value") or vuln.get("Title") or cve_id).strip()[:300] or cve_id
        notes_text = []
        for n in vuln.get("Notes") or []:
            if isinstance(n, dict) and n.get("Value"):
                notes_text.append(str(n["Value"]).strip())
        summary = "\n\n".join(notes_text)[:4000] if notes_text else None

        cvss_score: float | None = None
        cvss_vector: str | None = None
        for score_set in vuln.get("CVSSScoreSets") or []:
            if not isinstance(score_set, dict):
                continue
            try:
                sc = float(score_set.get("BaseScore"))
                if 0.0 <= sc <= 10.0:
                    cvss_score = sc
            except (TypeError, ValueError):
                pass
            if score_set.get("Vector"):
                cvss_vector = str(score_set["Vector"]).strip()[:128]
            if cvss_score is not None:
                break

        raw_sev = ""
        for threat in vuln.get("Threats") or []:
            if isinstance(threat, dict) and threat.get("Type") == 3:
                desc = threat.get("Description")
                if isinstance(desc, dict) and desc.get("Value"):
                    raw_sev = str(desc["Value"]).strip()
                    break

        cwe: str | None = None
        for cw in vuln.get("CWE") or []:
            if isinstance(cw, dict) and cw.get("ID"):
                val = str(cw["ID"]).strip().upper()
                if val.startswith("CWE-"):
                    cwe = val[:64]
                    break

        ranges: list[NormalizedAffectedRange] = []
        refs: list[str] = [f"https://msrc.microsoft.com/update-guide/vulnerability/{cve_id}"]
        saw_product_match = allowed_windows_distros is None

        for rem in vuln.get("Remediations") or []:
            if not isinstance(rem, dict):
                continue
            # Type 2 = Vendor Fix (KB)
            if rem.get("Type") not in (2, "Vendor Fix"):
                continue
            desc = rem.get("Description") if isinstance(rem.get("Description"), dict) else {}
            kb_id = _extract_kb_id(str(desc.get("Value") or ""))
            if rem.get("URL"):
                refs.append(str(rem["URL"]))
            fixed_build = str(rem.get("FixedBuild") or "").strip()[:128] or None
            supercedence = str(rem.get("Supercedence") or "").strip()
            superceded_kb = _extract_kb_id(supercedence) if supercedence else None
            kb_tuple = tuple(k for k in (kb_id, superceded_kb) if k)

            for pid in rem.get("ProductID") or []:
                pid_str = str(pid).strip()
                prod_name = products_by_id.get(pid_str, pid_str)
                distro = _normalize_windows_distro(prod_name)
                if allowed_windows_distros is not None and not _windows_distro_matches(
                    distro, allowed_windows_distros
                ):
                    continue
                saw_product_match = True
                ranges.append(
                    NormalizedAffectedRange(
                        ecosystem="windows_update",
                        distro=distro,
                        package_name=prod_name.lower()[:255],
                        range_type="MSRC_KB",
                        fixed_version=fixed_build,
                        status="fixed" if kb_tuple or fixed_build else "affected",
                        kb_article_ids=kb_tuple,
                        target_products=(prod_name,),
                    )
                )

        if not saw_product_match and not ranges:
            batch.skipped_scope_count += 1
            continue

        deduped_ranges, dup_cnt = deduplicate_ranges(ranges)
        batch.duplicate_count += dup_cnt
        vendor_cvss = vendor_cvss_metadata(
            score=cvss_score,
            vector=cvss_vector,
            source="vendor:msrc",
            retrieved_at=ts,
        )
        batch.advisories.append(
            NormalizedAdvisory(
                advisory_id=cve_id,
                source="msrc",
                title=title,
                summary=summary,
                severity=severity_from_cvss(vendor_cvss.base_score, raw_sev),
                cvss_score=vendor_cvss.base_score,
                cvss_vector=vendor_cvss.vector,
                cvss_version=vendor_cvss.version,
                cvss_source=vendor_cvss.source,
                cvss_retrieved_at=vendor_cvss.retrieved_at,
                cvss_status=vendor_cvss.status,
                cvss_mismatch=vendor_cvss.mismatch,
                cvss_calculated_score=vendor_cvss.calculated_score,
                distro_severity=raw_sev.lower()[:32] if raw_sev else None,
                distro_severity_source="msrc_severity" if raw_sev else None,
                cwe=cwe,
                aliases=(cve_id, release_id),
                cve_ids=(cve_id,),
                published_at=pub_at,
                modified_at=mod_at,
                references=tuple(sanitize_http_urls(refs)),
                affected_ranges=deduped_ranges,
                provenance=NormalizedProvenance(
                    source="msrc",
                    source_record_id=f"{release_id}:{cve_id}",
                    feed_key=feed_key,
                    source_url=source_url,
                    source_license="Microsoft-MSRC-Security-Update-Guide",
                    payload_sha256=sha256_canonical_json(vuln),
                    source_published_at=pub_at,
                    source_modified_at=mod_at,
                    fetched_at=ts,
                    raw_metadata={"release_id": release_id},
                ),
            )
        )
    return batch
