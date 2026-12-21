"""Red Hat CSAF v2.0 and Rocky Linux Apollo Errata CSAF/OVAL feed parsers."""

from __future__ import annotations

import csv
import io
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

_RHEL_PRODUCT_MAJOR_RE = re.compile(r"(?:Enterprise Linux|RHEL|el)(\d+)", re.IGNORECASE)
_ROCKY_PRODUCT_MAJOR_RE = re.compile(r"(?:Rocky Linux|Rocky|RL|el)(\d+)", re.IGNORECASE)
_RPM_ARCHES: tuple[str, ...] = ("x86_64", "aarch64", "noarch", "s390x", "ppc64le", "i686")


def parse_csaf_changes_csv(
    csv_text: str,
    *,
    since_watermark: datetime | None = None,
) -> tuple[list[tuple[datetime, str]], int]:
    """Parse Red Hat CSAF v2 ``changes.csv`` index returning safe relative advisory JSON paths."""
    rows_out: list[tuple[datetime, str]] = []
    malformed = 0
    reader = csv.reader(io.StringIO(csv_text or ""))
    for row in reader:
        if not row or len(row) < 2:
            if row and any(c.strip() for c in row):
                malformed += 1
            continue
        raw_cell = row[0].strip()
        ts_raw = row[1].strip()
        if raw_cell.lower() in ("path", "file") and ts_raw.lower() in ("timestamp", "modified"):
            continue
        if ".." in raw_cell or raw_cell.startswith("/") or "\\" in raw_cell:
            malformed += 1
            continue
        path_raw = raw_cell.removeprefix("./")
        dt = parse_iso_datetime(ts_raw)
        if dt is None or not path_raw.endswith(".json") or path_raw.startswith("/"):
            malformed += 1
            continue
        if since_watermark is not None and dt <= since_watermark:
            continue
        rows_out.append((dt, path_raw))
    rows_out.sort(key=lambda pair: pair[0])
    return rows_out, malformed


def _split_rpm_nvra(raw: str) -> tuple[str, str | None, str | None]:
    """Parse ``pkg-1.2.3-4.el9.x86_64`` or ``pkg-0:1.2.3-4.el9.x86_64`` into ``(name, evr, arch)``."""
    cleaned = raw.strip()
    arch: str | None = None
    for candidate in _RPM_ARCHES:
        suffix = f".{candidate}"
        if cleaned.endswith(suffix):
            arch = candidate
            cleaned = cleaned[: -len(suffix)]
            break
    if cleaned.endswith(".rpm"):
        cleaned = cleaned[:-4]
    parts = cleaned.rsplit("-", 2)
    if len(parts) == 3 and parts[0]:
        return parts[0].lower(), f"{parts[1]}-{parts[2]}", arch
    return cleaned.lower()[:255], None, arch


def _index_csaf_product_tree(
    product_tree: dict[str, Any],
    *,
    vendor_source: str,
) -> dict[str, dict[str, Any]]:
    """Walk CSAF ``product_tree`` branches & relationships mapping ``product_id`` -> package/distro metadata."""
    branch_products: dict[str, dict[str, Any]] = {}

    def _walk_branch(node: Any, ctx: dict[str, Any]) -> None:
        if not isinstance(node, dict):
            return
        cat = str(node.get("category") or "").strip().lower()
        name = str(node.get("name") or "").strip()
        next_ctx = dict(ctx)
        if cat == "architecture" and name:
            next_ctx["arch"] = name.lower()
        elif cat == "product_version" and name:
            m = (
                _ROCKY_PRODUCT_MAJOR_RE.search(name)
                if vendor_source == "rocky"
                else _RHEL_PRODUCT_MAJOR_RE.search(name)
            )
            if m:
                next_ctx["major"] = m.group(1)
        elif cat == "product_family" and name and "major" not in next_ctx:
            m = (
                _ROCKY_PRODUCT_MAJOR_RE.search(name)
                if vendor_source == "rocky"
                else _RHEL_PRODUCT_MAJOR_RE.search(name)
            )
            if m:
                next_ctx["major"] = m.group(1)

        product = node.get("product")
        if isinstance(product, dict):
            pid = str(product.get("product_id") or "").strip()
            pname = str(product.get("name") or name).strip()
            if pid:
                info = dict(next_ctx)
                info["product_name"] = pname
                if "major" not in info:
                    m = (
                        _ROCKY_PRODUCT_MAJOR_RE.search(f"{pid} {pname}")
                        if vendor_source == "rocky"
                        else _RHEL_PRODUCT_MAJOR_RE.search(f"{pid} {pname}")
                    )
                    if m:
                        info["major"] = m.group(1)
                branch_products[pid] = info

        for child in node.get("branches") or []:
            _walk_branch(child, next_ctx)

    for top_branch in product_tree.get("branches") or []:
        _walk_branch(top_branch, {})

    for full_prod in product_tree.get("full_product_names") or []:
        if not isinstance(full_prod, dict):
            continue
        pid = str(full_prod.get("product_id") or "").strip()
        pname = str(full_prod.get("name") or "").strip()
        if pid and pid not in branch_products:
            m = (
                _ROCKY_PRODUCT_MAJOR_RE.search(f"{pid} {pname}")
                if vendor_source == "rocky"
                else _RHEL_PRODUCT_MAJOR_RE.search(f"{pid} {pname}")
            )
            branch_products[pid] = {
                "product_name": pname,
                "major": m.group(1) if m else None,
            }

    for rel in product_tree.get("relationships") or []:
        if not isinstance(rel, dict):
            continue
        full = rel.get("full_product_name")
        if not isinstance(full, dict):
            continue
        full_id = str(full.get("product_id") or "").strip()
        full_name = str(full.get("name") or "").strip()
        pref = str(rel.get("product_reference") or "").strip()
        relates_to = str(rel.get("relates_to_product_reference") or "").strip()
        base_meta = dict(branch_products.get(relates_to, {}))
        pkg_meta = dict(branch_products.get(pref, {}))
        major = base_meta.get("major") or pkg_meta.get("major")
        if not major:
            m = (
                _ROCKY_PRODUCT_MAJOR_RE.search(f"{relates_to} {full_id} {full_name}")
                if vendor_source == "rocky"
                else _RHEL_PRODUCT_MAJOR_RE.search(f"{relates_to} {full_id} {full_name}")
            )
            major = m.group(1) if m else None
        if full_id:
            branch_products[full_id] = {
                "product_name": pkg_meta.get("product_name") or full_name or pref,
                "major": major,
                "arch": pkg_meta.get("arch") or base_meta.get("arch"),
            }

    return branch_products


def parse_csaf_v2_payload(
    payload: Any,
    *,
    vendor_source: str,
    allowed_major_versions: frozenset[str] | None = None,
    feed_key: str | None = None,
    source_url: str = "https://security.access.redhat.com/data/csaf/v2/advisories/",
    fetched_at: datetime | None = None,
) -> ParseBatchResult:
    """Parse a CSAF v2.0 advisory document (Red Hat RHSA/RHBA or Rocky Linux RLSA)."""
    batch = ParseBatchResult()
    if not isinstance(payload, dict) or not isinstance(payload.get("document"), dict):
        batch.malformed_count += 1
        return batch

    doc = payload["document"]
    tracking = doc.get("tracking") if isinstance(doc.get("tracking"), dict) else {}
    advisory_id = str(tracking.get("id") or "").strip().upper()[:96]
    if not advisory_id:
        batch.malformed_count += 1
        return batch

    title = str(doc.get("title") or advisory_id).strip()[:300] or advisory_id
    notes = doc.get("notes") or []
    summary_parts: list[str] = []
    if isinstance(notes, list):
        for note in notes:
            if isinstance(note, dict) and note.get("text"):
                summary_parts.append(str(note["text"]).strip())
    summary = "\n\n".join(summary_parts)[:4000] if summary_parts else None

    agg_sev = ""
    if isinstance(doc.get("aggregate_severity"), dict):
        agg_sev = str(doc["aggregate_severity"].get("text") or "").strip()

    refs = sanitize_http_urls(
        [
            str(r.get("url") or "")
            for r in (doc.get("references") or [])
            if isinstance(r, dict) and r.get("url")
        ]
    )
    pub_at = parse_iso_datetime(tracking.get("initial_release_date"))
    mod_at = parse_iso_datetime(tracking.get("current_release_date")) or pub_at

    product_tree = payload.get("product_tree") if isinstance(payload.get("product_tree"), dict) else {}
    product_index = _index_csaf_product_tree(product_tree, vendor_source=vendor_source)

    distro_prefix = "rocky" if vendor_source == "rocky" else "rhel"
    cves: list[str] = []
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cwe: str | None = None
    ranges: list[NormalizedAffectedRange] = []
    saw_major_match = allowed_major_versions is None

    for vuln in payload.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            batch.malformed_count += 1
            continue
        cve = canonical_cve(str(vuln.get("cve") or ""))
        if cve:
            cves.append(cve)
        if cwe is None and isinstance(vuln.get("cwe"), dict):
            raw_cwe = str(vuln["cwe"].get("id") or "").strip().upper()
            if raw_cwe.startswith("CWE-"):
                cwe = raw_cwe[:64]

        for score_obj in vuln.get("scores") or []:
            if not isinstance(score_obj, dict):
                continue
            cvss3 = score_obj.get("cvss_v3")
            if isinstance(cvss3, dict) and cvss_score is None:
                try:
                    sc = float(cvss3["baseScore"])
                    if 0.0 <= sc <= 10.0:
                        cvss_score = sc
                except (KeyError, TypeError, ValueError):
                    pass
                if cvss3.get("vectorString"):
                    cvss_vector = str(cvss3["vectorString"]).strip()[:128]

        pstatus = vuln.get("product_status") if isinstance(vuln.get("product_status"), dict) else {}
        for status_key, mapped_status in (
            ("fixed", "fixed"),
            ("known_affected", "affected"),
            ("known_not_affected", "unaffected"),
            ("wont_fix", "wont_fix"),
        ):
            pid_list = pstatus.get(status_key) or []
            if not isinstance(pid_list, list):
                continue
            for pid in pid_list:
                pid_str = str(pid or "").strip()
                meta = product_index.get(pid_str, {})
                major = meta.get("major")
                if allowed_major_versions is not None:
                    if not major or str(major) not in allowed_major_versions:
                        continue
                    saw_major_match = True

                raw_prod_name = str(meta.get("product_name") or pid_str)
                pkg_name, fixed_evr, arch = _split_rpm_nvra(raw_prod_name)
                if not pkg_name:
                    continue
                distro = f"{distro_prefix}:{major}" if major else distro_prefix
                eco = f"rpm:{distro}"
                ranges.append(
                    NormalizedAffectedRange(
                        ecosystem=eco,
                        distro=distro,
                        package_name=pkg_name,
                        package_arch=(meta.get("arch") or arch),
                        range_type="RPM",
                        introduced_version="0" if mapped_status in ("fixed", "affected") else None,
                        fixed_version=fixed_evr if mapped_status == "fixed" else None,
                        status=mapped_status,
                        target_products=(pid_str,),
                    )
                )

    if not saw_major_match and not ranges:
        batch.skipped_scope_count += 1
        return batch

    deduped_ranges, dup_cnt = deduplicate_ranges(ranges)
    batch.duplicate_count += dup_cnt
    dedup_cves = tuple(dict.fromkeys(cves))
    ts = fetched_at or datetime.now(UTC)
    source_license = (
        "CC-BY-4.0-Red-Hat-Security-Data"
        if vendor_source == "redhat"
        else "Rocky-Enterprise-Software-Foundation-Errata"
    )

    vendor_cvss = vendor_cvss_metadata(
        score=cvss_score,
        vector=cvss_vector,
        source=f"vendor:{vendor_source}",
        retrieved_at=ts,
    )
    batch.advisories.append(
        NormalizedAdvisory(
            advisory_id=advisory_id,
            source=vendor_source,
            title=title,
            summary=summary,
            severity=severity_from_cvss(vendor_cvss.base_score, agg_sev),
            cvss_score=vendor_cvss.base_score,
            cvss_vector=vendor_cvss.vector,
            cvss_version=vendor_cvss.version,
            cvss_source=vendor_cvss.source,
            cvss_retrieved_at=vendor_cvss.retrieved_at,
            cvss_status=vendor_cvss.status,
            cvss_mismatch=vendor_cvss.mismatch,
            cvss_calculated_score=vendor_cvss.calculated_score,
            distro_severity=agg_sev.lower()[:32] if agg_sev else None,
            distro_severity_source=f"{vendor_source}_severity" if agg_sev else None,
            cwe=cwe,
            aliases=dedup_cves,
            cve_ids=dedup_cves,
            published_at=pub_at,
            modified_at=mod_at,
            references=tuple(refs),
            affected_ranges=deduped_ranges,
            provenance=NormalizedProvenance(
                source=vendor_source,
                source_record_id=advisory_id,
                feed_key=feed_key or f"{vendor_source}:csaf",
                source_url=source_url,
                source_license=source_license,
                payload_sha256=sha256_canonical_json(payload),
                source_published_at=pub_at,
                source_modified_at=mod_at,
                fetched_at=ts,
            ),
        )
    )
    return batch
