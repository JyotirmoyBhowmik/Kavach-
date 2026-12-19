"""NVD CVE 2.0, CISA KEV, and FIRST EPSS bulk gzipped CSV parsers."""

from __future__ import annotations

import csv
import io
from datetime import UTC, datetime
from typing import Any

from app.services.kb.types import (
    NormalizedAdvisory,
    NormalizedProvenance,
    ParseBatchResult,
    canonical_cve,
    parse_iso_date,
    parse_iso_datetime,
    safe_decompress_gzip,
    sanitize_http_urls,
    severity_from_cvss,
    sha256_canonical_json,
)


def parse_nvd_cve_20_payload(
    payload: Any,
    *,
    feed_key: str = "nvd:cve2",
    source_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0",
    fetched_at: datetime | None = None,
) -> ParseBatchResult:
    """Parse an NVD CVE 2.0 JSON payload handling malformed items and duplicate CVE IDs cleanly."""
    batch = ParseBatchResult()
    if not isinstance(payload, dict):
        batch.malformed_count += 1
        return batch
    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list):
        batch.malformed_count += 1
        return batch

    ts = fetched_at or datetime.now(UTC)
    seen_cves: set[str] = set()
    batch.feed_metadata = {
        "total_results": int(payload.get("totalResults") or 0),
        "start_index": int(payload.get("startIndex") or 0),
    }

    for wrapper in vulns:
        if not isinstance(wrapper, dict):
            batch.malformed_count += 1
            continue
        cve_obj = wrapper.get("cve") if isinstance(wrapper.get("cve"), dict) else wrapper
        if not isinstance(cve_obj, dict):
            batch.malformed_count += 1
            continue
        cve_id = canonical_cve(str(cve_obj.get("id") or ""))
        if not cve_id:
            batch.malformed_count += 1
            continue
        if cve_id in seen_cves:
            batch.duplicate_count += 1
            continue
        seen_cves.add(cve_id)

        description: str | None = None
        for desc in cve_obj.get("descriptions") or []:
            if isinstance(desc, dict) and desc.get("lang") == "en" and desc.get("value"):
                description = str(desc["value"]).strip()
                break
        if description is None:
            for desc in cve_obj.get("descriptions") or []:
                if isinstance(desc, dict) and desc.get("value"):
                    description = str(desc["value"]).strip()
                    break

        metrics = cve_obj.get("metrics") if isinstance(cve_obj.get("metrics"), dict) else {}
        cvss_score: float | None = None
        cvss_vector: str | None = None
        raw_sev: str | None = None
        for metric_key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(metric_key)
            if not isinstance(entries, list) or not entries:
                continue
            chosen = next(
                (e for e in entries if isinstance(e, dict) and e.get("type") == "Primary"),
                entries[0],
            )
            if not isinstance(chosen, dict):
                continue
            cvss_data = chosen.get("cvssData") if isinstance(chosen.get("cvssData"), dict) else {}
            base_score = cvss_data.get("baseScore")
            if base_score is not None:
                try:
                    parsed_score = float(base_score)
                    if 0.0 <= parsed_score <= 10.0:
                        cvss_score = parsed_score
                except (TypeError, ValueError):
                    pass
            if cvss_data.get("vectorString"):
                cvss_vector = str(cvss_data["vectorString"]).strip()[:128]
            raw_sev = str(
                cvss_data.get("baseSeverity") or chosen.get("baseSeverity") or ""
            ).strip()
            if cvss_score is not None:
                break

        cwe: str | None = None
        for weakness in cve_obj.get("weaknesses") or []:
            if not isinstance(weakness, dict):
                continue
            for wdesc in weakness.get("description") or []:
                if isinstance(wdesc, dict) and wdesc.get("value"):
                    val = str(wdesc["value"]).strip().upper()
                    if val.startswith("CWE-"):
                        cwe = val[:64]
                        break
            if cwe:
                break

        refs = sanitize_http_urls(
            [
                str(r.get("url") or "")
                for r in (cve_obj.get("references") or [])
                if isinstance(r, dict) and r.get("url")
            ]
        )
        short = (description or cve_id).splitlines()[0].strip()
        title = short[:297] + "..." if len(short) > 300 else (short or cve_id)
        pub_at = parse_iso_datetime(cve_obj.get("published"))
        mod_at = parse_iso_datetime(cve_obj.get("lastModified"))

        batch.advisories.append(
            NormalizedAdvisory(
                advisory_id=cve_id,
                source="nvd",
                title=title,
                summary=description,
                severity=severity_from_cvss(cvss_score, raw_sev),
                cvss_score=cvss_score,
                cvss_vector=cvss_vector,
                cwe=cwe,
                aliases=(cve_id,),
                cve_ids=(cve_id,),
                published_at=pub_at,
                modified_at=mod_at,
                references=tuple(refs),
                provenance=NormalizedProvenance(
                    source="nvd",
                    source_record_id=cve_id,
                    feed_key=feed_key,
                    source_url=source_url,
                    source_license="US-Government-Public-Domain",
                    payload_sha256=sha256_canonical_json(cve_obj),
                    source_published_at=pub_at,
                    source_modified_at=mod_at,
                    fetched_at=ts,
                    raw_metadata={"vuln_status": str(cve_obj.get("vulnStatus") or "")},
                ),
            )
        )
    return batch


def parse_cisa_kev_payload(
    payload: Any,
    *,
    feed_key: str = "cisa_kev",
    source_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    fetched_at: datetime | None = None,
) -> ParseBatchResult:
    """Parse CISA Known Exploited Vulnerabilities JSON catalog safely."""
    batch = ParseBatchResult()
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        batch.malformed_count += 1
        return batch

    ts = fetched_at or datetime.now(UTC)
    seen_cves: set[str] = set()
    batch.feed_metadata = {
        "catalog_version": str(payload.get("catalogVersion") or ""),
        "date_released": str(payload.get("dateReleased") or ""),
    }

    for raw in payload["vulnerabilities"]:
        if not isinstance(raw, dict):
            batch.malformed_count += 1
            continue
        cve_id = canonical_cve(str(raw.get("cveID") or raw.get("cve_id") or ""))
        if not cve_id:
            batch.malformed_count += 1
            continue
        if cve_id in seen_cves:
            batch.duplicate_count += 1
            continue
        seen_cves.add(cve_id)

        cwes = raw.get("cwes") or []
        cwe = (
            str(cwes[0]).strip().upper()[:64]
            if isinstance(cwes, list) and cwes and str(cwes[0]).strip().upper().startswith("CWE-")
            else None
        )
        title = str(raw.get("vulnerabilityName") or cve_id).strip()[:300] or cve_id
        summary = str(raw.get("shortDescription") or "").strip() or None
        date_added = parse_iso_date(raw.get("dateAdded"))
        due_date = parse_iso_date(raw.get("dueDate"))
        ransom = str(raw.get("knownRansomwareCampaignUse") or "").strip()[:32] or None
        pub_dt = datetime(date_added.year, date_added.month, date_added.day, tzinfo=UTC) if date_added else None

        batch.advisories.append(
            NormalizedAdvisory(
                advisory_id=cve_id,
                source="cisa_kev",
                title=title,
                summary=summary,
                severity="high",
                cwe=cwe,
                is_kev=True,
                kev_date_added=date_added,
                kev_due_date=due_date,
                kev_ransomware_use=ransom,
                aliases=(cve_id,),
                cve_ids=(cve_id,),
                published_at=pub_dt,
                modified_at=pub_dt,
                references=tuple(sanitize_http_urls([f"https://nvd.nist.gov/vuln/detail/{cve_id}"])),
                provenance=NormalizedProvenance(
                    source="cisa_kev",
                    source_record_id=cve_id,
                    feed_key=feed_key,
                    source_url=source_url,
                    source_license="US-Government-Public-Domain",
                    payload_sha256=sha256_canonical_json(raw),
                    source_published_at=pub_dt,
                    source_modified_at=pub_dt,
                    fetched_at=ts,
                    raw_metadata={
                        "vendor_project": str(raw.get("vendorProject") or ""),
                        "product": str(raw.get("product") or ""),
                        "required_action": str(raw.get("requiredAction") or ""),
                    },
                ),
            )
        )
    return batch


def parse_epss_csv_bytes(
    raw_bytes: bytes,
    *,
    is_gzip: bool = True,
    feed_key: str = "epss:csv",
    source_url: str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
    max_decompressed_bytes: int = 64 * 1024 * 1024,
) -> tuple[dict[str, tuple[float, float]], dict[str, str], int, int]:
    """Parse FIRST EPSS daily gzipped or plain CSV feed.

    Returns ``(scores_by_cve, metadata, malformed_count, duplicate_count)``.
    """
    payload_bytes = (
        safe_decompress_gzip(raw_bytes, max_output_bytes=max_decompressed_bytes)
        if is_gzip
        else raw_bytes
    )
    text = payload_bytes.decode("utf-8", errors="replace")
    scores: dict[str, tuple[float, float]] = {}
    metadata: dict[str, str] = {}
    malformed = 0
    duplicates = 0

    lines = text.splitlines()
    data_lines: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            # e.g. #model_version:v2025.03.14,score_date:2026-04-01T12:00:00+0000
            for part in stripped.lstrip("#").split(","):
                if ":" in part:
                    k, v = part.split(":", 1)
                    metadata[k.strip()] = v.strip()
            continue
        data_lines.append(stripped)

    reader = csv.reader(io.StringIO("\n".join(data_lines)))
    for row in reader:
        if len(row) != 3:
            malformed += 1
            continue
        if row[0].strip().lower() == "cve":
            continue
        cve_id = canonical_cve(row[0])
        if not cve_id:
            malformed += 1
            continue
        try:
            epss_val = float(row[1].strip())
            pct_val = float(row[2].strip())
        except ValueError:
            malformed += 1
            continue
        if not (0.0 <= epss_val <= 1.0 and 0.0 <= pct_val <= 1.0):
            malformed += 1
            continue
        if cve_id in scores:
            duplicates += 1
            continue
        scores[cve_id] = (epss_val, pct_val)

    return scores, metadata, malformed, duplicates
