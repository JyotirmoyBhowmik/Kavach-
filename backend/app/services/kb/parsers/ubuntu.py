"""Canonical Ubuntu Security Notices (OVAL XML / .bz2 and USN JSON) parsers."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.services.kb.types import (
    UBUNTU_VERSION_BY_CODENAME,
    KbFeedSecurityError,
    NormalizedAdvisory,
    NormalizedAffectedRange,
    NormalizedProvenance,
    ParseBatchResult,
    canonical_cve,
    deduplicate_ranges,
    parse_iso_datetime,
    safe_decompress_bz2,
    safe_xml_fromstring,
    sanitize_http_urls,
    severity_from_cvss,
    sha256_canonical_json,
)


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def parse_ubuntu_oval_bytes(
    raw_bytes: bytes,
    *,
    codename: str,
    is_bzip2: bool = False,
    feed_key: str | None = None,
    source_url: str | None = None,
    max_decompressed_bytes: int = 64 * 1024 * 1024,
    fetched_at: datetime | None = None,
) -> ParseBatchResult:
    """Parse Canonical Ubuntu OVAL XML (``com.ubuntu.<codename>.{usn,cve}.oval.xml(.bz2)``) safely without XXE."""
    batch = ParseBatchResult()
    codename_l = (codename or "").strip().lower()
    norm_ver = UBUNTU_VERSION_BY_CODENAME.get(codename_l, codename_l)
    distro = f"ubuntu:{norm_ver}"
    eco = f"deb:{distro}"
    f_key = feed_key or f"ubuntu:{codename_l}"
    s_url = (
        source_url
        or f"https://security-metadata.canonical.com/oval/com.ubuntu.{codename_l}.usn.oval.xml.bz2"
    )
    ts = fetched_at or datetime.now(UTC)

    try:
        xml_bytes = (
            safe_decompress_bz2(raw_bytes, max_output_bytes=max_decompressed_bytes)
            if is_bzip2
            else raw_bytes
        )
        root = safe_xml_fromstring(xml_bytes, max_bytes=max_decompressed_bytes)
    except (KbFeedSecurityError, OSError, EOFError, Exception) as exc:
        if isinstance(exc, KbFeedSecurityError):
            raise
        batch.malformed_count += 1
        return batch

    # Index dpkginfo_objects (id -> package name) and dpkginfo_states (id -> fixed evr)
    objects_by_id: dict[str, str] = {}
    states_by_id: dict[str, str] = {}
    tests_by_id: dict[str, tuple[str | None, str | None]] = {}

    for elem in root.iter():
        local = _strip_ns(elem.tag)
        eid = elem.attrib.get("id")
        if not eid:
            continue
        if local == "dpkginfo_object":
            for child in elem:
                if _strip_ns(child.tag) == "name" and child.text and child.text.strip():
                    objects_by_id[eid] = child.text.strip().lower()[:255]
        elif local == "dpkginfo_state":
            for child in elem:
                if _strip_ns(child.tag) == "evr" and child.text and child.text.strip():
                    states_by_id[eid] = child.text.strip()[:128]
        elif local == "dpkginfo_test":
            obj_ref: str | None = None
            state_ref: str | None = None
            for child in elem:
                c_tag = _strip_ns(child.tag)
                if c_tag == "object":
                    obj_ref = child.attrib.get("object_ref")
                elif c_tag == "state":
                    state_ref = child.attrib.get("state_ref")
            tests_by_id[eid] = (obj_ref, state_ref)

    seen_ids: set[str] = set()
    for elem in root.iter():
        if _strip_ns(elem.tag) != "definition":
            continue
        metadata = None
        criteria = None
        for child in elem:
            c_tag = _strip_ns(child.tag)
            if c_tag == "metadata":
                metadata = child
            elif c_tag == "criteria":
                criteria = child
        if metadata is None:
            batch.malformed_count += 1
            continue

        title = ""
        description: str | None = None
        refs: list[str] = []
        aliases: list[str] = []
        severity_raw = ""
        pub_at: datetime | None = None
        usn_id: str | None = None

        for mchild in metadata:
            mtag = _strip_ns(mchild.tag)
            if mtag == "title" and mchild.text:
                title = mchild.text.strip()
            elif mtag == "description" and mchild.text:
                description = mchild.text.strip()
            elif mtag == "reference":
                ref_id = (mchild.attrib.get("ref_id") or "").strip().upper()
                ref_url = (mchild.attrib.get("ref_url") or "").strip()
                if ref_id:
                    aliases.append(ref_id)
                    if ref_id.startswith("USN-"):
                        usn_id = ref_id
                if ref_url:
                    refs.append(ref_url)
            elif mtag == "advisory":
                for achild in mchild:
                    atag = _strip_ns(achild.tag)
                    if atag == "severity" and achild.text:
                        severity_raw = achild.text.strip()
                    elif atag == "issued":
                        date_str = achild.attrib.get("date") or ""
                        pub_at = (
                            parse_iso_datetime(f"{date_str}T00:00:00Z")
                            if len(date_str) == 10
                            else parse_iso_datetime(date_str)
                        )
                    elif atag == "cve" and achild.text:
                        c = canonical_cve(achild.text)
                        if c:
                            aliases.append(c)
                    elif atag == "ref" and achild.text:
                        refs.append(achild.text.strip())

        advisory_id = usn_id or next((a for a in aliases if a.startswith("CVE-")), None)
        if not advisory_id:
            def_id = (elem.attrib.get("id") or "").strip()
            c = canonical_cve(title) or canonical_cve(def_id)
            advisory_id = c or (title.split(" ", 1)[0].upper() if title else "")
        if not advisory_id or len(advisory_id) > 96:
            batch.malformed_count += 1
            continue
        if advisory_id in seen_ids:
            batch.duplicate_count += 1
            continue
        seen_ids.add(advisory_id)

        ranges: list[NormalizedAffectedRange] = []
        if criteria is not None:
            for c_node in criteria.iter():
                if _strip_ns(c_node.tag) == "criterion":
                    tref = c_node.attrib.get("test_ref")
                    if not tref or tref not in tests_by_id:
                        continue
                    obj_ref, state_ref = tests_by_id[tref]
                    pkg_name = objects_by_id.get(obj_ref or "")
                    fixed_ver = states_by_id.get(state_ref or "")
                    if pkg_name and fixed_ver:
                        ranges.append(
                            NormalizedAffectedRange(
                                ecosystem=eco,
                                distro=distro,
                                package_name=pkg_name,
                                range_type="DPKG",
                                introduced_version="0",
                                fixed_version=fixed_ver,
                                status="fixed",
                            )
                        )

        deduped_ranges, dup_cnt = deduplicate_ranges(ranges)
        batch.duplicate_count += dup_cnt
        dedup_aliases = tuple(dict.fromkeys(aliases))
        cves = tuple(c for a in (advisory_id, *dedup_aliases) if (c := canonical_cve(a)))
        cves = tuple(dict.fromkeys(cves))

        batch.advisories.append(
            NormalizedAdvisory(
                advisory_id=advisory_id,
                source="ubuntu",
                title=(title[:297] + "..." if len(title) > 300 else title) or advisory_id,
                summary=description,
                severity=severity_from_cvss(None, severity_raw),
                cvss_score=None,
                cvss_status="pending",
                distro_severity=(
                    severity_raw.strip().lower()[:32]
                    if severity_raw and severity_raw.strip()
                    else None
                ),
                distro_severity_source=(
                    "ubuntu_priority" if severity_raw and severity_raw.strip() else None
                ),
                aliases=dedup_aliases,
                cve_ids=cves,
                published_at=pub_at,
                modified_at=pub_at,
                references=tuple(sanitize_http_urls(refs)),
                affected_ranges=deduped_ranges,
                provenance=NormalizedProvenance(
                    source="ubuntu",
                    source_record_id=advisory_id,
                    feed_key=f_key,
                    source_url=s_url,
                    source_license="Canonical-Ubuntu-Security-Notices-GPL",
                    payload_sha256=sha256_canonical_json(
                        {
                            "id": advisory_id,
                            "title": title,
                            "cves": list(cves),
                            "ranges": [(r.package_name, r.fixed_version) for r in deduped_ranges],
                        }
                    ),
                    source_published_at=pub_at,
                    source_modified_at=pub_at,
                    fetched_at=ts,
                    raw_metadata={"codename": codename_l},
                ),
            )
        )
    return batch


def parse_ubuntu_usn_json(
    payload: Any,
    *,
    allowed_codenames: frozenset[str] | None = None,
    feed_key: str = "ubuntu:usn-json",
    source_url: str = "https://ubuntu.com/security/notices",
    fetched_at: datetime | None = None,
) -> ParseBatchResult:
    """Parse Canonical Ubuntu USN database JSON object/list scoped to ``allowed_codenames``."""
    batch = ParseBatchResult()
    if isinstance(payload, dict) and "notices" in payload:
        records = payload["notices"]
    elif isinstance(payload, dict):
        records = list(payload.values())
    elif isinstance(payload, list):
        records = payload
    else:
        batch.malformed_count += 1
        return batch

    if not isinstance(records, list):
        batch.malformed_count += 1
        return batch

    ts = fetched_at or datetime.now(UTC)
    seen_ids: set[str] = set()
    for raw in records:
        if not isinstance(raw, dict):
            batch.malformed_count += 1
            continue
        raw_id = str(raw.get("id") or "").strip().upper()
        if not raw_id:
            batch.malformed_count += 1
            continue
        usn_id = raw_id if raw_id.startswith("USN-") else f"USN-{raw_id}"
        if usn_id in seen_ids:
            batch.duplicate_count += 1
            continue
        seen_ids.add(usn_id)

        releases = raw.get("releases") if isinstance(raw.get("releases"), dict) else {}
        ranges: list[NormalizedAffectedRange] = []
        matched_codename = allowed_codenames is None
        for codename_raw, rel_obj in releases.items():
            codename = str(codename_raw or "").strip().lower()
            if allowed_codenames is not None and codename not in allowed_codenames:
                continue
            matched_codename = True
            if not isinstance(rel_obj, dict):
                continue
            norm_ver = UBUNTU_VERSION_BY_CODENAME.get(codename, codename)
            distro = f"ubuntu:{norm_ver}"
            eco = f"deb:{distro}"

            sources = rel_obj.get("sources") if isinstance(rel_obj.get("sources"), dict) else {}
            bins = rel_obj.get("binaries") if isinstance(rel_obj.get("binaries"), dict) else {}
            pkg_map = sources or bins
            for pkg_name, pkg_meta in pkg_map.items():
                if not isinstance(pkg_meta, dict):
                    continue
                ver = str(pkg_meta.get("version") or "").strip()[:128]
                if pkg_name and ver:
                    ranges.append(
                        NormalizedAffectedRange(
                            ecosystem=eco,
                            distro=distro,
                            package_name=str(pkg_name).strip().lower()[:255],
                            range_type="DPKG",
                            introduced_version="0",
                            fixed_version=ver,
                            status="fixed",
                        )
                    )

        if releases and not matched_codename:
            batch.skipped_scope_count += 1
            continue

        deduped_ranges, dup_cnt = deduplicate_ranges(ranges)
        batch.duplicate_count += dup_cnt
        cves = tuple(
            dict.fromkeys(
                c for raw_c in (raw.get("cves") or []) if (c := canonical_cve(str(raw_c)))
            )
        )
        title = str(raw.get("title") or usn_id).strip()[:300]
        summary = str(raw.get("description") or raw.get("summary") or "").strip() or None
        ts_val = raw.get("timestamp")
        pub_at: datetime | None = None
        if isinstance(ts_val, int | float):
            pub_at = datetime.fromtimestamp(float(ts_val), tz=UTC)
        elif isinstance(ts_val, str):
            pub_at = parse_iso_datetime(ts_val)

        batch.advisories.append(
            NormalizedAdvisory(
                advisory_id=usn_id,
                source="ubuntu",
                title=title,
                summary=summary,
                severity="high" if cves else "medium",
                cvss_score=None,
                cvss_status="pending",
                distro_severity=str(raw.get("priority") or "").strip().lower()[:32] or None,
                distro_severity_source=(
                    "ubuntu_priority" if str(raw.get("priority") or "").strip() else None
                ),
                aliases=cves,
                cve_ids=cves,
                published_at=pub_at,
                modified_at=pub_at,
                references=tuple(
                    sanitize_http_urls([f"https://ubuntu.com/security/notices/{usn_id}"])
                ),
                affected_ranges=deduped_ranges,
                provenance=NormalizedProvenance(
                    source="ubuntu",
                    source_record_id=usn_id,
                    feed_key=feed_key,
                    source_url=source_url,
                    source_license="Canonical-Ubuntu-Security-Notices-GPL",
                    payload_sha256=sha256_canonical_json(raw),
                    source_published_at=pub_at,
                    source_modified_at=pub_at,
                    fetched_at=ts,
                ),
            )
        )
    return batch
