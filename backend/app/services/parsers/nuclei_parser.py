from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlparse

from app.core.encoding import sanitize_reference_urls, validate_json_depth
from app.core.errors import KavachError
from app.models.asset import AssetType
from app.models.scan import ScannerType
from app.services.parsers.base import (
    ParsedAssetRef,
    ParsedFindingRecord,
    ParserErrorEntry,
    ParseResult,
    ScanParserPlugin,
    normalize_severity,
    parse_optional_float,
    parse_optional_hostname,
    parse_optional_ip,
    parse_optional_port,
)


def _decode_nuclei_records(text: str) -> list[tuple[int, Any]]:
    """Support both JSON arrays and line-delimited JSONL (Nuclei -jsonl) output."""
    stripped = text.strip()
    if stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise KavachError(
                code="MALFORMED_NUCLEI_JSON",
                message=f"Invalid Nuclei JSON array: {exc}",
                status_code=422,
            ) from exc
        if not isinstance(parsed, list):
            raise KavachError(
                code="MALFORMED_NUCLEI_JSON",
                message="Expected a JSON array or JSONL lines for Nuclei report.",
                status_code=422,
            )
        return list(enumerate(parsed, start=1))

    # Try single JSON object first
    if stripped.startswith("{") and "\n" not in stripped:
        try:
            return [(1, json.loads(stripped))]
        except json.JSONDecodeError as exc:
            raise KavachError(
                code="MALFORMED_NUCLEI_JSON",
                message=f"Invalid Nuclei JSON object: {exc}",
                status_code=422,
            ) from exc

    records: list[tuple[int, Any]] = []
    for line_no, raw_line in enumerate(stripped.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        records.append((line_no, line))
    return records


class NucleiJsonScanParser(ScanParserPlugin):
    """Parses ProjectDiscovery Nuclei JSON and JSONL scan outputs."""

    scanner = ScannerType.NUCLEI

    def parse(self, raw_bytes: bytes) -> ParseResult:
        try:
            text = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise KavachError(
                code="MALFORMED_NUCLEI_JSON",
                message="Nuclei scan report must be valid UTF-8 encoded text.",
                status_code=422,
            ) from exc
        raw_items = _decode_nuclei_records(text)
        if not raw_items:
            raise KavachError(
                code="MALFORMED_NUCLEI_JSON",
                message="Nuclei scan file contains no records.",
                status_code=422,
            )
        if len(raw_items) > 10_000:
            raise KavachError(
                code="MALFORMED_NUCLEI_JSON",
                message="Nuclei scan file exceeds maximum allowed limit of 10,000 records per upload.",
                status_code=422,
            )

        result = ParseResult()
        seen_assets: dict[str, ParsedAssetRef] = {}
        valid_json_seen = False

        for record_idx, raw_item in raw_items:
            if isinstance(raw_item, str):
                try:
                    entry = json.loads(raw_item)
                except json.JSONDecodeError as exc:
                    result.errors.append(
                        ParserErrorEntry(
                            record_index=record_idx,
                            message=f"Malformed JSONL line: {exc.msg}",
                        )
                    )
                    continue
            else:
                entry = raw_item

            if not isinstance(entry, dict):
                result.errors.append(
                    ParserErrorEntry(
                        record_index=record_idx,
                        message="Nuclei record must be a JSON object.",
                    )
                )
                continue

            validate_json_depth(
                entry, max_depth=24, max_nodes=25_000, error_code="MALFORMED_NUCLEI_JSON"
            )
            valid_json_seen = True
            template_id = str(entry.get("template-id") or entry.get("templateID") or "").strip()
            info = entry.get("info") if isinstance(entry.get("info"), dict) else {}
            host_raw = str(entry.get("host") or entry.get("matched-at") or "").strip()

            if not template_id or not host_raw:
                result.errors.append(
                    ParserErrorEntry(
                        record_index=record_idx,
                        message="Nuclei record missing required 'template-id' or 'host'.",
                        context=template_id or host_raw or None,
                    )
                )
                continue

            parsed_url = urlparse(host_raw if "://" in host_raw else f"https://{host_raw}")
            hostname = parse_optional_hostname(parsed_url.hostname)
            ip_addr = parse_optional_ip(entry.get("ip") or parsed_url.hostname)
            port = parse_optional_port(parsed_url.port)
            asset_name = hostname or ip_addr or host_raw

            asset_ref = ParsedAssetRef(
                name=asset_name[:160],
                asset_type=AssetType.APPLICATION if "://" in host_raw else AssetType.HOST,
                hostname=hostname,
                ip=ip_addr,
                tags={"source_scanner": "nuclei"},
            )
            seen_assets[asset_ref.name.lower()] = asset_ref

            classification = (
                info.get("classification") if isinstance(info.get("classification"), dict) else {}
            )
            cve_ids = classification.get("cve-id")
            external_id = (
                str(cve_ids[0]).upper()
                if isinstance(cve_ids, list) and cve_ids
                else (
                    str(cve_ids).upper()
                    if isinstance(cve_ids, str) and cve_ids.strip()
                    else f"NUCLEI-{template_id}"
                )
            )
            cwe_ids = classification.get("cwe-id")
            cwe_id = (
                str(cwe_ids[0])[:32]
                if isinstance(cwe_ids, list) and cwe_ids
                else (str(cwe_ids)[:32] if isinstance(cwe_ids, str) and cwe_ids.strip() else None)
            )

            refs_raw = info.get("reference")
            references = (
                sanitize_reference_urls([str(r) for r in refs_raw if isinstance(r, str)], limit=10)
                if isinstance(refs_raw, list)
                else (
                    sanitize_reference_urls([str(refs_raw)], limit=10)
                    if isinstance(refs_raw, str) and refs_raw.strip()
                    else ()
                )
            )
            extracted = entry.get("extracted-results")
            evidence = (
                ", ".join(str(x) for x in extracted[:5])
                if isinstance(extracted, list) and extracted
                else str(entry.get("matcher-name") or "").strip() or None
            )

            result.findings.append(
                ParsedFindingRecord(
                    record_index=record_idx,
                    asset=asset_ref,
                    vulnerability_external_id=external_id[:160],
                    title=str(info.get("name") or template_id)[:300],
                    severity=normalize_severity(info.get("severity")),
                    description=str(info.get("description") or "").strip() or None,
                    cvss_score=parse_optional_float(classification.get("cvss-score")),
                    cwe_id=cwe_id,
                    remediation=str(info.get("remediation") or "").strip() or None,
                    references=references,
                    port=port,
                    protocol=parsed_url.scheme or None,
                    location=str(entry.get("matched-at") or host_raw)[:512],
                    evidence=evidence,
                )
            )

        if not valid_json_seen:
            raise KavachError(
                code="MALFORMED_NUCLEI_JSON",
                message="No valid JSON objects found in Nuclei scan file.",
                status_code=422,
            )

        result.scanned_assets = list(seen_assets.values())
        return result
