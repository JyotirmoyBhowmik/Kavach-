from __future__ import annotations

import csv
import io

from app.core.encoding import sanitize_reference_urls
from app.core.errors import KavachError
from app.models.asset import AssetType, Environment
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

_VALID_ASSET_TYPES = {item.value: item for item in AssetType}
_VALID_ENVS = {item.value: item for item in Environment}


class GenericCsvScanParser(ScanParserPlugin):
    """Parses generic CSV vulnerability exports with row-level error isolation."""

    scanner = ScannerType.CSV

    def parse(self, raw_bytes: bytes) -> ParseResult:
        try:
            text = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise KavachError(
                code="INVALID_CSV_ENCODING",
                message="CSV scan report must be valid UTF-8 encoded text.",
                status_code=422,
            ) from exc
        if "\x00" in text:
            raise KavachError(
                code="MALFORMED_CSV_SCAN",
                message="CSV scan report contains forbidden NUL bytes.",
                status_code=422,
            )
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames:
            raise KavachError(
                code="MALFORMED_CSV_SCAN",
                message="CSV scan report is missing a header row.",
                status_code=422,
            )

        headers = {h.strip().lower() for h in reader.fieldnames if h}
        has_asset_col = bool(headers & {"asset_name", "asset", "hostname", "ip"})
        has_vuln_col = bool(headers & {"vulnerability_id", "cve", "cve_id", "plugin_id", "rule_id"})
        if not has_asset_col or not has_vuln_col or "title" not in headers:
            raise KavachError(
                code="MALFORMED_CSV_SCAN",
                message=(
                    "Generic CSV scan requires an asset identifier column (asset_name/hostname/ip), "
                    "a vulnerability identifier (vulnerability_id/cve), and a title column."
                ),
                status_code=422,
            )

        result = ParseResult()
        seen_assets: dict[str, ParsedAssetRef] = {}

        for row_num, raw_row in enumerate(reader, start=2):
            if row_num - 1 > 10_000:
                raise KavachError(
                    code="CSV_ROW_LIMIT_EXCEEDED",
                    message="CSV scan report exceeds maximum allowed limit of 10,000 rows.",
                    status_code=422,
                )
            row = {
                (k.strip().lower() if k else ""): (v.strip() if isinstance(v, str) else "")
                for k, v in raw_row.items()
            }
            if not any(row.values()):
                continue

            raw_asset_name = (
                row.get("asset_name")
                or row.get("asset")
                or row.get("hostname")
                or row.get("ip")
                or ""
            )
            vuln_id = (
                row.get("vulnerability_id")
                or row.get("cve")
                or row.get("cve_id")
                or row.get("plugin_id")
                or row.get("rule_id")
                or ""
            )
            title = row.get("title", "")

            if not raw_asset_name:
                result.errors.append(
                    ParserErrorEntry(
                        record_index=row_num,
                        message="Missing asset identifier (asset_name, hostname, or ip).",
                    )
                )
                continue
            if not vuln_id:
                result.errors.append(
                    ParserErrorEntry(
                        record_index=row_num,
                        message="Missing vulnerability_id / cve column value.",
                        context=raw_asset_name,
                    )
                )
                continue
            if not title:
                result.errors.append(
                    ParserErrorEntry(
                        record_index=row_num,
                        message="Missing vulnerability title.",
                        context=vuln_id,
                    )
                )
                continue

            raw_ip = row.get("ip", "")
            parsed_ip = parse_optional_ip(raw_ip)
            if raw_ip and parsed_ip is None:
                result.errors.append(
                    ParserErrorEntry(
                        record_index=row_num,
                        message=f"Invalid IP address '{raw_ip}'.",
                        context=raw_asset_name,
                    )
                )
                continue

            raw_hostname = row.get("hostname", "")
            parsed_hostname = parse_optional_hostname(raw_hostname)
            asset_type = _VALID_ASSET_TYPES.get(
                row.get("asset_type", "").lower(),
                AssetType.HOST,
            )
            env = _VALID_ENVS.get(row.get("environment", "").lower())

            asset_ref = ParsedAssetRef(
                name=raw_asset_name[:160],
                asset_type=asset_type,
                hostname=parsed_hostname,
                ip=parsed_ip,
                environment=env,
                tags={"source_scanner": "csv"},
            )
            seen_assets[asset_ref.name.lower()] = asset_ref

            refs_raw = row.get("references", "")
            references = sanitize_reference_urls(
                [r.strip() for r in refs_raw.split(";") if r.strip()]
            )

            result.findings.append(
                ParsedFindingRecord(
                    record_index=row_num,
                    asset=asset_ref,
                    vulnerability_external_id=vuln_id[:160],
                    title=title[:300],
                    severity=normalize_severity(row.get("severity")),
                    description=row.get("description") or None,
                    cvss_score=parse_optional_float(row.get("cvss_score") or row.get("cvss")),
                    cwe_id=(row.get("cwe_id") or row.get("cwe") or None),
                    remediation=row.get("remediation") or row.get("solution") or None,
                    references=references,
                    port=parse_optional_port(row.get("port")),
                    protocol=(row.get("protocol") or None),
                    location=(row.get("location") or None),
                    evidence=(row.get("evidence") or None),
                )
            )

        result.scanned_assets = list(seen_assets.values())
        return result
