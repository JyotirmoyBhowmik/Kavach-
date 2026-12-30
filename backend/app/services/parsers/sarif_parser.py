from __future__ import annotations

import json
import re
from typing import Any

from app.core.encoding import validate_json_depth
from app.core.errors import KavachError
from app.models.asset import AssetType
from app.models.scan import ScannerType, Severity
from app.services.parsers.base import (
    ParsedAssetRef,
    ParsedFindingRecord,
    ParserErrorEntry,
    ParseResult,
    ScanParserPlugin,
    normalize_severity,
    normalize_severity_from_cvss,
    parse_optional_float,
)

_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)


def _extract_cwe_from_tags(tags: Any) -> str | None:
    if not isinstance(tags, list):
        return None
    for tag in tags:
        match = _CWE_RE.search(str(tag))
        if match:
            return match.group(0).upper()
    return None


class SarifScanParser(ScanParserPlugin):
    """Parses SARIF 2.1.0 static analysis reports (Semgrep, CodeQL, Bandit, Gitleaks)."""

    scanner = ScannerType.SARIF

    def parse(self, raw_bytes: bytes) -> ParseResult:
        try:
            payload = json.loads(raw_bytes.decode("utf-8-sig"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise KavachError(
                code="MALFORMED_SARIF",
                message=f"Invalid SARIF JSON payload: {exc}",
                status_code=422,
            ) from exc

        validate_json_depth(payload, max_depth=32, max_nodes=150_000, error_code="MALFORMED_SARIF")

        if not isinstance(payload, dict) or not isinstance(payload.get("runs"), list):
            raise KavachError(
                code="MALFORMED_SARIF",
                message="SARIF report must be a JSON object with a 'runs' array.",
                status_code=422,
            )
        if not payload["runs"]:
            raise KavachError(
                code="MALFORMED_SARIF",
                message="SARIF report contains an empty 'runs' array.",
                status_code=422,
            )

        result = ParseResult()
        seen_assets: dict[str, ParsedAssetRef] = {}
        record_idx = 0

        for run in payload["runs"]:
            if not isinstance(run, dict):
                record_idx += 1
                result.errors.append(
                    ParserErrorEntry(
                        record_index=record_idx, message="Invalid non-object SARIF run."
                    )
                )
                continue

            tool = run.get("tool") if isinstance(run.get("tool"), dict) else {}
            driver = tool.get("driver") if isinstance(tool.get("driver"), dict) else {}
            tool_name = str(driver.get("name") or "sast-tool").strip()

            # Build rule catalog from tool.driver.rules
            rules_by_id: dict[str, dict[str, Any]] = {}
            for rule in driver.get("rules") or []:
                if isinstance(rule, dict) and rule.get("id"):
                    rules_by_id[str(rule["id"])] = rule

            # Derive application/repo asset name from versionControlProvenance or automationDetails
            repo_name = ""
            vcp = run.get("versionControlProvenance")
            if isinstance(vcp, list) and vcp and isinstance(vcp[0], dict):
                repo_uri = str(vcp[0].get("repositoryUri") or "").strip().rstrip("/")
                if repo_uri:
                    repo_name = repo_uri.rsplit("/", 1)[-1].removesuffix(".git")
            if not repo_name:
                auto = run.get("automationDetails")
                if isinstance(auto, dict) and auto.get("id"):
                    repo_name = str(auto["id"]).strip().strip("/")
            if not repo_name:
                repo_name = f"{tool_name.lower()}-repository"

            asset_ref = ParsedAssetRef(
                name=repo_name[:160],
                asset_type=AssetType.APPLICATION,
                tags={"source_scanner": "sarif", "tool": tool_name[:64]},
            )
            seen_assets[asset_ref.name.lower()] = asset_ref

            run_results = run.get("results") or []
            if not isinstance(run_results, list):
                record_idx += 1
                result.errors.append(
                    ParserErrorEntry(
                        record_index=record_idx,
                        message="SARIF run 'results' must be an array.",
                        context=repo_name,
                    )
                )
                continue

            for item in run_results:
                record_idx += 1
                if record_idx > 10_000:
                    raise KavachError(
                        code="MALFORMED_SARIF",
                        message="SARIF report exceeds maximum allowed limit of 10,000 results per upload.",
                        status_code=422,
                    )
                if not isinstance(item, dict):
                    result.errors.append(
                        ParserErrorEntry(
                            record_index=record_idx,
                            message="Invalid non-object entry inside SARIF results.",
                            context=repo_name,
                        )
                    )
                    continue

                rule_id = str(item.get("ruleId") or "").strip()
                if not rule_id:
                    result.errors.append(
                        ParserErrorEntry(
                            record_index=record_idx,
                            message="SARIF result missing required 'ruleId'.",
                            context=repo_name,
                        )
                    )
                    continue

                rule_meta = rules_by_id.get(rule_id, {})
                rule_props = (
                    rule_meta.get("properties")
                    if isinstance(rule_meta.get("properties"), dict)
                    else {}
                )
                item_props = (
                    item.get("properties") if isinstance(item.get("properties"), dict) else {}
                )

                sec_score = parse_optional_float(
                    item_props.get("security-severity") or rule_props.get("security-severity")
                )
                severity: Severity = normalize_severity_from_cvss(sec_score) or normalize_severity(
                    item.get("level") or rule_meta.get("defaultConfiguration", {}).get("level")
                )

                short_desc = rule_meta.get("shortDescription")
                full_desc = rule_meta.get("fullDescription")
                msg = item.get("message")
                title = (
                    (short_desc.get("text") if isinstance(short_desc, dict) else None)
                    or rule_meta.get("name")
                    or (msg.get("text") if isinstance(msg, dict) else None)
                    or rule_id
                )
                description = (full_desc.get("text") if isinstance(full_desc, dict) else None) or (
                    msg.get("text") if isinstance(msg, dict) else None
                )

                location_str: str | None = None
                locations = item.get("locations")
                if isinstance(locations, list) and locations and isinstance(locations[0], dict):
                    phys = locations[0].get("physicalLocation")
                    if isinstance(phys, dict):
                        uri = (
                            phys.get("artifactLocation", {}).get("uri")
                            if isinstance(phys.get("artifactLocation"), dict)
                            else None
                        )
                        line = (
                            phys.get("region", {}).get("startLine")
                            if isinstance(phys.get("region"), dict)
                            else None
                        )
                        if uri:
                            location_str = f"{uri}:{line}" if line else str(uri)

                cwe_id = _extract_cwe_from_tags(rule_props.get("tags")) or _extract_cwe_from_tags(
                    item_props.get("tags")
                )
                help_uri = rule_meta.get("helpUri")
                references = (str(help_uri),) if isinstance(help_uri, str) and help_uri else ()
                help_obj = rule_meta.get("help")
                remediation = (
                    str(help_obj.get("text")).strip()
                    if isinstance(help_obj, dict) and help_obj.get("text")
                    else None
                )

                result.findings.append(
                    ParsedFindingRecord(
                        record_index=record_idx,
                        asset=asset_ref,
                        vulnerability_external_id=f"SARIF-{rule_id}"[:160],
                        title=str(title)[:300],
                        severity=severity,
                        description=str(description).strip() if description else None,
                        cvss_score=sec_score,
                        cwe_id=cwe_id,
                        remediation=remediation,
                        references=references,
                        location=location_str[:512] if location_str else None,
                        evidence=(
                            str(msg.get("text")).strip()
                            if isinstance(msg, dict) and msg.get("text")
                            else None
                        ),
                    )
                )

        result.scanned_assets = list(seen_assets.values())
        return result
