from __future__ import annotations

import json
from typing import Any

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
)


def _extract_trivy_cvss(vuln: dict[str, Any]) -> float | None:
    cvss_obj = vuln.get("CVSS")
    if not isinstance(cvss_obj, dict):
        return None
    for vendor_data in cvss_obj.values():
        if isinstance(vendor_data, dict):
            score = parse_optional_float(
                vendor_data.get("V3Score") or vendor_data.get("V2Score")
            )
            if score is not None:
                return score
    return None


def _trivy_asset_type(artifact_type: str | None) -> AssetType:
    cleaned = (artifact_type or "").strip().lower()
    if cleaned in ("container_image", "container", "rootfs"):
        return AssetType.CONTAINER
    if cleaned in ("aws", "gcp", "azure", "kubernetes", "cloud"):
        return AssetType.CLOUD_RESOURCE
    if cleaned in ("filesystem", "repository", "repo"):
        return AssetType.APPLICATION
    return AssetType.CONTAINER


class TrivyJsonScanParser(ScanParserPlugin):
    """Parses Aqua Trivy JSON output (Vulnerabilities and Misconfigurations)."""

    scanner = ScannerType.TRIVY

    def parse(self, raw_bytes: bytes) -> ParseResult:
        try:
            payload = json.loads(raw_bytes.decode("utf-8-sig"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise KavachError(
                code="MALFORMED_TRIVY_JSON",
                message=f"Invalid Trivy JSON payload: {exc}",
                status_code=422,
            ) from exc

        validate_json_depth(payload, max_depth=32, max_nodes=150_000, error_code="MALFORMED_TRIVY_JSON")

        if not isinstance(payload, dict) or not isinstance(payload.get("Results"), list):
            raise KavachError(
                code="MALFORMED_TRIVY_JSON",
                message="Trivy JSON must be an object containing a 'Results' array.",
                status_code=422,
            )

        artifact_name = str(payload.get("ArtifactName") or "").strip()
        artifact_type = str(payload.get("ArtifactType") or "container_image").strip()
        if not artifact_name:
            raise KavachError(
                code="MALFORMED_TRIVY_JSON",
                message="Trivy JSON is missing required 'ArtifactName'.",
                status_code=422,
            )

        asset_ref = ParsedAssetRef(
            name=artifact_name[:160],
            asset_type=_trivy_asset_type(artifact_type),
            tags={"source_scanner": "trivy", "artifact_type": artifact_type[:64]},
        )

        result = ParseResult(scanned_assets=[asset_ref])
        record_idx = 0

        for res_entry in payload["Results"]:
            if not isinstance(res_entry, dict):
                record_idx += 1
                result.errors.append(
                    ParserErrorEntry(
                        record_index=record_idx,
                        message="Skipped non-object entry inside Trivy Results array.",
                    )
                )
                continue

            target = str(res_entry.get("Target") or artifact_name)
            vulns = res_entry.get("Vulnerabilities") or []
            if not isinstance(vulns, list):
                record_idx += 1
                result.errors.append(
                    ParserErrorEntry(
                        record_index=record_idx,
                        message="Trivy 'Vulnerabilities' field must be an array.",
                        context=target,
                    )
                )
                continue

            for vuln in vulns:
                record_idx += 1
                if record_idx > 10_000:
                    raise KavachError(
                        code="MALFORMED_TRIVY_JSON",
                        message="Trivy report exceeds maximum allowed limit of 10,000 findings per upload.",
                        status_code=422,
                    )
                if not isinstance(vuln, dict):
                    result.errors.append(
                        ParserErrorEntry(
                            record_index=record_idx,
                            message="Invalid vulnerability object in Trivy result.",
                            context=target,
                        )
                    )
                    continue

                vuln_id = str(vuln.get("VulnerabilityID") or "").strip()
                pkg_name = str(vuln.get("PkgName") or "").strip()
                installed = str(vuln.get("InstalledVersion") or "").strip()
                fixed = str(vuln.get("FixedVersion") or "").strip()
                title = str(vuln.get("Title") or f"{vuln_id} in {pkg_name or target}").strip()

                if not vuln_id:
                    result.errors.append(
                        ParserErrorEntry(
                            record_index=record_idx,
                            message="Trivy vulnerability missing VulnerabilityID.",
                            context=target,
                        )
                    )
                    continue

                cwe_ids = vuln.get("CweIDs")
                cwe_id = (
                    str(cwe_ids[0])[:32]
                    if isinstance(cwe_ids, list) and len(cwe_ids) > 0
                    else None
                )
                refs_raw = vuln.get("References")
                references = (
                    sanitize_reference_urls([str(r) for r in refs_raw if isinstance(r, str)], limit=10)
                    if isinstance(refs_raw, list)
                    else ()
                )

                remediation = (
                    f"Upgrade {pkg_name} from {installed} to {fixed}."
                    if pkg_name and fixed
                    else None
                )
                location = f"{target} ({pkg_name}@{installed})" if pkg_name else target

                result.findings.append(
                    ParsedFindingRecord(
                        record_index=record_idx,
                        asset=asset_ref,
                        vulnerability_external_id=vuln_id[:160],
                        title=title[:300],
                        severity=normalize_severity(vuln.get("Severity")),
                        description=str(vuln.get("Description") or "").strip() or None,
                        cvss_score=_extract_trivy_cvss(vuln),
                        cwe_id=cwe_id,
                        remediation=remediation,
                        references=references,
                        location=location[:512],
                        evidence=f"Installed: {installed or 'unknown'}; Fixed: {fixed or 'none'}",
                    )
                )

            misconfigs = res_entry.get("Misconfigurations") or []
            if isinstance(misconfigs, list):
                for mc in misconfigs:
                    record_idx += 1
                    if not isinstance(mc, dict):
                        continue
                    mc_id = str(mc.get("ID") or "").strip()
                    if not mc_id:
                        continue
                    if str(mc.get("Status") or "FAIL").upper() == "PASS":
                        continue
                    result.findings.append(
                        ParsedFindingRecord(
                            record_index=record_idx,
                            asset=asset_ref,
                            vulnerability_external_id=mc_id[:160],
                            title=str(mc.get("Title") or mc_id)[:300],
                            severity=normalize_severity(mc.get("Severity")),
                            description=str(mc.get("Description") or "").strip() or None,
                            remediation=str(mc.get("Resolution") or "").strip() or None,
                            location=target[:512],
                            evidence=str(mc.get("Message") or "").strip() or None,
                        )
                    )

        return result
