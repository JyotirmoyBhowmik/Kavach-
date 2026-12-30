from __future__ import annotations

from typing import Any
from xml.etree.ElementTree import ParseError

from defusedxml import ElementTree as DefusedET
from defusedxml.common import DefusedXmlException

from app.core.encoding import sanitize_reference_urls, validate_xml_limits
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


def _child_text(element: Any, tag: str) -> str | None:
    child = element.find(tag)
    if child is None or child.text is None:
        return None
    cleaned = child.text.strip()
    return cleaned or None


class NessusXmlScanParser(ScanParserPlugin):
    """Parses Tenable Nessus (.nessus XML v2) reports strictly with defusedxml."""

    scanner = ScannerType.NESSUS

    def parse(self, raw_bytes: bytes) -> ParseResult:
        try:
            root = DefusedET.fromstring(
                raw_bytes,
                forbid_dtd=True,
                forbid_entities=True,
                forbid_external=True,
            )
        except (DefusedXmlException, ParseError, ValueError) as exc:
            raise KavachError(
                code="MALFORMED_NESSUS_XML",
                message=f"Unable to safely parse Nessus XML report: {exc}",
                status_code=422,
            ) from exc

        if root.tag != "NessusClientData_v2":
            raise KavachError(
                code="MALFORMED_NESSUS_XML",
                message="XML root element must be <NessusClientData_v2>.",
                status_code=422,
            )

        validate_xml_limits(
            root,
            max_elements=50_000,
            max_depth=24,
            error_code="MALFORMED_NESSUS_XML",
        )

        report_hosts = root.findall(".//ReportHost")
        if not report_hosts:
            raise KavachError(
                code="MALFORMED_NESSUS_XML",
                message="Nessus report does not contain any <ReportHost> elements.",
                status_code=422,
            )

        result = ParseResult()
        record_idx = 0

        for host_el in report_hosts:
            host_attr = (host_el.attrib.get("name") or "").strip()
            props: dict[str, str] = {}
            for tag_el in host_el.findall("./HostProperties/tag"):
                prop_name = (tag_el.attrib.get("name") or "").strip().lower()
                if prop_name and tag_el.text:
                    props[prop_name] = tag_el.text.strip()

            host_ip = parse_optional_ip(props.get("host-ip") or host_attr)
            host_fqdn = parse_optional_hostname(
                props.get("host-fqdn") or props.get("hostname") or host_attr
            )
            asset_name = (host_fqdn or host_attr or host_ip or "").strip()
            if not asset_name:
                result.errors.append(
                    ParserErrorEntry(
                        record_index=record_idx + 1,
                        message="Encountered <ReportHost> without name, FQDN, or host-ip.",
                    )
                )
                continue

            asset_tags: dict[str, str] = {"source_scanner": "nessus"}
            if props.get("operating-system"):
                asset_tags["os"] = props["operating-system"][:120]

            asset_ref = ParsedAssetRef(
                name=asset_name[:160],
                asset_type=AssetType.HOST,
                hostname=host_fqdn,
                ip=host_ip,
                tags=asset_tags,
            )
            result.scanned_assets.append(asset_ref)

            for item_el in host_el.findall("./ReportItem"):
                record_idx += 1
                if record_idx > 10_000:
                    raise KavachError(
                        code="MALFORMED_NESSUS_XML",
                        message="Nessus report exceeds maximum allowed limit of 10,000 findings per upload.",
                        status_code=422,
                    )
                plugin_id = (item_el.attrib.get("pluginID") or "").strip()
                plugin_name = (item_el.attrib.get("pluginName") or "").strip()
                if not plugin_id or not plugin_name:
                    result.errors.append(
                        ParserErrorEntry(
                            record_index=record_idx,
                            message="ReportItem missing required pluginID or pluginName attribute.",
                            context=asset_name,
                        )
                    )
                    continue

                cve_elements = [
                    el.text.strip().upper()
                    for el in item_el.findall("cve")
                    if el.text and el.text.strip()
                ]
                external_id = cve_elements[0] if cve_elements else f"NESSUS-{plugin_id}"

                risk_factor = _child_text(item_el, "risk_factor")
                severity_raw = risk_factor or item_el.attrib.get("severity")
                severity = normalize_severity(severity_raw)

                cvss = parse_optional_float(
                    _child_text(item_el, "cvss3_base_score")
                    or _child_text(item_el, "cvss_base_score")
                )
                cwe_raw = _child_text(item_el, "cwe")
                cwe_id = (
                    f"CWE-{cwe_raw}"
                    if cwe_raw and cwe_raw.isdigit()
                    else (cwe_raw[:32] if cwe_raw else None)
                )
                see_also = _child_text(item_el, "see_also")
                references = sanitize_reference_urls(
                    [line.strip() for line in (see_also or "").splitlines() if line.strip()]
                )
                port = parse_optional_port(item_el.attrib.get("port"))
                protocol = (item_el.attrib.get("protocol") or "").strip().lower() or None
                svc_name = (item_el.attrib.get("svc_name") or "").strip() or None
                location = f"{svc_name}:{port}/{protocol}" if port and protocol else svc_name

                result.findings.append(
                    ParsedFindingRecord(
                        record_index=record_idx,
                        asset=asset_ref,
                        vulnerability_external_id=external_id[:160],
                        title=plugin_name[:300],
                        severity=severity,
                        description=_child_text(item_el, "description")
                        or _child_text(item_el, "synopsis"),
                        cvss_score=cvss,
                        cwe_id=cwe_id,
                        remediation=_child_text(item_el, "solution"),
                        references=references,
                        port=port,
                        protocol=protocol,
                        location=location[:512] if location else None,
                        evidence=_child_text(item_el, "plugin_output"),
                    )
                )

        return result
