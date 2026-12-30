"""Strict defusedxml parser for Nmap XML (-oX) discovery, service detection, and NSE CVE findings."""

from __future__ import annotations

import re
from xml.etree.ElementTree import ParseError

from defusedxml import ElementTree as DefusedET
from defusedxml.common import DefusedXmlException

from app.core.encoding import validate_xml_limits
from app.core.errors import KavachError
from app.models.asset import AssetType
from app.models.scan import ScannerType, Severity
from app.services.parsers.base import (
    ParsedAssetRef,
    ParsedFindingRecord,
    ParserErrorEntry,
    ParseResult,
    ScanParserPlugin,
    parse_optional_hostname,
    parse_optional_ip,
    parse_optional_port,
)

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_INSECURE_CLEARTEXT_SERVICES = frozenset({"telnet", "ftp", "rsh", "rlogin", "rexec", "vnc"})


class NmapXmlScanParser(ScanParserPlugin):
    """Parses Nmap XML (-oX) scan output strictly with defusedxml (DTD/XXE/limits enforced)."""

    scanner = ScannerType.NMAP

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
                code="MALFORMED_NMAP_XML",
                message=f"Unable to safely parse Nmap XML output: {exc}",
                status_code=422,
            ) from exc

        if root.tag != "nmaprun":
            raise KavachError(
                code="MALFORMED_NMAP_XML",
                message="XML root element must be <nmaprun>.",
                status_code=422,
            )

        validate_xml_limits(
            root,
            max_elements=50_000,
            max_depth=24,
            error_code="MALFORMED_NMAP_XML",
        )

        hosts = root.findall("./host")
        if not hosts:
            # Valid Nmap XML may report 0 live hosts; surface explicit empty result cleanly
            return ParseResult()

        result = ParseResult()
        record_idx = 0

        for host_el in hosts:
            status_el = host_el.find("./status")
            if status_el is not None and (status_el.attrib.get("state") or "").lower() != "up":
                continue

            host_ip: str | None = None
            for addr_el in host_el.findall("./address"):
                addr_type = (addr_el.attrib.get("addrtype") or "").lower()
                if addr_type in ("ipv4", "ipv6"):
                    parsed_ip = parse_optional_ip(addr_el.attrib.get("addr"))
                    if parsed_ip:
                        host_ip = parsed_ip
                        break

            host_fqdn: str | None = None
            for hn_el in host_el.findall("./hostnames/hostname"):
                candidate = parse_optional_hostname(hn_el.attrib.get("name"))
                if candidate:
                    host_fqdn = candidate
                    break

            asset_name = (host_fqdn or host_ip or "").strip()
            if not asset_name:
                record_idx += 1
                result.errors.append(
                    ParserErrorEntry(
                        record_index=record_idx,
                        message="Skipped <host> element with neither IP address nor hostname.",
                    )
                )
                continue

            tags: dict[str, str] = {"source_scanner": "nmap"}
            osmatch = host_el.find("./os/osmatch")
            if osmatch is not None and osmatch.attrib.get("name"):
                tags["os"] = str(osmatch.attrib["name"]).strip()[:120]

            asset_ref = ParsedAssetRef(
                name=asset_name[:160],
                asset_type=AssetType.HOST,
                hostname=host_fqdn,
                ip=host_ip,
                tags=tags,
            )
            result.scanned_assets.append(asset_ref)

            for port_el in host_el.findall("./ports/port"):
                state_el = port_el.find("./state")
                port_state = (
                    (state_el.attrib.get("state") or "").lower() if state_el is not None else "open"
                )
                if port_state != "open":
                    continue

                port_num = parse_optional_port(port_el.attrib.get("portid"))
                protocol = (port_el.attrib.get("protocol") or "tcp").strip().lower()[:16]
                svc_el = port_el.find("./service")
                svc_name = (
                    (svc_el.attrib.get("name") or "unknown").strip()
                    if svc_el is not None
                    else "unknown"
                )
                svc_product = (
                    (svc_el.attrib.get("product") or "").strip() if svc_el is not None else ""
                )
                svc_version = (
                    (svc_el.attrib.get("version") or "").strip() if svc_el is not None else ""
                )
                svc_banner = " ".join(p for p in (svc_product, svc_version) if p).strip()
                location = f"{svc_name}:{port_num}/{protocol}" if port_num else svc_name

                # Extract any CVEs reported by non-intrusive NSE scripts or CPE correlations
                cves_seen: list[str] = []
                script_outputs: list[str] = []
                for script_el in port_el.findall("./script"):
                    script_id = (script_el.attrib.get("id") or "").strip()
                    output = (script_el.attrib.get("output") or "").strip()
                    if output:
                        script_outputs.append(f"[{script_id}] {output[:400]}")
                        for match in _CVE_RE.findall(output):
                            upper = match.upper()
                            if upper not in cves_seen:
                                cves_seen.append(upper)

                if cves_seen:
                    for cve_id in cves_seen:
                        record_idx += 1
                        if record_idx > 10_000:
                            raise KavachError(
                                code="MALFORMED_NMAP_XML",
                                message="Nmap report exceeds maximum allowed limit of 10,000 findings.",
                                status_code=422,
                            )
                        result.findings.append(
                            ParsedFindingRecord(
                                record_index=record_idx,
                                asset=asset_ref,
                                vulnerability_external_id=cve_id,
                                title=f"{cve_id} detected on {svc_name} ({port_num}/{protocol})".strip(),
                                severity=Severity.HIGH,
                                description=(
                                    f"Nmap service detection ({svc_banner or svc_name}) on port "
                                    f"{port_num}/{protocol} correlated {cve_id}."
                                ),
                                references=(cve_id,),
                                port=port_num,
                                protocol=protocol,
                                location=location[:512],
                                evidence=(
                                    " | ".join(script_outputs)[:1000]
                                    if script_outputs
                                    else svc_banner or None
                                ),
                            )
                        )
                else:
                    record_idx += 1
                    if record_idx > 10_000:
                        raise KavachError(
                            code="MALFORMED_NMAP_XML",
                            message="Nmap report exceeds maximum allowed limit of 10,000 findings.",
                            status_code=422,
                        )
                    is_cleartext = svc_name.lower() in _INSECURE_CLEARTEXT_SERVICES
                    severity = Severity.MEDIUM if is_cleartext else Severity.INFO
                    title = (
                        f"Cleartext/legacy service '{svc_name}' exposed on {port_num}/{protocol}"
                        if is_cleartext
                        else f"Discovered open service '{svc_name}' on {port_num}/{protocol}"
                    )
                    remediation = (
                        f"Disable '{svc_name}' or replace with an encrypted transport (e.g., SSH/TLS) and restrict firewall access."
                        if is_cleartext
                        else "Verify that this exposed port and service banner match intended firewall policy."
                    )
                    result.findings.append(
                        ParsedFindingRecord(
                            record_index=record_idx,
                            asset=asset_ref,
                            vulnerability_external_id=f"NMAP-SERVICE-{protocol.upper()}-{port_num or 0}-{svc_name.upper()}"[
                                :160
                            ],
                            title=title[:300],
                            severity=severity,
                            description=f"Nmap discovered open port {port_num}/{protocol} running {svc_banner or svc_name}.",
                            remediation=remediation,
                            port=port_num,
                            protocol=protocol,
                            location=location[:512],
                            evidence=svc_banner or (script_outputs[0] if script_outputs else None),
                        )
                    )

        return result
