"""Pure importers and exporters for CycloneDX, SPDX SBOMs and OpenVEX, CSAF VEX documents."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4


def export_cyclonedx_sbom(
    packages: list[dict[str, Any]],
    *,
    component_name: str = "kavach-asset",
) -> dict[str, Any]:
    """Export normalized packages to a CycloneDX 1.5 JSON SBOM."""
    components = []
    for pkg in packages:
        comp: dict[str, Any] = {
            "type": "library",
            "name": str(pkg.get("name") or ""),
            "version": str(pkg.get("version") or ""),
        }
        if pkg.get("purl"):
            comp["purl"] = str(pkg["purl"])
        if pkg.get("ecosystem"):
            comp["properties"] = [
                {"name": "kavach:ecosystem", "value": str(pkg["ecosystem"])}
            ]
        components.append(comp)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(),
            "component": {"type": "application", "name": component_name},
        },
        "components": components,
    }


def import_cyclonedx_sbom(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Parse a CycloneDX 1.5/1.6 JSON SBOM into normalized Kavach package dicts."""
    out: list[dict[str, Any]] = []
    for comp in doc.get("components") or []:
        if not isinstance(comp, dict):
            continue
        name = str(comp.get("name") or "").strip()
        version = str(comp.get("version") or "").strip()
        purl = str(comp.get("purl") or "").strip() or None
        eco = "generic"
        if purl and purl.startswith("pkg:"):
            eco = purl[4:].split("/", 1)[0].lower()
        for prop in comp.get("properties") or []:
            if isinstance(prop, dict) and prop.get("name") == "kavach:ecosystem":
                eco = str(prop.get("value") or eco).lower()
        if name and version:
            out.append({"ecosystem": eco, "name": name, "version": version, "purl": purl})
    return out


def export_spdx_sbom(
    packages: list[dict[str, Any]],
    *,
    document_name: str = "kavach-sbom",
) -> dict[str, Any]:
    """Export normalized packages to an SPDX 2.3 JSON SBOM."""
    spdx_pkgs = []
    for idx, pkg in enumerate(packages, start=1):
        entry: dict[str, Any] = {
            "SPDXID": f"SPDXRef-Package-{idx}",
            "name": str(pkg.get("name") or ""),
            "versionInfo": str(pkg.get("version") or ""),
            "downloadLocation": "NOASSERTION",
        }
        if pkg.get("purl"):
            entry["externalRefs"] = [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": str(pkg["purl"]),
                }
            ]
        spdx_pkgs.append(entry)
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": document_name,
        "documentNamespace": f"https://kavach.local/spdx/{uuid4()}",
        "creationInfo": {
            "created": datetime.now(UTC).isoformat(),
            "creators": ["Tool: Kavach"],
        },
        "packages": spdx_pkgs,
    }


def import_spdx_sbom(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Parse an SPDX 2.3 JSON SBOM into normalized Kavach package dicts."""
    out: list[dict[str, Any]] = []
    for pkg in doc.get("packages") or []:
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name") or "").strip()
        version = str(pkg.get("versionInfo") or "").strip()
        purl: str | None = None
        eco = "generic"
        for ref in pkg.get("externalRefs") or []:
            if isinstance(ref, dict) and ref.get("referenceType") == "purl":
                purl = str(ref.get("referenceLocator") or "").strip() or None
                if purl and purl.startswith("pkg:"):
                    eco = purl[4:].split("/", 1)[0].lower()
                break
        if name and version:
            out.append({"ecosystem": eco, "name": name, "version": version, "purl": purl})
    return out


def export_openvex(
    statements: list[dict[str, Any]],
    *,
    author: str = "Kavach Security Platform",
) -> dict[str, Any]:
    """Export Kavach VEX suppression rows as an OpenVEX v0.2.0 JSON document."""
    vex_statements = []
    for st in statements:
        entry: dict[str, Any] = {
            "vulnerability": {"name": str(st.get("cve_or_advisory_id") or "")},
            "status": str(st.get("state") or "not_affected"),
        }
        if st.get("justification"):
            entry["justification"] = str(st["justification"])
        if st.get("impact_statement"):
            entry["impact_statement"] = str(st["impact_statement"])
        if st.get("package_name"):
            entry["products"] = [{"@id": str(st["package_name"])}]
        vex_statements.append(entry)
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://kavach.local/vex/{uuid4()}",
        "author": author,
        "timestamp": datetime.now(UTC).isoformat(),
        "version": 1,
        "statements": vex_statements,
    }


def import_openvex(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Parse an OpenVEX v0.2.0 document into Kavach VEX suppression input dicts."""
    out: list[dict[str, Any]] = []
    for st in doc.get("statements") or []:
        if not isinstance(st, dict):
            continue
        vuln = st.get("vulnerability")
        cve = (
            str(vuln.get("name") or "")
            if isinstance(vuln, dict)
            else str(vuln or "")
        ).strip().upper()
        if not cve:
            continue
        products = st.get("products") or []
        pkg_name = None
        if products and isinstance(products[0], dict):
            pkg_name = str(products[0].get("@id") or "").strip() or None
        out.append(
            {
                "cve_or_advisory_id": cve,
                "state": str(st.get("status") or "not_affected").strip().lower(),
                "justification": st.get("justification"),
                "impact_statement": st.get("impact_statement"),
                "package_name": pkg_name,
            }
        )
    return out


def export_csaf_vex(
    statements: list[dict[str, Any]],
    *,
    title: str = "Kavach CSAF 2.0 VEX",
) -> dict[str, Any]:
    """Export Kavach VEX suppression rows as a CSAF 2.0 VEX document."""
    vulns = []
    for st in statements:
        cve = str(st.get("cve_or_advisory_id") or "")
        status_val = str(st.get("state") or "not_affected")
        product_status_key = (
            "known_not_affected"
            if status_val == "not_affected"
            else ("fixed" if status_val == "fixed" else "known_affected")
        )
        prod_id = str(st.get("package_name") or "default-product")
        vuln_obj: dict[str, Any] = {
            "cve": cve,
            "product_status": {product_status_key: [prod_id]},
        }
        if st.get("justification"):
            vuln_obj["flags"] = [
                {"label": str(st["justification"]), "product_ids": [prod_id]}
            ]
        vulns.append(vuln_obj)
    return {
        "document": {
            "category": "csaf_vex",
            "csaf_version": "2.0",
            "title": title,
            "tracking": {
                "id": f"KAVACH-VEX-{uuid4().hex[:8].upper()}",
                "status": "final",
                "version": "1",
                "current_release_date": datetime.now(UTC).isoformat(),
            },
        },
        "vulnerabilities": vulns,
    }


def import_csaf_vex(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Parse a CSAF 2.0 VEX document into Kavach VEX suppression input dicts."""
    out: list[dict[str, Any]] = []
    for vuln in doc.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        cve = str(vuln.get("cve") or "").strip().upper()
        if not cve:
            continue
        ps = vuln.get("product_status") if isinstance(vuln.get("product_status"), dict) else {}
        if ps.get("known_not_affected"):
            state = "not_affected"
            prods = ps["known_not_affected"]
        elif ps.get("fixed"):
            state = "fixed"
            prods = ps["fixed"]
        else:
            state = "affected"
            prods = ps.get("known_affected") or []
        justification = None
        flags = vuln.get("flags") or []
        if flags and isinstance(flags[0], dict):
            justification = flags[0].get("label")
        out.append(
            {
                "cve_or_advisory_id": cve,
                "state": state,
                "justification": justification,
                "package_name": str(prods[0]) if prods else None,
            }
        )
    return out
