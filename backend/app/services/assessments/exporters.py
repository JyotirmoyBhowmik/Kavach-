"""Streaming & bounded report exporters (PDF, CSV, JSON, SARIF v2.1.0) with audit metadata."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from collections import defaultdict
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from app.core.encoding import sanitize_csv_cell, sanitize_download_filename
from app.services.assessments.remediation import TEST_REQUIRED_NOTICE
from app.services.pdf_writer import (
    MAX_PDF_PAYLOAD_BYTES,
    PdfDocument,
    TableColumn,
)

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
MAX_STREAMING_CSV_ROWS = 5_000
MAX_PDF_LINES = 1_800  # kept exported for backwards compatibility

_REPORT_CONTENT_TYPES: dict[str, str] = {
    "pdf": "application/pdf",
    "csv": "text/csv; charset=utf-8",
    "json": "application/json; charset=utf-8",
    "sarif": "application/sarif+json; charset=utf-8",
}

_SARIF_LEVEL_BY_SEVERITY: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

_SARIF_SCORE_BY_SEVERITY: dict[str, str] = {
    "critical": "9.5",
    "high": "7.5",
    "medium": "5.0",
    "low": "2.5",
    "info": "0.0",
}

_REBOOT_PACKAGE_HINTS: tuple[str, ...] = (
    "kernel",
    "linux-image",
    "linux-kernel",
    "glibc",
    "libc6",
    "systemd",
    "openssl",
    "openssh",
    "windows",
)


@dataclass(frozen=True)
class AssessmentExportBundle:
    """Self-contained exported report bytes accompanied by SHA-256 digest & audit metadata."""

    report_type: str
    export_format: str
    filename: str
    content_type: str
    payload_bytes: bytes
    size_bytes: int
    content_sha256: str
    generation_metadata: dict[str, Any]


def _encode_csv_row(values: list[object]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
    writer.writerow([sanitize_csv_cell(v) for v in values])
    return buf.getvalue().encode("utf-8")


def _format_evidence_summary(item: dict[str, Any]) -> str:
    ev = item.get("evidence") or {}
    parts: list[str] = []
    if ev.get("advisory_id"):
        parts.append(f"adv={ev['advisory_id']}")
    if ev.get("location"):
        parts.append(f"loc={ev['location']}")
    if ev.get("port"):
        proto = ev.get("protocol") or "tcp"
        parts.append(f"port={ev['port']}/{proto}")
    if ev.get("raw_evidence"):
        parts.append(str(ev["raw_evidence"])[:160])
    elif item.get("match_explanation"):
        parts.append(str(item["match_explanation"])[:160])
    return "; ".join(parts) or "n/a"


def _infer_reboot_required(item: dict[str, Any], package_name: str) -> bool:
    if item.get("reboot_required"):
        return True
    rem = item.get("remediation") or {}
    if rem.get("reboot_required"):
        return True
    pkg_l = package_name.lower()
    return any(hint in pkg_l for hint in _REBOOT_PACKAGE_HINTS)


def build_snapshot_patch_plan(findings: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group an asset's open findings by package into a single-target patch plan."""
    by_pkg: dict[str, dict[str, Any]] = {}
    for item in findings:
        if item.get("is_open") is False:
            continue
        ev = item.get("evidence") or {}
        rem = item.get("remediation") or {}
        pkg = str(ev.get("package_name") or rem.get("package_name") or "").strip()
        if not pkg:
            continue
        key = pkg.lower()
        entry = by_pkg.setdefault(
            key,
            {
                "package_name": pkg,
                "installed_version": str(
                    ev.get("installed_version") or rem.get("installed_version") or "n/a"
                ),
                "target_version": None,
                "fixed_versions": {},
                "command_by_version": {},
                "fallback_command": None,
                "notes": rem.get("notes") or "Apply vendor fix.",
                "reboot_required": False,
                "cve_ids": [],
                "highest_cvss": None,
                "highest_risk_score": 0.0,
                "test_required_notice": rem.get("test_required_notice") or TEST_REQUIRED_NOTICE,
            },
        )
        cve = str(
            item.get("cve_id") or item.get("canonical_vuln_key") or item.get("external_id") or ""
        )
        if cve and cve not in entry["cve_ids"]:
            entry["cve_ids"].append(cve)
        fixed_ver = str(ev.get("fixed_version") or rem.get("fixed_version") or "").strip()
        if fixed_ver:
            entry["fixed_versions"][fixed_ver] = entry["fixed_versions"].get(fixed_ver, 0) + 1
            if rem.get("command") and fixed_ver not in entry["command_by_version"]:
                entry["command_by_version"][fixed_ver] = str(rem["command"])
        if rem.get("command") and not entry["fallback_command"]:
            entry["fallback_command"] = str(rem["command"])
        if _infer_reboot_required(item, pkg):
            entry["reboot_required"] = True
        cvss = item.get("cvss_score")
        if isinstance(cvss, int | float):
            cur = entry["highest_cvss"]
            entry["highest_cvss"] = (
                round(float(cvss), 1) if cur is None else max(cur, round(float(cvss), 1))
            )
        risk = float(item.get("risk_score") or 0.0)
        entry["highest_risk_score"] = max(entry["highest_risk_score"], round(risk, 1))

    plan: list[dict[str, Any]] = []
    for entry in by_pkg.values():
        target_ver = None
        if entry["fixed_versions"]:
            # Pick the version that resolves the most CVEs (ties broken lexicographically descending).
            target_ver = sorted(
                entry["fixed_versions"].items(),
                key=lambda kv: (kv[1], kv[0]),
                reverse=True,
            )[0][0]
        cmd = entry["command_by_version"].get(target_ver) if target_ver else None
        if not cmd:
            cmd = entry["fallback_command"]
        plan.append(
            {
                "package_name": entry["package_name"],
                "installed_version": entry["installed_version"],
                "target_version": target_ver or "no fix listed",
                "command": cmd or entry["notes"],
                "reboot_required": bool(entry["reboot_required"]),
                "cve_ids": sorted(entry["cve_ids"]),
                "cve_count": len(entry["cve_ids"]),
                "highest_cvss": entry["highest_cvss"],
                "highest_risk_score": entry["highest_risk_score"],
                "test_required_notice": entry["test_required_notice"],
            }
        )
    plan.sort(
        key=lambda row: (
            -(row["highest_cvss"] if row["highest_cvss"] is not None else -1.0),
            -row["highest_risk_score"],
            -row["cve_count"],
            row["package_name"].lower(),
        )
    )
    return plan


def _collect_kev_items(assessment: dict[str, Any]) -> list[dict[str, Any]]:
    risk = assessment.get("risk_summary") or {}
    existing = risk.get("kev_items")
    if isinstance(existing, list) and existing:
        return list(existing)
    derived: list[dict[str, Any]] = []
    for item in assessment.get("findings_snapshot") or []:
        if item.get("is_open") and item.get("is_kev"):
            derived.append(
                {
                    "finding_id": item.get("finding_id"),
                    "asset_name": item.get("asset_name"),
                    "cve_id": item.get("cve_id") or item.get("external_id") or "NO-CVE",
                    "title": item.get("title"),
                    "severity": item.get("severity"),
                    "risk_score": item.get("risk_score"),
                    "sla_status": item.get("sla_status"),
                    "kev_due_date": item.get("kev_due_date"),
                }
            )
    return derived[:20]


def _compute_coverage_pct(risk: dict[str, Any]) -> float:
    if isinstance(risk.get("coverage_pct"), int | float):
        return round(float(risk["coverage_pct"]), 1)
    total = int(risk.get("total_assets") or 0)
    covered = int(risk.get("covered_assets_with_inventory") or 0)
    return round((covered / total) * 100.0, 1) if total > 0 else 0.0


def build_generation_metadata(
    *,
    assessment: dict[str, Any],
    report_type: str,
    export_format: str,
    generated_at: datetime,
    actor_email: str,
) -> dict[str, Any]:
    inputs = assessment.get("inputs_snapshot") or {}
    return {
        "generator": "kavach-assessment-exporter",
        "generator_version": "1.1.0",
        "assessment_id": str(assessment.get("id") or ""),
        "assessment_title": str(assessment.get("title") or ""),
        "scope_type": str(assessment.get("scope_type") or ""),
        "scope_id": assessment.get("scope_id"),
        "captured_at": assessment.get("captured_at"),
        "snapshot_sha256": assessment.get("snapshot_sha256"),
        "inputs_sha256": inputs.get("inputs_sha256"),
        "inventory_digest_sha256": inputs.get("inventory_digest_sha256"),
        "kb_digest_sha256": (inputs.get("kb_data_version") or {}).get("kb_digest_sha256"),
        "report_type": report_type,
        "format": export_format,
        "generated_at": generated_at.astimezone(UTC).isoformat(),
        "generated_by": actor_email,
        "remediation_safety_notice": TEST_REQUIRED_NOTICE,
    }


def iter_assessment_csv_chunks(
    assessment: dict[str, Any],
    *,
    report_type: str,
    max_rows: int = MAX_STREAMING_CSV_ROWS,
) -> Iterator[bytes]:
    """Stream RFC-4180 CSV rows bounded for serverless limits and safe against formula injection."""
    risk = assessment.get("risk_summary") or {}
    cfg = assessment.get("config_summary") or {}
    diff = assessment.get("diff_summary") or {}
    findings: list[dict[str, Any]] = list(assessment.get("findings_snapshot") or [])
    configs: list[dict[str, Any]] = list(assessment.get("config_results_snapshot") or [])
    row_count = 0

    if report_type == "executive_summary":
        yield _encode_csv_row(
            [
                "section",
                "scope_type",
                "metric_or_asset",
                "severity_or_grade",
                "value",
                "open_count",
                "kev_count",
                "extra",
            ]
        )
        sla = risk.get("sla_summary") or {}
        cov_pct = _compute_coverage_pct(risk)
        summary_rows = [
            [
                "posture",
                assessment.get("scope_type"),
                assessment.get("title"),
                risk.get("posture_grade"),
                risk.get("avg_open_risk_score"),
                risk.get("open_findings"),
                risk.get("kev_open_count"),
                f"sla_pct={sla.get('compliance_pct')};overdue={sla.get('overdue_count')};coverage_pct={cov_pct}",
            ],
            [
                "diff",
                assessment.get("scope_type"),
                "baseline_comparison",
                "trend",
                diff.get("net_open_delta", 0),
                diff.get("new_count", 0),
                diff.get("fixed_count", 0),
                f"unchanged={diff.get('unchanged_count', 0)}",
            ],
            [
                "coverage",
                assessment.get("scope_type"),
                "inventory_coverage",
                "pct",
                cov_pct,
                risk.get("covered_assets_with_inventory", 0),
                risk.get("total_assets", 0),
                f"kb_feeds={(assessment.get('inputs_snapshot') or {}).get('kb_data_version', {}).get('feed_count', 0)}",
            ],
            [
                "compliance",
                assessment.get("scope_type"),
                "config_checks",
                "cis_posture",
                cfg.get("compliance_pct", 100.0),
                cfg.get("fail_count", 0),
                cfg.get("warn_count", 0),
                f"pass={cfg.get('pass_count', 0)}/eval={cfg.get('evaluated_checks', 0)}",
            ],
        ]
        if risk.get("rating_score") is not None:
            summary_rows.append(
                [
                    "rating",
                    assessment.get("scope_type"),
                    "security_rating",
                    risk.get("rating_grade") or "",
                    risk.get("rating_score"),
                    risk.get("open_findings"),
                    risk.get("kev_open_count"),
                    f"trend_delta={risk.get('rating_trend_delta', '')}",
                ]
            )
        for row in summary_rows:
            yield _encode_csv_row(row)
            row_count += 1

        open_sev = risk.get("open_by_severity") or {}
        for sev in ("critical", "high", "medium", "low", "info"):
            if row_count >= max_rows:
                return
            yield _encode_csv_row(
                [
                    "severity_breakdown",
                    assessment.get("scope_type"),
                    sev,
                    sev,
                    open_sev.get(sev, 0),
                    "",
                    "",
                    "",
                ]
            )
            row_count += 1

        for kev in _collect_kev_items(assessment):
            if row_count >= max_rows:
                return
            yield _encode_csv_row(
                [
                    "kev_item",
                    kev.get("asset_name"),
                    kev.get("cve_id"),
                    kev.get("severity"),
                    kev.get("risk_score"),
                    1,
                    1,
                    f"sla={kev.get('sla_status')};due={kev.get('kev_due_date') or ''}",
                ]
            )
            row_count += 1

        for asset in risk.get("top_risky_assets") or []:
            if row_count >= max_rows:
                return
            yield _encode_csv_row(
                [
                    "top_risky_asset",
                    asset.get("environment"),
                    asset.get("asset_name"),
                    asset.get("os_name"),
                    asset.get("aggregate_risk_score"),
                    asset.get("open_count"),
                    asset.get("kev_count"),
                    f"group={asset.get('owner_group_name')}",
                ]
            )
            row_count += 1
        return

    if report_type == "compliance_config":
        yield _encode_csv_row(
            [
                "asset_name",
                "benchmark",
                "check_id",
                "title",
                "status",
                "expected",
                "observed_summary",
                "checked_at",
            ]
        )
        for item in configs:
            if row_count >= max_rows:
                return
            yield _encode_csv_row(
                [
                    item.get("asset_name"),
                    item.get("benchmark"),
                    item.get("check_id"),
                    item.get("title"),
                    item.get("status"),
                    item.get("expected") or "",
                    item.get("observed_summary") or "",
                    item.get("checked_at") or "",
                ]
            )
            row_count += 1
        return

    # technical_asset
    yield _encode_csv_row(
        [
            "asset_name",
            "os_name",
            "cve_or_id",
            "severity",
            "status",
            "risk_score",
            "cvss_score",
            "adjusted_cvss_score",
            "adjusted_cvss_vector",
            "cvss_vector",
            "cvss_source",
            "epss_score",
            "is_kev",
            "kev_due_date",
            "package_name",
            "installed_version",
            "fixed_version",
            "evidence",
            "advisory_source",
            "match_confidence",
            "reboot_required",
            "recommended_remediation_command",
            "safety_notice",
        ]
    )
    for item in findings:
        if row_count >= max_rows:
            return
        ev = item.get("evidence") or {}
        rem = item.get("remediation") or {}
        pkg_name = str(ev.get("package_name") or rem.get("package_name") or "")
        yield _encode_csv_row(
            [
                item.get("asset_name"),
                item.get("os_name") or item.get("os_family") or "",
                item.get("cve_id") or item.get("external_id") or "",
                item.get("severity"),
                item.get("status"),
                item.get("risk_score"),
                item.get("cvss_score") if item.get("cvss_score") is not None else "",
                (
                    item.get("adjusted_cvss_score")
                    if item.get("adjusted_cvss_score") is not None
                    else ""
                ),
                item.get("adjusted_cvss_vector") or "",
                item.get("cvss_vector") or "",
                item.get("cvss_source") or "",
                item.get("epss_score") if item.get("epss_score") is not None else "",
                "true" if item.get("is_kev") else "false",
                item.get("kev_due_date") or "",
                pkg_name,
                ev.get("installed_version") or "",
                ev.get("fixed_version") or "",
                _format_evidence_summary(item),
                ev.get("data_source") or item.get("scanner") or "",
                item.get("match_confidence") or "",
                "true" if _infer_reboot_required(item, pkg_name) else "false",
                rem.get("command") or rem.get("notes") or "",
                rem.get("test_required_notice") or TEST_REQUIRED_NOTICE,
            ]
        )
        row_count += 1


def build_assessment_csv_bytes(assessment: dict[str, Any], *, report_type: str) -> bytes:
    return b"".join(iter_assessment_csv_chunks(assessment, report_type=report_type))


def build_assessment_json_bytes(
    assessment: dict[str, Any],
    *,
    report_type: str,
    generation_metadata: dict[str, Any],
) -> bytes:
    risk = dict(assessment.get("risk_summary") or {})
    risk.setdefault("coverage_pct", _compute_coverage_pct(risk))
    payload: dict[str, Any] = {
        "schema_version": "kavach.assessment_report/v1",
        "generation_metadata": generation_metadata,
        "assessment": {
            "id": str(assessment.get("id") or ""),
            "title": assessment.get("title"),
            "scope_type": assessment.get("scope_type"),
            "scope_id": assessment.get("scope_id"),
            "captured_at": assessment.get("captured_at"),
            "previous_assessment_id": assessment.get("previous_assessment_id"),
            "snapshot_sha256": assessment.get("snapshot_sha256"),
        },
        "inputs_snapshot": assessment.get("inputs_snapshot") or {},
        "risk_summary": risk,
        "diff_summary": assessment.get("diff_summary") or {},
    }

    if report_type == "executive_summary":
        payload["config_summary"] = assessment.get("config_summary") or {}
        payload["kev_items"] = _collect_kev_items(assessment)
    elif report_type == "technical_asset":
        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for item in assessment.get("findings_snapshot") or []:
            grouped[str(item.get("asset_name") or item.get("asset_id"))].append(item)
        payload["remediation_disclaimer"] = TEST_REQUIRED_NOTICE
        payload["assets"] = [
            {
                "asset_name": asset_name,
                "findings": items,
                "patch_plan": build_snapshot_patch_plan(items),
            }
            for asset_name, items in grouped.items()
        ]
    else:
        payload["config_summary"] = assessment.get("config_summary") or {}
        payload["config_results"] = assessment.get("config_results_snapshot") or []

    return json.dumps(payload, sort_keys=True, indent=2, default=str).encode("utf-8")


def build_assessment_sarif_bytes(
    assessment: dict[str, Any],
    *,
    report_type: str,
    generation_metadata: dict[str, Any],
) -> bytes:
    """Emit SARIF v2.1.0 conforming output with rules, CVSS/EPSS/KEV, evidence, and safety notices."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    if report_type == "compliance_config":
        for chk in assessment.get("config_results_snapshot") or []:
            if chk.get("status") not in {"fail", "warn", "error"}:
                continue
            rule_id = f"{chk.get('benchmark', 'CIS')}/{chk.get('check_id', 'CHECK')}"
            level = "error" if chk.get("status") in {"fail", "error"} else "warning"
            if rule_id not in rules_by_id:
                rules_by_id[rule_id] = {
                    "id": rule_id,
                    "name": str(chk.get("title") or rule_id)[:120],
                    "shortDescription": {"text": str(chk.get("title") or rule_id)[:240]},
                    "fullDescription": {
                        "text": f"Expected: {chk.get('expected') or 'compliant baseline'}"
                    },
                    "defaultConfiguration": {"level": level},
                    "properties": {"tags": ["compliance", str(chk.get("benchmark") or "baseline")]},
                }
            fingerprint = hashlib.sha256(f"{chk.get('asset_id')}:{rule_id}".encode()).hexdigest()[
                :32
            ]
            results.append(
                {
                    "ruleId": rule_id,
                    "level": level,
                    "message": {
                        "text": (
                            f"[{chk.get('asset_name')}] {chk.get('title')} "
                            f"(status={chk.get('status')}, observed={chk.get('observed_summary') or 'n/a'})"
                        )
                    },
                    "locations": [
                        {
                            "logicalLocations": [
                                {
                                    "name": str(chk.get("asset_name") or ""),
                                    "kind": "asset",
                                    "fullyQualifiedName": f"asset/{chk.get('asset_id')}/config/{rule_id}",
                                }
                            ]
                        }
                    ],
                    "partialFingerprints": {"primaryLocationLineHash": fingerprint},
                    "properties": {
                        "assetId": chk.get("asset_id"),
                        "benchmark": chk.get("benchmark"),
                        "checkId": chk.get("check_id"),
                        "status": chk.get("status"),
                        "expected": chk.get("expected"),
                        "observedSummary": chk.get("observed_summary"),
                    },
                }
            )
    else:
        findings = list(assessment.get("findings_snapshot") or [])
        if report_type == "executive_summary":
            findings = [f for f in findings if f.get("is_open")][:100]
        for f in findings:
            vuln_key = str(f.get("canonical_vuln_key") or f.get("cve_id") or f.get("finding_id"))
            sev = str(f.get("severity") or "info").lower()
            level = _SARIF_LEVEL_BY_SEVERITY.get(sev, "note")
            ev = f.get("evidence") or {}
            rem = f.get("remediation") or {}
            pkg_name = str(ev.get("package_name") or rem.get("package_name") or "")
            cvss_score = f.get("cvss_score")
            sec_sev = (
                f"{float(cvss_score):.1f}"
                if isinstance(cvss_score, int | float)
                else _SARIF_SCORE_BY_SEVERITY.get(sev, "0.0")
            )
            if vuln_key not in rules_by_id:
                rules_by_id[vuln_key] = {
                    "id": vuln_key,
                    "name": vuln_key,
                    "shortDescription": {"text": str(f.get("title") or vuln_key)[:240]},
                    "fullDescription": {
                        "text": str(f.get("match_explanation") or f.get("title") or vuln_key)
                    },
                    "help": {
                        "text": (
                            f"{rem.get('notes') or 'Apply vendor fix.'} "
                            f"({rem.get('test_required_notice') or TEST_REQUIRED_NOTICE})"
                        )
                    },
                    "defaultConfiguration": {"level": level},
                    "properties": {
                        "security-severity": sec_sev,
                        "tags": ["security", sev] + (["cisa-kev"] if f.get("is_kev") else []),
                    },
                }
            artifact_uri = str(ev.get("location") or pkg_name or f.get("asset_name") or "host")
            fingerprint = hashlib.sha256(
                f"{f.get('asset_id')}:{vuln_key}:{pkg_name}".encode()
            ).hexdigest()[:32]
            results.append(
                {
                    "ruleId": vuln_key,
                    "level": level,
                    "message": {
                        "text": (
                            f"[{f.get('asset_name')}] {vuln_key} on {pkg_name or 'host'} "
                            f"(installed={ev.get('installed_version') or 'n/a'}, "
                            f"fixed={ev.get('fixed_version') or 'n/a'})"
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": artifact_uri, "uriBaseId": "ASSET_ROOT"}
                            },
                            "logicalLocations": [
                                {
                                    "name": str(f.get("asset_name") or ""),
                                    "kind": "asset",
                                    "fullyQualifiedName": f"asset/{f.get('asset_id')}",
                                }
                            ],
                        }
                    ],
                    "partialFingerprints": {"primaryLocationLineHash": fingerprint},
                    "properties": {
                        "assetId": f.get("asset_id"),
                        "status": f.get("status"),
                        "severity": sev,
                        "riskScore": f.get("risk_score"),
                        "cvssScore": cvss_score,
                        "cvssVector": f.get("cvss_vector"),
                        "cvssSource": f.get("cvss_source"),
                        "epssScore": f.get("epss_score"),
                        "isKev": bool(f.get("is_kev")),
                        "kevDueDate": f.get("kev_due_date"),
                        "installedVersion": ev.get("installed_version"),
                        "fixedVersion": ev.get("fixed_version"),
                        "matchConfidence": f.get("match_confidence"),
                        "evidence": ev,
                        "evidenceSummary": _format_evidence_summary(f),
                        "rebootRequired": _infer_reboot_required(f, pkg_name),
                        "remediationCommand": rem.get("command"),
                        "testRequiredNotice": rem.get("test_required_notice")
                        or TEST_REQUIRED_NOTICE,
                    },
                }
            )

    sarif_doc = {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Kavach Vulnerability Assessment Engine",
                        "version": "1.1.0",
                        "informationUri": "https://kavach.local/assessments",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
                "properties": {
                    "assessmentId": str(assessment.get("id") or ""),
                    "reportType": report_type,
                    "snapshotSha256": assessment.get("snapshot_sha256"),
                    "generationMetadata": generation_metadata,
                },
            }
        ],
    }
    return json.dumps(sarif_doc, sort_keys=True, indent=2, default=str).encode("utf-8")


def build_assessment_pdf_bytes(
    assessment: dict[str, Any],
    *,
    report_type: str,
    generation_metadata: dict[str, Any],
) -> bytes:
    """Build a compact, FlateDecode-compressed multi-page US-Letter PDF 1.4 assessment report."""
    risk = assessment.get("risk_summary") or {}
    cfg = assessment.get("config_summary") or {}
    diff = assessment.get("diff_summary") or {}
    inputs = assessment.get("inputs_snapshot") or {}
    sla = risk.get("sla_summary") or {}
    kb = inputs.get("kb_data_version") or {}

    title_map = {
        "executive_summary": "Kavach Executive Vulnerability Assessment Report",
        "technical_asset": "Kavach Technical Vulnerability & Remediation Report",
        "compliance_config": "Kavach Configuration Compliance Assessment Report",
    }
    header_title = title_map.get(report_type, "Kavach Vulnerability Assessment Report")
    sha_short = str(inputs.get("inputs_sha256") or "")[:16]

    doc = PdfDocument(
        title=header_title,
        subtitle=f"Assessment: {assessment.get('title', 'Untitled')}  |  ID: {assessment.get('id', '')}",
        footer_left=f"Kavach {report_type} | {generation_metadata.get('generated_at', '')[:19]} UTC",
        max_bytes=MAX_PDF_PAYLOAD_BYTES,
    )
    doc.add_title_block(
        [
            f"Scope: {assessment.get('scope_type', '')}  |  Captured: {assessment.get('captured_at', '')}  |  Inputs SHA-256: {sha_short}...",
            f"KB Feeds: {kb.get('feed_count', 0)}  |  Inventory Snapshots: {inputs.get('inventory_snapshot_count', 0)}  |  Generated By: {generation_metadata.get('generated_by', '')}",
        ]
    )

    if report_type == "executive_summary":
        sev = risk.get("open_by_severity") or {}
        cov_pct = _compute_coverage_pct(risk)
        rating_text = (
            f"{float(risk['rating_score']):.1f} ({risk.get('rating_grade') or '?'})"
            if isinstance(risk.get("rating_score"), int | float)
            else f"Grade {risk.get('posture_grade', 'N/A')}"
        )
        rating_trend = risk.get("rating_trend_summary") or (
            f"delta {risk['rating_trend_delta']}"
            if risk.get("rating_trend_delta") is not None
            else "n/a"
        )

        doc.add_section_heading("1. Executive Risk Posture, Rating & Coverage")
        doc.add_paragraph(
            f"Posture Grade: {risk.get('posture_grade', 'N/A')}   |   Rating: {rating_text} (Trend: {rating_trend})   |   "
            f"Avg Open Risk: {risk.get('avg_open_risk_score', 0.0)}   |   Max Risk: {risk.get('max_risk_score', 0.0)}",
            font_key="F2",
        )
        doc.add_paragraph(
            f"Assets In Scope: {risk.get('total_assets', 0)}   |   Inventory Coverage: {cov_pct:.1f}% "
            f"({risk.get('covered_assets_with_inventory', 0)}/{risk.get('total_assets', 0)})   |   "
            f"Open: {risk.get('open_findings', 0)}  Resolved: {risk.get('resolved_findings', 0)}  "
            f"Suppressed: {risk.get('suppressed_findings', 0)}",
        )
        doc.add_paragraph(
            f"Severity Breakdown -> CRITICAL: {sev.get('critical', 0)}   HIGH: {sev.get('high', 0)}   "
            f"MEDIUM: {sev.get('medium', 0)}   LOW: {sev.get('low', 0)}   INFO: {sev.get('info', 0)}",
        )
        doc.add_paragraph(
            f"CISA KEV Open: {risk.get('kev_open_count', 0)} (Overdue: {risk.get('kev_overdue_count', 0)})   |   "
            f"SLA Compliance: {sla.get('compliance_pct', 100.0)}% "
            f"(Compliant: {sla.get('compliant_count', 0)}/{sla.get('total_evaluated', 0)}, "
            f"Overdue: {sla.get('overdue_count', 0)}, Approaching: {sla.get('approaching_count', 0)})",
        )
        doc.add_paragraph(
            f"Config Compliance: {cfg.get('compliance_pct', 100.0)}% "
            f"(Pass: {cfg.get('pass_count', 0)}, Fail: {cfg.get('fail_count', 0)}, Warn: {cfg.get('warn_count', 0)})",
        )
        doc.add_spacer(4)

        doc.add_section_heading("2. Trend vs Previous Assessment")
        doc.add_paragraph(
            f"Baseline: {diff.get('previous_assessment_id') or 'None (initial baseline)'}   |   "
            f"New: +{diff.get('new_count', 0)}   Fixed: -{diff.get('fixed_count', 0)}   "
            f"Unchanged: {diff.get('unchanged_count', 0)}   Net Delta: {diff.get('net_open_delta', 0)}",
        )
        doc.add_spacer(4)

        doc.add_section_heading("3. Top Risky Assets")
        top_assets = risk.get("top_risky_assets") or []
        doc.add_table(
            columns=[
                TableColumn("Asset", 136, font_key="F1", max_lines=2),
                TableColumn("Env", 52, font_key="F1"),
                TableColumn("OS", 104, font_key="F1", max_lines=2),
                TableColumn("Group", 96, font_key="F1", max_lines=2),
                TableColumn("Open", 36, align="right"),
                TableColumn("KEV", 30, align="right"),
                TableColumn("Max", 36, align="right"),
                TableColumn("AggRisk", 42, align="right"),
            ],
            rows=[
                [
                    a.get("asset_name", ""),
                    a.get("environment", ""),
                    a.get("os_name", ""),
                    a.get("owner_group_name", ""),
                    int(a.get("open_count", 0)),
                    int(a.get("kev_count", 0)),
                    f"{float(a.get('max_risk_score', 0)):.1f}",
                    f"{float(a.get('aggregate_risk_score', 0)):.1f}",
                ]
                for a in top_assets[:15]
            ],
            empty_message="No open findings on scoped assets.",
        )

        doc.add_section_heading("4. Open CISA KEV Items")
        kev_items = _collect_kev_items(assessment)
        doc.add_table(
            columns=[
                TableColumn("CVE", 92),
                TableColumn("Asset", 122, font_key="F1", max_lines=2),
                TableColumn("Sev", 48, font_key="F1"),
                TableColumn("Risk", 38, align="right"),
                TableColumn("SLA", 56, font_key="F1"),
                TableColumn("Due Date", 58),
                TableColumn("Title", 118, font_key="F1", max_lines=2),
            ],
            rows=[
                [
                    k.get("cve_id") or "NO-CVE",
                    k.get("asset_name") or "",
                    str(k.get("severity") or "").upper(),
                    f"{float(k.get('risk_score') or 0):.1f}",
                    str(k.get("sla_status") or "n/a").upper(),
                    str(k.get("kev_due_date") or "-"),
                    k.get("title") or "",
                ]
                for k in kev_items
            ],
            empty_message="No open CISA KEV findings in this assessment scope.",
        )

    elif report_type == "technical_asset":
        doc.add_banner(f"SAFETY NOTICE: {TEST_REQUIRED_NOTICE}", tone="warning")
        doc.add_paragraph(
            f"Total Findings: {risk.get('total_findings', 0)} (Open: {risk.get('open_findings', 0)})   |   "
            f"New: +{diff.get('new_count', 0)}   Fixed: -{diff.get('fixed_count', 0)}   |   "
            f"Inventory Coverage: {_compute_coverage_pct(risk):.1f}%",
        )
        doc.add_spacer(4)

        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for item in assessment.get("findings_snapshot") or []:
            grouped[str(item.get("asset_name") or item.get("asset_id"))].append(item)

        if not grouped:
            doc.add_paragraph("No vulnerability findings recorded in this assessment scope.")

        for asset_name, items in grouped.items():
            sample = items[0]
            os_label = sample.get("os_name") or sample.get("os_family") or "OS n/a"
            env_label = sample.get("asset_environment") or ""
            doc.add_subheading(
                f"Asset: {asset_name} ({os_label}) [{env_label}] - {len(items)} finding(s)"
            )

            finding_rows: list[list[object]] = []
            for item in items:
                ev = item.get("evidence") or {}
                cve_label = item.get("cve_id") or item.get("external_id") or "FINDING"
                cvss_val = item.get("cvss_score")
                cvss_txt = f"{float(cvss_val):.1f}" if isinstance(cvss_val, int | float) else "-"
                if item.get("cvss_source"):
                    cvss_txt = f"{cvss_txt} ({item['cvss_source']})"
                if item.get("cvss_vector"):
                    cvss_txt = f"{cvss_txt} {item['cvss_vector']}"
                epss_val = item.get("epss_score")
                epss_txt = (
                    f"{float(epss_val) * 100:.1f}%" if isinstance(epss_val, int | float) else "-"
                )
                kev_txt = "YES" if item.get("is_kev") else "no"
                if item.get("is_kev") and item.get("kev_due_date"):
                    kev_txt = f"YES ({item['kev_due_date']})"
                pkg = str(ev.get("package_name") or "-")
                inst = str(ev.get("installed_version") or "-")
                fix = str(ev.get("fixed_version") or "-")
                finding_rows.append(
                    [
                        f"{cve_label}\n[{str(item.get('severity', '')).upper()}] {item.get('status', '')}",
                        cvss_txt,
                        epss_txt,
                        kev_txt,
                        f"{pkg}\n{inst} -> {fix}",
                        _format_evidence_summary(item),
                    ]
                )

            doc.add_table(
                columns=[
                    TableColumn("Finding / Status", 96, max_lines=3),
                    TableColumn("CVSS / Source / Vector", 122, max_lines=4),
                    TableColumn("EPSS", 38, align="right"),
                    TableColumn("KEV", 52, font_key="F1", max_lines=2),
                    TableColumn("Package (Inst -> Fix)", 106, max_lines=3),
                    TableColumn("Evidence", 118, font_key="F1", max_lines=3),
                ],
                rows=finding_rows,
                font_size=6.8,
            )

            patch_plan = build_snapshot_patch_plan(items)
            if patch_plan:
                doc.add_paragraph(
                    f"Per-Asset Patch Plan (suggestions - {TEST_REQUIRED_NOTICE}):",
                    font_key="F2",
                    font_size=8.0,
                )
                doc.add_table(
                    columns=[
                        TableColumn("Package", 84, max_lines=2),
                        TableColumn("Target Ver", 84, max_lines=2),
                        TableColumn("CVEs", 78, max_lines=3),
                        TableColumn("Max CVSS", 42, align="right"),
                        TableColumn("Reboot", 38, font_key="F1"),
                        TableColumn("Suggested Command (test first)", 206, max_lines=3),
                    ],
                    rows=[
                        [
                            p["package_name"],
                            p["target_version"],
                            ", ".join(p["cve_ids"][:4])
                            + (f" (+{p['cve_count'] - 4})" if p["cve_count"] > 4 else ""),
                            f"{p['highest_cvss']:.1f}" if p["highest_cvss"] is not None else "-",
                            "YES" if p["reboot_required"] else "no",
                            " | ".join(
                                line.strip()
                                for line in str(p["command"]).splitlines()
                                if line.strip()
                            ),
                        ]
                        for p in patch_plan
                    ],
                    font_size=6.8,
                )
            doc.add_spacer(4)

    else:  # compliance_config
        doc.add_section_heading("1. Configuration Posture Summary")
        doc.add_paragraph(
            f"Overall Compliance: {cfg.get('compliance_pct', 100.0)}%   |   "
            f"Total Checks: {cfg.get('total_checks', 0)}   |   Pass: {cfg.get('pass_count', 0)}   "
            f"Fail: {cfg.get('fail_count', 0)}   Warn: {cfg.get('warn_count', 0)}   Error: {cfg.get('error_count', 0)}",
        )
        doc.add_spacer(4)
        doc.add_section_heading("2. Benchmark Checks Breakdown")
        checks = cfg.get("by_check") or []
        doc.add_table(
            columns=[
                TableColumn("Check ID", 82),
                TableColumn("Benchmark", 66, font_key="F1"),
                TableColumn("P", 26, align="right"),
                TableColumn("F", 26, align="right"),
                TableColumn("W", 26, align="right"),
                TableColumn("Title", 162, font_key="F1", max_lines=2),
                TableColumn("Failing / Warning Assets", 144, font_key="F1", max_lines=3),
            ],
            rows=[
                [
                    chk.get("check_id", ""),
                    chk.get("benchmark", ""),
                    int(chk.get("pass_count", 0)),
                    int(chk.get("fail_count", 0)),
                    int(chk.get("warn_count", 0)),
                    chk.get("title", ""),
                    ", ".join(chk.get("failing_assets") or []) or "-",
                ]
                for chk in checks
            ],
            empty_message="No configuration checks recorded for assets in scope.",
        )

    return doc.render()


def build_assessment_export_bundle(
    assessment: dict[str, Any],
    *,
    report_type: str,
    export_format: str,
    actor_email: str,
    generated_at: datetime | None = None,
) -> AssessmentExportBundle:
    """Render report bytes in the requested format, compute SHA-256, and package audit metadata."""
    now = (generated_at or datetime.now(UTC)).astimezone(UTC)
    gen_meta = build_generation_metadata(
        assessment=assessment,
        report_type=report_type,
        export_format=export_format,
        generated_at=now,
        actor_email=actor_email,
    )

    if export_format == "csv":
        payload = build_assessment_csv_bytes(assessment, report_type=report_type)
    elif export_format == "json":
        payload = build_assessment_json_bytes(
            assessment,
            report_type=report_type,
            generation_metadata=gen_meta,
        )
    elif export_format == "sarif":
        payload = build_assessment_sarif_bytes(
            assessment,
            report_type=report_type,
            generation_metadata=gen_meta,
        )
    elif export_format == "pdf":
        payload = build_assessment_pdf_bytes(
            assessment,
            report_type=report_type,
            generation_metadata=gen_meta,
        )
    else:
        raise ValueError(f"Unsupported assessment export format: {export_format}")

    digest = hashlib.sha256(payload).hexdigest()
    gen_meta["content_sha256"] = digest
    gen_meta["size_bytes"] = len(payload)

    ext = "sarif.json" if export_format == "sarif" else export_format
    aid_short = str(assessment.get("id") or "assessment")[:8]
    stamp = now.strftime("%Y%m%d-%H%M%S")
    filename = sanitize_download_filename(
        f"kavach-assessment-{aid_short}-{report_type}-{stamp}.{ext}",
        fallback=f"kavach-assessment.{ext}",
    )

    return AssessmentExportBundle(
        report_type=report_type,
        export_format=export_format,
        filename=filename,
        content_type=_REPORT_CONTENT_TYPES[export_format],
        payload_bytes=payload,
        size_bytes=len(payload),
        content_sha256=digest,
        generation_metadata=gen_meta,
    )
