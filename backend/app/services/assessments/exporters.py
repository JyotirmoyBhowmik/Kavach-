"""Streaming & bounded report exporters (PDF, CSV, JSON, SARIF v2.1.0) with audit metadata."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from app.core.encoding import sanitize_csv_cell, sanitize_download_filename
from app.services.assessments.remediation import TEST_REQUIRED_NOTICE

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
MAX_STREAMING_CSV_ROWS = 5_000
MAX_PDF_LINES = 1_800  # ~40 pages max US Letter, safely bounded under serverless limits
MAX_PDF_PAYLOAD_BYTES = 1_500_000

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


def _pdf_escape(text: str) -> str:
    cleaned = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    ascii_text = cleaned.encode("ascii", errors="replace").decode("ascii")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap_ascii(text: str, width: int = 92) -> list[str]:
    words = (text or "").split()
    if not words:
        return [""]
    lines: list[str] = []
    current = words[0]
    for w in words[1:]:
        if len(current) + 1 + len(w) <= width:
            current = f"{current} {w}"
        else:
            lines.append(current)
            current = w
    lines.append(current)
    return lines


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
        "generator_version": "1.0.0",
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
        summary_rows = [
            [
                "posture",
                assessment.get("scope_type"),
                assessment.get("title"),
                risk.get("posture_grade"),
                risk.get("avg_open_risk_score"),
                risk.get("open_findings"),
                risk.get("kev_open_count"),
                f"sla_pct={sla.get('compliance_pct')};overdue={sla.get('overdue_count')}",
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
        for row in summary_rows:
            yield _encode_csv_row(row)
            row_count += 1

        open_sev = risk.get("open_by_severity") or {}
        for sev in ("critical", "high", "medium", "low", "info"):
            if row_count >= max_rows:
                return
            yield _encode_csv_row(
                ["severity_breakdown", assessment.get("scope_type"), sev, sev, open_sev.get(sev, 0), "", "", ""]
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
            "package_name",
            "installed_version",
            "fixed_version",
            "advisory_source",
            "match_confidence",
            "recommended_remediation_command",
            "safety_notice",
        ]
    )
    for item in findings:
        if row_count >= max_rows:
            return
        ev = item.get("evidence") or {}
        rem = item.get("remediation") or {}
        yield _encode_csv_row(
            [
                item.get("asset_name"),
                item.get("os_name") or item.get("os_family") or "",
                item.get("cve_id") or item.get("external_id") or "",
                item.get("severity"),
                item.get("status"),
                item.get("risk_score"),
                ev.get("package_name") or "",
                ev.get("installed_version") or "",
                ev.get("fixed_version") or "",
                ev.get("data_source") or item.get("scanner") or "",
                item.get("match_confidence") or "",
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
        "risk_summary": assessment.get("risk_summary") or {},
        "diff_summary": assessment.get("diff_summary") or {},
    }

    if report_type == "executive_summary":
        payload["config_summary"] = assessment.get("config_summary") or {}
    elif report_type == "technical_asset":
        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for item in assessment.get("findings_snapshot") or []:
            grouped[str(item.get("asset_name") or item.get("asset_id"))].append(item)
        payload["remediation_disclaimer"] = TEST_REQUIRED_NOTICE
        payload["assets"] = [
            {"asset_name": asset_name, "findings": items}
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
    """Emit SARIF v2.1.0 conforming output with rules, logical locations, fingerprints, and safety notices."""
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
            fingerprint = hashlib.sha256(
                f"{chk.get('asset_id')}:{rule_id}".encode("utf-8")
            ).hexdigest()[:32]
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
                        "security-severity": _SARIF_SCORE_BY_SEVERITY.get(sev, "0.0"),
                        "tags": ["security", sev] + (["cisa-kev"] if f.get("is_kev") else []),
                    },
                }
            artifact_uri = str(ev.get("location") or ev.get("package_name") or f.get("asset_name") or "host")
            fingerprint = hashlib.sha256(
                f"{f.get('asset_id')}:{vuln_key}:{ev.get('package_name') or ''}".encode("utf-8")
            ).hexdigest()[:32]
            results.append(
                {
                    "ruleId": vuln_key,
                    "level": level,
                    "message": {
                        "text": (
                            f"[{f.get('asset_name')}] {vuln_key} on {ev.get('package_name') or 'host'} "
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
                        "isKev": bool(f.get("is_kev")),
                        "matchConfidence": f.get("match_confidence"),
                        "evidence": ev,
                        "remediationCommand": rem.get("command"),
                        "testRequiredNotice": rem.get("test_required_notice") or TEST_REQUIRED_NOTICE,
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
                        "version": "1.0.0",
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
    """Build a compact, multi-page US-Letter PDF 1.4 report safe for serverless generation."""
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

    lines: list[tuple[str, int, str]] = [
        ("F2", 14, header_title),
        ("F1", 9, f"Assessment: {assessment.get('title', 'Untitled')}  |  ID: {assessment.get('id', '')}"),
        (
            "F1",
            9,
            f"Scope: {assessment.get('scope_type', '')}  |  Captured: {assessment.get('captured_at', '')}  "
            f"|  Inputs SHA-256: {str(inputs.get('inputs_sha256') or '')[:16]}...",
        ),
        (
            "F1",
            9,
            f"KB Feeds: {kb.get('feed_count', 0)}  |  Inventory Snapshots: {inputs.get('inventory_snapshot_count', 0)}  "
            f"|  Generated By: {generation_metadata.get('generated_by', '')}",
        ),
        ("F1", 9, "-" * 94),
    ]

    if report_type == "executive_summary":
        sev = risk.get("open_by_severity") or {}
        lines.extend(
            [
                ("F2", 11, "1. Executive Risk Posture & SLA Status"),
                (
                    "F1",
                    9,
                    f"Posture Grade: {risk.get('posture_grade', 'N/A')}    "
                    f"Assets In Scope: {risk.get('total_assets', 0)}    "
                    f"Open Findings: {risk.get('open_findings', 0)}    "
                    f"Avg Open Risk: {risk.get('avg_open_risk_score', 0.0)}",
                ),
                (
                    "F1",
                    9,
                    f"Severity Breakdown -> CRITICAL: {sev.get('critical', 0)}  "
                    f"HIGH: {sev.get('high', 0)}  MEDIUM: {sev.get('medium', 0)}  "
                    f"LOW: {sev.get('low', 0)}  INFO: {sev.get('info', 0)}",
                ),
                (
                    "F1",
                    9,
                    f"CISA KEV Open: {risk.get('kev_open_count', 0)} (Overdue: {risk.get('kev_overdue_count', 0)})    "
                    f"SLA Compliance: {sla.get('compliance_pct', 100.0)}% "
                    f"(Overdue: {sla.get('overdue_count', 0)}, Approaching: {sla.get('approaching_count', 0)})",
                ),
                (
                    "F1",
                    9,
                    f"Config Compliance: {cfg.get('compliance_pct', 100.0)}% "
                    f"(Pass: {cfg.get('pass_count', 0)}, Fail: {cfg.get('fail_count', 0)}, Warn: {cfg.get('warn_count', 0)})",
                ),
                ("F1", 9, ""),
                ("F2", 11, "2. Trend vs Previous Assessment"),
                (
                    "F1",
                    9,
                    f"Baseline: {diff.get('previous_assessment_id') or 'None (initial baseline)'}  |  "
                    f"New: +{diff.get('new_count', 0)}  Fixed: -{diff.get('fixed_count', 0)}  "
                    f"Unchanged: {diff.get('unchanged_count', 0)}  Net Delta: {diff.get('net_open_delta', 0)}",
                ),
                ("F1", 9, ""),
                ("F2", 11, "3. Top Risky Assets"),
            ]
        )
        top_assets = risk.get("top_risky_assets") or []
        if not top_assets:
            lines.append(("F1", 9, "  No open findings on scoped assets."))
        else:
            lines.append(
                (
                    "F3",
                    8,
                    f"  {'Asset':<24} {'Env':<7} {'OS':<16} {'Open':<5} {'KEV':<4} {'Max':<6} {'AggRisk'}",
                )
            )
            for asset in top_assets[:15]:
                lines.append(
                    (
                        "F3",
                        8,
                        f"  {str(asset.get('asset_name', ''))[:23]:<24} "
                        f"{str(asset.get('environment', ''))[:6]:<7} "
                        f"{str(asset.get('os_name', ''))[:15]:<16} "
                        f"{int(asset.get('open_count', 0)):<5} "
                        f"{int(asset.get('kev_count', 0)):<4} "
                        f"{float(asset.get('max_risk_score', 0)):<6.1f} "
                        f"{float(asset.get('aggregate_risk_score', 0)):.1f}",
                    )
                )

    elif report_type == "technical_asset":
        lines.extend(
            [
                ("F2", 10, f"SAFETY NOTICE: {TEST_REQUIRED_NOTICE}"),
                (
                    "F1",
                    9,
                    f"Total Findings: {risk.get('total_findings', 0)} (Open: {risk.get('open_findings', 0)})  |  "
                    f"New: +{diff.get('new_count', 0)}  Fixed: -{diff.get('fixed_count', 0)}",
                ),
                ("F1", 9, ""),
            ]
        )
        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for item in assessment.get("findings_snapshot") or []:
            grouped[str(item.get("asset_name") or item.get("asset_id"))].append(item)

        if not grouped:
            lines.append(("F1", 9, "No vulnerability findings recorded in this assessment scope."))
        for asset_name, items in grouped.items():
            if len(lines) >= MAX_PDF_LINES:
                lines.append(("F1", 8, "... Output truncated to stay within serverless PDF bounds ..."))
                break
            sample = items[0]
            lines.append(
                (
                    "F2",
                    10,
                    f"Asset: {asset_name} ({sample.get('os_name') or sample.get('os_family') or 'OS n/a'}) "
                    f"[{sample.get('asset_environment', '')}] - {len(items)} finding(s)",
                )
            )
            for item in items[:30]:
                if len(lines) >= MAX_PDF_LINES:
                    break
                ev = item.get("evidence") or {}
                rem = item.get("remediation") or {}
                cve_label = item.get("cve_id") or item.get("external_id") or "FINDING"
                lines.append(
                    (
                        "F3",
                        8,
                        f"  [{str(item.get('severity', '')).upper()}] {cve_label} ({item.get('status')}) "
                        f"Score:{item.get('risk_score')} Conf:{item.get('match_confidence') or 'n/a'} "
                        f"Pkg:{ev.get('package_name') or '-'} {ev.get('installed_version') or '-'} -> {ev.get('fixed_version') or '-'}",
                    )
                )
                cmd = rem.get("command")
                if cmd:
                    single_line_cmd = " | ".join(line.strip() for line in str(cmd).splitlines() if line.strip())
                    for wrapped in _wrap_ascii(f"Cmd ({TEST_REQUIRED_NOTICE}): {single_line_cmd}", width=92):
                        lines.append(("F3", 7, f"    {wrapped}"))
                else:
                    for wrapped in _wrap_ascii(f"Guidance: {rem.get('notes') or 'Apply patch'}", width=92):
                        lines.append(("F1", 8, f"    {wrapped}"))
            lines.append(("F1", 8, ""))

    else:  # compliance_config
        lines.extend(
            [
                ("F2", 11, "1. Configuration Posture Summary"),
                (
                    "F1",
                    9,
                    f"Overall Compliance: {cfg.get('compliance_pct', 100.0)}%   "
                    f"Total Checks: {cfg.get('total_checks', 0)}   Pass: {cfg.get('pass_count', 0)}   "
                    f"Fail: {cfg.get('fail_count', 0)}   Warn: {cfg.get('warn_count', 0)}   "
                    f"Error: {cfg.get('error_count', 0)}",
                ),
                ("F1", 9, ""),
                ("F2", 11, "2. Benchmark Checks Breakdown"),
            ]
        )
        checks = cfg.get("by_check") or []
        if not checks:
            lines.append(("F1", 9, "  No configuration checks recorded for assets in scope."))
        else:
            for chk in checks[:60]:
                if len(lines) >= MAX_PDF_LINES:
                    break
                failing = ", ".join(chk.get("failing_assets") or [])[:45]
                lines.append(
                    (
                        "F3",
                        8,
                        f"  {str(chk.get('check_id', '')):<18} {str(chk.get('benchmark', '')):<14} "
                        f"P:{chk.get('pass_count', 0):<3} F:{chk.get('fail_count', 0):<3} "
                        f"W:{chk.get('warn_count', 0):<3} {str(chk.get('title', ''))[:36]}",
                    )
                )
                if failing:
                    lines.append(("F1", 8, f"    Failing/Warning Assets: {failing}"))

    # Render bounded US-Letter PDF 1.4
    pages_ops: list[str] = []
    current_ops: list[str] = ["BT"]
    y = 752
    for font_key, font_size, text in lines[:MAX_PDF_LINES]:
        step = font_size + 4
        if y - step < 48:
            current_ops.append("ET")
            pages_ops.append("\n".join(current_ops))
            current_ops = ["BT"]
            y = 752
        current_ops.append(f"/{font_key} {font_size} Tf 1 0 0 1 42 {y} Tm ({_pdf_escape(text)}) Tj")
        y -= step
    current_ops.append("ET")
    pages_ops.append("\n".join(current_ops))

    objects: list[bytes] = []
    page_obj_ids: list[int] = []
    next_id = 6
    page_pairs: list[tuple[int, int, str]] = []
    for ops in pages_ops:
        pid = next_id
        cid = next_id + 1
        next_id += 2
        page_obj_ids.append(pid)
        page_pairs.append((pid, cid, ops))

    kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    objects.append(f"2 0 obj\n<< /Type /Pages /Kids [ {kids_str} ] /Count {len(page_obj_ids)} >>\nendobj\n".encode("ascii"))
    objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
    objects.append(b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n")
    objects.append(b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n")

    for pid, cid, ops in page_pairs:
        stream_bytes = ops.encode("ascii", errors="replace")
        objects.append(
            (
                f"{pid} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {cid} 0 R >>\nendobj\n"
            ).encode("ascii")
        )
        objects.append(
            f"{cid} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        )

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(buf.tell())
        buf.write(obj)
    xref_pos = buf.tell()
    total = len(objects) + 1
    buf.write(f"xref\n0 {total}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.write(f"trailer\n<< /Size {total} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    return buf.getvalue()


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
