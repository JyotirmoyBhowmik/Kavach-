"""Compliance evaluation engine: pass rates, exceptions, drift alerts, and CSV evidence export."""

from __future__ import annotations

import csv
import io
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from app.core.encoding import sanitize_csv_cell
from app.services.compliance.catalog import COMPLIANCE_CHECKS, SUPPORTED_FRAMEWORKS


@dataclass(frozen=True)
class ComplianceResult:
    asset_id: str
    check_id: str
    status: str  # "pass" | "fail" | "not_applicable"
    evidence: str
    previous_status: str | None = None


@dataclass(frozen=True)
class ComplianceException:
    asset_id: str | None
    check_id: str
    reason: str
    approver_email: str
    expires_at: datetime


def is_exception_active(exc: ComplianceException, *, now: datetime | None = None) -> bool:
    ref = now or datetime.now(UTC)
    exp = (
        exc.expires_at if exc.expires_at.tzinfo is not None else exc.expires_at.replace(tzinfo=UTC)
    )
    return exp > ref


def evaluate_compliance_dashboard(
    results: list[ComplianceResult],
    exceptions: Sequence[ComplianceException] = (),
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Compute per-framework pass rates, active exceptions, and pass -> fail drift alerts."""
    ref = now or datetime.now(UTC)
    by_id = {c.id: c for c in COMPLIANCE_CHECKS}
    active_excs = [e for e in exceptions if is_exception_active(e, now=ref)]

    def _matched_exc(asset_id: str, check_id: str) -> ComplianceException | None:
        for e in active_excs:
            if e.check_id == check_id and (e.asset_id is None or e.asset_id == asset_id):
                return e
        return None

    fw_counts: dict[str, dict[str, int]] = {fw: defaultdict(int) for fw in SUPPORTED_FRAMEWORKS}
    drift_alerts: list[dict[str, Any]] = []
    evaluated_rows: list[dict[str, Any]] = []

    for r in results:
        defn = by_id.get(r.check_id)
        if defn is None:
            continue
        exc = _matched_exc(r.asset_id, r.check_id) if r.status == "fail" else None
        effective_status = "excepted" if exc is not None else r.status

        if r.previous_status == "pass" and r.status == "fail" and exc is None:
            drift_alerts.append(
                {
                    "asset_id": r.asset_id,
                    "check_id": r.check_id,
                    "title": defn.title,
                    "severity": defn.severity,
                    "previous_status": "pass",
                    "current_status": "fail",
                    "evidence": r.evidence,
                }
            )

        for fw in defn.frameworks:
            if fw in fw_counts:
                fw_counts[fw][effective_status] += 1

        evaluated_rows.append(
            {
                "asset_id": r.asset_id,
                "check_id": r.check_id,
                "title": defn.title,
                "severity": defn.severity,
                "status": effective_status,
                "evidence": r.evidence,
                "approver_email": exc.approver_email if exc else None,
                "exception_expires_at": exc.expires_at.isoformat() if exc else None,
                "source_license": defn.source_license,
                "frameworks": {k: list(v) for k, v in defn.frameworks.items()},
            }
        )

    frameworks_summary: dict[str, dict[str, Any]] = {}
    for fw in SUPPORTED_FRAMEWORKS:
        c = fw_counts[fw]
        passed = c["pass"]
        failed = c["fail"]
        excepted = c["excepted"]
        na = c["not_applicable"]
        denom = passed + failed
        rate = round((passed / denom) * 100.0, 2) if denom > 0 else 100.0
        frameworks_summary[fw] = {
            "pass": passed,
            "fail": failed,
            "excepted": excepted,
            "not_applicable": na,
            "pass_rate_pct": rate,
        }

    return {
        "generated_at": ref.isoformat(),
        "frameworks": frameworks_summary,
        "drift_alerts": drift_alerts,
        "active_exceptions_count": len(active_excs),
        "results": evaluated_rows,
    }


def export_compliance_csv(dashboard: dict[str, Any]) -> str:
    """Serialize compliance evidence as formula-safe RFC 4180 CSV for auditors."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "Asset ID",
            "Check ID",
            "Title",
            "Severity",
            "Status",
            "Evidence",
            "Exception Approver",
            "Exception Expires",
            "Source License",
        ]
    )
    for row in dashboard.get("results", []):
        writer.writerow(
            [
                sanitize_csv_cell(row.get("asset_id")),
                sanitize_csv_cell(row.get("check_id")),
                sanitize_csv_cell(row.get("title")),
                sanitize_csv_cell(row.get("severity")),
                sanitize_csv_cell(row.get("status")),
                sanitize_csv_cell(row.get("evidence")),
                sanitize_csv_cell(row.get("approver_email") or ""),
                sanitize_csv_cell(row.get("exception_expires_at") or ""),
                sanitize_csv_cell(row.get("source_license") or ""),
            ]
        )
    return buf.getvalue()
