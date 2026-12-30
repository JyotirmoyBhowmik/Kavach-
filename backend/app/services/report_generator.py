from __future__ import annotations

import csv
import io
from collections.abc import Iterator
from datetime import UTC
from typing import TYPE_CHECKING

from app.services.pdf_writer import MAX_PDF_PAYLOAD_BYTES, PdfDocument, TableColumn

if TYPE_CHECKING:
    from app.schemas.reporting import DashboardMetricsResponse

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")
_LEADING_FORMULA_CHARS = ("=", "+", "-", "@")


def sanitize_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula injection in exported CSV cells."""
    text = "" if value is None else str(value)
    if not text:
        return text
    stripped = text.lstrip(" ")
    if text[0] in _FORMULA_PREFIXES or (stripped and stripped[0] in _LEADING_FORMULA_CHARS):
        return f"'{text}"
    return text


def _encode_csv_row(values: list[object]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
    writer.writerow([sanitize_csv_cell(v) for v in values])
    return buf.getvalue().encode("utf-8")


def _summarize_rating_trend(metrics: DashboardMetricsResponse) -> str:
    trend = list(getattr(metrics, "rating_trend_90d", None) or [])
    if not trend:
        return "n/a (no daily rating snapshots yet)"
    first = trend[0]
    last = trend[-1]
    delta = float(last.score) - float(first.score)
    sign = "+" if delta >= 0 else ""
    return f"{first.score:.1f} ({first.grade}) -> {last.score:.1f} ({last.grade}) [{sign}{delta:.1f} over {len(trend)}d]"


def iter_dashboard_csv_chunks(
    metrics: DashboardMetricsResponse,
    *,
    report_type: str = "executive",
) -> Iterator[bytes]:
    """Stream compact CSV report chunks bounded within Vercel serverless limits."""
    yield _encode_csv_row(
        [
            "section",
            "category",
            "metric_or_asset",
            "severity_or_env",
            "count_or_value",
            "extra_1",
            "extra_2",
            "extra_3",
        ]
    )
    yield _encode_csv_row(
        [
            "summary",
            report_type,
            "generated_at",
            "utc",
            metrics.generated_at.astimezone(UTC).isoformat(),
            f"scope={metrics.scope_key}",
            f"total_open={metrics.open_findings_by_severity.total_open}",
            f"sla_compliance_pct={metrics.sla_compliance.compliance_pct}",
        ]
    )
    yield _encode_csv_row(
        [
            "summary",
            "sla",
            "overdue_findings",
            "active",
            metrics.sla_compliance.overdue_count,
            f"compliant={metrics.sla_compliance.compliant_count}",
            f"evaluated={metrics.sla_compliance.total_evaluated}",
            f"approaching={metrics.sla_compliance.approaching_count}",
        ]
    )
    yield _encode_csv_row(
        [
            "summary",
            "kev",
            "open_kev_findings",
            "active",
            metrics.open_kev_findings.total_open_kev,
            f"overdue_kev={metrics.open_kev_findings.overdue_kev_count}",
            "",
            "",
        ]
    )
    yield _encode_csv_row(
        [
            "summary",
            "trend_90d",
            "new_vs_closed",
            f"{metrics.trend_90d.days}d",
            metrics.trend_90d.total_new,
            f"closed={metrics.trend_90d.total_closed}",
            f"net={metrics.trend_90d.total_new - metrics.trend_90d.total_closed}",
            "",
        ]
    )
    yield _encode_csv_row(
        [
            "summary",
            "reopen_rate",
            "reopened_findings",
            "pct",
            metrics.reopen_metrics.reopen_rate_pct,
            f"reopened={metrics.reopen_metrics.reopened_findings_count}",
            f"ever_resolved={metrics.reopen_metrics.ever_resolved_count}",
            f"events={metrics.reopen_metrics.total_reopened_events}",
        ]
    )
    yield _encode_csv_row(
        [
            "summary",
            "agent_coverage",
            "assets_with_agent",
            "pct",
            metrics.agent_coverage.coverage_pct,
            f"with_agent={metrics.agent_coverage.assets_with_agent}",
            f"without_agent={metrics.agent_coverage.assets_without_agent}",
            f"active={metrics.agent_coverage.active_agents}",
        ]
    )
    if metrics.security_rating is not None:
        yield _encode_csv_row(
            [
                "summary",
                "security_rating",
                metrics.security_rating.scope_name,
                metrics.security_rating.grade,
                metrics.security_rating.score,
                f"assets={metrics.security_rating.asset_count}",
                f"open={metrics.security_rating.open_findings_count}",
                f"kev={metrics.security_rating.kev_count}",
            ]
        )
    rating_trend = list(getattr(metrics, "rating_trend_90d", None) or [])
    if rating_trend:
        first, last = rating_trend[0], rating_trend[-1]
        yield _encode_csv_row(
            [
                "summary",
                "rating_trend_90d",
                "score_delta",
                f"{first.grade}->{last.grade}",
                round(float(last.score) - float(first.score), 2),
                f"start={first.score}",
                f"end={last.score}",
                f"days={len(rating_trend)}",
            ]
        )

    for item in metrics.open_findings_by_severity.items:
        yield _encode_csv_row(
            ["severity", "open_findings", item.severity, item.severity, item.count, "", "", ""]
        )

    for mttr_item in metrics.mttr_by_severity.items:
        yield _encode_csv_row(
            [
                "mttr",
                "remediation_velocity",
                mttr_item.severity,
                mttr_item.severity,
                mttr_item.avg_mttr_hours if mttr_item.avg_mttr_hours is not None else "",
                f"resolved={mttr_item.resolved_count}",
                f"days={mttr_item.avg_mttr_days}" if mttr_item.avg_mttr_days is not None else "",
                "",
            ]
        )

    for asset in metrics.top_risky_assets:
        yield _encode_csv_row(
            [
                "top_risky_assets",
                asset.owner_group_name,
                asset.asset_name,
                asset.environment,
                asset.aggregate_risk_score,
                f"max_score={asset.max_risk_score}",
                (
                    f"rating={asset.rating_score:.1f}({asset.rating_grade})"
                    if asset.rating_score is not None and asset.rating_grade
                    else f"open={asset.open_count}"
                ),
                f"open={asset.open_count};kev={asset.kev_count}",
            ]
        )

    for kev in metrics.open_kev_findings.items[:25]:
        yield _encode_csv_row(
            [
                "open_kev",
                kev.cve_id or "NO-CVE",
                kev.title[:120],
                kev.severity,
                kev.risk_score,
                kev.asset_name,
                "overdue" if kev.is_overdue else "within_sla",
                kev.status,
            ]
        )

    for group in metrics.findings_by_group:
        yield _encode_csv_row(
            [
                "findings_by_group",
                "group",
                group.group_name,
                "all",
                group.open_count,
                f"crit_high={group.critical_high_count}",
                f"overdue={group.overdue_count}",
                (
                    f"avg_risk={group.avg_risk_score};rating={group.rating_score:.1f}({group.rating_grade})"
                    if group.rating_score is not None and group.rating_grade
                    else f"avg_risk={group.avg_risk_score}"
                ),
            ]
        )

    for src in metrics.coverage_by_source.items:
        yield _encode_csv_row(
            [
                "source_coverage",
                src.source,
                src.source,
                "scanner",
                src.assets_count,
                f"findings={src.findings_count}",
                f"open={src.open_count}",
                "",
            ]
        )

    for conn in metrics.connector_health.connectors:
        yield _encode_csv_row(
            [
                "connector_health",
                conn.type,
                conn.name,
                conn.status,
                conn.consecutive_failures,
                f"schedule={conn.schedule}",
                f"open_alerts={conn.open_alerts_count}",
                conn.last_error[:80] if conn.last_error else "",
            ]
        )


def build_dashboard_csv_bytes(
    metrics: DashboardMetricsResponse,
    *,
    report_type: str = "executive",
) -> bytes:
    """Materialize the streamed CSV chunks into bounded bytes for requester-only storage."""
    return b"".join(iter_dashboard_csv_chunks(metrics, report_type=report_type))


def build_compact_security_pdf(
    metrics: DashboardMetricsResponse,
    *,
    report_type: str = "executive",
    title: str | None = None,
) -> bytes:
    """Generate a compact, FlateDecode-compressed US-Letter PDF 1.4 posture report."""
    resolved_title = title or (
        "Kavach Executive Security Posture Report"
        if report_type == "executive"
        else "Kavach Analyst Risk & SLA Report"
    )
    generated_str = metrics.generated_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    cov_total = max(0, int(metrics.coverage_by_source.total_assets))
    cov_covered = max(0, int(metrics.coverage_by_source.covered_assets))
    cov_pct = (cov_covered / cov_total * 100.0) if cov_total > 0 else 0.0

    doc = PdfDocument(
        title=resolved_title,
        subtitle=f"Scope: {metrics.scope_key}  |  Type: {report_type.upper()}",
        footer_left=f"Kavach {report_type.upper()} Report | {generated_str}",
        max_bytes=MAX_PDF_PAYLOAD_BYTES,
    )
    doc.add_title_block(
        [
            f"Generated: {generated_str}  |  Scope: {metrics.scope_key}  |  Type: {report_type.upper()}",
        ]
    )

    # 1. Executive Summary: Posture, Rating & Trend
    rating_line = (
        f"Security Rating: {metrics.security_rating.score:.1f} ({metrics.security_rating.grade})"
        if metrics.security_rating is not None
        else "Security Rating: n/a"
    )
    doc.add_section_heading("1. Executive Summary, Rating & Trend")
    doc.add_paragraph(
        f"Open Findings: {metrics.open_findings_by_severity.total_open}   |   "
        f"Open KEV: {metrics.open_kev_findings.total_open_kev} "
        f"(Overdue KEV: {metrics.open_kev_findings.overdue_kev_count})   |   "
        f"{rating_line}",
        font_key="F2",
    )
    doc.add_paragraph(f"90-Day Rating Trend: {_summarize_rating_trend(metrics)}")
    doc.add_paragraph(
        "Open by Severity: "
        + "  |  ".join(
            f"{item.severity.upper()}: {item.count}"
            for item in metrics.open_findings_by_severity.items
        )
    )
    mttr_line = (
        f"Overall MTTR: {metrics.mttr_by_severity.overall_avg_mttr_hours:.1f} hrs "
        f"({metrics.mttr_by_severity.overall_resolved_count} resolved)"
        if metrics.mttr_by_severity.overall_avg_mttr_hours is not None
        else "Overall MTTR: No resolved findings recorded in window"
    )
    doc.add_paragraph(mttr_line)
    doc.add_spacer(4)

    # 2. SLA Status & Remediation Velocity
    doc.add_section_heading("2. SLA Status, Velocity & Operational Health")
    doc.add_paragraph(
        f"SLA Compliance: {metrics.sla_compliance.compliance_pct:.1f}%   |   "
        f"Compliant: {metrics.sla_compliance.compliant_count}/{metrics.sla_compliance.total_evaluated}   |   "
        f"Overdue: {metrics.sla_compliance.overdue_count}   |   "
        f"Approaching (48h): {metrics.sla_compliance.approaching_count}",
    )
    doc.add_paragraph(
        f"90-Day Finding Velocity: +{metrics.trend_90d.total_new} new / -{metrics.trend_90d.total_closed} closed   |   "
        f"Reopen Rate: {metrics.reopen_metrics.reopen_rate_pct:.1f}% "
        f"({metrics.reopen_metrics.reopened_findings_count}/{metrics.reopen_metrics.ever_resolved_count}, "
        f"{metrics.reopen_metrics.total_reopened_events} events)",
    )
    doc.add_paragraph(
        f"Asset Coverage: {cov_pct:.1f}% ({cov_covered}/{cov_total} assets)   |   "
        f"Agent Coverage: {metrics.agent_coverage.coverage_pct:.1f}% "
        f"({metrics.agent_coverage.assets_with_agent}/{metrics.agent_coverage.total_assets} assets)   |   "
        f"Connectors Healthy: {metrics.connector_health.healthy_count}/{metrics.connector_health.connectors_total}   |   "
        f"Collectors Online: {metrics.connector_health.collectors_online}/{metrics.connector_health.collectors_total}",
    )
    doc.add_table(
        columns=[
            TableColumn("Severity", 110, font_key="F1"),
            TableColumn("Resolved", 72, align="right"),
            TableColumn("Avg MTTR (hrs)", 110, align="right"),
            TableColumn("Avg MTTR (days)", 110, align="right"),
            TableColumn("Notes", 130, font_key="F1"),
        ],
        rows=[
            [
                m.severity.upper(),
                m.resolved_count,
                f"{m.avg_mttr_hours:.1f}" if m.avg_mttr_hours is not None else "n/a",
                f"{m.avg_mttr_days:.1f}" if m.avg_mttr_days is not None else "n/a",
                "fixed within window" if m.resolved_count > 0 else "no resolved items",
            ]
            for m in metrics.mttr_by_severity.items
        ],
        empty_message="No MTTR data recorded.",
    )

    # 3. Top Risks — Top 10 Risky Assets
    doc.add_section_heading("3. Top Risks - Top 10 Risky Assets")
    doc.add_table(
        columns=[
            TableColumn("Asset", 128, font_key="F1", max_lines=2),
            TableColumn("Env", 52, font_key="F1"),
            TableColumn("Crit", 34, align="right"),
            TableColumn("Open", 36, align="right"),
            TableColumn("KEV", 32, align="right"),
            TableColumn("Rating", 64),
            TableColumn("AggRisk", 52, align="right"),
            TableColumn("Owner Group", 134, font_key="F1", max_lines=2),
        ],
        rows=[
            [
                asset.asset_name,
                asset.environment,
                asset.criticality,
                asset.open_count,
                asset.kev_count,
                (
                    f"{asset.rating_score:.1f}({asset.rating_grade})"
                    if asset.rating_score is not None and asset.rating_grade
                    else "n/a"
                ),
                f"{asset.aggregate_risk_score:.1f}",
                asset.owner_group_name,
            ]
            for asset in metrics.top_risky_assets[:10]
        ],
        empty_message="No open findings recorded on active assets.",
    )

    # 4. Open CISA KEV Findings
    doc.add_section_heading("4. Open CISA KEV Findings")
    doc.add_table(
        columns=[
            TableColumn("CVE", 90),
            TableColumn("Sev", 48, font_key="F1"),
            TableColumn("Risk", 38, align="right"),
            TableColumn("SLA", 54, font_key="F1"),
            TableColumn("Due", 58),
            TableColumn("Asset", 104, font_key="F1", max_lines=2),
            TableColumn("Title", 140, font_key="F1", max_lines=2),
        ],
        rows=[
            [
                kev.cve_id or "NO-CVE",
                kev.severity.upper(),
                f"{kev.risk_score:.1f}",
                "OVERDUE" if kev.is_overdue else "ON_TRACK",
                str(kev.kev_due_date) if kev.kev_due_date else "-",
                kev.asset_name,
                kev.title,
            ]
            for kev in metrics.open_kev_findings.items[:15]
        ],
        empty_message="No active CISA KEV findings.",
    )

    # 5. Coverage by Source
    if metrics.coverage_by_source.items:
        doc.add_section_heading("5. Source & Scanner Coverage")
        doc.add_table(
            columns=[
                TableColumn("Source", 160, font_key="F1"),
                TableColumn("Assets Covered", 120, align="right"),
                TableColumn("Total Findings", 120, align="right"),
                TableColumn("Open Findings", 132, align="right"),
            ],
            rows=[
                [src.source, src.assets_count, src.findings_count, src.open_count]
                for src in metrics.coverage_by_source.items
            ],
        )

    # 6. Findings by Group
    if metrics.findings_by_group:
        doc.add_section_heading("6. Findings & Rating by Group")
        doc.add_table(
            columns=[
                TableColumn("Group", 180, font_key="F1", max_lines=2),
                TableColumn("Open", 52, align="right"),
                TableColumn("Crit/High", 64, align="right"),
                TableColumn("Overdue", 58, align="right"),
                TableColumn("AvgRisk", 68, align="right"),
                TableColumn("Rating", 110),
            ],
            rows=[
                [
                    grp.group_name,
                    grp.open_count,
                    grp.critical_high_count,
                    grp.overdue_count,
                    f"{grp.avg_risk_score:.1f}",
                    (
                        f"{grp.rating_score:.1f} ({grp.rating_grade})"
                        if grp.rating_score is not None and grp.rating_grade
                        else "n/a"
                    ),
                ]
                for grp in metrics.findings_by_group[:20]
            ],
        )

    return doc.render()
