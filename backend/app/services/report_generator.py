from __future__ import annotations

import csv
import io
from collections.abc import Iterator
from datetime import UTC, datetime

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

    for item in metrics.open_findings_by_severity.items:
        yield _encode_csv_row(
            ["severity", "open_findings", item.severity, item.severity, item.count, "", "", ""]
        )

    for item in metrics.mttr_by_severity.items:
        yield _encode_csv_row(
            [
                "mttr",
                "remediation_velocity",
                item.severity,
                item.severity,
                item.avg_mttr_hours if item.avg_mttr_hours is not None else "",
                f"resolved={item.resolved_count}",
                f"days={item.avg_mttr_days}" if item.avg_mttr_days is not None else "",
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
                f"rating={asset.rating_score:.1f}({asset.rating_grade})"
                if asset.rating_score is not None and asset.rating_grade
                else f"open={asset.open_count}",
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


def _pdf_escape(text: str) -> str:
    cleaned = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    ascii_text = cleaned.encode("ascii", errors="replace").decode("ascii")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def build_compact_security_pdf(
    metrics: DashboardMetricsResponse,
    *,
    report_type: str = "executive",
    title: str | None = None,
) -> bytes:
    """Generate a compact, serverless-friendly PDF 1.4 report (Summary + Top Risks + SLA Status)."""
    resolved_title = title or (
        "Kavach Executive Security Posture Report"
        if report_type == "executive"
        else "Kavach Analyst Risk & SLA Report"
    )
    generated_str = metrics.generated_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")

    lines: list[tuple[str, int, str]] = [
        ("F2", 15, resolved_title),
        ("F1", 9, f"Generated: {generated_str}  |  Scope: {metrics.scope_key}  |  Type: {report_type.upper()}"),
        ("F1", 9, "-" * 94),
        ("F2", 11, "1. Executive Summary"),
        (
            "F1",
            9,
            f"Open Findings: {metrics.open_findings_by_severity.total_open}    "
            f"Open KEV: {metrics.open_kev_findings.total_open_kev} "
            f"(Overdue KEV: {metrics.open_kev_findings.overdue_kev_count})    "
            f"Covered Assets: {metrics.coverage_by_source.covered_assets}/{metrics.coverage_by_source.total_assets}"
            + (
                f"    Rating: {metrics.security_rating.score:.1f} ({metrics.security_rating.grade})"
                if metrics.security_rating is not None
                else ""
            ),
        ),
        (
            "F1",
            9,
            "Open by Severity: "
            + " | ".join(
                f"{item.severity.upper()}: {item.count}"
                for item in metrics.open_findings_by_severity.items
            ),
        ),
        (
            "F1",
            9,
            f"Overall MTTR: "
            f"{metrics.mttr_by_severity.overall_avg_mttr_hours:.1f} hrs "
            f"({metrics.mttr_by_severity.overall_resolved_count} resolved)"
            if metrics.mttr_by_severity.overall_avg_mttr_hours is not None
            else "Overall MTTR: No resolved findings recorded in window",
        ),
        ("F1", 9, ""),
        ("F2", 11, "2. SLA Status & Remediation Velocity"),
        (
            "F1",
            9,
            f"SLA Compliance: {metrics.sla_compliance.compliance_pct:.1f}%    "
            f"Compliant: {metrics.sla_compliance.compliant_count}/{metrics.sla_compliance.total_evaluated}    "
            f"Overdue: {metrics.sla_compliance.overdue_count}    "
            f"Approaching (48h): {metrics.sla_compliance.approaching_count}",
        ),
        (
            "F1",
            9,
            f"90-Day Trend: +{metrics.trend_90d.total_new} new  /  -{metrics.trend_90d.total_closed} closed    "
            f"Connectors Healthy: {metrics.connector_health.healthy_count}/{metrics.connector_health.connectors_total}    "
            f"Collectors Online: {metrics.connector_health.collectors_online}/{metrics.connector_health.collectors_total}",
        ),
        (
            "F1",
            9,
            f"Reopen Rate: {metrics.reopen_metrics.reopen_rate_pct:.1f}% "
            f"({metrics.reopen_metrics.reopened_findings_count}/{metrics.reopen_metrics.ever_resolved_count}, "
            f"{metrics.reopen_metrics.total_reopened_events} events)    "
            f"Agent Coverage: {metrics.agent_coverage.coverage_pct:.1f}% "
            f"({metrics.agent_coverage.assets_with_agent}/{metrics.agent_coverage.total_assets} assets)",
        ),
    ]

    for mttr_item in metrics.mttr_by_severity.items:
        mttr_label = (
            f"{mttr_item.avg_mttr_hours:.1f}h ({mttr_item.resolved_count} fixed)"
            if mttr_item.avg_mttr_hours is not None
            else "n/a (0 fixed)"
        )
        lines.append(("F3", 8, f"  MTTR {mttr_item.severity.upper():<8} -> {mttr_label}"))

    lines.append(("F1", 9, ""))
    lines.append(("F2", 11, "3. Top Risks — Top 10 Risky Assets"))
    if not metrics.top_risky_assets:
        lines.append(("F1", 9, "  No open findings recorded on active assets."))
    else:
        lines.append(
            (
                "F3",
                8,
                f"  {'Asset':<22} {'Env':<7} {'Crit':<4} {'Open':<5} {'KEV':<4} {'Rating':<9} {'AggRisk':<8} Group",
            )
        )
        for asset in metrics.top_risky_assets[:10]:
            rating_str = (
                f"{asset.rating_score:.1f}({asset.rating_grade})"
                if asset.rating_score is not None and asset.rating_grade
                else "n/a"
            )
            lines.append(
                (
                    "F3",
                    8,
                    f"  {asset.asset_name[:21]:<22} {asset.environment[:6]:<7} "
                    f"{asset.criticality:<4} {asset.open_count:<5} {asset.kev_count:<4} "
                    f"{rating_str:<9} {asset.aggregate_risk_score:<8.1f} "
                    f"{asset.owner_group_name[:16]}",
                )
            )

    lines.append(("F1", 9, ""))
    lines.append(("F2", 11, "4. Open CISA KEV Findings (Top 10)"))
    if not metrics.open_kev_findings.items:
        lines.append(("F1", 9, "  No active CISA KEV findings."))
    else:
        for kev in metrics.open_kev_findings.items[:10]:
            sla_flag = "OVERDUE" if kev.is_overdue else "ON_TRACK"
            lines.append(
                (
                    "F3",
                    8,
                    f"  {(kev.cve_id or 'NO-CVE'):<15} {kev.severity.upper():<8} "
                    f"Score {kev.risk_score:<5.1f} {sla_flag:<9} {kev.asset_name[:20]:<20} {kev.title[:28]}",
                )
            )

    if metrics.findings_by_group:
        lines.append(("F1", 9, ""))
        lines.append(("F2", 11, "5. Findings by Group"))
        for grp in metrics.findings_by_group[:12]:
            rating_suffix = (
                f" Rating:{grp.rating_score:.1f}({grp.rating_grade})"
                if grp.rating_score is not None and grp.rating_grade
                else ""
            )
            lines.append(
                (
                    "F3",
                    8,
                    f"  {grp.group_name[:22]:<23} Open:{grp.open_count:<4} "
                    f"Crit/High:{grp.critical_high_count:<4} Overdue:{grp.overdue_count:<4} "
                    f"AvgRisk:{grp.avg_risk_score:.1f}{rating_suffix}",
                )
            )

    # Paginate into US Letter (612 x 792 pt) content streams
    pages_ops: list[str] = []
    current_ops: list[str] = ["BT"]
    y = 752
    for font_key, font_size, text in lines:
        line_step = font_size + 4
        if y - line_step < 50:
            current_ops.append("ET")
            pages_ops.append("\n".join(current_ops))
            current_ops = ["BT"]
            y = 752
        escaped = _pdf_escape(text)
        current_ops.append(f"/{font_key} {font_size} Tf 1 0 0 1 42 {y} Tm ({escaped}) Tj")
        y -= line_step
    current_ops.append("ET")
    pages_ops.append("\n".join(current_ops))

    # Build minimal valid PDF 1.4 objects
    # 1: Catalog, 2: Pages, 3: F1 Helvetica, 4: F2 Helvetica-Bold, 5: F3 Courier
    # Subsequent pairs: (page_obj, content_obj)
    objects: list[bytes] = []
    page_obj_ids: list[int] = []
    next_obj_id = 6
    page_pairs: list[tuple[int, int, str]] = []
    for content_stream in pages_ops:
        page_id = next_obj_id
        content_id = next_obj_id + 1
        next_obj_id += 2
        page_obj_ids.append(page_id)
        page_pairs.append((page_id, content_id, content_stream))

    kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    objects.append(f"2 0 obj\n<< /Type /Pages /Kids [ {kids_str} ] /Count {len(page_obj_ids)} >>\nendobj\n".encode("ascii"))
    objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
    objects.append(b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n")
    objects.append(b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n")

    for page_id, content_id, content_stream in page_pairs:
        stream_bytes = content_stream.encode("ascii", errors="replace")
        page_obj = (
            f"{page_id} 0 obj\n"
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
            f"/Contents {content_id} 0 R >>\nendobj\n"
        ).encode("ascii")
        content_obj = (
            f"{content_id} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        )
        objects.append(page_obj)
        objects.append(content_obj)

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj_bytes in objects:
        offsets.append(buf.tell())
        buf.write(obj_bytes)

    xref_pos = buf.tell()
    total_objs = len(objects) + 1
    buf.write(f"xref\n0 {total_objs}\n".encode("ascii"))
    buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.write(
        f"trailer\n<< /Size {total_objs} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return buf.getvalue()
