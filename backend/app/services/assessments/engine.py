"""Pure deterministic assessment snapshot capture, risk aggregation, and diff engine."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from app.models.scan import FindingStatus, Severity
from app.services.assessments.remediation import build_remediation_guidance
from app.services.dashboard_metrics import OPEN_METRIC_STATUSES
from app.services.risk_scoring import CLOSED_SLA_STATUSES

SEVERITY_RANK: dict[str, int] = {
    Severity.CRITICAL.value: 4,
    Severity.HIGH.value: 3,
    Severity.MEDIUM.value: 2,
    Severity.LOW.value: 1,
    Severity.INFO.value: 0,
}

_MAX_SNAPSHOT_INVENTORY_ROWS = 500


def _ensure_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _iso_or_none(value: datetime | None) -> str | None:
    dt = _ensure_utc(value)
    return dt.isoformat() if dt is not None else None


def _canonical_sha256(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class AssessmentAssetInput:
    id: UUID
    name: str
    environment: str
    asset_type: str
    criticality: int
    internet_exposed: bool
    owner_group_id: UUID
    owner_group_name: str
    os_family: str | None = None
    os_name: str | None = None
    os_version: str | None = None


@dataclass(frozen=True)
class AssessmentInventoryInput:
    agent_id: UUID
    asset_id: UUID
    snapshot_id: UUID
    sequence: int
    state_hash: str
    taken_at: datetime
    package_count: int = 0
    port_count: int = 0
    config_check_count: int = 0


@dataclass(frozen=True)
class AssessmentKbFeedInput:
    feed_key: str
    source: str
    status: str
    etag: str | None = None
    last_modified: str | None = None
    last_success_at: datetime | None = None
    items_upserted: int = 0


@dataclass(frozen=True)
class AssessmentFindingInput:
    id: UUID
    asset_id: UUID
    vulnerability_id: UUID
    external_id: str
    cve_id: str | None
    title: str
    severity: str
    status: str
    risk_score: float
    scanner: str
    first_seen_at: datetime
    last_seen_at: datetime
    sla_due: datetime | None = None
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_source: str | None = None
    epss_score: float | None = None
    is_kev: bool = False
    kev_due_date: str | None = None
    reboot_required: bool = False
    match_confidence: str | None = None
    match_explanation: str | None = None
    match_evidence: dict[str, Any] | None = None
    evidence: str | None = None
    remediation_text: str | None = None
    location: str | None = None
    port: int | None = None
    protocol: str | None = None


@dataclass(frozen=True)
class AssessmentConfigResultInput:
    asset_id: UUID
    check_id: str
    benchmark: str
    title: str
    status: str
    expected: str | None
    observed_summary: str | None
    checked_at: datetime


@dataclass(frozen=True)
class AssessmentSnapshotOutput:
    inputs_snapshot: dict[str, Any]
    risk_summary: dict[str, Any]
    config_summary: dict[str, Any]
    findings_snapshot: list[dict[str, Any]]
    config_results_snapshot: list[dict[str, Any]]
    snapshot_sha256: str


def _classify_sla_status(
    *,
    status: str,
    sla_due: datetime | None,
    now: datetime,
) -> str:
    if status in CLOSED_SLA_STATUSES or status in {
        FindingStatus.FIXED.value,
        FindingStatus.VERIFIED.value,
        FindingStatus.RISK_ACCEPTED.value,
        FindingStatus.ACCEPTED_RISK.value,
        FindingStatus.FALSE_POSITIVE.value,
    }:
        return "closed"
    if sla_due is None:
        return "unscheduled"
    due = _ensure_utc(sla_due)
    assert due is not None
    if due < now:
        return "overdue"
    if due <= now + timedelta(hours=48):
        return "approaching"
    return "compliant"


def _compute_posture_grade(
    *,
    kev_overdue_count: int,
    critical_open: int,
    high_open: int,
    compliance_pct: float,
    total_open: int,
) -> str:
    if total_open == 0:
        return "A"
    if kev_overdue_count > 0 or critical_open >= 5 or compliance_pct < 60.0:
        return "F"
    if critical_open >= 1 or compliance_pct < 75.0:
        return "D"
    if high_open >= 5 or compliance_pct < 90.0:
        return "C"
    if high_open >= 1 or compliance_pct < 97.0:
        return "B"
    return "A"


def build_assessment_snapshot(
    *,
    scope_type: str,
    scope_id: UUID | None,
    assets: Sequence[AssessmentAssetInput],
    inventory_snapshots: Sequence[AssessmentInventoryInput],
    kb_feeds: Sequence[AssessmentKbFeedInput],
    findings: Sequence[AssessmentFindingInput],
    config_results: Sequence[AssessmentConfigResultInput],
    captured_at: datetime | None = None,
) -> AssessmentSnapshotOutput:
    """Build a deterministic point-in-time assessment snapshot over scoped assets."""
    now = _ensure_utc(captured_at) or datetime.now(UTC)
    asset_map = {a.id: a for a in assets}

    # 1. Inputs Snapshot (inventory versions + KB advisory data versions)
    sorted_inv = sorted(
        (inv for inv in inventory_snapshots if inv.asset_id in asset_map),
        key=lambda item: (str(item.asset_id), str(item.agent_id), -item.sequence),
    )
    inv_digest_pairs = [
        [str(inv.asset_id), str(inv.agent_id), inv.sequence, inv.state_hash] for inv in sorted_inv
    ]
    inventory_records = [
        {
            "asset_id": str(inv.asset_id),
            "asset_name": asset_map[inv.asset_id].name,
            "agent_id": str(inv.agent_id),
            "snapshot_id": str(inv.snapshot_id),
            "sequence": inv.sequence,
            "state_hash": inv.state_hash,
            "taken_at": _iso_or_none(inv.taken_at),
            "package_count": inv.package_count,
            "port_count": inv.port_count,
            "config_check_count": inv.config_check_count,
        }
        for inv in sorted_inv[:_MAX_SNAPSHOT_INVENTORY_ROWS]
    ]

    sorted_feeds = sorted(kb_feeds, key=lambda item: item.feed_key)
    feed_records = [
        {
            "feed_key": f.feed_key,
            "source": f.source,
            "status": f.status,
            "etag": f.etag,
            "last_modified": f.last_modified,
            "last_success_at": _iso_or_none(f.last_success_at),
            "items_upserted": f.items_upserted,
        }
        for f in sorted_feeds
    ]
    success_timestamps = [
        _ensure_utc(f.last_success_at) for f in sorted_feeds if f.last_success_at is not None
    ]
    kb_watermark = max((ts for ts in success_timestamps if ts is not None), default=None)

    inventory_digest = _canonical_sha256(inv_digest_pairs)
    kb_digest = _canonical_sha256(feed_records)
    inputs_sha256 = _canonical_sha256(
        {
            "scope_type": scope_type,
            "scope_id": str(scope_id) if scope_id else None,
            "asset_ids": sorted(str(aid) for aid in asset_map),
            "inventory_digest_sha256": inventory_digest,
            "kb_digest_sha256": kb_digest,
        }
    )

    inputs_snapshot: dict[str, Any] = {
        "captured_at": now.isoformat(),
        "scope_type": scope_type,
        "scope_id": str(scope_id) if scope_id else None,
        "asset_count": len(asset_map),
        "asset_ids": sorted(str(aid) for aid in asset_map),
        "inventory_snapshot_count": len(sorted_inv),
        "inventory_digest_sha256": inventory_digest,
        "inventory_snapshots": inventory_records,
        "kb_data_version": {
            "feed_count": len(feed_records),
            "kb_watermark_at": _iso_or_none(kb_watermark),
            "kb_digest_sha256": kb_digest,
            "feeds": feed_records,
        },
        "inputs_sha256": inputs_sha256,
    }

    # 2. Findings Snapshot + Risk Summary
    open_by_severity: dict[str, int] = {
        Severity.CRITICAL.value: 0,
        Severity.HIGH.value: 0,
        Severity.MEDIUM.value: 0,
        Severity.LOW.value: 0,
        Severity.INFO.value: 0,
    }
    sla_total = 0
    sla_compliant = 0
    sla_overdue = 0
    sla_approaching = 0
    kev_open_count = 0
    kev_overdue_count = 0
    open_findings_count = 0
    resolved_findings_count = 0
    suppressed_findings_count = 0
    open_scores: list[float] = []

    asset_risk_acc: dict[UUID, dict[str, Any]] = {}
    for aid, asset in asset_map.items():
        asset_risk_acc[aid] = {
            "asset_id": str(aid),
            "asset_name": asset.name,
            "environment": asset.environment,
            "os_name": asset.os_name or asset.os_family or "Unknown OS",
            "owner_group_name": asset.owner_group_name,
            "open_count": 0,
            "critical_high_count": 0,
            "kev_count": 0,
            "max_risk_score": 0.0,
            "aggregate_risk_score": 0.0,
        }

    findings_snapshot: list[dict[str, Any]] = []
    sorted_findings = sorted(
        (f for f in findings if f.asset_id in asset_map),
        key=lambda f: (
            -float(f.risk_score),
            -SEVERITY_RANK.get(f.severity, 0),
            asset_map[f.asset_id].name.lower(),
            (f.cve_id or f.external_id or "").upper(),
            str(f.id),
        ),
    )

    for f in sorted_findings:
        asset = asset_map[f.asset_id]
        is_open = f.status in OPEN_METRIC_STATUSES
        if is_open:
            open_findings_count += 1
            sev_key = f.severity if f.severity in open_by_severity else Severity.INFO.value
            open_by_severity[sev_key] += 1
            open_scores.append(float(f.risk_score))
            if f.is_kev:
                kev_open_count += 1
        elif f.status in {FindingStatus.FIXED.value, FindingStatus.VERIFIED.value}:
            resolved_findings_count += 1
        else:
            suppressed_findings_count += 1

        sla_status = _classify_sla_status(status=f.status, sla_due=f.sla_due, now=now)
        if is_open and sla_status != "unscheduled":
            sla_total += 1
            if sla_status == "overdue":
                sla_overdue += 1
                if f.is_kev:
                    kev_overdue_count += 1
            elif sla_status == "approaching":
                sla_approaching += 1
                sla_compliant += 1
            elif sla_status == "compliant":
                sla_compliant += 1

        if is_open:
            acc = asset_risk_acc[asset.id]
            acc["open_count"] += 1
            if f.severity in {Severity.CRITICAL.value, Severity.HIGH.value}:
                acc["critical_high_count"] += 1
            if f.is_kev:
                acc["kev_count"] += 1
            acc["max_risk_score"] = max(float(acc["max_risk_score"]), round(float(f.risk_score), 1))
            acc["aggregate_risk_score"] = round(
                float(acc["aggregate_risk_score"]) + float(f.risk_score), 1
            )

        me = dict(f.match_evidence or {})
        remediation = build_remediation_guidance(
            os_family=asset.os_family,
            os_name=asset.os_name,
            evidence=me,
            fallback_remediation=f.remediation_text,
        )

        canonical_vuln_key = (f.cve_id or f.external_id or str(f.vulnerability_id)).strip().upper()
        evidence_payload = {
            "package_name": me.get("package_name") or remediation.package_name,
            "ecosystem": me.get("ecosystem") or remediation.ecosystem,
            "distro": me.get("distro") or remediation.distro,
            "installed_version": me.get("installed_version") or remediation.installed_version,
            "fixed_version": me.get("fixed_version") or remediation.fixed_version,
            "advisory_id": me.get("advisory_id"),
            "data_source": me.get("data_source") or f.scanner,
            "kb_article_ids": list(remediation.kb_ids),
            "vex": me.get("vex"),
            "raw_evidence": f.evidence[:400] if f.evidence else None,
            "location": f.location,
            "port": f.port,
            "protocol": f.protocol,
        }

        findings_snapshot.append(
            {
                "finding_id": str(f.id),
                "asset_id": str(asset.id),
                "asset_name": asset.name,
                "asset_environment": asset.environment,
                "owner_group_id": str(asset.owner_group_id),
                "owner_group_name": asset.owner_group_name,
                "os_family": asset.os_family or remediation.os_family,
                "os_name": asset.os_name,
                "os_version": asset.os_version,
                "vulnerability_id": str(f.vulnerability_id),
                "external_id": f.external_id,
                "cve_id": f.cve_id,
                "canonical_vuln_key": canonical_vuln_key,
                "title": f.title,
                "severity": f.severity,
                "status": f.status,
                "is_open": is_open,
                "risk_score": round(float(f.risk_score), 1),
                "cvss_score": round(float(f.cvss_score), 1) if f.cvss_score is not None else None,
                "cvss_vector": f.cvss_vector or me.get("cvss_vector"),
                "cvss_source": f.cvss_source or me.get("cvss_source"),
                "epss_score": round(float(f.epss_score), 4) if f.epss_score is not None else None,
                "is_kev": bool(f.is_kev),
                "kev_due_date": f.kev_due_date or me.get("kev_due_date"),
                "reboot_required": bool(f.reboot_required or me.get("reboot_required")),
                "sla_due": _iso_or_none(f.sla_due),
                "sla_status": sla_status,
                "scanner": f.scanner,
                "match_confidence": f.match_confidence,
                "match_explanation": f.match_explanation,
                "evidence": evidence_payload,
                "remediation": remediation.to_dict(),
                "first_seen_at": _iso_or_none(f.first_seen_at),
                "last_seen_at": _iso_or_none(f.last_seen_at),
            }
        )

    compliance_pct = round((sla_compliant / sla_total) * 100.0, 1) if sla_total > 0 else 100.0
    top_risky_assets = sorted(
        (row for row in asset_risk_acc.values() if row["open_count"] > 0),
        key=lambda row: (-row["aggregate_risk_score"], -row["max_risk_score"], row["asset_name"]),
    )[:10]

    posture_grade = _compute_posture_grade(
        kev_overdue_count=kev_overdue_count,
        critical_open=open_by_severity[Severity.CRITICAL.value],
        high_open=open_by_severity[Severity.HIGH.value],
        compliance_pct=compliance_pct,
        total_open=open_findings_count,
    )

    covered_count = len({inv.asset_id for inv in sorted_inv})
    coverage_pct = round((covered_count / len(asset_map)) * 100.0, 1) if asset_map else 0.0
    kev_items = [
        {
            "finding_id": item["finding_id"],
            "asset_name": item["asset_name"],
            "cve_id": item["cve_id"] or item["external_id"],
            "title": item["title"],
            "severity": item["severity"],
            "risk_score": item["risk_score"],
            "sla_status": item["sla_status"],
            "kev_due_date": item["kev_due_date"],
        }
        for item in findings_snapshot
        if item["is_open"] and item["is_kev"]
    ][:15]

    risk_summary: dict[str, Any] = {
        "total_assets": len(asset_map),
        "covered_assets_with_inventory": covered_count,
        "coverage_pct": coverage_pct,
        "total_findings": len(findings_snapshot),
        "open_findings": open_findings_count,
        "resolved_findings": resolved_findings_count,
        "suppressed_findings": suppressed_findings_count,
        "open_by_severity": open_by_severity,
        "kev_open_count": kev_open_count,
        "kev_overdue_count": kev_overdue_count,
        "kev_items": kev_items,
        "sla_summary": {
            "total_evaluated": sla_total,
            "compliant_count": sla_compliant,
            "overdue_count": sla_overdue,
            "approaching_count": sla_approaching,
            "compliance_pct": compliance_pct,
        },
        "max_risk_score": round(max(open_scores), 1) if open_scores else 0.0,
        "avg_open_risk_score": (
            round(sum(open_scores) / len(open_scores), 1) if open_scores else 0.0
        ),
        "posture_grade": posture_grade,
        "top_risky_assets": top_risky_assets,
    }

    # 3. Configuration Check Compliance Summary
    sorted_configs = sorted(
        (c for c in config_results if c.asset_id in asset_map),
        key=lambda c: (asset_map[c.asset_id].name.lower(), c.benchmark, c.check_id),
    )
    status_counts: dict[str, int] = defaultdict(int)
    check_groups: dict[tuple[str, str], dict[str, Any]] = {}
    asset_cfg_acc: dict[UUID, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    config_results_snapshot: list[dict[str, Any]] = []

    for c in sorted_configs:
        asset = asset_map[c.asset_id]
        status_counts[c.status] += 1
        asset_cfg_acc[c.asset_id][c.status] += 1

        ck = (c.check_id, c.benchmark)
        grp = check_groups.setdefault(
            ck,
            {
                "check_id": c.check_id,
                "benchmark": c.benchmark,
                "title": c.title,
                "pass_count": 0,
                "fail_count": 0,
                "warn_count": 0,
                "error_count": 0,
                "not_applicable_count": 0,
                "failing_assets": [],
            },
        )
        if c.status == "pass":
            grp["pass_count"] += 1
        elif c.status == "fail":
            grp["fail_count"] += 1
            grp["failing_assets"].append(asset.name)
        elif c.status == "warn":
            grp["warn_count"] += 1
            grp["failing_assets"].append(asset.name)
        elif c.status == "error":
            grp["error_count"] += 1
            grp["failing_assets"].append(asset.name)
        else:
            grp["not_applicable_count"] += 1

        config_results_snapshot.append(
            {
                "asset_id": str(asset.id),
                "asset_name": asset.name,
                "owner_group_id": str(asset.owner_group_id),
                "check_id": c.check_id,
                "benchmark": c.benchmark,
                "title": c.title,
                "status": c.status,
                "expected": c.expected,
                "observed_summary": c.observed_summary,
                "checked_at": _iso_or_none(c.checked_at),
            }
        )

    evaluated_checks = (
        status_counts["pass"]
        + status_counts["fail"]
        + status_counts["warn"]
        + status_counts["error"]
    )
    cfg_compliance_pct = (
        round((status_counts["pass"] / evaluated_checks) * 100.0, 1)
        if evaluated_checks > 0
        else 100.0
    )

    by_asset_cfg: list[dict[str, Any]] = []
    for aid in sorted(asset_cfg_acc, key=lambda item: asset_map[item].name.lower()):
        counts = asset_cfg_acc[aid]
        asset_eval = counts["pass"] + counts["fail"] + counts["warn"] + counts["error"]
        asset_pct = round((counts["pass"] / asset_eval) * 100.0, 1) if asset_eval > 0 else 100.0
        by_asset_cfg.append(
            {
                "asset_id": str(aid),
                "asset_name": asset_map[aid].name,
                "pass_count": counts["pass"],
                "fail_count": counts["fail"],
                "warn_count": counts["warn"],
                "error_count": counts["error"],
                "not_applicable_count": counts["not_applicable_count"],
                "compliance_pct": asset_pct,
            }
        )

    by_check = sorted(
        (
            {**grp, "failing_assets": sorted(set(grp["failing_assets"]))[:25]}
            for grp in check_groups.values()
        ),
        key=lambda grp: (-grp["fail_count"], -grp["warn_count"], grp["check_id"]),
    )

    config_summary: dict[str, Any] = {
        "total_checks": len(sorted_configs),
        "evaluated_checks": evaluated_checks,
        "pass_count": status_counts["pass"],
        "fail_count": status_counts["fail"],
        "warn_count": status_counts["warn"],
        "error_count": status_counts["error"],
        "not_applicable_count": status_counts["not_applicable_count"],
        "compliance_pct": cfg_compliance_pct,
        "by_check": by_check,
        "by_asset": by_asset_cfg,
    }

    snapshot_sha256 = _canonical_sha256(
        {
            "inputs_sha256": inputs_sha256,
            "risk_summary": risk_summary,
            "config_summary": config_summary,
            "finding_keys": [
                [item["asset_id"], item["canonical_vuln_key"], item["status"], item["severity"]]
                for item in findings_snapshot
            ],
            "config_keys": [
                [item["asset_id"], item["benchmark"], item["check_id"], item["status"]]
                for item in config_results_snapshot
            ],
        }
    )

    return AssessmentSnapshotOutput(
        inputs_snapshot=inputs_snapshot,
        risk_summary=risk_summary,
        config_summary=config_summary,
        findings_snapshot=findings_snapshot,
        config_results_snapshot=config_results_snapshot,
        snapshot_sha256=snapshot_sha256,
    )


def _finding_identity_key(item: dict[str, Any]) -> tuple[str, str]:
    asset_id = str(item.get("asset_id") or "")
    vuln_key = str(
        item.get("canonical_vuln_key")
        or item.get("cve_id")
        or item.get("external_id")
        or item.get("vulnerability_id")
        or item.get("finding_id")
        or ""
    ).upper()
    return (asset_id, vuln_key)


def _is_snapshot_item_open(item: dict[str, Any]) -> bool:
    if "is_open" in item:
        return bool(item["is_open"])
    return str(item.get("status") or "") in OPEN_METRIC_STATUSES


def compute_assessment_diff(
    *,
    current_findings: Sequence[dict[str, Any]],
    previous_findings: Sequence[dict[str, Any]],
    previous_assessment_id: UUID | str | None = None,
) -> dict[str, Any]:
    """Deterministically diff open exposure between a current and previous assessment snapshot."""
    prev_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for item in previous_findings:
        key = _finding_identity_key(item)
        existing = prev_by_key.get(key)
        if existing is None or (
            _is_snapshot_item_open(item) and not _is_snapshot_item_open(existing)
        ):
            prev_by_key[key] = dict(item)

    curr_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for item in current_findings:
        key = _finding_identity_key(item)
        existing = curr_by_key.get(key)
        if existing is None or (
            _is_snapshot_item_open(item) and not _is_snapshot_item_open(existing)
        ):
            curr_by_key[key] = dict(item)

    all_keys = sorted(set(prev_by_key) | set(curr_by_key))
    diff_items: list[dict[str, Any]] = []
    new_count = 0
    fixed_count = 0
    unchanged_count = 0
    previous_open_count = 0
    current_open_count = 0

    for key in all_keys:
        prev = prev_by_key.get(key)
        curr = curr_by_key.get(key)
        was_open = prev is not None and _is_snapshot_item_open(prev)
        is_open = curr is not None and _is_snapshot_item_open(curr)
        if was_open:
            previous_open_count += 1
        if is_open:
            current_open_count += 1

        if is_open and not was_open:
            change_type = "new"
            new_count += 1
        elif was_open and not is_open:
            change_type = "fixed"
            fixed_count += 1
        elif was_open and is_open:
            change_type = "unchanged"
            unchanged_count += 1
        else:
            continue

        ref = curr or prev or {}
        prev_sev = str(prev.get("severity")) if prev else None
        curr_sev = str(curr.get("severity")) if curr else None
        prev_status = str(prev.get("status")) if prev else None
        curr_status = str(curr.get("status")) if curr else None
        diff_items.append(
            {
                "change_type": change_type,
                "asset_id": str(ref.get("asset_id") or ""),
                "asset_name": str(ref.get("asset_name") or ""),
                "cve_id": ref.get("cve_id"),
                "canonical_vuln_key": key[1],
                "title": str(ref.get("title") or ""),
                "severity": curr_sev or prev_sev or "info",
                "previous_severity": prev_sev,
                "current_severity": curr_sev,
                "previous_status": prev_status,
                "current_status": curr_status,
                "risk_score": float(ref.get("risk_score") or 0.0),
                "is_kev": bool(ref.get("is_kev")),
                "remediation": ref.get("remediation"),
            }
        )

    order_rank = {"new": 0, "fixed": 1, "unchanged": 2}
    diff_items.sort(
        key=lambda item: (
            order_rank.get(item["change_type"], 3),
            -SEVERITY_RANK.get(item["severity"], 0),
            -float(item["risk_score"]),
            item["asset_name"].lower(),
            item["canonical_vuln_key"],
        )
    )

    return {
        "has_baseline": previous_assessment_id is not None,
        "previous_assessment_id": str(previous_assessment_id) if previous_assessment_id else None,
        "previous_open_count": previous_open_count,
        "current_open_count": current_open_count,
        "net_open_delta": current_open_count - previous_open_count,
        "new_count": new_count,
        "fixed_count": fixed_count,
        "unchanged_count": unchanged_count,
        "items": diff_items,
    }


@dataclass
class AssessmentDiffResult:
    """Convenience container for typed programmatic access if needed."""

    has_baseline: bool
    previous_assessment_id: str | None
    previous_open_count: int
    current_open_count: int
    net_open_delta: int
    new_count: int
    fixed_count: int
    unchanged_count: int
    items: list[dict[str, Any]] = field(default_factory=list)
