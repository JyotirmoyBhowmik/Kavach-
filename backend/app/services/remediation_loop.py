"""Pure zero-dependency domain engine for closed-loop remediation verification, regression, SLA, and metrics."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
import ipaddress
from typing import Any


class VerificationStatus(StrEnum):
    """Closed-loop verification lifecycle status on a Finding."""

    NONE = "none"
    SCHEDULED = "scheduled"
    VERIFYING = "verifying"
    VERIFIED = "verified"
    REGRESSED = "regressed"
    NOT_VERIFIED = "not_verified"


class VerificationMethod(StrEnum):
    """How remediation verification is performed for an asset."""

    AGENT_INVENTORY = "agent_inventory"
    AGENTLESS_RESCAN = "agentless_rescan"
    NEXT_SCAN = "next_scan"
    MANUAL = "manual"


CLOSED_EXCEPTION_HOLD_STATUSES: frozenset[str] = frozenset(
    {
        "risk_accepted",
        "accepted_risk",
        "false_positive",
    }
)


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


@dataclass(frozen=True)
class AgentCandidate:
    agent_id: str
    asset_id: str
    status: str
    hostname: str | None = None
    version: str | None = None


@dataclass(frozen=True)
class ScanScopeCandidate:
    scope_id: str
    collector_id: str
    collector_status: str
    owner_group_id: str
    name: str
    status: str
    cidrs: tuple[str, ...] = ()
    allowlist_cidrs: tuple[str, ...] = ()
    denylist_cidrs: tuple[str, ...] = ()
    hostnames: tuple[str, ...] = ()
    allowlist_hostnames: tuple[str, ...] = ()
    denylist_hostnames: tuple[str, ...] = ()
    allowed_engines: tuple[str, ...] = ()
    max_rate_limit_rps: int = 20
    max_concurrency: int = 5


@dataclass(frozen=True)
class VerificationPlan:
    method: VerificationMethod
    status: VerificationStatus
    target_summary: str
    agent_id: str | None = None
    scope_id: str | None = None
    collector_id: str | None = None
    engine: str | None = None
    targets: dict[str, list[str]] = field(default_factory=dict)
    rate_limit_rps: int = 20
    concurrency: int = 5
    reason: str = ""


def _ip_in_cidrs(ip_str: str | None, cidrs: Sequence[str]) -> bool:
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    for raw in cidrs:
        text = (raw or "").strip()
        if not text:
            continue
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            continue
        if addr in net:
            return True
    return False


def _host_in_list(hostname: str | None, patterns: Sequence[str]) -> bool:
    if not hostname:
        return False
    norm = hostname.strip().lower().rstrip(".")
    if not norm:
        return False
    for raw in patterns:
        pat = (raw or "").strip().lower().rstrip(".")
        if not pat:
            continue
        if pat.startswith("*."):
            suffix = pat[1:]  # '.example.com'
            if norm.endswith(suffix) and len(norm) > len(suffix):
                return True
        elif norm == pat:
            return True
    return False


def _preferred_rescan_engine(
    finding_scanner: str,
    allowed_engines: Sequence[str],
) -> str | None:
    allowed = [e.strip().lower() for e in allowed_engines if e and e.strip()]
    if not allowed:
        return None
    scanner_norm = (finding_scanner or "").strip().lower()
    if scanner_norm in allowed and scanner_norm in ("nmap", "nuclei", "trivy"):
        return scanner_norm
    for candidate in ("nuclei", "nmap", "trivy"):
        if candidate in allowed:
            return candidate
    return None


def select_verification_plan(
    *,
    asset_id: str,
    asset_name: str,
    asset_ip: str | None,
    asset_hostname: str | None,
    finding_scanner: str,
    agents: Sequence[AgentCandidate] = (),
    scopes: Sequence[ScanScopeCandidate] = (),
) -> VerificationPlan:
    """Choose how to verify a finding marked fixed: agent inventory > authorized agentless rescan > next scan."""
    eligible_agents = [
        a
        for a in agents
        if a.asset_id == asset_id and a.status in ("active", "offline")
    ]
    if eligible_agents:
        # Prefer active agent over offline agent
        eligible_agents.sort(key=lambda a: (0 if a.status == "active" else 1, a.agent_id))
        chosen = eligible_agents[0]
        label = chosen.hostname or asset_hostname or asset_name or chosen.agent_id
        return VerificationPlan(
            method=VerificationMethod.AGENT_INVENTORY,
            status=VerificationStatus.SCHEDULED,
            target_summary=f"agent:{label}",
            agent_id=chosen.agent_id,
            reason=(
                "Scheduled targeted verification on next agent inventory snapshot "
                f"(agent status: {chosen.status})."
            ),
        )

    for scope in scopes:
        if scope.status != "approved" or scope.collector_status != "active":
            continue
        engine = _preferred_rescan_engine(finding_scanner, scope.allowed_engines)
        if engine is None:
            continue

        ip_denied = _ip_in_cidrs(asset_ip, scope.denylist_cidrs)
        host_denied = _host_in_list(asset_hostname, scope.denylist_hostnames)
        if ip_denied or host_denied:
            continue

        effective_cidrs = tuple(scope.allowlist_cidrs) or tuple(scope.cidrs)
        effective_hosts = tuple(scope.allowlist_hostnames) or tuple(scope.hostnames)

        matched_ip = _ip_in_cidrs(asset_ip, effective_cidrs) and not (
            scope.allowlist_cidrs and not _ip_in_cidrs(asset_ip, scope.allowlist_cidrs)
        )
        matched_host = _host_in_list(asset_hostname, effective_hosts) and not (
            scope.allowlist_hostnames
            and not _host_in_list(asset_hostname, scope.allowlist_hostnames)
        )
        if not (matched_ip or matched_host):
            continue

        targets: dict[str, list[str]] = {}
        target_label = ""
        if matched_ip and asset_ip:
            ip_obj = ipaddress.ip_address(asset_ip.strip())
            cidr = f"{ip_obj}/32" if ip_obj.version == 4 else f"{ip_obj}/128"
            targets["cidrs"] = [cidr]
            target_label = cidr
        elif matched_host and asset_hostname:
            targets["hostnames"] = [asset_hostname.strip().lower()]
            target_label = asset_hostname.strip().lower()

        if targets:
            return VerificationPlan(
                method=VerificationMethod.AGENTLESS_RESCAN,
                status=VerificationStatus.SCHEDULED,
                target_summary=f"{engine}:{target_label}",
                scope_id=scope.scope_id,
                collector_id=scope.collector_id,
                engine=engine,
                targets=targets,
                rate_limit_rps=min(scope.max_rate_limit_rps, 20),
                concurrency=min(scope.max_concurrency, 3),
                reason=f"Queued targeted {engine} verification scan under approved scope '{scope.name}'.",
            )

    fallback_target = asset_hostname or asset_ip or asset_name or asset_id
    return VerificationPlan(
        method=VerificationMethod.NEXT_SCAN,
        status=VerificationStatus.SCHEDULED,
        target_summary=fallback_target[:255],
        reason="Awaiting verification on next scheduled inventory or scanner ingestion.",
    )


@dataclass(frozen=True)
class VerificationEvaluation:
    outcome: str  # "verified" | "regressed" | "unchanged"
    next_finding_status: str
    verification_status: VerificationStatus
    reopened_increment: int
    reset_sla: bool
    event_type: str | None
    summary: str
    evidence: dict[str, Any]


def evaluate_verification_outcome(
    *,
    current_finding_status: str,
    detected_in_observation: bool,
    other_active_sources: Sequence[str] = (),
    method: str = VerificationMethod.AGENT_INVENTORY.value,
    cve_or_id: str = "",
    asset_name: str = "",
    evidence_details: dict[str, Any] | None = None,
    observed_at: datetime | None = None,
) -> VerificationEvaluation:
    """Evaluate whether a fresh observation verifies a fix or triggers a regression reopen."""
    norm_status = current_finding_status.strip().lower()
    ts_iso = _ensure_utc(observed_at or datetime.now(UTC)).isoformat()
    base_evidence = dict(evidence_details or {})
    base_evidence["observed_at"] = ts_iso
    base_evidence["verification_method"] = method
    if cve_or_id:
        base_evidence.setdefault("cve_or_id", cve_or_id)
    if asset_name:
        base_evidence.setdefault("asset_name", asset_name)

    if norm_status in CLOSED_EXCEPTION_HOLD_STATUSES:
        return VerificationEvaluation(
            outcome="unchanged",
            next_finding_status=norm_status,
            verification_status=VerificationStatus.NONE,
            reopened_increment=0,
            reset_sla=False,
            event_type=None,
            summary="Exception status preserved.",
            evidence=base_evidence,
        )

    if detected_in_observation:
        if norm_status in ("fixed", "verified"):
            base_evidence["previous_status"] = norm_status
            base_evidence["regression_detected"] = True
            return VerificationEvaluation(
                outcome="regressed",
                next_finding_status="reopened",
                verification_status=VerificationStatus.REGRESSED,
                reopened_increment=1,
                reset_sla=True,
                event_type="regression_reopened",
                summary=(
                    f"Regression detected for {cve_or_id or 'finding'} on {asset_name or 'asset'}; "
                    f"automatically reopened from {norm_status}."
                ),
                evidence=base_evidence,
            )
        return VerificationEvaluation(
            outcome="unchanged",
            next_finding_status=norm_status,
            verification_status=VerificationStatus.NONE,
            reopened_increment=0,
            reset_sla=False,
            event_type=None,
            summary="Finding remains active.",
            evidence=base_evidence,
        )

    # Evidence disappeared in fresh observation
    if norm_status == "fixed" and not other_active_sources:
        base_evidence["previous_status"] = norm_status
        base_evidence["evidence_cleared"] = True
        return VerificationEvaluation(
            outcome="verified",
            next_finding_status="verified",
            verification_status=VerificationStatus.VERIFIED,
            reopened_increment=0,
            reset_sla=False,
            event_type="verification_passed",
            summary=(
                f"Targeted verification passed via {method}: {cve_or_id or 'finding'} "
                f"no longer present on {asset_name or 'asset'}."
            ),
            evidence=base_evidence,
        )

    return VerificationEvaluation(
        outcome="unchanged",
        next_finding_status=norm_status,
        verification_status=(
            VerificationStatus.SCHEDULED if norm_status == "fixed" else VerificationStatus.NONE
        ),
        reopened_increment=0,
        reset_sla=False,
        event_type=None,
        summary=(
            "Awaiting remaining active source verification."
            if norm_status == "fixed" and other_active_sources
            else "No state transition required."
        ),
        evidence=base_evidence,
    )


@dataclass(frozen=True)
class ReopenRateMetrics:
    ever_resolved_count: int
    reopened_findings_count: int
    total_reopened_events: int
    reopen_rate_pct: float


@dataclass(frozen=True)
class AgentCoverageMetrics:
    total_assets: int
    assets_with_agent: int
    assets_without_agent: int
    active_agents: int
    offline_agents: int
    coverage_pct: float


def compute_reopen_metrics(
    findings: Iterable[tuple[str, int]],
) -> ReopenRateMetrics:
    """Compute reopen rate from iterable of (status, reopened_count) pairs."""
    ever_resolved = 0
    reopened_findings = 0
    total_events = 0
    for raw_status, raw_count in findings:
        st = (raw_status or "").strip().lower()
        cnt = max(0, int(raw_count or 0))
        if cnt > 0:
            reopened_findings += 1
            total_events += cnt
        if st in ("fixed", "verified") or cnt > 0:
            ever_resolved += 1

    pct = round((reopened_findings / ever_resolved) * 100.0, 2) if ever_resolved > 0 else 0.0
    return ReopenRateMetrics(
        ever_resolved_count=ever_resolved,
        reopened_findings_count=reopened_findings,
        total_reopened_events=total_events,
        reopen_rate_pct=pct,
    )


def compute_agent_coverage(
    active_asset_ids: Iterable[str],
    agents: Iterable[tuple[str, str]],
) -> AgentCoverageMetrics:
    """Compute agent coverage from active asset IDs and (asset_id, agent_status) tuples."""
    asset_set = {str(aid) for aid in active_asset_ids if aid}
    covered_assets: set[str] = set()
    active_agents = 0
    offline_agents = 0
    for raw_asset_id, raw_status in agents:
        st = (raw_status or "").strip().lower()
        if st not in ("active", "offline"):
            continue
        if st == "active":
            active_agents += 1
        else:
            offline_agents += 1
        aid = str(raw_asset_id)
        if aid in asset_set:
            covered_assets.add(aid)

    total_assets = len(asset_set)
    with_agent = len(covered_assets)
    without_agent = max(0, total_assets - with_agent)
    pct = round((with_agent / total_assets) * 100.0, 2) if total_assets > 0 else 0.0
    return AgentCoverageMetrics(
        total_assets=total_assets,
        assets_with_agent=with_agent,
        assets_without_agent=without_agent,
        active_agents=active_agents,
        offline_agents=offline_agents,
        coverage_pct=pct,
    )
