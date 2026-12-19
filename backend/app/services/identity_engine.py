from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from uuid import UUID

from app.models.connector import (
    AssetIdentifierKind,
    FindingSourceState,
    MatchConfidenceTier,
)
from app.models.scan import FindingStatus, Severity

CVE_REGEX = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

DEFAULT_SOURCE_PRIORITY: tuple[str, ...] = (
    "crowdstrike",
    "aws_inspector",
    "microsoft_defender",
    "tenable",
    "collector",
    "kavach_matcher",
    "trivy",
    "nessus",
    "nuclei",
    "nmap",
    "sarif",
    "generic",
    "csv",
)

SOURCE_DISPLAY_NAMES: dict[str, str] = {
    "tenable": "Tenable",
    "aws_inspector": "AWS Inspector",
    "microsoft_defender": "Microsoft Defender",
    "crowdstrike": "CrowdStrike",
    "generic": "Generic Connector",
    "collector": "Kavach Collector",
    "kavach_matcher": "Kavach Matching Engine",
    "nessus": "Nessus Upload",
    "trivy": "Trivy",
    "nuclei": "Nuclei",
    "nmap": "Nmap Discovery",
    "sarif": "SARIF",
    "csv": "CSV Upload",
    "fake": "Simulated Connector",
}

CLOUD_ID_KINDS: frozenset[str] = frozenset(
    {
        AssetIdentifierKind.CLOUD_INSTANCE_ID.value,
        AssetIdentifierKind.AZURE_RESOURCE_ID.value,
        AssetIdentifierKind.AWS_RESOURCE_ARN.value,
        AssetIdentifierKind.CONTAINER_IMAGE_DIGEST.value,
    }
)

AGENT_ID_KINDS: frozenset[str] = frozenset(
    {
        AssetIdentifierKind.TENABLE_ASSET_UUID.value,
        AssetIdentifierKind.CROWDSTRIKE_AID.value,
        AssetIdentifierKind.MDE_DEVICE_ID.value,
        AssetIdentifierKind.AGENT_ID.value,
    }
)

STRONG_EXCLUSIVE_KINDS: frozenset[str] = CLOUD_ID_KINDS | AGENT_ID_KINDS

CONFIDENCE_SCORES: dict[MatchConfidenceTier, int] = {
    MatchConfidenceTier.CLOUD_ID: 100,
    MatchConfidenceTier.AGENT_ID: 90,
    MatchConfidenceTier.FQDN: 80,
    MatchConfidenceTier.HOSTNAME_IP: 70,
    MatchConfidenceTier.HOSTNAME_ONLY: 45,
    MatchConfidenceTier.IP_ONLY: 35,
}

AUTO_MERGE_CONFIDENCE_THRESHOLD: int = 70

SEVERITY_RANK: dict[str, int] = {
    Severity.CRITICAL.value: 5,
    Severity.HIGH.value: 4,
    Severity.MEDIUM.value: 3,
    Severity.LOW.value: 2,
    Severity.INFO.value: 1,
}


def normalize_source_key(source: str) -> str:
    """Normalize a source identifier to its canonical family key for priority ordering."""
    cleaned = (source or "").strip().lower()
    if cleaned.startswith("collector:"):
        return "collector"
    if cleaned.startswith("upload:"):
        return cleaned.split(":", 1)[1] or "upload"
    if cleaned in ("tenable_io", "tenable.io"):
        return "tenable"
    if cleaned in ("inspector", "inspector2"):
        return "aws_inspector"
    if cleaned in ("defender", "defender_cloud", "defender_endpoint", "mde"):
        return "microsoft_defender"
    if cleaned in ("falcon", "crowdstrike_falcon", "spotlight"):
        return "crowdstrike"
    return cleaned or "generic"


def format_source_display_name(source: str) -> str:
    """Return a clean human-readable display name for a finding/asset source."""
    cleaned = (source or "").strip()
    if not cleaned:
        return "Unknown Source"
    key = normalize_source_key(cleaned)
    if key == "collector" and ":" in cleaned:
        suffix = cleaned.split(":", 1)[1].strip()
        return f"Collector ({suffix})" if suffix else "Kavach Collector"
    return SOURCE_DISPLAY_NAMES.get(key, cleaned.replace("_", " ").title())


def format_seen_by_label(sources: Sequence[str]) -> str:
    """Format multi-source attribution label, e.g. 'Seen by Tenable, CrowdStrike'."""
    labels: list[str] = []
    for src in sources:
        label = format_source_display_name(src)
        if label not in labels:
            labels.append(label)
    if not labels:
        return "Seen by unknown source"
    return f"Seen by {', '.join(labels)}"


def normalize_identifier_value(kind: AssetIdentifierKind | str, value: str) -> str:
    """Canonicalize an identifier value for deterministic cross-source matching."""
    kind_str = kind.value if isinstance(kind, AssetIdentifierKind) else str(kind).strip().lower()
    cleaned = (value or "").strip()
    if not cleaned:
        return ""
    if kind_str == AssetIdentifierKind.FQDN.value:
        return cleaned.rstrip(".").lower()
    if kind_str in (
        AssetIdentifierKind.HOSTNAME.value,
        AssetIdentifierKind.AZURE_RESOURCE_ID.value,
        AssetIdentifierKind.AWS_RESOURCE_ARN.value,
        AssetIdentifierKind.TENABLE_ASSET_UUID.value,
        AssetIdentifierKind.CROWDSTRIKE_AID.value,
        AssetIdentifierKind.MDE_DEVICE_ID.value,
        AssetIdentifierKind.AGENT_ID.value,
        AssetIdentifierKind.MAC.value,
        AssetIdentifierKind.CONTAINER_IMAGE_DIGEST.value,
    ):
        return cleaned.lower()
    if kind_str == AssetIdentifierKind.CLOUD_INSTANCE_ID.value:
        return cleaned.lower()
    if kind_str == AssetIdentifierKind.IP.value:
        return cleaned.lower()
    return cleaned


def extract_canonical_cve(
    *,
    cve_id: str | None = None,
    cve_list: Sequence[str] = (),
    external_id_hint: str | None = None,
) -> str | None:
    """Extract the canonical uppercase CVE identifier if any is present."""
    for candidate in (cve_id, *cve_list, external_id_hint):
        if not candidate:
            continue
        match = CVE_REGEX.search(str(candidate).strip())
        if match:
            return match.group(0).upper()
    return None


def canonical_vulnerability_external_id(
    *,
    source: str,
    source_finding_id: str,
    cve_id: str | None = None,
    cve_list: Sequence[str] = (),
    plugin_id: str | None = None,
    external_id_hint: str | None = None,
) -> str:
    """Resolve the canonical Vulnerability.external_id so all sources converge on CVE when known.

    Tenable (plugin + CVE), AWS Inspector (CVE), Microsoft Defender (CVE), CrowdStrike (CVE),
    Trivy/Nessus/SARIF/CSV uploads, Collectors, and Generic connectors all share ONE canonical
    Vulnerability record whenever they reference the same CVE, while keeping vendor plugin IDs
    in ``Vulnerability.references`` and ``FindingSource.source_finding_id``.
    """
    cve = extract_canonical_cve(
        cve_id=cve_id,
        cve_list=cve_list,
        external_id_hint=external_id_hint,
    )
    if cve:
        return cve[:160]
    if external_id_hint and external_id_hint.strip():
        return external_id_hint.strip()[:160]
    if plugin_id and plugin_id.strip():
        return f"{normalize_source_key(source)}:plugin:{plugin_id.strip()}"[:160]
    return f"{normalize_source_key(source)}:{source_finding_id.strip()}"[:160]


# --- Asset Identity Resolution Engine ---


@dataclass(frozen=True)
class ExistingAssetProfile:
    """Lightweight snapshot of an active tenant asset and its known identifiers."""

    asset_id: UUID
    name: str
    hostname: str | None
    ip: str | None
    identifiers: tuple[tuple[str, str], ...] = ()  # (kind, raw_value)
    sources: frozenset[str] = frozenset()


@dataclass(frozen=True)
class IncomingAssetProfile:
    """Normalized identifiers extracted from an incoming connector/upload/collector asset."""

    name: str
    source: str
    hostname: str | None = None
    ip: str | None = None
    identifiers: tuple[tuple[str, str], ...] = ()  # (kind, raw_value)


@dataclass(frozen=True)
class AssetMatchDecision:
    """Outcome of confidence-ordered asset identity matching."""

    matched_asset_id: UUID | None = None
    auto_merge: bool = False
    confidence_tier: MatchConfidenceTier | None = None
    confidence_score: int = 0
    match_kind: str | None = None
    match_value: str | None = None
    flagged_candidate_asset_id: UUID | None = None
    flagged_reason: str | None = None
    ip_reuse_conflicts: tuple[UUID, ...] = ()


def _build_normalized_id_map(
    identifiers: Sequence[tuple[str, str]],
    *,
    hostname: str | None,
    ip: str | None,
) -> dict[str, set[str]]:
    by_kind: dict[str, set[str]] = {}
    for raw_kind, raw_val in identifiers:
        kind = str(raw_kind).strip().lower()
        norm = normalize_identifier_value(kind, raw_val)
        if kind and norm:
            by_kind.setdefault(kind, set()).add(norm)
    if hostname and hostname.strip():
        cleaned_host = hostname.strip()
        by_kind.setdefault(AssetIdentifierKind.HOSTNAME.value, set()).add(
            normalize_identifier_value(AssetIdentifierKind.HOSTNAME, cleaned_host)
        )
        # Short hostname (before first dot) helps corroborate FQDN vs short hostname + IP
        short_host = cleaned_host.split(".", 1)[0].lower()
        if short_host:
            by_kind.setdefault(AssetIdentifierKind.HOSTNAME.value, set()).add(short_host)
        if "." in cleaned_host and not re.match(r"^\d+(?:\.\d+){3}$", cleaned_host):
            by_kind.setdefault(AssetIdentifierKind.FQDN.value, set()).add(
                normalize_identifier_value(AssetIdentifierKind.FQDN, cleaned_host)
            )
    if ip and ip.strip():
        by_kind.setdefault(AssetIdentifierKind.IP.value, set()).add(
            normalize_identifier_value(AssetIdentifierKind.IP, ip.strip())
        )
    return by_kind


def has_strong_identity_conflict(
    incoming_map: dict[str, set[str]],
    existing_map: dict[str, set[str]],
) -> tuple[bool, str | None]:
    """Detect incompatible cloud or agent identities (e.g. cloud EC2 IP reuse across instances).

    If BOTH the incoming asset and existing asset carry an authoritative identifier of the
    SAME kind (such as ``cloud_instance_id`` or ``azure_resource_id`` or ``crowdstrike_aid``)
    and their values do not overlap, they represent distinct physical/virtual machines even if
    they share a recycled IP address.
    """
    for kind in STRONG_EXCLUSIVE_KINDS:
        inc_vals = incoming_map.get(kind)
        ext_vals = existing_map.get(kind)
        if inc_vals and ext_vals and inc_vals.isdisjoint(ext_vals):
            return (
                True,
                f"Conflicting {kind}: incoming {sorted(inc_vals)[0]} vs existing {sorted(ext_vals)[0]}",
            )
    return False, None


def evaluate_asset_match(
    incoming: IncomingAssetProfile,
    candidates: Sequence[ExistingAssetProfile],
) -> AssetMatchDecision:
    """Match an incoming asset against existing tenant assets using strict confidence tiers.

    Confidence order:
    1. Cloud instance ID & Azure resource ID (+ ARN / container digest) -> score 100 (auto-merge)
    2. Tenable asset UUID / CrowdStrike AID (+ MDE device ID / agent ID) -> score 90 (auto-merge)
    3. FQDN -> score 80 (auto-merge)
    4. Hostname + IP together -> score 70 (auto-merge)
    5. IP alone -> score 35 (LOW CONFIDENCE: do NOT auto-merge; flag for manual merge review)

    Cloud IP reuse safeguard:
    If an existing asset shares an IP address with the incoming asset but holds a DIFFERENT
    cloud/agent identity of the same kind, the match is rejected as IP reuse (neither auto-merged
    nor falsely merged).
    """
    inc_map = _build_normalized_id_map(
        incoming.identifiers,
        hostname=incoming.hostname,
        ip=incoming.ip,
    )

    best_auto: tuple[int, MatchConfidenceTier, UUID, str, str] | None = None
    best_low: tuple[int, MatchConfidenceTier, UUID, str, str, str] | None = None
    ip_reuse_conflicts: list[UUID] = []

    for existing in candidates:
        ext_map = _build_normalized_id_map(
            existing.identifiers,
            hostname=existing.hostname,
            ip=existing.ip,
        )

        conflict, _conflict_reason = has_strong_identity_conflict(inc_map, ext_map)
        if conflict:
            # Record cloud IP reuse when IPs overlapped despite distinct cloud/agent IDs
            if inc_map.get(AssetIdentifierKind.IP.value, set()) & ext_map.get(
                AssetIdentifierKind.IP.value, set()
            ):
                ip_reuse_conflicts.append(existing.asset_id)
            continue

        # Tier 1: Cloud Instance ID / Azure Resource ID / AWS ARN / Container Digest (100)
        tier1_hit: tuple[str, str] | None = None
        for kind in (
            AssetIdentifierKind.CLOUD_INSTANCE_ID.value,
            AssetIdentifierKind.AZURE_RESOURCE_ID.value,
            AssetIdentifierKind.AWS_RESOURCE_ARN.value,
            AssetIdentifierKind.CONTAINER_IMAGE_DIGEST.value,
        ):
            overlap = sorted(inc_map.get(kind, set()) & ext_map.get(kind, set()))
            if overlap:
                tier1_hit = (kind, overlap[0])
                break
        if tier1_hit is not None:
            score = CONFIDENCE_SCORES[MatchConfidenceTier.CLOUD_ID]
            if best_auto is None or score > best_auto[0]:
                best_auto = (
                    score,
                    MatchConfidenceTier.CLOUD_ID,
                    existing.asset_id,
                    tier1_hit[0],
                    tier1_hit[1],
                )
            continue

        # Tier 2: Tenable Asset UUID / CrowdStrike AID / MDE Device ID / Agent ID (90)
        tier2_hit: tuple[str, str] | None = None
        for kind in (
            AssetIdentifierKind.TENABLE_ASSET_UUID.value,
            AssetIdentifierKind.CROWDSTRIKE_AID.value,
            AssetIdentifierKind.MDE_DEVICE_ID.value,
            AssetIdentifierKind.AGENT_ID.value,
        ):
            overlap = sorted(inc_map.get(kind, set()) & ext_map.get(kind, set()))
            if overlap:
                tier2_hit = (kind, overlap[0])
                break
        if tier2_hit is not None:
            score = CONFIDENCE_SCORES[MatchConfidenceTier.AGENT_ID]
            if best_auto is None or score > best_auto[0]:
                best_auto = (
                    score,
                    MatchConfidenceTier.AGENT_ID,
                    existing.asset_id,
                    tier2_hit[0],
                    tier2_hit[1],
                )
            continue

        # Tier 3: FQDN (80)
        fqdn_overlap = sorted(
            inc_map.get(AssetIdentifierKind.FQDN.value, set())
            & ext_map.get(AssetIdentifierKind.FQDN.value, set())
        )
        if fqdn_overlap:
            score = CONFIDENCE_SCORES[MatchConfidenceTier.FQDN]
            if best_auto is None or score > best_auto[0]:
                best_auto = (
                    score,
                    MatchConfidenceTier.FQDN,
                    existing.asset_id,
                    AssetIdentifierKind.FQDN.value,
                    fqdn_overlap[0],
                )
            continue

        # Tier 4: Hostname + IP together on the same asset (70)
        host_overlap = sorted(
            inc_map.get(AssetIdentifierKind.HOSTNAME.value, set())
            & ext_map.get(AssetIdentifierKind.HOSTNAME.value, set())
        )
        ip_overlap = sorted(
            inc_map.get(AssetIdentifierKind.IP.value, set())
            & ext_map.get(AssetIdentifierKind.IP.value, set())
        )
        if host_overlap and ip_overlap:
            score = CONFIDENCE_SCORES[MatchConfidenceTier.HOSTNAME_IP]
            if best_auto is None or score > best_auto[0]:
                best_auto = (
                    score,
                    MatchConfidenceTier.HOSTNAME_IP,
                    existing.asset_id,
                    "hostname+ip",
                    f"{host_overlap[0]} ({ip_overlap[0]})",
                )
            continue

        # Tier 5: IP alone -> LOW CONFIDENCE (35) — flag for manual merge review (never auto-merge)
        if ip_overlap:
            score = CONFIDENCE_SCORES[MatchConfidenceTier.IP_ONLY]
            reason = (
                f"Low-confidence match on IP address '{ip_overlap[0]}' alone from "
                f"{format_source_display_name(incoming.source)} against '{existing.name}'. "
                "Cloud and DHCP environments reuse IP addresses; verify before merging."
            )
            if best_low is None or score > best_low[0]:
                best_low = (
                    score,
                    MatchConfidenceTier.IP_ONLY,
                    existing.asset_id,
                    AssetIdentifierKind.IP.value,
                    ip_overlap[0],
                    reason,
                )
            continue

        # Tier 5b: Bare hostname/name match without corroborated IP
        if host_overlap:
            inc_ips = inc_map.get(AssetIdentifierKind.IP.value, set())
            ext_ips = ext_map.get(AssetIdentifierKind.IP.value, set())
            if inc_ips and ext_ips and inc_ips.isdisjoint(ext_ips):
                # Same short hostname on different IPs -> low-confidence review candidate
                score = CONFIDENCE_SCORES[MatchConfidenceTier.HOSTNAME_ONLY]
                reason = (
                    f"Low-confidence match on hostname '{host_overlap[0]}' with differing IPs "
                    f"({sorted(inc_ips)[0]} vs {sorted(ext_ips)[0]}). Review before merging."
                )
                if best_low is None or score > best_low[0]:
                    best_low = (
                        score,
                        MatchConfidenceTier.HOSTNAME_ONLY,
                        existing.asset_id,
                        AssetIdentifierKind.HOSTNAME.value,
                        host_overlap[0],
                        reason,
                    )
            elif not inc_ips and not ext_ips:
                # Non-IP logical asset (e.g. application/container scan upload with exact name/hostname)
                score = CONFIDENCE_SCORES[MatchConfidenceTier.HOSTNAME_IP]
                if best_auto is None or score > best_auto[0]:
                    best_auto = (
                        score,
                        MatchConfidenceTier.HOSTNAME_IP,
                        existing.asset_id,
                        AssetIdentifierKind.HOSTNAME.value,
                        host_overlap[0],
                    )
            else:
                # One side has IP and the other lacks IP -> low-confidence hostname-only candidate
                # unless exact same source re-ingesting the same asset name
                if (
                    normalize_source_key(incoming.source) in existing.sources
                    and incoming.name.strip().lower() == existing.name.strip().lower()
                ):
                    score = CONFIDENCE_SCORES[MatchConfidenceTier.HOSTNAME_IP]
                    if best_auto is None or score > best_auto[0]:
                        best_auto = (
                            score,
                            MatchConfidenceTier.HOSTNAME_IP,
                            existing.asset_id,
                            AssetIdentifierKind.HOSTNAME.value,
                            host_overlap[0],
                        )
                else:
                    score = CONFIDENCE_SCORES[MatchConfidenceTier.HOSTNAME_ONLY]
                    reason = (
                        f"Low-confidence match on bare hostname '{host_overlap[0]}' without "
                        "corroborating IP or cloud identifier. Review before merging."
                    )
                    if best_low is None or score > best_low[0]:
                        best_low = (
                            score,
                            MatchConfidenceTier.HOSTNAME_ONLY,
                            existing.asset_id,
                            AssetIdentifierKind.HOSTNAME.value,
                            host_overlap[0],
                            reason,
                        )

    if best_auto is not None:
        return AssetMatchDecision(
            matched_asset_id=best_auto[2],
            auto_merge=True,
            confidence_tier=best_auto[1],
            confidence_score=best_auto[0],
            match_kind=best_auto[3],
            match_value=best_auto[4],
            ip_reuse_conflicts=tuple(ip_reuse_conflicts),
        )

    if best_low is not None:
        return AssetMatchDecision(
            matched_asset_id=None,
            auto_merge=False,
            confidence_tier=best_low[1],
            confidence_score=best_low[0],
            match_kind=best_low[3],
            match_value=best_low[4],
            flagged_candidate_asset_id=best_low[2],
            flagged_reason=best_low[5],
            ip_reuse_conflicts=tuple(ip_reuse_conflicts),
        )

    return AssetMatchDecision(
        matched_asset_id=None,
        auto_merge=False,
        ip_reuse_conflicts=tuple(ip_reuse_conflicts),
    )


# --- Finding Source Deduplication & Conflict Reconciliation Engine ---


@dataclass(frozen=True)
class SourceObservation:
    """Normalized view of a single ``finding_sources`` row for reconciliation."""

    source: str
    source_finding_id: str
    state: str
    severity: str
    first_seen: datetime
    last_seen: datetime
    verified_fix_at: datetime | None = None
    source_score: float | None = None


@dataclass(frozen=True)
class ReconciledFindingState:
    """Canonical finding state computed from all ``finding_sources`` and tenant source priority."""

    status: str
    severity: str
    winning_source: str
    seen_sources: tuple[str, ...]
    seen_by_label: str
    has_source_conflict: bool
    conflict_summary: str | None
    first_seen_at: datetime
    last_seen_at: datetime
    reopened_increment: int = 0


def _source_priority_index(source: str, priority_order: Sequence[str]) -> tuple[int, str]:
    norm = normalize_source_key(source)
    order = [normalize_source_key(item) for item in priority_order] if priority_order else list(
        DEFAULT_SOURCE_PRIORITY
    )
    try:
        return (order.index(norm), norm)
    except ValueError:
        return (len(order) + 1, norm)


def _normalize_severity_value(raw: str | None) -> str:
    cleaned = (raw or "").strip().lower()
    if cleaned in SEVERITY_RANK:
        return cleaned
    if cleaned in ("informational", "none"):
        return Severity.INFO.value
    return Severity.MEDIUM.value


def reconcile_finding_sources(
    observations: Sequence[SourceObservation],
    *,
    source_priority: Sequence[str] = DEFAULT_SOURCE_PRIORITY,
    previous_status: str | None = None,
) -> ReconciledFindingState:
    """Compute the canonical finding status, severity, attribution, and conflicts across all sources.

    Canonical rules:
    1. One finding per ``(asset, vulnerability)`` keeping every source in ``finding_sources``.
    2. Open if ANY source reports it ``open`` or ``reopened`` AND there is NO strictly newer
       verified fix (``fixed`` / ``closed``) from another source.
    3. On an exact timestamp tie between an open report and a verified fix, the tenant's
       configured ``source_priority`` breaks the tie.
    4. ``stale`` sources (such as CrowdStrike ``expired`` when a host stops reporting) NEVER
       close a finding by themselves.
    5. Conflicts (e.g. one source reports ``open`` while another reports ``fixed``) are explicitly
       flagged with a human-readable ``conflict_summary``.
    6. Winning source and canonical severity follow the tenant's configured ``source_priority``
       order across non-stale sources (falling back to all sources when all are stale).
    """
    if not observations:
        raise ValueError("Cannot reconcile an empty list of finding source observations.")

    ordered_obs = sorted(
        observations,
        key=lambda obs: (
            _source_priority_index(obs.source, source_priority),
            -obs.last_seen.timestamp(),
        ),
    )

    seen_sources_list: list[str] = []
    for obs in ordered_obs:
        if obs.source not in seen_sources_list:
            seen_sources_list.append(obs.source)

    active_open = [
        obs
        for obs in ordered_obs
        if obs.state in (FindingSourceState.OPEN.value, FindingSourceState.REOPENED.value)
    ]
    verified_fixed = [
        obs
        for obs in ordered_obs
        if obs.state in (FindingSourceState.FIXED.value, FindingSourceState.CLOSED.value)
    ]
    stale_sources = [obs for obs in ordered_obs if obs.state == FindingSourceState.STALE.value]
    suppressed_sources = [
        obs for obs in ordered_obs if obs.state == FindingSourceState.SUPPRESSED.value
    ]

    # Detect source disagreement (e.g. Tenable open vs CrowdStrike fixed)
    has_conflict = False
    conflict_summary: str | None = None
    if active_open and verified_fixed:
        has_conflict = True
    elif active_open and suppressed_sources:
        has_conflict = True
    elif verified_fixed and suppressed_sources:
        has_conflict = True

    reopened_increment = 0
    resolved_status: str

    if active_open and not verified_fixed:
        any_reopened = any(obs.state == FindingSourceState.REOPENED.value for obs in active_open)
        if any_reopened or previous_status in (
            FindingStatus.FIXED.value,
            FindingStatus.VERIFIED.value,
        ):
            resolved_status = FindingStatus.REOPENED.value
            if previous_status != FindingStatus.REOPENED.value:
                reopened_increment = 1
        else:
            resolved_status = FindingStatus.OPEN.value
    elif active_open and verified_fixed:
        latest_open_obs = max(
            active_open,
            key=lambda obs: (
                obs.last_seen,
                -_source_priority_index(obs.source, source_priority)[0],
            ),
        )
        latest_fix_obs = max(
            verified_fixed,
            key=lambda obs: (
                obs.verified_fix_at or obs.last_seen,
                -_source_priority_index(obs.source, source_priority)[0],
            ),
        )
        latest_open_ts = latest_open_obs.last_seen
        latest_fix_ts = latest_fix_obs.verified_fix_at or latest_fix_obs.last_seen

        if latest_fix_ts > latest_open_ts:
            # A strictly newer verified fix supersedes older open reports
            resolved_status = FindingStatus.FIXED.value
        elif latest_open_ts > latest_fix_ts:
            # Open report is newer than the fix -> stays open/reopened
            any_reopened = any(
                obs.state == FindingSourceState.REOPENED.value for obs in active_open
            )
            if any_reopened or previous_status in (
                FindingStatus.FIXED.value,
                FindingStatus.VERIFIED.value,
            ):
                resolved_status = FindingStatus.REOPENED.value
                if previous_status != FindingStatus.REOPENED.value:
                    reopened_increment = 1
            else:
                resolved_status = FindingStatus.OPEN.value
        else:
            # Exact timestamp tie -> tenant source priority breaks the tie
            open_rank = _source_priority_index(latest_open_obs.source, source_priority)
            fix_rank = _source_priority_index(latest_fix_obs.source, source_priority)
            if fix_rank < open_rank:
                resolved_status = FindingStatus.FIXED.value
            else:
                resolved_status = FindingStatus.OPEN.value
    elif verified_fixed:
        # Verified fix with no active open sources (any stale sources do not block a verified fix)
        resolved_status = FindingStatus.FIXED.value
    elif suppressed_sources:
        resolved_status = FindingStatus.ACCEPTED_RISK.value
    elif stale_sources:
        # Rule: stale sources (e.g. CrowdStrike expired) NEVER close a finding by themselves!
        resolved_status = FindingStatus.STALE.value
    else:
        resolved_status = FindingStatus.OPEN.value

    if has_conflict:
        parts = [
            f"{format_source_display_name(obs.source)} reports {obs.state}"
            for obs in ordered_obs
            if obs.state != FindingSourceState.STALE.value
        ]
        # Deduplicate repeated source/state labels while preserving priority order
        unique_parts = list(dict.fromkeys(parts))
        resolution_note = (
            "resolved as fixed by newer verified fix"
            if resolved_status == FindingStatus.FIXED.value
            else f"kept {resolved_status}"
        )
        conflict_summary = f"Conflict: {'; '.join(unique_parts)} ({resolution_note})"

    # Determine winning source & canonical severity according to tenant priority order
    non_stale_obs = [obs for obs in ordered_obs if obs.state != FindingSourceState.STALE.value]
    winner_pool = non_stale_obs or ordered_obs
    if resolved_status in (FindingStatus.OPEN.value, FindingStatus.REOPENED.value) and active_open:
        winner = active_open[0]
    elif resolved_status == FindingStatus.FIXED.value and verified_fixed:
        winner = verified_fixed[0]
    else:
        winner = winner_pool[0]

    canonical_severity = _normalize_severity_value(winner.severity)
    first_seen_at = min(obs.first_seen for obs in ordered_obs)
    last_seen_at = max(obs.last_seen for obs in ordered_obs)

    return ReconciledFindingState(
        status=resolved_status,
        severity=canonical_severity,
        winning_source=winner.source,
        seen_sources=tuple(seen_sources_list),
        seen_by_label=format_seen_by_label(seen_sources_list),
        has_source_conflict=has_conflict,
        conflict_summary=conflict_summary,
        first_seen_at=first_seen_at,
        last_seen_at=last_seen_at,
        reopened_increment=reopened_increment,
    )
