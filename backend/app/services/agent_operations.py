"""Pure, framework-independent operational logic for Kavach endpoint agent scanning.

Covers:
- Per-group inventory schedule validation, deterministic jitter calculation, and signed config overlay.
- Signed one-time `scan_now` directive canonical payload building, Ed25519 verification hooks,
  expiry checks, replay-nonce tracking, and strict read-only collector profile enforcement.
- Agent offline threshold detection, bulk-offline alert evaluation (tenant & group scoped),
  SemVer outdated-version comparison, failed collector rollups, and asset coverage summaries.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

SCAN_NOW_ACTION = "scan_now"
SCAN_NOW_COLLECTOR_PROFILE = "readonly_default"
SCAN_NOW_DEFAULT_TTL_SECONDS = 600
SCAN_NOW_MAX_TTL_SECONDS = 3600
SCAN_NOW_CLOCK_SKEW_SECONDS = 60
SCHEMA_VERSION_PREFIX = "1."

DEFAULT_INVENTORY_INTERVAL_SECONDS = 21600  # 6 hours
DEFAULT_SNAPSHOT_INTERVAL_HOURS = 24
DEFAULT_HEARTBEAT_INTERVAL_SECONDS = 60
DEFAULT_JITTER_PERCENT = 15
DEFAULT_OFFLINE_THRESHOLD_SECONDS = 300
DEFAULT_BULK_OFFLINE_MIN_COUNT = 3
DEFAULT_BULK_OFFLINE_PERCENT = 50

_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([A-Za-z0-9.]+))?(?:\+[A-Za-z0-9.]+)?$")


@dataclass(frozen=True)
class GroupScheduleSpec:
    """Validated per-group agent inventory schedule and alerting thresholds."""

    inventory_interval_seconds: int = DEFAULT_INVENTORY_INTERVAL_SECONDS
    snapshot_interval_hours: int = DEFAULT_SNAPSHOT_INTERVAL_HOURS
    heartbeat_interval_seconds: int = DEFAULT_HEARTBEAT_INTERVAL_SECONDS
    jitter_percent: int = DEFAULT_JITTER_PERCENT
    offline_threshold_seconds: int = DEFAULT_OFFLINE_THRESHOLD_SECONDS
    bulk_offline_min_count: int = DEFAULT_BULK_OFFLINE_MIN_COUNT
    bulk_offline_percent: int = DEFAULT_BULK_OFFLINE_PERCENT
    enabled: bool = True
    config_version: int = 1


def validate_group_schedule(spec: GroupScheduleSpec) -> list[str]:
    """Return human-readable validation errors for a group schedule spec (empty if valid)."""
    errors: list[str] = []
    if not (300 <= spec.inventory_interval_seconds <= 86400):
        errors.append("inventory_interval_seconds must be between 300 and 86400.")
    if not (6 <= spec.snapshot_interval_hours <= 168):
        errors.append("snapshot_interval_hours must be between 6 and 168.")
    if not (30 <= spec.heartbeat_interval_seconds <= 900):
        errors.append("heartbeat_interval_seconds must be between 30 and 900.")
    if not (0 <= spec.jitter_percent <= 30):
        errors.append("jitter_percent must be between 0 and 30.")
    if not (60 <= spec.offline_threshold_seconds <= 3600):
        errors.append("offline_threshold_seconds must be between 60 and 3600.")
    if not (2 <= spec.bulk_offline_min_count <= 500):
        errors.append("bulk_offline_min_count must be between 2 and 500.")
    if not (10 <= spec.bulk_offline_percent <= 100):
        errors.append("bulk_offline_percent must be between 10 and 100.")
    if spec.config_version < 1:
        errors.append("config_version must be >= 1.")
    return errors


def compute_jittered_interval_seconds(
    base_seconds: int,
    jitter_percent: int,
    seed: str,
) -> int:
    """Deterministically apply +/- jitter_percent to base_seconds within safe bounds."""
    base = max(1, int(base_seconds))
    pct = max(0, min(30, int(jitter_percent)))
    if pct == 0:
        return base
    digest = hashlib.sha256(seed.encode("utf-8")).digest()
    unit = int.from_bytes(digest[:8], "big") / float(2**64 - 1)  # [0.0, 1.0]
    factor = 1.0 + ((unit * 2.0 - 1.0) * (pct / 100.0))
    return max(1, round(base * factor))


def apply_group_schedule_to_policy(
    policy_dict: Mapping[str, Any],
    agent_config_version: int,
    schedule: GroupScheduleSpec | None,
) -> tuple[dict[str, Any], int]:
    """Overlay an enabled group schedule onto an agent policy config dict.

    Returns (updated_policy_dict, effective_config_version) preserving monotonic version
    numbers so the agent's anti-rollback verification always succeeds.
    """
    merged = json.loads(json.dumps(dict(policy_dict or {})))
    base_version = max(1, int(agent_config_version or 1))
    if schedule is None or not schedule.enabled:
        return merged, base_version

    sched_section = dict(merged.get("schedule") or {})
    sched_section["heartbeat_interval_seconds"] = schedule.heartbeat_interval_seconds
    sched_section["delta_interval_seconds"] = schedule.inventory_interval_seconds
    sched_section["snapshot_interval_hours"] = schedule.snapshot_interval_hours
    sched_section["jitter_percent"] = schedule.jitter_percent
    merged["schedule"] = sched_section

    effective_version = max(base_version, int(schedule.config_version))
    return merged, effective_version


def format_utc_rfc3339(dt: datetime) -> str:
    aware = dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    return aware.astimezone(UTC).replace(microsecond=0).isoformat()


def canonical_scan_now_bytes(directive: Mapping[str, Any]) -> bytes:
    """Serialize a scan_now directive into canonical sorted-key JSON bytes (matching Go)."""
    body = {
        "schema_version": str(directive["schema_version"]),
        "action": str(directive["action"]),
        "collector_profile": str(directive["collector_profile"]),
        "agent_id": str(directive["agent_id"]),
        "tenant_id": str(directive["tenant_id"]),
        "owner_group_id": str(directive["owner_group_id"]),
        "nonce": str(directive["nonce"]),
        "issued_at": format_utc_rfc3339(
            directive["issued_at"]
            if isinstance(directive["issued_at"], datetime)
            else datetime.fromisoformat(str(directive["issued_at"]).replace("Z", "+00:00"))
        ),
        "expires_at": format_utc_rfc3339(
            directive["expires_at"]
            if isinstance(directive["expires_at"], datetime)
            else datetime.fromisoformat(str(directive["expires_at"]).replace("Z", "+00:00"))
        ),
        "algorithm": str(directive["algorithm"]),
        "key_id": str(directive["key_id"]),
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def generate_scan_now_nonce() -> str:
    """Generate a URL-safe cryptographically random single-use nonce (32 bytes -> 43 chars)."""
    return secrets.token_urlsafe(32)


def build_signed_scan_now_directive(
    *,
    agent_id: str,
    tenant_id: str,
    owner_group_id: str,
    now: datetime,
    sign_fn: Callable[[bytes], tuple[str, str]],
    ttl_seconds: int = SCAN_NOW_DEFAULT_TTL_SECONDS,
    nonce: str | None = None,
    key_id: str | None = None,
    algorithm: str = "ed25519",
) -> dict[str, Any]:
    """Construct and sign a one-time scan_now directive restricted to fixed read-only collectors."""
    safe_ttl = max(60, min(SCAN_NOW_MAX_TTL_SECONDS, int(ttl_seconds)))
    issued = (now if now.tzinfo else now.replace(tzinfo=UTC)).astimezone(UTC).replace(microsecond=0)
    expires = issued + timedelta(seconds=safe_ttl)
    chosen_nonce = (nonce or generate_scan_now_nonce()).strip()
    if len(chosen_nonce) < 16 or len(chosen_nonce) > 128:
        raise ValueError("scan_now nonce must be between 16 and 128 characters.")

    unsigned: dict[str, Any] = {
        "schema_version": "1.0",
        "action": SCAN_NOW_ACTION,
        "collector_profile": SCAN_NOW_COLLECTOR_PROFILE,
        "agent_id": str(agent_id),
        "tenant_id": str(tenant_id),
        "owner_group_id": str(owner_group_id),
        "nonce": chosen_nonce,
        "issued_at": format_utc_rfc3339(issued),
        "expires_at": format_utc_rfc3339(expires),
        "algorithm": algorithm,
        "key_id": key_id or "",
    }
    if not unsigned["key_id"]:
        _, resolved_kid = sign_fn(b"")
        unsigned["key_id"] = resolved_kid
    sig, resolved_kid = sign_fn(canonical_scan_now_bytes(unsigned))
    unsigned["key_id"] = unsigned["key_id"] or resolved_kid
    unsigned["signature"] = sig
    return unsigned


def verify_signed_scan_now_directive(
    *,
    directive: Mapping[str, Any],
    expected_agent_id: str,
    expected_tenant_id: str,
    expected_owner_group_id: str,
    seen_nonces: set[str],
    now: datetime,
    verify_fn: Callable[[bytes, str, str], bool],
    expected_algorithm: str = "ed25519",
) -> tuple[bool, str | None]:
    """Verify signature, identity binding, read-only profile, expiry, and single-use nonce."""
    schema_version = str(directive.get("schema_version") or "")
    if not schema_version.startswith(SCHEMA_VERSION_PREFIX):
        return False, f"unsupported schema_version: {schema_version!r}"
    if directive.get("algorithm") != expected_algorithm:
        return False, "unsupported signature algorithm"
    if directive.get("action") != SCAN_NOW_ACTION:
        return False, "directive action must be scan_now"
    if directive.get("collector_profile") != SCAN_NOW_COLLECTOR_PROFILE:
        return False, "directive collector_profile must be readonly_default"

    if (
        str(directive.get("agent_id")) != str(expected_agent_id)
        or str(directive.get("tenant_id")) != str(expected_tenant_id)
        or str(directive.get("owner_group_id")) != str(expected_owner_group_id)
    ):
        return False, "directive identity mismatch"

    nonce = str(directive.get("nonce") or "").strip()
    if len(nonce) < 16 or len(nonce) > 128:
        return False, "invalid nonce length"
    if nonce in seen_nonces:
        return False, "replayed scan_now nonce rejected"

    try:
        issued_at = datetime.fromisoformat(str(directive["issued_at"]).replace("Z", "+00:00"))
        expires_at = datetime.fromisoformat(str(directive["expires_at"]).replace("Z", "+00:00"))
    except Exception:
        return False, "invalid issued_at or expires_at timestamp"

    current = (now if now.tzinfo else now.replace(tzinfo=UTC)).astimezone(UTC)
    issued_utc = (issued_at if issued_at.tzinfo else issued_at.replace(tzinfo=UTC)).astimezone(UTC)
    expires_utc = (expires_at if expires_at.tzinfo else expires_at.replace(tzinfo=UTC)).astimezone(
        UTC
    )
    if issued_utc > current + timedelta(seconds=SCAN_NOW_CLOCK_SKEW_SECONDS):
        return False, "scan_now directive issued_at is in the future"
    if expires_utc <= issued_utc:
        return False, "scan_now directive expires_at must be after issued_at"
    if current > expires_utc:
        return False, "scan_now directive has expired"

    sig = str(directive.get("signature") or "")
    key_id = str(directive.get("key_id") or "")
    if not sig or not key_id:
        return False, "missing signature or key_id"

    raw = canonical_scan_now_bytes(directive)
    if not verify_fn(raw, sig, key_id):
        return False, "invalid scan_now signature"
    return True, None


def make_hmac_test_signer(secret: str, key_id: str = "test-hmac-1") -> tuple[
    Callable[[bytes], tuple[str, str]],
    Callable[[bytes, str, str], bool],
]:
    """Helper producing a deterministic HMAC-SHA256 signer/verifier pair for stdlib unit tests."""
    key_bytes = secret.encode("utf-8")

    def _sign(payload: bytes) -> tuple[str, str]:
        sig = hmac.new(key_bytes, payload, hashlib.sha256).digest()
        return base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii"), key_id

    def _verify(payload: bytes, sig_b64: str, kid: str) -> bool:
        if kid != key_id:
            return False
        expected, _ = _sign(payload)
        return hmac.compare_digest(expected, sig_b64)

    return _sign, _verify


def _parse_semver(raw: str) -> tuple[int, int, int, str] | None:
    match = _SEMVER_RE.match((raw or "").strip())
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3)), match.group(4) or ""


def compare_agent_versions(a: str, b: str) -> int:
    """Return -1 if a < b, 0 if equal, 1 if a > b (SemVer 2.0)."""
    pa, pb = _parse_semver(a), _parse_semver(b)
    if pa is None or pb is None:
        return (a > b) - (a < b)
    if pa[:3] != pb[:3]:
        return -1 if pa[:3] < pb[:3] else 1
    if pa[3] == pb[3]:
        return 0
    if not pa[3]:
        return 1
    if not pb[3]:
        return -1
    return -1 if pa[3] < pb[3] else 1


def is_agent_offline_by_threshold(
    *,
    status: str,
    last_seen: datetime | None,
    created_at: datetime,
    threshold_seconds: int,
    now: datetime,
) -> tuple[bool, int]:
    """Return (is_offline, offline_seconds) for active/offline agents past threshold_seconds."""
    if status not in ("active", "offline"):
        return False, 0
    baseline = last_seen or created_at
    b_utc = (baseline if baseline.tzinfo else baseline.replace(tzinfo=UTC)).astimezone(UTC)
    n_utc = (now if now.tzinfo else now.replace(tzinfo=UTC)).astimezone(UTC)
    elapsed = max(0, int((n_utc - b_utc).total_seconds()))
    return elapsed > max(1, int(threshold_seconds)), elapsed


@dataclass(frozen=True)
class AgentSnapshot:
    """Minimal agent projection for pure coverage and bulk-offline evaluation."""

    agent_id: str
    asset_id: str
    owner_group_id: str
    hostname: str
    status: str
    version: str
    last_seen: datetime | None
    created_at: datetime
    collector_errors: tuple[dict[str, str], ...] = ()
    last_inventory_at: datetime | None = None


@dataclass(frozen=True)
class AssetSnapshot:
    """Minimal asset projection for pure coverage evaluation."""

    asset_id: str
    name: str
    owner_group_id: str
    environment: str
    criticality: int
    source: str = "manual"
    last_inventory_at: datetime | None = None


@dataclass(frozen=True)
class BulkOfflineAlert:
    scope: str  # "tenant" | "group"
    group_id: str | None
    group_name: str | None
    offline_count: int
    total_count: int
    offline_pct: float
    threshold_count: int
    threshold_pct: int
    severity: str
    message: str
    affected_agent_ids: list[str] = field(default_factory=list)


def derive_asset_discovery_source(tags: Mapping[str, Any] | None, has_agent: bool) -> str:
    """Infer human-readable asset source category for the coverage dashboard."""
    if has_agent:
        return "agent"
    t = {str(k).lower(): str(v).lower() for k, v in (tags or {}).items()}
    managed_by = t.get("managed_by", "")
    source = t.get("source", "") or t.get("import_source", "") or managed_by
    if any(
        k in source
        for k in ("connector", "aws", "azure", "gcp", "qualys", "tenable", "crowdstrike")
    ):
        return "connector"
    if any(k in source for k in ("csv", "import", "upload", "manual_import")):
        return "import"
    if any(k in source for k in ("nmap", "discovery", "agentless", "network", "collector")):
        return "network_discovery"
    return "manual"


def evaluate_bulk_offline_alerts(
    *,
    agents: Iterable[AgentSnapshot],
    now: datetime,
    default_threshold_seconds: int = DEFAULT_OFFLINE_THRESHOLD_SECONDS,
    default_min_count: int = DEFAULT_BULK_OFFLINE_MIN_COUNT,
    default_pct: int = DEFAULT_BULK_OFFLINE_PERCENT,
    group_thresholds: Mapping[str, tuple[int, int, int]] | None = None,
    group_names: Mapping[str, str] | None = None,
) -> list[BulkOfflineAlert]:
    """Detect tenant-wide and per-group bulk-offline events."""
    live_agents = [a for a in agents if a.status in ("active", "offline")]
    if not live_agents:
        return []

    gt = group_thresholds or {}
    gn = group_names or {}
    by_group: dict[str, list[AgentSnapshot]] = {}
    offline_all: list[AgentSnapshot] = []
    offline_by_group: dict[str, list[AgentSnapshot]] = {}

    for ag in live_agents:
        by_group.setdefault(ag.owner_group_id, []).append(ag)
        thresh_s = gt.get(
            ag.owner_group_id, (default_threshold_seconds, default_min_count, default_pct)
        )[0]
        is_off, _ = is_agent_offline_by_threshold(
            status=ag.status,
            last_seen=ag.last_seen,
            created_at=ag.created_at,
            threshold_seconds=thresh_s,
            now=now,
        )
        if is_off:
            offline_all.append(ag)
            offline_by_group.setdefault(ag.owner_group_id, []).append(ag)

    alerts: list[BulkOfflineAlert] = []
    total_all = len(live_agents)
    pct_all = round((len(offline_all) / total_all) * 100.0, 1) if total_all else 0.0
    if len(offline_all) >= default_min_count and pct_all >= default_pct:
        alerts.append(
            BulkOfflineAlert(
                scope="tenant",
                group_id=None,
                group_name="All Groups",
                offline_count=len(offline_all),
                total_count=total_all,
                offline_pct=pct_all,
                threshold_count=default_min_count,
                threshold_pct=default_pct,
                severity="critical" if pct_all >= 75.0 else "high",
                message=(
                    f"Bulk offline event: {len(offline_all)} of {total_all} agents "
                    f"({pct_all:.1f}%) are offline across the tenant."
                ),
                affected_agent_ids=[a.agent_id for a in offline_all],
            )
        )

    for gid, group_agents in sorted(by_group.items()):
        _, min_c, min_p = gt.get(gid, (default_threshold_seconds, default_min_count, default_pct))
        off_list = offline_by_group.get(gid, [])
        g_total = len(group_agents)
        g_pct = round((len(off_list) / g_total) * 100.0, 1) if g_total else 0.0
        if len(off_list) >= min_c and g_pct >= min_p:
            label = gn.get(gid, gid)
            alerts.append(
                BulkOfflineAlert(
                    scope="group",
                    group_id=gid,
                    group_name=label,
                    offline_count=len(off_list),
                    total_count=g_total,
                    offline_pct=g_pct,
                    threshold_count=min_c,
                    threshold_pct=min_p,
                    severity="critical" if g_pct >= 75.0 else "high",
                    message=(
                        f"Bulk offline event in group '{label}': {len(off_list)} of {g_total} "
                        f"agents ({g_pct:.1f}%) are offline."
                    ),
                    affected_agent_ids=[a.agent_id for a in off_list],
                )
            )
    return alerts


def resolve_latest_agent_version(
    agents: Iterable[AgentSnapshot],
    configured_latest: str | None = None,
) -> str | None:
    """Return configured_latest if present, else highest valid SemVer seen across active/offline agents."""
    if configured_latest and configured_latest.strip():
        return configured_latest.strip().lstrip("v")
    versions = [
        a.version.strip().lstrip("v") for a in agents if a.version and _parse_semver(a.version)
    ]
    if not versions:
        return None
    best = versions[0]
    for v in versions[1:]:
        if compare_agent_versions(v, best) > 0:
            best = v
    return best


def summarize_agent_coverage(
    *,
    assets: Iterable[AssetSnapshot],
    agents: Iterable[AgentSnapshot],
    now: datetime,
    latest_version: str | None = None,
    default_threshold_seconds: int = DEFAULT_OFFLINE_THRESHOLD_SECONDS,
    default_min_count: int = DEFAULT_BULK_OFFLINE_MIN_COUNT,
    default_pct: int = DEFAULT_BULK_OFFLINE_PERCENT,
    group_thresholds: Mapping[str, tuple[int, int, int]] | None = None,
    group_names: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Compute complete agent coverage dashboard payload from asset and agent snapshots."""
    asset_list = list(assets)
    agent_list = list(agents)
    live_agents = [a for a in agent_list if a.status in ("active", "offline")]
    gt = group_thresholds or {}

    covered_ids = {a.asset_id for a in live_agents}
    target_version = resolve_latest_agent_version(live_agents, latest_version)

    active_count = 0
    offline_agents: list[dict[str, Any]] = []
    outdated_agents: list[dict[str, Any]] = []
    failed_collectors: list[dict[str, Any]] = []

    for ag in live_agents:
        thresh_s = gt.get(
            ag.owner_group_id, (default_threshold_seconds, default_min_count, default_pct)
        )[0]
        is_off, off_secs = is_agent_offline_by_threshold(
            status=ag.status,
            last_seen=ag.last_seen,
            created_at=ag.created_at,
            threshold_seconds=thresh_s,
            now=now,
        )
        if is_off:
            offline_agents.append(
                {
                    "agent_id": ag.agent_id,
                    "asset_id": ag.asset_id,
                    "owner_group_id": ag.owner_group_id,
                    "hostname": ag.hostname,
                    "version": ag.version,
                    "last_seen": format_utc_rfc3339(ag.last_seen) if ag.last_seen else None,
                    "offline_seconds": off_secs,
                    "threshold_seconds": thresh_s,
                }
            )
        else:
            active_count += 1

        if target_version and compare_agent_versions(ag.version, target_version) < 0:
            outdated_agents.append(
                {
                    "agent_id": ag.agent_id,
                    "asset_id": ag.asset_id,
                    "owner_group_id": ag.owner_group_id,
                    "hostname": ag.hostname,
                    "current_version": ag.version,
                    "latest_version": target_version,
                    "last_seen": format_utc_rfc3339(ag.last_seen) if ag.last_seen else None,
                }
            )

        for err in ag.collector_errors:
            collector_name = str(err.get("collector") or "unknown")
            error_code = str(err.get("error_code") or "error")
            failed_collectors.append(
                {
                    "agent_id": ag.agent_id,
                    "asset_id": ag.asset_id,
                    "owner_group_id": ag.owner_group_id,
                    "hostname": ag.hostname,
                    "collector": collector_name,
                    "error_code": error_code,
                    "last_seen": format_utc_rfc3339(ag.last_seen) if ag.last_seen else None,
                }
            )

    uncovered: list[dict[str, Any]] = []
    uncovered_by_source: dict[str, int] = {}
    for asset in asset_list:
        if asset.asset_id in covered_ids:
            continue
        uncovered_by_source[asset.source] = uncovered_by_source.get(asset.source, 0) + 1
        uncovered.append(
            {
                "asset_id": asset.asset_id,
                "name": asset.name,
                "owner_group_id": asset.owner_group_id,
                "environment": asset.environment,
                "criticality": asset.criticality,
                "source": asset.source,
                "last_inventory_at": (
                    format_utc_rfc3339(asset.last_inventory_at) if asset.last_inventory_at else None
                ),
            }
        )

    total_assets = len(asset_list)
    with_agent = sum(1 for a in asset_list if a.asset_id in covered_ids)
    without_agent = max(0, total_assets - with_agent)
    coverage_pct = round((with_agent / total_assets) * 100.0, 2) if total_assets else 0.0

    bulk_alerts = evaluate_bulk_offline_alerts(
        agents=live_agents,
        now=now,
        default_threshold_seconds=default_threshold_seconds,
        default_min_count=default_min_count,
        default_pct=default_pct,
        group_thresholds=group_thresholds,
        group_names=group_names,
    )

    return {
        "total_assets": total_assets,
        "assets_with_agent": with_agent,
        "assets_without_agent": without_agent,
        "coverage_pct": coverage_pct,
        "active_agents": active_count,
        "offline_agents_count": len(offline_agents),
        "offline_threshold_seconds": default_threshold_seconds,
        "latest_agent_version": target_version,
        "outdated_agents_count": len(outdated_agents),
        "failed_collectors_count": len(failed_collectors),
        "uncovered_by_source": uncovered_by_source,
        "uncovered_assets": uncovered,
        "offline_agents": offline_agents,
        "outdated_agents": outdated_agents,
        "failed_collectors": failed_collectors,
        "bulk_offline_alerts": [
            {
                "scope": b.scope,
                "group_id": b.group_id,
                "group_name": b.group_name,
                "offline_count": b.offline_count,
                "total_count": b.total_count,
                "offline_pct": b.offline_pct,
                "threshold_count": b.threshold_count,
                "threshold_pct": b.threshold_pct,
                "severity": b.severity,
                "message": b.message,
                "affected_agent_ids": b.affected_agent_ids,
            }
            for b in bulk_alerts
        ],
        "generated_at": format_utc_rfc3339(now),
    }
