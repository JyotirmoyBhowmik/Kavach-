"""Collector-side zero-trust verification for signed agentless scan jobs.

The Kavach Collector independently verifies every server-signed scan job before
launching Nmap, Nuclei, or Trivy inside the customer network. Even if the control
plane or transport were compromised, the collector refuses unsigned, tampered,
expired, replayed, kill-switched, intrusive-unapproved, or out-of-scope jobs.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Collection

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

ALWAYS_FORBIDDEN_CIDRS: tuple[str, ...] = (
    "0.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::1/128",
    "fe80::/10",
    "ff00::/8",
)

_ALWAYS_FORBIDDEN_NETWORKS: tuple[IPNetwork, ...] = tuple(
    ipaddress.ip_network(cidr, strict=False) for cidr in ALWAYS_FORBIDDEN_CIDRS
)

FORBIDDEN_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "metadata.azure.internal",
        "instance-data",
    }
)

_SAFE_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)
_SAFE_CONTAINER_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@:-]{1,250}$")
_SAFE_FILESYSTEM_PATH_RE = re.compile(r"^/[A-Za-z0-9._/@-]{1,240}$")
_SHELL_METACHARS_RE = re.compile(r"[;&|$`(){}<>\n\r\t\\'\"\s]")


@dataclass(frozen=True, slots=True)
class CollectorJobAuthResult:
    """Verification outcome returned by the collector scope guard."""

    allowed: bool
    reason_code: str
    reason: str
    effective_rate_limit_rps: int = 0
    effective_concurrency: int = 0
    normalized_targets: dict[str, list[str]] = field(default_factory=dict)


def _canonicalize_scan_job_payload(payload: dict[str, Any]) -> bytes:
    unsigned = {
        "job_id": str(payload["job_id"]),
        "tenant_id": str(payload["tenant_id"]),
        "collector_id": str(payload["collector_id"]),
        "scope_id": str(payload["scope_id"]),
        "engine": str(payload["engine"]),
        "targets": payload["targets"],
        "options": payload.get("options") or {},
        "allow_intrusive": bool(payload.get("allow_intrusive", False)),
        "rate_limit_rps": int(payload["rate_limit_rps"]),
        "concurrency": int(payload["concurrency"]),
        "scope_policy": payload["scope_policy"],
        "job_nonce": str(payload["job_nonce"]),
        "issued_at": str(payload["issued_at"]),
        "expires_at": str(payload["expires_at"]),
    }
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _parse_iso_utc(raw: str) -> datetime:
    cleaned = str(raw or "").strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _parse_cidr_list(raw_cidrs: Any) -> list[IPNetwork]:
    if not isinstance(raw_cidrs, (list, tuple)):
        return []
    parsed: list[IPNetwork] = []
    for raw in raw_cidrs:
        cleaned = str(raw).strip()
        if not cleaned or _SHELL_METACHARS_RE.search(cleaned):
            raise ValueError(f"Unsafe or malformed CIDR '{raw}'.")
        net = ipaddress.ip_network(cleaned, strict=False)
        if net.version == 4 and net.prefixlen < 16:
            raise ValueError(f"CIDR '{cleaned}' exceeds max IPv4 /16 block.")
        if net.version == 6 and net.prefixlen < 64:
            raise ValueError(f"CIDR '{cleaned}' exceeds max IPv6 /64 block.")
        parsed.append(net)
    return parsed


def _network_covered_by_any(target: IPNetwork, allowed_nets: list[IPNetwork]) -> bool:
    return any(
        target.version == candidate.version and target.subnet_of(candidate)  # type: ignore[arg-type]
        for candidate in allowed_nets
    )


def _network_overlaps_any(target: IPNetwork, blocked_nets: list[IPNetwork]) -> IPNetwork | None:
    for blocked in blocked_nets:
        if target.version == blocked.version and target.overlaps(blocked):  # type: ignore[arg-type]
            return blocked
    return None


_RFC_PRIVATE_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


def _is_truly_private(net: IPNetwork) -> bool:
    if _network_overlaps_any(net, list(_ALWAYS_FORBIDDEN_NETWORKS)) is not None:
        return False
    return any(
        net.version == priv.version and net.subnet_of(priv)  # type: ignore[arg-type]
        for priv in _RFC_PRIVATE_NETWORKS
    )


def _hostname_matches_pattern(hostname: str, pattern: str) -> bool:
    norm_host = hostname.strip().lower().rstrip(".")
    norm_pat = pattern.strip().lower().rstrip(".")
    if not norm_pat:
        return False
    if norm_pat.startswith("*."):
        suffix = norm_pat[1:]
        return norm_host.endswith(suffix) and len(norm_host) > len(suffix)
    return norm_host == norm_pat


def _check_scan_window(scan_window: dict[str, Any] | None, now_utc: datetime) -> tuple[bool, str | None]:
    if not scan_window or bool(scan_window.get("always_open", False)):
        return True, None
    allowed_days = scan_window.get("allowed_days")
    if isinstance(allowed_days, list) and allowed_days:
        int_days = {int(d) for d in allowed_days if isinstance(d, (int, str))}
        if int_days and now_utc.weekday() not in int_days:
            return False, f"UTC day {now_utc.weekday()} is outside approved scan_window."

    start_raw = str(scan_window.get("start_utc_hhmm") or "00:00").strip()
    end_raw = str(scan_window.get("end_utc_hhmm") or "23:59").strip()
    try:
        sh, sm = (int(p) for p in start_raw.split(":", 1))
        eh, em = (int(p) for p in end_raw.split(":", 1))
        if not (0 <= sh <= 23 and 0 <= sm <= 59 and 0 <= eh <= 23 and 0 <= em <= 59):
            return False, "Invalid HH:MM bounds in scan_window."
    except (ValueError, TypeError):
        return False, "Malformed scan_window."

    cur_mins = now_utc.hour * 60 + now_utc.minute
    start_mins = sh * 60 + sm
    end_mins = eh * 60 + em
    inside = (
        start_mins <= cur_mins <= end_mins
        if start_mins <= end_mins
        else (cur_mins >= start_mins or cur_mins <= end_mins)
    )
    if not inside:
        return False, f"UTC time {now_utc.strftime('%H:%M')} is outside scan window {start_raw}..{end_raw}."
    return True, None


def verify_and_authorize_job(
    envelope: dict[str, Any],
    *,
    expected_collector_id: str,
    expected_tenant_id: str,
    config_verification_key: str,
    kill_switch_active: bool = False,
    seen_nonces: Collection[str] | None = None,
    now_utc: datetime | None = None,
) -> CollectorJobAuthResult:
    """Verify job signature, freshness, nonce uniqueness, kill switch, and scope boundaries."""
    if kill_switch_active:
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="COLLECTOR_KILL_SWITCH_ACTIVE",
            reason="Agentless scanning halted because global or tenant kill switch is active.",
        )

    if not isinstance(envelope, dict):
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="INVALID_JOB_ENVELOPE",
            reason="Scan job envelope must be a JSON object.",
        )

    if envelope.get("algorithm") != "hmac-sha256":
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="INVALID_JOB_SIGNATURE",
            reason="Missing or unsupported scan-job signature algorithm.",
        )

    if str(envelope.get("collector_id", "")) != str(expected_collector_id):
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="COLLECTOR_MISMATCH",
            reason="Signed job collector_id does not match this collector.",
        )

    if str(envelope.get("tenant_id", "")) != str(expected_tenant_id):
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="TENANT_MISMATCH",
            reason="Signed job tenant_id does not match this collector.",
        )

    sig = str(envelope.get("signature", ""))
    if not sig.startswith("sha256="):
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="UNSIGNED_JOB",
            reason="Refusing unsigned scan job.",
        )

    try:
        canonical = _canonicalize_scan_job_payload(envelope)
    except (KeyError, TypeError, ValueError) as exc:
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="MALFORMED_JOB_PAYLOAD",
            reason=f"Malformed signed job payload: {exc}",
        )

    expected_sig = (
        "sha256="
        + hmac.new(config_verification_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    )
    if not hmac.compare_digest(sig, expected_sig):
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="TAMPERED_JOB_SIGNATURE",
            reason="Scan job HMAC-SHA256 signature verification failed (possible tampering).",
        )

    current_time = (now_utc or datetime.now(UTC)).astimezone(UTC)
    try:
        issued_at = _parse_iso_utc(str(envelope["issued_at"]))
        expires_at = _parse_iso_utc(str(envelope["expires_at"]))
    except (ValueError, KeyError) as exc:
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="INVALID_JOB_TIMESTAMPS",
            reason=f"Invalid job timestamps: {exc}",
        )

    if current_time > expires_at:
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="JOB_EXPIRED",
            reason="Signed scan job has expired.",
        )
    if (issued_at - current_time).total_seconds() > 300:
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="JOB_ISSUED_IN_FUTURE",
            reason="Signed scan job issued_at is too far in the future.",
        )

    nonce = str(envelope.get("job_nonce", "")).strip()
    if not nonce or len(nonce) < 8:
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="MISSING_JOB_NONCE",
            reason="Signed scan job must include a valid job_nonce.",
        )
    if seen_nonces is not None and nonce in seen_nonces:
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="REPLAYED_JOB_NONCE",
            reason="Scan job nonce has already been executed (replay rejected).",
        )

    policy = envelope.get("scope_policy")
    targets = envelope.get("targets")
    if not isinstance(policy, dict) or not isinstance(targets, dict):
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="INVALID_SCOPE_POLICY",
            reason="Signed job missing scope_policy or targets object.",
        )

    if str(policy.get("status", "")) != "approved" or not str(policy.get("authorization_statement") or "").strip():
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="SCOPE_NOT_APPROVED",
            reason="Embedded scope_policy is not tenant-admin approved with statement of authorization.",
        )

    engine = str(envelope.get("engine", "")).strip().lower()
    allowed_engines = {str(e).strip().lower() for e in (policy.get("allowed_engines") or [])}
    if engine not in ("nmap", "nuclei", "trivy") or engine not in allowed_engines:
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="ENGINE_NOT_ALLOWED",
            reason=f"Engine '{engine}' is not permitted by embedded scope policy.",
        )

    allow_intrusive = bool(envelope.get("allow_intrusive", False))
    if engine == "nuclei" and allow_intrusive and not bool(policy.get("allow_intrusive_nuclei", False)):
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="INTRUSIVE_TEMPLATES_FORBIDDEN",
            reason="Collector refused intrusive Nuclei templates without scope opt-in.",
        )
    if engine != "nuclei" and allow_intrusive:
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="INTRUSIVE_NOT_SUPPORTED",
            reason=f"Intrusive flag is unsupported for engine '{engine}'.",
        )

    window_ok, window_err = _check_scan_window(policy.get("scan_window"), current_time)
    if not window_ok:
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="OUTSIDE_SCAN_WINDOW",
            reason=window_err or "Outside authorized UTC scan window.",
        )

    raw_cidrs = [str(c).strip() for c in (targets.get("cidrs") or []) if str(c).strip()]
    raw_hosts = [str(h).strip().lower().rstrip(".") for h in (targets.get("hostnames") or []) if str(h).strip()]
    raw_images = [str(i).strip() for i in (targets.get("container_images") or []) if str(i).strip()]
    raw_paths = [str(p).strip() for p in (targets.get("filesystem_paths") or []) if str(p).strip()]

    if not (raw_cidrs or raw_hosts or raw_images or raw_paths):
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="EMPTY_TARGETS",
            reason="Job targets list is empty.",
        )

    if engine == "trivy" and not (raw_images or raw_paths):
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="INVALID_TARGET_FOR_ENGINE",
            reason="Trivy jobs require container_images or filesystem_paths.",
        )
    if engine in ("nmap", "nuclei") and not (raw_cidrs or raw_hosts):
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="INVALID_TARGET_FOR_ENGINE",
            reason=f"{engine.title()} jobs require network CIDRs or hostnames.",
        )

    try:
        scope_nets = _parse_cidr_list(list(policy.get("cidrs") or []) + list(policy.get("allowlist_cidrs") or []))
        explicit_allow_nets = _parse_cidr_list(policy.get("allowlist_cidrs") or [])
        deny_nets = _parse_cidr_list(policy.get("denylist_cidrs") or [])
        req_nets = _parse_cidr_list(raw_cidrs)
    except ValueError as exc:
        return CollectorJobAuthResult(
            allowed=False,
            reason_code="INVALID_TARGET_SYNTAX",
            reason=str(exc),
        )

    allow_public = bool(policy.get("allow_public_targets", False))
    public_attestation = str(policy.get("public_ownership_attestation") or "").strip()

    for net in req_nets:
        forbidden_hit = _network_overlaps_any(net, list(_ALWAYS_FORBIDDEN_NETWORKS))
        if forbidden_hit is not None:
            return CollectorJobAuthResult(
                allowed=False,
                reason_code="RESERVED_RANGE_FORBIDDEN",
                reason=f"Target {net} overlaps unconditionally blocked range {forbidden_hit}.",
            )
        deny_hit = _network_overlaps_any(net, deny_nets)
        if deny_hit is not None:
            return CollectorJobAuthResult(
                allowed=False,
                reason_code="TARGET_DENYLISTED",
                reason=f"Target {net} overlaps deny-listed range {deny_hit}.",
            )
        if not _is_truly_private(net):
            if not allow_public or not public_attestation:
                return CollectorJobAuthResult(
                    allowed=False,
                    reason_code="PUBLIC_RANGE_NOT_AUTHORIZED",
                    reason=f"Collector refused unattested public IP target {net}.",
                )
            if not _network_covered_by_any(net, explicit_allow_nets):
                return CollectorJobAuthResult(
                    allowed=False,
                    reason_code="PUBLIC_TARGET_NOT_IN_ALLOWLIST",
                    reason=f"Public IP target {net} is not covered by allowlist_cidrs.",
                )
        if not _network_covered_by_any(net, scope_nets):
            return CollectorJobAuthResult(
                allowed=False,
                reason_code="TARGET_OUT_OF_SCOPE",
                reason=f"Target CIDR {net} is outside authorized scope.",
            )

    allowed_host_pats = [
        str(h).strip().lower().rstrip(".")
        for h in (*(policy.get("hostnames") or []), *(policy.get("allowlist_hostnames") or []))
        if str(h).strip()
    ]
    deny_host_pats = [
        str(h).strip().lower().rstrip(".")
        for h in (policy.get("denylist_hostnames") or [])
        if str(h).strip()
    ]

    for host in raw_hosts:
        if _SHELL_METACHARS_RE.search(host) or not _SAFE_HOSTNAME_RE.match(host):
            return CollectorJobAuthResult(
                allowed=False,
                reason_code="INVALID_TARGET_SYNTAX",
                reason=f"Invalid hostname '{host}'.",
            )
        if host in FORBIDDEN_HOSTNAMES or host.endswith(".localhost"):
            return CollectorJobAuthResult(
                allowed=False,
                reason_code="FORBIDDEN_HOSTNAME",
                reason=f"Hostname '{host}' is unconditionally forbidden.",
            )
        if any(_hostname_matches_pattern(host, pat) for pat in deny_host_pats):
            return CollectorJobAuthResult(
                allowed=False,
                reason_code="TARGET_DENYLISTED",
                reason=f"Hostname '{host}' matches scope deny-list.",
            )
        if not any(_hostname_matches_pattern(host, pat) for pat in allowed_host_pats):
            return CollectorJobAuthResult(
                allowed=False,
                reason_code="TARGET_OUT_OF_SCOPE",
                reason=f"Hostname '{host}' is outside authorized scope.",
            )

    allowed_images = [str(i).strip() for i in (policy.get("container_images") or []) if str(i).strip()]
    for img in raw_images:
        if _SHELL_METACHARS_RE.search(img) or not _SAFE_CONTAINER_IMAGE_RE.match(img):
            return CollectorJobAuthResult(
                allowed=False,
                reason_code="INVALID_TARGET_SYNTAX",
                reason=f"Unsafe container image '{img}'.",
            )
        if not any(
            img == pat or (pat.endswith("*") and img.startswith(pat[:-1])) or img.startswith(f"{pat}:") or img.startswith(f"{pat}@")
            for pat in allowed_images
        ):
            return CollectorJobAuthResult(
                allowed=False,
                reason_code="TARGET_OUT_OF_SCOPE",
                reason=f"Container image '{img}' is outside authorized scope.",
            )

    allowed_paths = [str(p).strip().rstrip("/") or "/" for p in (policy.get("filesystem_paths") or []) if str(p).strip()]
    for fs_path in raw_paths:
        if (
            ".." in fs_path.split("/")
            or _SHELL_METACHARS_RE.search(fs_path)
            or not _SAFE_FILESYSTEM_PATH_RE.match(fs_path)
        ):
            return CollectorJobAuthResult(
                allowed=False,
                reason_code="INVALID_TARGET_SYNTAX",
                reason=f"Unsafe filesystem path '{fs_path}'.",
            )
        if not any(fs_path == pat or fs_path.startswith(f"{pat.rstrip('/')}/") for pat in allowed_paths):
            return CollectorJobAuthResult(
                allowed=False,
                reason_code="TARGET_OUT_OF_SCOPE",
                reason=f"Filesystem path '{fs_path}' is outside authorized scope.",
            )

    max_rps = max(1, int(policy.get("max_rate_limit_rps", 25)))
    max_conc = max(1, int(policy.get("max_concurrency", 5)))
    eff_rps = max(1, min(int(envelope.get("rate_limit_rps", 20)), max_rps))
    eff_conc = max(1, min(int(envelope.get("concurrency", 5)), max_conc))

    return CollectorJobAuthResult(
        allowed=True,
        reason_code="AUTHORIZED",
        reason="Collector verified signed scan job and scope policy.",
        effective_rate_limit_rps=eff_rps,
        effective_concurrency=eff_conc,
        normalized_targets={
            "cidrs": [str(n) for n in req_nets],
            "hostnames": raw_hosts,
            "container_images": raw_images,
            "filesystem_paths": raw_paths,
        },
    )
