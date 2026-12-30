"""Pure authorization, allowlist/deny-list, public-IP guard, scan window, and rate-limit rules."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Unconditionally blocked ranges: loopback, unspecified, link-local / cloud metadata IMDS, multicast, reserved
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

SAFE_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)
SAFE_CONTAINER_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@:-]{1,250}$")
SAFE_FILESYSTEM_PATH_RE = re.compile(r"^/[A-Za-z0-9._/@-]{1,240}$")
_SHELL_METACHARS_RE = re.compile(r"[;&|$`(){}<>\n\r\t\\'\"\s]")


@dataclass(frozen=True, slots=True)
class ScopePolicySpec:
    """Authorized scan scope boundary and guardrails."""

    scope_id: str
    status: str  # pending_approval | approved | rejected | revoked
    cidrs: tuple[str, ...] = ()
    hostnames: tuple[str, ...] = ()
    container_images: tuple[str, ...] = ()
    filesystem_paths: tuple[str, ...] = ()
    allowlist_cidrs: tuple[str, ...] = ()
    denylist_cidrs: tuple[str, ...] = ()
    allowlist_hostnames: tuple[str, ...] = ()
    denylist_hostnames: tuple[str, ...] = ()
    allow_public_targets: bool = False
    public_ownership_attestation: str | None = None
    allowed_engines: tuple[str, ...] = ("nmap", "nuclei", "trivy")
    allow_intrusive_nuclei: bool = False
    max_rate_limit_rps: int = 25
    max_concurrency: int = 5
    scan_window: dict[str, object] = field(default_factory=dict)
    authorization_statement: str | None = None


@dataclass(frozen=True, slots=True)
class TargetsSpec:
    """Requested scan targets for a job or schedule."""

    cidrs: tuple[str, ...] = ()
    hostnames: tuple[str, ...] = ()
    container_images: tuple[str, ...] = ()
    filesystem_paths: tuple[str, ...] = ()

    @property
    def is_empty(self) -> bool:
        return not (self.cidrs or self.hostnames or self.container_images or self.filesystem_paths)


@dataclass(frozen=True, slots=True)
class AuthorizationDecision:
    """Deterministic authorization outcome with clamped execution bounds."""

    allowed: bool
    reason_code: str
    reason: str
    effective_rate_limit_rps: int = 0
    effective_concurrency: int = 0
    normalized_targets: TargetsSpec = field(default_factory=TargetsSpec)


def parse_cidr_list(raw_cidrs: tuple[str, ...] | list[str]) -> list[IPNetwork]:
    """Parse IP/CIDR strings into validated IPv4/IPv6 network objects."""
    parsed: list[IPNetwork] = []
    for raw in raw_cidrs:
        cleaned = str(raw).strip()
        if not cleaned or _SHELL_METACHARS_RE.search(cleaned):
            raise ValueError(f"Invalid or unsafe CIDR/IP target '{raw}'.")
        net = ipaddress.ip_network(cleaned, strict=False)
        # Reject overly broad sweeps like /0 or IPv4 </16 (max 65,536 hosts per CIDR entry)
        if net.version == 4 and net.prefixlen < 16:
            raise ValueError(f"CIDR '{cleaned}' is too broad (minimum IPv4 prefix length is /16).")
        if net.version == 6 and net.prefixlen < 64:
            raise ValueError(f"CIDR '{cleaned}' is too broad (minimum IPv6 prefix length is /64).")
        parsed.append(net)
    return parsed


def validate_target_syntax(targets: TargetsSpec) -> list[str]:
    """Validate structural syntax and shell-safety for all target types."""
    errors: list[str] = []
    for cidr in targets.cidrs:
        cleaned = str(cidr).strip()
        if not cleaned or _SHELL_METACHARS_RE.search(cleaned):
            errors.append(f"Unsafe or malformed CIDR/IP '{cidr}'.")
            continue
        try:
            net = ipaddress.ip_network(cleaned, strict=False)
            if net.version == 4 and net.prefixlen < 16:
                errors.append(f"CIDR '{cleaned}' exceeds maximum /16 range size.")
            elif net.version == 6 and net.prefixlen < 64:
                errors.append(f"IPv6 CIDR '{cleaned}' exceeds maximum /64 range size.")
        except ValueError:
            errors.append(f"Invalid CIDR/IP '{cidr}'.")

    for host in targets.hostnames:
        cleaned = str(host).strip().lower().rstrip(".")
        if (
            not cleaned
            or _SHELL_METACHARS_RE.search(cleaned)
            or not SAFE_HOSTNAME_RE.match(cleaned)
        ):
            errors.append(f"Invalid hostname target '{host}'.")

    for image in targets.container_images:
        cleaned = str(image).strip()
        if (
            not cleaned
            or _SHELL_METACHARS_RE.search(cleaned)
            or not SAFE_CONTAINER_IMAGE_RE.match(cleaned)
        ):
            errors.append(f"Invalid container image reference '{image}'.")

    for path in targets.filesystem_paths:
        cleaned = str(path).strip()
        if (
            not cleaned
            or ".." in cleaned.split("/")
            or _SHELL_METACHARS_RE.search(cleaned)
            or not SAFE_FILESYSTEM_PATH_RE.match(cleaned)
        ):
            errors.append(f"Invalid filesystem path '{path}'.")

    return errors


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


def _hostname_matches_pattern(hostname: str, pattern: str) -> bool:
    norm_host = hostname.strip().lower().rstrip(".")
    norm_pat = pattern.strip().lower().rstrip(".")
    if not norm_pat:
        return False
    if norm_pat.startswith("*."):
        suffix = norm_pat[1:]  # '.example.internal'
        return norm_host.endswith(suffix) and len(norm_host) > len(suffix)
    return norm_host == norm_pat


def is_within_scan_window(
    scan_window: dict[str, object] | None,
    *,
    now_utc: datetime | None = None,
) -> tuple[bool, str | None]:
    """Check whether ``now_utc`` falls inside the configured UTC day-of-week & HH:MM window."""
    if not scan_window or bool(scan_window.get("always_open", False)):
        return True, None

    ts = (now_utc or datetime.now(UTC)).astimezone(UTC)
    allowed_days = scan_window.get("allowed_days")
    if isinstance(allowed_days, list) and allowed_days:
        int_days = {int(d) for d in allowed_days if isinstance(d, int | str)}
        if int_days and ts.weekday() not in int_days:
            return False, f"UTC day {ts.weekday()} is outside approved scan_window.allowed_days."

    start_raw = str(scan_window.get("start_utc_hhmm") or "00:00").strip()
    end_raw = str(scan_window.get("end_utc_hhmm") or "23:59").strip()
    try:
        sh, sm = (int(p) for p in start_raw.split(":", 1))
        eh, em = (int(p) for p in end_raw.split(":", 1))
        if not (0 <= sh <= 23 and 0 <= sm <= 59 and 0 <= eh <= 23 and 0 <= em <= 59):
            return False, "Invalid HH:MM bounds in scan_window."
    except (ValueError, TypeError):
        return False, "Malformed start_utc_hhmm or end_utc_hhmm in scan_window."

    cur_mins = ts.hour * 60 + ts.minute
    start_mins = sh * 60 + sm
    end_mins = eh * 60 + em
    if start_mins <= end_mins:
        inside = start_mins <= cur_mins <= end_mins
    else:
        # Overnight window e.g. 22:00 .. 04:00 UTC
        inside = cur_mins >= start_mins or cur_mins <= end_mins

    if not inside:
        return (
            False,
            f"Current UTC time {ts.strftime('%H:%M')} is outside scan window {start_raw}..{end_raw} UTC.",
        )
    return True, None


_RFC_PRIVATE_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


def _is_truly_private_network(net: IPNetwork) -> bool:
    """Return True strictly for RFC1918 / RFC4193 private addresses (not public, loopback, or IMDS)."""
    if _network_overlaps_any(net, list(_ALWAYS_FORBIDDEN_NETWORKS)) is not None:
        return False
    return any(
        net.version == priv.version and net.subnet_of(priv)  # type: ignore[arg-type]
        for priv in _RFC_PRIVATE_NETWORKS
    )


def authorize_scan_request(
    *,
    scope: ScopePolicySpec,
    engine: str,
    targets: TargetsSpec,
    requested_rate_limit_rps: int,
    requested_concurrency: int,
    allow_intrusive: bool = False,
    global_kill_switch: bool = False,
    tenant_kill_switch: bool = False,
    tenant_denylist_cidrs: tuple[str, ...] | list[str] = (),
    tenant_denylist_hostnames: tuple[str, ...] | list[str] = (),
    now_utc: datetime | None = None,
    enforce_window: bool = True,
) -> AuthorizationDecision:
    """Enforce kill switches, tenant_admin approval, allowlist/deny-list, public IP guard, and bounds."""
    if global_kill_switch:
        return AuthorizationDecision(
            allowed=False,
            reason_code="GLOBAL_KILL_SWITCH_ACTIVE",
            reason="Platform-wide agentless scanning kill switch is active.",
        )
    if tenant_kill_switch:
        return AuthorizationDecision(
            allowed=False,
            reason_code="TENANT_KILL_SWITCH_ACTIVE",
            reason="Tenant agentless scanning kill switch is active.",
        )
    if scope.status != "approved":
        return AuthorizationDecision(
            allowed=False,
            reason_code="SCOPE_NOT_APPROVED",
            reason=f"Scan scope must be approved by a tenant_admin before execution (status={scope.status}).",
        )
    if not (scope.authorization_statement or "").strip():
        return AuthorizationDecision(
            allowed=False,
            reason_code="MISSING_AUTHORIZATION_STATEMENT",
            reason="Approved scan scope lacks a recorded statement of authorization.",
        )

    cleaned_engine = engine.strip().lower()
    if cleaned_engine not in ("nmap", "nuclei", "trivy"):
        return AuthorizationDecision(
            allowed=False,
            reason_code="UNSUPPORTED_ENGINE",
            reason=f"Engine '{engine}' is not supported.",
        )
    if cleaned_engine not in {e.strip().lower() for e in scope.allowed_engines}:
        return AuthorizationDecision(
            allowed=False,
            reason_code="ENGINE_NOT_ALLOWED",
            reason=f"Engine '{cleaned_engine}' is not permitted on this scan scope.",
        )

    if cleaned_engine == "nuclei" and allow_intrusive and not scope.allow_intrusive_nuclei:
        return AuthorizationDecision(
            allowed=False,
            reason_code="INTRUSIVE_TEMPLATES_FORBIDDEN",
            reason="Intrusive Nuclei template categories are disabled by default and not enabled on this scope.",
        )
    if cleaned_engine != "nuclei" and allow_intrusive:
        return AuthorizationDecision(
            allowed=False,
            reason_code="INTRUSIVE_NOT_SUPPORTED",
            reason=f"Intrusive probing flag is invalid for '{cleaned_engine}'.",
        )

    if targets.is_empty:
        return AuthorizationDecision(
            allowed=False,
            reason_code="EMPTY_TARGETS",
            reason="Scan job must specify at least one authorized target.",
        )

    syntax_errors = validate_target_syntax(targets)
    if syntax_errors:
        return AuthorizationDecision(
            allowed=False,
            reason_code="INVALID_TARGET_SYNTAX",
            reason=syntax_errors[0],
        )

    # Engine-to-target-type compatibility check
    if cleaned_engine == "trivy":
        if not (targets.container_images or targets.filesystem_paths):
            return AuthorizationDecision(
                allowed=False,
                reason_code="INVALID_TARGET_FOR_ENGINE",
                reason="Trivy scans require container_images or filesystem_paths targets.",
            )
    else:
        if not (targets.cidrs or targets.hostnames):
            return AuthorizationDecision(
                allowed=False,
                reason_code="INVALID_TARGET_FOR_ENGINE",
                reason=f"{cleaned_engine.title()} scans require network CIDRs or hostnames.",
            )

    if enforce_window:
        window_ok, window_err = is_within_scan_window(scope.scan_window, now_utc=now_utc)
        if not window_ok:
            return AuthorizationDecision(
                allowed=False,
                reason_code="OUTSIDE_SCAN_WINDOW",
                reason=window_err or "Outside authorized scan window.",
            )

    # Parse scope allowlists & deny-lists
    try:
        scope_nets = parse_cidr_list(list(scope.cidrs) + list(scope.allowlist_cidrs))
        explicit_allow_nets = parse_cidr_list(list(scope.allowlist_cidrs))
        deny_nets = parse_cidr_list(list(scope.denylist_cidrs) + list(tenant_denylist_cidrs))
        requested_nets = parse_cidr_list(list(targets.cidrs))
    except ValueError as exc:
        return AuthorizationDecision(
            allowed=False,
            reason_code="INVALID_CIDR_CONFIGURATION",
            reason=str(exc),
        )

    all_deny_hostnames = tuple(
        h.strip().lower().rstrip(".")
        for h in (*scope.denylist_hostnames, *tenant_denylist_hostnames)
        if str(h).strip()
    )
    allowed_host_patterns = tuple(
        h.strip().lower().rstrip(".")
        for h in (*scope.hostnames, *scope.allowlist_hostnames)
        if str(h).strip()
    )

    # Verify every requested CIDR / IP
    for net in requested_nets:
        forbidden_hit = _network_overlaps_any(net, list(_ALWAYS_FORBIDDEN_NETWORKS))
        if forbidden_hit is not None:
            return AuthorizationDecision(
                allowed=False,
                reason_code="RESERVED_RANGE_FORBIDDEN",
                reason=f"Target {net} overlaps reserved/metadata range {forbidden_hit} which can never be scanned.",
            )
        deny_hit = _network_overlaps_any(net, deny_nets)
        if deny_hit is not None:
            return AuthorizationDecision(
                allowed=False,
                reason_code="TARGET_DENYLISTED",
                reason=f"Target {net} intersects deny-listed range {deny_hit}.",
            )
        if not _is_truly_private_network(net):
            if (
                not scope.allow_public_targets
                or not (scope.public_ownership_attestation or "").strip()
            ):
                return AuthorizationDecision(
                    allowed=False,
                    reason_code="PUBLIC_RANGE_NOT_AUTHORIZED",
                    reason=f"Public IP range {net} cannot be scanned without explicit tenant-admin ownership attestation and allowlisting.",
                )
            if not _network_covered_by_any(net, explicit_allow_nets):
                return AuthorizationDecision(
                    allowed=False,
                    reason_code="PUBLIC_TARGET_NOT_IN_ALLOWLIST",
                    reason=f"Public IP target {net} is not explicitly listed in scope allowlist_cidrs.",
                )
        if not _network_covered_by_any(net, scope_nets):
            return AuthorizationDecision(
                allowed=False,
                reason_code="TARGET_OUT_OF_SCOPE",
                reason=f"Target CIDR {net} is outside the approved scan scope.",
            )

    # Verify every requested hostname
    for host in targets.hostnames:
        norm = host.strip().lower().rstrip(".")
        if norm in FORBIDDEN_HOSTNAMES or norm.endswith(".localhost"):
            return AuthorizationDecision(
                allowed=False,
                reason_code="FORBIDDEN_HOSTNAME",
                reason=f"Hostname '{norm}' is forbidden (loopback/metadata host).",
            )
        # If the hostname is actually a raw IP literal, treat through IP rules as well
        try:
            ipaddress.ip_address(norm)
            return AuthorizationDecision(
                allowed=False,
                reason_code="INVALID_HOSTNAME_TARGET",
                reason=f"Place IP literals such as '{norm}' in targets.cidrs rather than hostnames.",
            )
        except ValueError:
            pass
        if any(_hostname_matches_pattern(norm, pat) for pat in all_deny_hostnames):
            return AuthorizationDecision(
                allowed=False,
                reason_code="TARGET_DENYLISTED",
                reason=f"Hostname '{norm}' matches deny-list.",
            )
        if not any(_hostname_matches_pattern(norm, pat) for pat in allowed_host_patterns):
            return AuthorizationDecision(
                allowed=False,
                reason_code="TARGET_OUT_OF_SCOPE",
                reason=f"Hostname '{norm}' is outside the approved scan scope.",
            )

    # Verify container images
    allowed_images = tuple(img.strip() for img in scope.container_images if str(img).strip())
    for image in targets.container_images:
        cleaned = image.strip()
        if not any(
            cleaned == pat
            or (pat.endswith("*") and cleaned.startswith(pat[:-1]))
            or cleaned.startswith(f"{pat}:")
            or cleaned.startswith(f"{pat}@")
            for pat in allowed_images
        ):
            return AuthorizationDecision(
                allowed=False,
                reason_code="TARGET_OUT_OF_SCOPE",
                reason=f"Container image '{cleaned}' is outside approved scope container_images.",
            )

    # Verify filesystem paths
    allowed_paths = tuple(
        p.strip().rstrip("/") or "/" for p in scope.filesystem_paths if str(p).strip()
    )
    for path in targets.filesystem_paths:
        cleaned = path.strip()
        if not any(
            cleaned == pat or cleaned.startswith(f"{pat.rstrip('/')}/") for pat in allowed_paths
        ):
            return AuthorizationDecision(
                allowed=False,
                reason_code="TARGET_OUT_OF_SCOPE",
                reason=f"Filesystem path '{cleaned}' is outside approved scope filesystem_paths.",
            )

    effective_rps = max(1, min(int(requested_rate_limit_rps), int(scope.max_rate_limit_rps)))
    effective_conc = max(1, min(int(requested_concurrency), int(scope.max_concurrency)))

    return AuthorizationDecision(
        allowed=True,
        reason_code="AUTHORIZED",
        reason="Target set and execution limits verified against approved scope.",
        effective_rate_limit_rps=effective_rps,
        effective_concurrency=effective_conc,
        normalized_targets=TargetsSpec(
            cidrs=tuple(str(n) for n in requested_nets),
            hostnames=tuple(h.strip().lower().rstrip(".") for h in targets.hostnames),
            container_images=tuple(i.strip() for i in targets.container_images),
            filesystem_paths=tuple(p.strip() for p in targets.filesystem_paths),
        ),
    )
