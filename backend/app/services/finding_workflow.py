from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta

from app.core.errors import AuthorizationError, ConflictError, ErrorCode, KavachError
from app.core.security import Principal, Role
from app.models.scan import FindingStatus, Severity
from app.services.risk_scoring import CLOSED_SLA_STATUSES

WORKFLOW_KANBAN_STATUSES: tuple[str, ...] = (
    FindingStatus.OPEN.value,
    FindingStatus.ASSIGNED.value,
    FindingStatus.IN_PROGRESS.value,
    FindingStatus.FIXED.value,
    FindingStatus.VERIFIED.value,
    FindingStatus.RISK_ACCEPTED.value,
    FindingStatus.FALSE_POSITIVE.value,
)

# Canonical server-side state machine transitions.
# Preserves scanner-derived compatibility states (reopened, possibly_fixed, stale, accepted_risk).
ALLOWED_STATUS_TRANSITIONS: dict[str, frozenset[str]] = {
    FindingStatus.OPEN.value: frozenset(
        {
            FindingStatus.ASSIGNED.value,
            FindingStatus.IN_PROGRESS.value,
            FindingStatus.RISK_ACCEPTED.value,
            FindingStatus.FALSE_POSITIVE.value,
        }
    ),
    FindingStatus.ASSIGNED.value: frozenset(
        {
            FindingStatus.OPEN.value,
            FindingStatus.IN_PROGRESS.value,
            FindingStatus.RISK_ACCEPTED.value,
            FindingStatus.FALSE_POSITIVE.value,
        }
    ),
    FindingStatus.IN_PROGRESS.value: frozenset(
        {
            FindingStatus.ASSIGNED.value,
            FindingStatus.FIXED.value,
            FindingStatus.RISK_ACCEPTED.value,
            FindingStatus.FALSE_POSITIVE.value,
        }
    ),
    FindingStatus.FIXED.value: frozenset(
        {
            FindingStatus.VERIFIED.value,
            FindingStatus.REOPENED.value,
            FindingStatus.IN_PROGRESS.value,
            FindingStatus.OPEN.value,
        }
    ),
    FindingStatus.VERIFIED.value: frozenset(
        {
            FindingStatus.REOPENED.value,
            FindingStatus.OPEN.value,
        }
    ),
    FindingStatus.REOPENED.value: frozenset(
        {
            FindingStatus.ASSIGNED.value,
            FindingStatus.IN_PROGRESS.value,
            FindingStatus.RISK_ACCEPTED.value,
            FindingStatus.FALSE_POSITIVE.value,
        }
    ),
    FindingStatus.POSSIBLY_FIXED.value: frozenset(
        {
            FindingStatus.OPEN.value,
            FindingStatus.ASSIGNED.value,
            FindingStatus.IN_PROGRESS.value,
            FindingStatus.FIXED.value,
            FindingStatus.VERIFIED.value,
            FindingStatus.RISK_ACCEPTED.value,
            FindingStatus.FALSE_POSITIVE.value,
        }
    ),
    FindingStatus.STALE.value: frozenset(
        {
            FindingStatus.OPEN.value,
            FindingStatus.ASSIGNED.value,
            FindingStatus.IN_PROGRESS.value,
            FindingStatus.RISK_ACCEPTED.value,
            FindingStatus.FALSE_POSITIVE.value,
        }
    ),
    FindingStatus.RISK_ACCEPTED.value: frozenset(
        {
            FindingStatus.OPEN.value,
            FindingStatus.REOPENED.value,
            FindingStatus.ASSIGNED.value,
        }
    ),
    FindingStatus.ACCEPTED_RISK.value: frozenset(
        {
            FindingStatus.OPEN.value,
            FindingStatus.REOPENED.value,
            FindingStatus.ASSIGNED.value,
        }
    ),
    FindingStatus.FALSE_POSITIVE.value: frozenset(
        {
            FindingStatus.OPEN.value,
            FindingStatus.REOPENED.value,
            FindingStatus.ASSIGNED.value,
        }
    ),
}

EXCEPTION_STATUSES: frozenset[str] = frozenset(
    {
        FindingStatus.RISK_ACCEPTED.value,
        FindingStatus.ACCEPTED_RISK.value,
        FindingStatus.FALSE_POSITIVE.value,
    }
)

REMEDIATOR_ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    FindingStatus.OPEN.value: frozenset(
        {FindingStatus.ASSIGNED.value, FindingStatus.IN_PROGRESS.value}
    ),
    FindingStatus.REOPENED.value: frozenset(
        {FindingStatus.ASSIGNED.value, FindingStatus.IN_PROGRESS.value}
    ),
    FindingStatus.STALE.value: frozenset(
        {FindingStatus.ASSIGNED.value, FindingStatus.IN_PROGRESS.value}
    ),
    FindingStatus.POSSIBLY_FIXED.value: frozenset(
        {
            FindingStatus.ASSIGNED.value,
            FindingStatus.IN_PROGRESS.value,
            FindingStatus.FIXED.value,
        }
    ),
    FindingStatus.ASSIGNED.value: frozenset(
        {FindingStatus.OPEN.value, FindingStatus.IN_PROGRESS.value}
    ),
    FindingStatus.IN_PROGRESS.value: frozenset(
        {FindingStatus.ASSIGNED.value, FindingStatus.FIXED.value}
    ),
}

ANALYST_AND_ADMIN_ROLES: frozenset[Role] = frozenset(
    {Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST}
)
READ_ONLY_ROLES: frozenset[Role] = frozenset({Role.AUDITOR, Role.EXECUTIVE})


def normalize_finding_status(value: str | FindingStatus) -> str:
    raw = value.value if isinstance(value, FindingStatus) else str(value)
    return raw.strip().lower()


def is_valid_transition(from_status: str, to_status: str) -> bool:
    src = normalize_finding_status(from_status)
    dst = normalize_finding_status(to_status)
    if src == dst:
        return False
    allowed = ALLOWED_STATUS_TRANSITIONS.get(src, frozenset())
    return dst in allowed


def can_role_perform_transition(
    role: Role,
    from_status: str,
    to_status: str,
    *,
    via_exception_approval: bool = False,
) -> tuple[bool, str | None]:
    """Return ``(allowed, denial_reason)`` for a workflow status change."""
    src = normalize_finding_status(from_status)
    dst = normalize_finding_status(to_status)

    if not is_valid_transition(src, dst):
        return False, f"Invalid finding status transition from '{src}' to '{dst}'."

    if via_exception_approval:
        if role in ANALYST_AND_ADMIN_ROLES and dst in (
            FindingStatus.RISK_ACCEPTED.value,
            FindingStatus.FALSE_POSITIVE.value,
        ):
            return True, None
        return False, "Only a different analyst or tenant_admin may approve an exception."

    if role in READ_ONLY_ROLES:
        return False, f"Role '{role.value}' is read-only and cannot change finding status."

    if role in ANALYST_AND_ADMIN_ROLES:
        return True, None

    if role == Role.REMEDIATOR:
        if dst == FindingStatus.VERIFIED.value:
            return False, "Only an analyst or tenant_admin can verify a remediated finding."
        if dst in EXCEPTION_STATUSES:
            return (
                False,
                "Remediators must request an exception rather than marking risk accepted or false positive directly.",
            )
        if src in EXCEPTION_STATUSES:
            return (
                False,
                "Only an analyst or tenant_admin can reopen a risk-accepted or false-positive finding.",
            )
        if src == FindingStatus.VERIFIED.value:
            return False, "Only an analyst or tenant_admin can reopen a verified finding."
        allowed = REMEDIATOR_ALLOWED_TRANSITIONS.get(src, frozenset())
        if dst in allowed:
            return True, None
        return False, f"Role 'remediator' cannot transition findings from '{src}' to '{dst}'."

    return False, f"Role '{role.value}' is not authorized to transition findings."


def allowed_transitions_for_principal(
    *,
    principal: Principal,
    current_status: str,
) -> list[str]:
    """Return sorted allowed next statuses for the caller given current status and role."""
    src = normalize_finding_status(current_status)
    candidates = sorted(ALLOWED_STATUS_TRANSITIONS.get(src, frozenset()))
    out: list[str] = []
    for candidate in candidates:
        allowed, _ = can_role_perform_transition(principal.role, src, candidate)
        if allowed:
            out.append(candidate)
    return out


def validate_transition_or_raise(
    *,
    role: Role,
    from_status: str,
    to_status: str,
    via_exception_approval: bool = False,
) -> None:
    """Enforce both valid state-machine graph edges and RBAC role rules."""
    src = normalize_finding_status(from_status)
    dst = normalize_finding_status(to_status)
    if src == dst:
        raise ConflictError(f"Finding is already in '{dst}' status.")
    if not is_valid_transition(src, dst):
        allowed = sorted(ALLOWED_STATUS_TRANSITIONS.get(src, frozenset()))
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message=f"Invalid transition from '{src}' to '{dst}'. Allowed: {', '.join(allowed) or 'none'}.",
            status_code=422,
        )
    role_allowed, reason = can_role_perform_transition(
        role,
        src,
        dst,
        via_exception_approval=via_exception_approval,
    )
    if not role_allowed:
        raise AuthorizationError(reason or "Not permitted to perform this status transition.")


def validate_assignment_permission(principal: Principal) -> tuple[bool, str | None]:
    """Check whether the principal can assign/reassign findings."""
    if principal.role in READ_ONLY_ROLES:
        return False, f"Role '{principal.role.value}' is read-only and cannot assign findings."
    if principal.role in ANALYST_AND_ADMIN_ROLES or principal.role == Role.REMEDIATOR:
        return True, None
    return False, "Role is not permitted to assign findings."


def validate_comment_or_attachment_permission(principal: Principal) -> tuple[bool, str | None]:
    if principal.role in READ_ONLY_ROLES:
        return (
            False,
            f"Role '{principal.role.value}' is read-only and cannot post comments or attachments.",
        )
    return True, None


def validate_exception_request_permission(principal: Principal) -> tuple[bool, str | None]:
    if principal.role in READ_ONLY_ROLES:
        return False, f"Role '{principal.role.value}' is read-only and cannot request exceptions."
    return True, None


def validate_exception_decision_permission(
    *,
    approver_principal: Principal,
    requester_user_id: object,
) -> tuple[bool, str | None]:
    """Enforce role + strict 4-eyes (approver != requester) for exception approval/rejection."""
    if approver_principal.role not in ANALYST_AND_ADMIN_ROLES:
        return False, "Only an analyst or tenant_admin may approve or reject exceptions."
    if str(approver_principal.user_id) == str(requester_user_id):
        return (
            False,
            "Four-eyes violation: the exception requester cannot approve or reject their own request.",
        )
    return True, None


@dataclass(frozen=True)
class SeveritySlaPolicy:
    """Tenant severity-based remediation SLA policy."""

    critical_days: int = 7
    high_days: int = 30
    medium_days: int = 90
    low_days: int = 180
    info_days: int = 365
    approaching_threshold_hours: int = 48
    kev_sla_override: bool = True

    def __post_init__(self) -> None:
        if any(
            v < 1
            for v in (
                self.critical_days,
                self.high_days,
                self.medium_days,
                self.low_days,
                self.info_days,
                self.approaching_threshold_hours,
            )
        ):
            raise ValueError("SLA day and threshold values must be >= 1.")

    def days_for_severity(self, severity: str) -> int:
        sev = (severity or Severity.INFO.value).strip().lower()
        return {
            Severity.CRITICAL.value: self.critical_days,
            Severity.HIGH.value: self.high_days,
            Severity.MEDIUM.value: self.medium_days,
            Severity.LOW.value: self.low_days,
            Severity.INFO.value: self.info_days,
        }.get(sev, self.info_days)


DEFAULT_SEVERITY_SLA_POLICY = SeveritySlaPolicy()


def compute_severity_sla_due(
    *,
    severity: str,
    first_seen_at: datetime,
    status: str,
    policy: SeveritySlaPolicy | None = None,
    is_kev: bool = False,
    kev_due_date: date | None = None,
) -> datetime | None:
    """Compute SLA deadline from finding severity + first_seen_at (capped by CISA KEV due date if enabled)."""
    if normalize_finding_status(status) in CLOSED_SLA_STATUSES:
        return None

    active_policy = policy or DEFAULT_SEVERITY_SLA_POLICY
    anchor = (
        first_seen_at if first_seen_at.tzinfo is not None else first_seen_at.replace(tzinfo=UTC)
    )
    due = anchor + timedelta(days=active_policy.days_for_severity(severity))

    if is_kev and kev_due_date is not None and active_policy.kev_sla_override:
        kev_deadline = datetime.combine(kev_due_date, time(23, 59, 59), tzinfo=UTC)
        return min(due, kev_deadline)

    return due


def evaluate_sla_state(
    *,
    sla_due: datetime | None,
    status: str,
    approaching_threshold_hours: int = 48,
    now: datetime | None = None,
) -> tuple[str, bool, float | None]:
    """Return ``(sla_state, is_overdue, hours_remaining)``."""
    if normalize_finding_status(status) in CLOSED_SLA_STATUSES:
        return "closed", False, None
    if sla_due is None:
        return "none", False, None

    current = now or datetime.now(UTC)
    if current.tzinfo is None:
        current = current.replace(tzinfo=UTC)
    due = sla_due if sla_due.tzinfo is not None else sla_due.replace(tzinfo=UTC)
    hours_remaining = round((due - current).total_seconds() / 3600.0, 2)
    if due <= current:
        return "overdue", True, hours_remaining
    if hours_remaining <= float(max(1, approaching_threshold_hours)):
        return "approaching", False, hours_remaining
    return "ok", False, hours_remaining
