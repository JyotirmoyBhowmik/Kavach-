"""Pure domain authorization, scope enforcement, and cryptographic job signing for agentless scans."""

from app.services.agentless.authorization import (
    ALWAYS_FORBIDDEN_CIDRS,
    FORBIDDEN_HOSTNAMES,
    SAFE_CONTAINER_IMAGE_RE,
    SAFE_FILESYSTEM_PATH_RE,
    SAFE_HOSTNAME_RE,
    AuthorizationDecision,
    ScopePolicySpec,
    TargetsSpec,
    authorize_scan_request,
    is_within_scan_window,
    parse_cidr_list,
    validate_target_syntax,
)
from app.services.agentless.signer import (
    build_signed_scan_job_envelope,
    canonicalize_scan_job_payload,
    verify_signed_scan_job_envelope,
)

__all__ = [
    "ALWAYS_FORBIDDEN_CIDRS",
    "AuthorizationDecision",
    "FORBIDDEN_HOSTNAMES",
    "SAFE_CONTAINER_IMAGE_RE",
    "SAFE_FILESYSTEM_PATH_RE",
    "SAFE_HOSTNAME_RE",
    "ScopePolicySpec",
    "TargetsSpec",
    "authorize_scan_request",
    "build_signed_scan_job_envelope",
    "canonicalize_scan_job_payload",
    "is_within_scan_window",
    "parse_cidr_list",
    "validate_target_syntax",
    "verify_signed_scan_job_envelope",
]
