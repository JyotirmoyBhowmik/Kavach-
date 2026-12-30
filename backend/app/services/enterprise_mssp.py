"""Enterprise MSSP hierarchy, white-label, SSO/SCIM, SIEM streaming, DPDP/GDPR & usage metering."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
from datetime import UTC, datetime
from typing import Any

HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
TENANT_DELETION_ORDER: tuple[str, ...] = (
    "finding_accuracy_feedback",
    "findings",
    "exposure_findings",
    "exposure_domains",
    "compliance_exceptions",
    "asset_config_results",
    "assets",
    "agents",
    "custom_roles",
    "tenant_branding",
    "tenant_sso_configs",
    "tenant_governance_policies",
    "tenant_usage_meters",
    "tenant_onboarding_metrics",
    "audit_logs",
    "tenants",
)


def can_partner_access_customer(
    *,
    partner_tenant_id: str,
    customer_tenant_id: str,
    partner_links: dict[str, set[str]],
) -> bool:
    """Strictly verify a partner tenant only accesses its own explicitly linked customers."""
    return customer_tenant_id in partner_links.get(partner_tenant_id, set())


def build_consolidated_partner_summary(
    *,
    partner_tenant_id: str,
    partner_links: dict[str, set[str]],
    customer_metrics: dict[str, dict[str, int]],
) -> dict[str, Any]:
    """Return aggregate counts ONLY across linked customers (never exposes cross-customer rows)."""
    linked = sorted(partner_links.get(partner_tenant_id, set()))
    totals = {"customers": len(linked), "open_critical": 0, "open_kev": 0, "assets": 0}
    per_customer: list[dict[str, Any]] = []
    for cid in linked:
        m = customer_metrics.get(cid, {})
        crit = int(m.get("open_critical", 0))
        kev = int(m.get("open_kev", 0))
        assets = int(m.get("assets", 0))
        totals["open_critical"] += crit
        totals["open_kev"] += kev
        totals["assets"] += assets
        per_customer.append(
            {"customer_tenant_id": cid, "open_critical": crit, "open_kev": kev, "assets": assets}
        )
    return {
        "partner_tenant_id": partner_tenant_id,
        "totals": totals,
        "per_customer": per_customer,
    }


def validate_branding_config(cfg: dict[str, Any]) -> tuple[bool, list[str]]:
    errors: list[str] = []
    logo = cfg.get("logo_url")
    if logo and not str(logo).startswith("https://"):
        errors.append("logo_url must use HTTPS.")
    for key in ("primary_color", "accent_color"):
        val = cfg.get(key)
        if val and not HEX_COLOR_RE.match(str(val)):
            errors.append(f"{key} must be a 6-digit hex color (e.g. #0F172A).")
    return (len(errors) == 0), errors


def validate_sso_config(cfg: dict[str, Any]) -> tuple[bool, list[str]]:
    """Validate SAML 2.0 / OIDC configuration and IP allow-list before enabling SSO."""
    errors: list[str] = []
    protocol = str(cfg.get("protocol") or "").lower()
    if protocol not in ("saml2", "oidc"):
        errors.append("protocol must be 'saml2' or 'oidc'.")
    for field in ("issuer_url", "acs_or_redirect_url"):
        val = str(cfg.get(field) or "")
        if not val.startswith("https://"):
            errors.append(f"{field} must start with https://")
    provider = str(cfg.get("provider") or "").lower()
    if provider not in ("entra_id", "okta", "google", "generic"):
        errors.append("provider must be entra_id, okta, google, or generic.")
    if not cfg.get("jit_role_map"):
        errors.append("jit_role_map must define at least one group-to-role mapping.")
    for cidr in cfg.get("ip_allowlist") or []:
        try:
            ipaddress.ip_network(str(cidr), strict=False)
        except ValueError:
            errors.append(f"Invalid IP allow-list CIDR: {cidr}")
    return (len(errors) == 0), errors


def is_ip_allowed(client_ip: str, allowlist: list[str]) -> bool:
    if not allowlist:
        return True
    try:
        addr = ipaddress.ip_address(client_ip.strip())
    except ValueError:
        return False
    for cidr in allowlist:
        try:
            if addr in ipaddress.ip_network(str(cidr), strict=False):
                return True
        except ValueError:
            continue
    return False


def has_permission(role_permissions: list[str], required: str) -> bool:
    if "*" in role_permissions or required in role_permissions:
        return True
    prefix = required.split(":", 1)[0]
    return f"{prefix}:*" in role_permissions


def sign_siem_event(
    *,
    sink: str,  # "syslog" | "webhook" | "s3"
    secret: str,
    event: dict[str, Any],
) -> dict[str, Any]:
    """Format & HMAC-sign audit log events for SIEM streaming (syslog, webhook, S3)."""
    s = sink.strip().lower()
    if s not in ("syslog", "webhook", "s3"):
        raise ValueError(f"Unsupported SIEM sink: {sink}")
    canonical = json.dumps(event, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    if s == "syslog":
        msg = f"<134>1 {datetime.now(UTC).isoformat()} kavach - - - {canonical.decode()}"
        return {"sink": "syslog", "message": msg, "signature": f"sha256={sig}"}
    return {
        "sink": s,
        "payload": event,
        "signature": f"sha256={sig}",
        "signed_at": datetime.now(UTC).isoformat(),
    }


def plan_verified_tenant_deletion(
    *,
    tenant_id: str,
    residual_counts: dict[str, int],
) -> dict[str, Any]:
    """Verify DPDP/GDPR deletion completeness with a cryptographic receipt."""
    remaining = {k: int(v) for k, v in residual_counts.items() if int(v) > 0}
    verified_complete = len(remaining) == 0
    receipt_payload = json.dumps(
        {
            "tenant_id": tenant_id,
            "verified_complete": verified_complete,
            "remaining": remaining,
        },
        sort_keys=True,
    ).encode("utf-8")
    return {
        "tenant_id": tenant_id,
        "deletion_order": list(TENANT_DELETION_ORDER),
        "verified_complete": verified_complete,
        "residual_rows": remaining,
        "receipt_sha256": hashlib.sha256(receipt_payload).hexdigest(),
    }


def check_plan_limit(
    *,
    current_count: int,
    requested_delta: int,
    max_limit: int,
    resource: str,
) -> tuple[bool, str | None]:
    """Enforce usage metering limits in the API."""
    if current_count + requested_delta > max_limit:
        return (
            False,
            f"Plan limit exceeded for {resource}: {current_count}+{requested_delta} > {max_limit}.",
        )
    return True, None
