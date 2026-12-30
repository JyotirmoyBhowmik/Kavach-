"""External Attack Surface Management (EASM) with strict ownership & kill-switch gates."""

from __future__ import annotations

import json
import secrets
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from app.services.risk_scoring import RuntimeContextInput


@dataclass(frozen=True)
class DomainAuthorization:
    domain: str
    txt_challenge_token: str
    verified_at: datetime | None
    approved_for_scan: bool
    kill_switch_active: bool = False


def generate_txt_challenge(domain: str) -> tuple[str, str]:
    """Generate a DNS TXT ownership token and exact TXT record value."""
    token = secrets.token_hex(16)
    record_value = f"kavach-verify={token}"
    return token, record_value


def verify_txt_records(expected_token: str, dns_txt_values: list[str]) -> bool:
    """Return True only when the exact challenge token appears in DNS TXT records."""
    needle = f"kavach-verify={expected_token.strip()}"
    return any(needle == val.strip().strip('"') for val in dns_txt_values if val)


def is_hostname_in_domain_scope(hostname: str, verified_domain: str) -> bool:
    """Strict scope check: exact domain or dot-delimited subdomain only."""
    host = hostname.strip().lower().rstrip(".")
    dom = verified_domain.strip().lower().rstrip(".")
    if not host or not dom or "." not in dom:
        return False
    return host == dom or host.endswith(f".{dom}")


def authorize_external_scan(
    *,
    auth: DomainAuthorization,
    target_host: str,
    global_kill_switch: bool = False,
) -> tuple[bool, str | None]:
    """Hard authorization model: blocks external scanning unless ALL checks pass."""
    if global_kill_switch:
        return False, "Global external-scan kill switch is active."
    if auth.kill_switch_active:
        return False, f"Kill switch is active for domain {auth.domain}."
    if auth.verified_at is None:
        return False, f"Domain ownership for {auth.domain} is not DNS-TXT verified."
    if not auth.approved_for_scan:
        return False, f"Explicit scan approval is missing for domain {auth.domain}."
    if not is_hostname_in_domain_scope(target_host, auth.domain):
        return (
            False,
            f"Target host '{target_host}' is outside verified domain scope '{auth.domain}'.",
        )
    return True, None


def extract_subdomains_from_ct_json(
    entries: list[dict[str, Any]],
    verified_domain: str,
) -> list[str]:
    """Extract unique in-scope subdomains from Certificate Transparency JSON entries."""
    found: set[str] = set()
    for entry in entries:
        raw_names = str(entry.get("name_value") or "")
        for line in raw_names.splitlines():
            name = line.strip().lower().lstrip("*.")
            if is_hostname_in_domain_scope(name, verified_domain):
                found.add(name)
    return sorted(found)


def fetch_ct_subdomains(
    auth: DomainAuthorization,
    *,
    global_kill_switch: bool = False,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Query crt.sh for subdomains ONLY after passing hard authorization gates."""
    allowed, reason = authorize_external_scan(
        auth=auth, target_host=auth.domain, global_kill_switch=global_kill_switch
    )
    if not allowed:
        return {"ok": False, "error": reason, "subdomains": []}
    url = f"https://crt.sh/?q=%25.{auth.domain}&output=json"
    req = urllib.request.Request(  # noqa: S310
        url, headers={"User-Agent": "Kavach-EASM/1.0"}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            entries = json.loads(resp.read(4_000_000).decode("utf-8", errors="replace"))
        subs = extract_subdomains_from_ct_json(entries, auth.domain)
        return {
            "ok": True,
            "subdomains": subs,
            "source": "crt.sh",
            "retrieved_at": datetime.now(UTC).isoformat(),
        }
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return {"ok": False, "error": str(exc), "subdomains": []}


def exposure_to_risk_context(
    *,
    internet_exposed: bool,
    source: str,
    existing: RuntimeContextInput | None = None,
) -> tuple[RuntimeContextInput, dict[str, Any]]:
    """Feed exposure discovery into risk_scoring.py with explicit provenance."""
    ctx = RuntimeContextInput(
        service_running=existing.service_running if existing else None,
        listening_ports=existing.listening_ports if existing else (),
        public_interface_bound=existing.public_interface_bound if existing else None,
        host_role_tags=existing.host_role_tags if existing else (),
        internet_exposed_from_cloud=internet_exposed,
        edr_active=existing.edr_active if existing else None,
        firewall_active=existing.firewall_active if existing else None,
    )
    provenance = {
        "internet_exposed": internet_exposed,
        "source": source,
        "applied_at": datetime.now(UTC).isoformat(),
    }
    return ctx, provenance
