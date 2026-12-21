#!/usr/bin/env python3
"""Enroll the isolated Kavach lab containers, load fixture feeds, run matching, and print findings with CVSS.

This script uses ONLY the Python 3 standard library. Run it against a local Kavach
stack started with:
  docker compose -f docker-compose.yml -f docker-compose.lab.yml up -d --build
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import shlex
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_COMPOSE_BASE = REPO_ROOT / "docker-compose.yml"
DEFAULT_COMPOSE_LAB = REPO_ROOT / "docker-compose.lab.yml"
DEFAULT_FIXTURE_BUNDLE = REPO_ROOT / "lab" / "fixtures" / "lab_seed_bundle.json"

LAB_SERVICES: tuple[tuple[str, str], ...] = (
    ("lab-debian12", "lab-debian-12"),
    ("lab-ubuntu2204", "lab-ubuntu-2204"),
    ("lab-rocky9", "lab-rocky-9"),
    ("lab-alpine318", "lab-alpine-318"),
)


def generate_totp(base32_secret: str, timestamp: float | None = None) -> str:
    """Compute a 6-digit RFC 6238 TOTP code using only stdlib."""
    cleaned = base32_secret.strip().upper().rstrip("=")
    pad_len = (-len(cleaned)) % 8
    key = base64.b32decode(cleaned + ("=" * pad_len))
    counter = int((timestamp if timestamp is not None else time.time()) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{code_int % 1_000_000:06d}"


def api_json(
    method: str,
    url: str,
    *,
    bearer: str | None = None,
    payload: Any | None = None,
    timeout: float = 30.0,
) -> Any:
    """Perform an HTTP JSON request and raise RuntimeError with body on 4xx/5xx."""
    data: bytes | None = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} from {method} {url}: {body}") from exc


def authenticate(
    *,
    api_url: str,
    email: str,
    password: str,
    tenant_slug: str | None,
    totp_secret: str | None,
) -> tuple[str, list[str]]:
    """Log into Kavach API (handling optional TOTP MFA) and return (access_token, group_ids)."""
    login_body: dict[str, Any] = {
        "email": email,
        "password": password,
        "client_type": "web",
    }
    if tenant_slug:
        login_body["tenant_slug"] = tenant_slug
    resp = api_json("POST", f"{api_url}/api/v1/auth/login", payload=login_body)
    if resp.get("mfa_required"):
        if not totp_secret:
            raise RuntimeError("MFA is required for this account; pass --totp-secret or KAVACH_LAB_TOTP_SECRET.")
        resp = api_json(
            "POST",
            f"{api_url}/api/v1/auth/mfa/verify",
            payload={
                "mfa_challenge_token": resp["mfa_challenge_token"],
                "code": generate_totp(totp_secret),
                "client_type": "web",
            },
        )
    token = str(resp.get("access_token") or "")
    user = resp.get("user") or {}
    groups = [str(g) for g in (user.get("group_ids") or [])]
    if not token:
        raise RuntimeError("Login succeeded but no access_token was returned.")
    return token, groups


def provision_lab_container_token(
    *,
    compose_base: Path,
    compose_lab: Path,
    service: str,
    token: str,
    agent_server_url: str,
) -> None:
    """Write restricted 0600 enrollment.token inside a running lab container via docker compose exec."""
    cfg_obj = {
        "server_url": agent_server_url,
        "enrollment_token_file": "/etc/kavach-agent/enrollment.token",
        "state_dir": "/var/lib/kavach-agent",
        "spool_dir": "/var/lib/kavach-agent/spool",
        "allow_insecure_http_for_dev": agent_server_url.startswith("http://"),
        "log_level": "INFO",
        "max_memory_mb": 128,
        "max_cpu_percent": 5,
        "max_spool_mb": 64,
        "enable_snap": False,
        "enable_flatpak": False,
        "enable_wua": False,
    }
    cfg_json = json.dumps(cfg_obj, indent=2)
    shell_cmd = (
        "umask 077 && mkdir -p /etc/kavach-agent /var/lib/kavach-agent/spool && "
        "chmod 700 /etc/kavach-agent /var/lib/kavach-agent /var/lib/kavach-agent/spool && "
        f"printf '%s\\n' {shlex.quote(cfg_json)} > /etc/kavach-agent/agent.conf && "
        "chmod 600 /etc/kavach-agent/agent.conf && "
        f"printf '%s\\n' {shlex.quote(token)} > /etc/kavach-agent/enrollment.token && "
        "chmod 600 /etc/kavach-agent/enrollment.token"
    )
    cmd = [
        "docker",
        "compose",
        "-f",
        str(compose_base),
        "-f",
        str(compose_lab),
        "exec",
        "-T",
        service,
        "sh",
        "-c",
        shell_cmd,
    ]
    subprocess.run(cmd, check=True)


def wait_for_lab_inventory(
    *,
    api_url: str,
    bearer: str,
    expected_hostnames: set[str],
    timeout_seconds: int = 120,
) -> list[dict[str, Any]]:
    """Poll GET /api/v1/agents until all expected lab hosts have uploaded at least one snapshot."""
    deadline = time.monotonic() + timeout_seconds
    last_seen: list[dict[str, Any]] = []
    while time.monotonic() < deadline:
        resp = api_json("GET", f"{api_url}/api/v1/agents?limit=200", bearer=bearer)
        items = resp.get("items") or []
        last_seen = items
        ready = {
            str(a.get("hostname") or "")
            for a in items
            if str(a.get("hostname") or "") in expected_hostnames
            and (a.get("last_inventory_at") or a.get("last_snapshot_at") or a.get("status") == "active")
        }
        if expected_hostnames.issubset(ready):
            return items
        time.sleep(3)
    present = sorted({str(a.get("hostname") or "") for a in last_seen if str(a.get("hostname") or "") in expected_hostnames})
    missing = sorted(expected_hostnames - set(present))
    raise RuntimeError(f"Timed out waiting for lab agent inventory. Ready={present}, Missing={missing}")


def format_findings_summary(findings: list[dict[str, Any]]) -> str:
    """Format a readable plain-text summary table of findings with CVSS and distro severity kept separate."""
    if not findings:
        return "No findings matched for the selected hosts."

    by_asset: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_severity: dict[str, int] = defaultdict(int)
    cvss_present = 0
    cvss_pending = 0
    kev_count = 0

    for item in findings:
        host = str(item.get("asset_name") or item.get("asset_id") or "unknown")
        by_asset[host].append(item)
        sev = str(item.get("severity") or "unknown").lower()
        by_severity[sev] += 1
        if item.get("cvss_score") is not None:
            cvss_present += 1
        else:
            cvss_pending += 1
        if item.get("is_kev"):
            kev_count += 1

    lines: list[str] = []
    lines.append("=" * 98)
    lines.append(
        f"KAVACH LAB FINDINGS SUMMARY  |  Total: {len(findings)}  |  "
        f"CVSS scored: {cvss_present}  |  CVSS pending: {cvss_pending}  |  KEV: {kev_count}"
    )
    sev_parts = [f"{k}={v}" for k, v in sorted(by_severity.items())]
    lines.append("By severity: " + ", ".join(sev_parts))
    lines.append("=" * 98)

    for host in sorted(by_asset):
        rows = sorted(
            by_asset[host],
            key=lambda r: (
                -(float(r["cvss_score"]) if r.get("cvss_score") is not None else -1.0),
                str(r.get("cve_id") or r.get("external_id") or ""),
            ),
        )
        lines.append(f"\nHost: {host} ({len(rows)} findings)")
        lines.append(
            f"  {'CVE / ID':<17} {'SEV':<9} {'CVSS':<14} {'SOURCE':<14} {'DISTRO SEV':<11} {'KEV':<4} {'PACKAGE / FIX'}"
        )
        lines.append("  " + "-" * 94)
        for r in rows:
            cve = str(r.get("cve_id") or r.get("external_id") or "-")[:16]
            sev = str(r.get("severity") or "-").upper()[:8]
            cvss_disp = str(r.get("cvss_display") or ("CVSS pending" if r.get("cvss_score") is None else f"{float(r['cvss_score']):.1f}"))[:13]
            cvss_src = str(r.get("cvss_source") or "-")[:13]
            distro_sev = str(r.get("distro_severity") or "-")[:10]
            kev = "YES" if r.get("is_kev") else "no"
            ev = r.get("match_evidence") or {}
            pkg = str(ev.get("package_name") or "-")
            fix = str(ev.get("fixed_version") or r.get("fix_status") or "-")
            lines.append(f"  {cve:<17} {sev:<9} {cvss_disp:<14} {cvss_src:<14} {distro_sev:<11} {kev:<4} {pkg} -> {fix}")
    lines.append("\nNote: Distro severity is displayed separately and never treated as CVSS.")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="run_lab.py",
        description="Enroll Kavach lab containers, load offline fixture feeds, run matching, and print findings with CVSS.",
    )
    p.add_argument("--api-url", default=os.getenv("KAVACH_LAB_API_URL", "http://localhost:8000"))
    p.add_argument("--agent-server-url", default=os.getenv("LAB_AGENT_SERVER_URL", "http://api:8000"))
    p.add_argument("--email", default=os.getenv("KAVACH_LAB_EMAIL", ""))
    p.add_argument("--password", default=os.getenv("KAVACH_LAB_PASSWORD", ""))
    p.add_argument("--tenant-slug", default=os.getenv("KAVACH_LAB_TENANT_SLUG", ""))
    p.add_argument("--totp-secret", default=os.getenv("KAVACH_LAB_TOTP_SECRET", ""))
    p.add_argument("--group-id", default=os.getenv("KAVACH_LAB_GROUP_ID", ""))
    p.add_argument("--fixture-bundle", type=Path, default=DEFAULT_FIXTURE_BUNDLE)
    p.add_argument("--compose-base", type=Path, default=DEFAULT_COMPOSE_BASE)
    p.add_argument("--compose-lab", type=Path, default=DEFAULT_COMPOSE_LAB)
    p.add_argument("--wait-seconds", type=int, default=120)
    p.add_argument("--skip-docker", action="store_true", help="Skip docker compose exec token injection.")
    p.add_argument("--dry-run", action="store_true", help="Print the planned lab workflow without making network or Docker calls.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    api_url = args.api_url.rstrip("/")

    if args.dry_run:
        bundle = json.loads(args.fixture_bundle.read_text(encoding="utf-8"))
        print(f"DRY RUN: Kavach Lab ({args.compose_lab.name})")
        print(f"  1. Authenticate to {api_url}/api/v1/auth/login")
        print(f"  2. Create enrollment tokens & provision {len(LAB_SERVICES)} containers:")
        for svc, host in LAB_SERVICES:
            print(f"     - {svc} (hostname={host}, server_url={args.agent_server_url})")
        print(f"  3. Import fixture bundle {args.fixture_bundle} (version={bundle.get('bundle_version')}) via POST /api/v1/kb/seed-bundle")
        print("  4. Wait for agent inventory snapshots on GET /api/v1/agents")
        print("  5. Trigger matching via POST /api/v1/findings/match {\"full_rescan\": true}")
        print("  6. Fetch GET /api/v1/findings and print CVSS summary table")
        return 0

    if not args.email or not args.password:
        print("ERROR: --email and --password (or KAVACH_LAB_EMAIL / KAVACH_LAB_PASSWORD) are required.", file=sys.stderr)
        return 2

    bundle = json.loads(args.fixture_bundle.read_text(encoding="utf-8"))
    print(f"[1/5] Authenticating against {api_url} ...")
    token, group_ids = authenticate(
        api_url=api_url,
        email=args.email,
        password=args.password,
        tenant_slug=args.tenant_slug or None,
        totp_secret=args.totp_secret or None,
    )
    owner_group_id = args.group_id or (group_ids[0] if group_ids else "")
    if not owner_group_id:
        raise RuntimeError("No owner_group_id available; pass --group-id.")

    print(f"[2/5] Importing offline fixture bundle {args.fixture_bundle.name} ...")
    kb_summary = api_json("POST", f"{api_url}/api/v1/kb/seed-bundle", bearer=token, payload=bundle, timeout=60.0)
    print(
        f"      bundle={kb_summary.get('bundle_version')} parsed={kb_summary.get('advisories_parsed')} "
        f"upserted={kb_summary.get('advisories_upserted')} epss={kb_summary.get('epss_scores_applied')} "
        f"malformed={kb_summary.get('malformed_count')} cvss_mismatches={kb_summary.get('cvss_mismatch_count')}"
    )

    print(f"[3/5] Enrolling {len(LAB_SERVICES)} lab containers ...")
    for svc, hostname in LAB_SERVICES:
        tok_resp = api_json(
            "POST",
            f"{api_url}/api/v1/agents/enrollment-tokens",
            bearer=token,
            payload={
                "owner_group_id": owner_group_id,
                "label": f"lab-{hostname}-{int(time.time())}",
                "expires_in_minutes": 30,
                "max_uses": 1,
            },
        )
        enroll_tok = str(tok_resp["enrollment_token"])
        if args.skip_docker:
            print(f"      {svc}: token minted (skip-docker enabled)")
        else:
            provision_lab_container_token(
                compose_base=args.compose_base,
                compose_lab=args.compose_lab,
                service=svc,
                token=enroll_tok,
                agent_server_url=args.agent_server_url,
            )
            print(f"      {svc}: enrolled token provisioned")

    if not args.skip_docker:
        print(f"[4/5] Waiting up to {args.wait_seconds}s for agent inventory snapshots ...")
        wait_for_lab_inventory(
            api_url=api_url,
            bearer=token,
            expected_hostnames={h for _, h in LAB_SERVICES},
            timeout_seconds=args.wait_seconds,
        )
    else:
        print("[4/5] Skipping wait for agent inventory (--skip-docker).")

    print("[5/5] Running vulnerability matching ...")
    match_resp = api_json(
        "POST",
        f"{api_url}/api/v1/findings/match",
        bearer=token,
        payload={"full_rescan": True},
        timeout=60.0,
    )
    print(
        f"      assets_evaluated={match_resp.get('assets_evaluated')} "
        f"created={match_resp.get('findings_created')} updated={match_resp.get('findings_updated')} "
        f"closed={match_resp.get('findings_closed')}"
    )

    findings_resp = api_json(
        "GET",
        f"{api_url}/api/v1/findings?{urllib.parse.urlencode({'limit': 250})}",
        bearer=token,
    )
    lab_hosts = {h for _, h in LAB_SERVICES}
    all_items = findings_resp.get("items") or []
    lab_items = [i for i in all_items if str(i.get("asset_name") or "") in lab_hosts] or all_items
    print()
    print(format_findings_summary(lab_items))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
