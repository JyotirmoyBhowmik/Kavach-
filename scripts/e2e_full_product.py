#!/usr/bin/env python3
"""Full-product end-to-end verification for Kavach against real docker-compose services.

Runs all 8 stages with zero fakes (real PostgreSQL, Redis, API, Go endpoint agent
in a Debian 12 container, real KbFeedSyncService against a loopback fixture HTTP server):
  1. Seed tenant A + tenant B and MFA-enabled admin users; authenticate with TOTP.
  2. Create a group-scoped agent enrollment token through the API.
  3. Build & run the real Go agent binary in a Debian 12 container with outdated openssl.
  4. Sync offline KB fixtures (OSV, NVD, KEV, EPSS, Debian tracker) via real sync code.
  5. Wait for ingest/matching; assert asset, inventory, CVE, versions, CVSS (+source),
     EPSS, KEV flag, and 0..100 risk score with breakdown.
  6. Generate assessment; export PDF, CSV, JSON; assert SHA-256 hashes & matching totals.
  7. Upgrade openssl in the container, re-run agent, assert auto-close & diff 'fixed'.
  8. Assert tenant B cannot access any of tenant A's resources.

Never weakens assertions: if a product gap prevents a stage from passing (e.g., missing
cvss_source field), the stage fails loudly with the exact defect and exits non-zero.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
E2E_DIR = SCRIPT_DIR / "e2e"
if str(E2E_DIR) not in sys.path:
    sys.path.insert(0, str(E2E_DIR))

from http_helpers import (  # noqa: E402
    StageResult,
    count_csv_finding_rows,
    detect_compose_network,
    http_json,
    http_request,
    login_with_mfa,
    poll_until,
    run_agent_container,
    run_cmd,
    sha256_hex,
)

EXPECTED_CVE = "CVE-2024-0727"
EXPECTED_INSTALLED_VER = "3.0.11-1~deb12u1"
EXPECTED_FIXED_VER = "3.0.11-1~deb12u2"
AGENT_HOSTNAME = "kavach-e2e-deb12"
AGENT_IMAGE = os.environ.get("KAVACH_E2E_AGENT_IMAGE", "kavach-e2e-agent-deb12:local")
AGENT_VOLUME = os.environ.get("KAVACH_E2E_AGENT_VOLUME", "kavach_e2e_agent_state")
API_BASE = os.environ.get("E2E_API_BASE_URL", "http://127.0.0.1:8000").rstrip("/")


def _print_summary(results: list[StageResult]) -> None:
    print("\n=== Kavach Full-Product E2E Summary ===")
    for r in results:
        print(f"  [{r.status:4s}] Stage {r.number}: {r.name} ({r.elapsed_s:.2f}s) -- {r.detail}")
    passed = sum(1 for r in results if r.status == "PASS")
    failed = sum(1 for r in results if r.status == "FAIL")
    print(f"Total: {passed} passed, {failed} failed out of {len(results)} stages.\n")


def main() -> int:
    results: list[StageResult] = []
    ctx: dict[str, Any] = {}

    def run_stage(num: int, name: str, fn: Any) -> bool:
        t0 = time.monotonic()
        try:
            detail = fn()
            results.append(StageResult(num, name, "PASS", str(detail), time.monotonic() - t0))
            return True
        except Exception as exc:
            results.append(StageResult(num, name, "FAIL", str(exc), time.monotonic() - t0))
            return False

    # Stage 1: Seed tenants & MFA admins, authenticate via real login + TOTP MFA
    def stage1() -> str:
        run_cmd(["docker", "compose", "exec", "-T", "api", "python", "scripts/seed_e2e.py"])
        tok_a, user_a = login_with_mfa(
            API_BASE,
            email="admin@acme-fintech.kavach.example.com",
            password=os.environ.get("E2E_TENANT_A_ADMIN_PASSWORD", "KavachE2E!Admin#2026"),
            tenant_slug="acme-fintech",
            totp_secret=os.environ.get("E2E_TENANT_A_ADMIN_TOTP", "JBSWY3DPEHPK3PXP"),
        )
        tok_b, _ = login_with_mfa(
            API_BASE,
            email="admin@meridian-health.kavach.example.com",
            password=os.environ.get("E2E_TENANT_B_ADMIN_PASSWORD", "KavachE2E!TenantB#2026"),
            tenant_slug="meridian-health",
            totp_secret=os.environ.get("E2E_TENANT_B_ADMIN_TOTP", "MFRGGZDFMZTWQ2LK"),
        )
        group_ids = user_a.get("group_ids") or []
        if not group_ids:
            raise AssertionError("Tenant A admin has no group_ids for enrollment token creation.")
        ctx["token_a"] = tok_a
        ctx["token_b"] = tok_b
        ctx["group_a_id"] = str(group_ids[0])
        ctx["tenant_a_id"] = str(user_a["tenant_id"])
        return f"Seeded tenants & MFA-verified admins for tenant A ({ctx['tenant_a_id']})"

    # Stage 2: Create agent enrollment token through the API
    def stage2() -> str:
        _, _, tok_resp = http_json(
            "POST",
            f"{API_BASE}/api/v1/agents/enrollment-tokens",
            expected_status=201,
            token=ctx["token_a"],
            json_body={
                "owner_group_id": ctx["group_a_id"],
                "label": "e2e-debian12-agent",
                "expires_in_minutes": 30,
                "max_uses": 1,
            },
        )
        raw_tok = tok_resp.get("enrollment_token")
        if not raw_tok:
            raise AssertionError("API did not return enrollment_token")
        ctx["enrollment_token"] = str(raw_tok)
        return f"Created enrollment token id={tok_resp['token']['id']}"

    # Stage 3: Build/run real Go agent in Debian 12 container with outdated openssl
    def stage3() -> str:
        if os.environ.get("KAVACH_E2E_SKIP_AGENT_BUILD", "0") != "1":
            run_cmd(
                ["docker", "build", "-t", AGENT_IMAGE, "-f", "scripts/e2e/agent-debian12/Dockerfile", "."],
                timeout=300,
            )
        run_cmd(["docker", "volume", "rm", "-f", AGENT_VOLUME], check=False)
        run_cmd(["docker", "volume", "create", AGENT_VOLUME])
        network = detect_compose_network()
        ctx["docker_network"] = network
        run_agent_container(
            image=AGENT_IMAGE,
            network=network,
            hostname=AGENT_HOSTNAME,
            volume=AGENT_VOLUME,
            env_vars={
                "KAVACH_SERVER_URL": "http://api:8000",
                "KAVACH_ENROLLMENT_TOKEN": ctx["enrollment_token"],
            },
        )

        def _find_agent_asset() -> dict[str, Any] | None:
            _, _, agents = http_json("GET", f"{API_BASE}/api/v1/agents", token=ctx["token_a"])
            items = agents.get("items") or []
            return next((a for a in items if a.get("hostname") == AGENT_HOSTNAME), None)

        agent = poll_until("enrolled Debian 12 agent", _find_agent_asset)
        ctx["agent_id"] = str(agent["id"])
        ctx["asset_id"] = str(agent["asset_id"])
        return f"Enrolled real Go agent id={ctx['agent_id']} asset={ctx['asset_id']} on {agent.get('os_name')} {agent.get('os_version')}"

    # Stage 4: Load offline KB fixtures (OSV, NVD, KEV, EPSS, Debian tracker) via real sync code
    def stage4() -> str:
        run_cmd(["docker", "compose", "exec", "-T", "api", "mkdir", "-p", "/tmp/kavach-e2e"])
        run_cmd(["docker", "compose", "cp", "scripts/e2e/.", "api:/tmp/kavach-e2e/"])
        sync_proc = run_cmd(
            [
                "docker",
                "compose",
                "exec",
                "-T",
                "-e",
                "PYTHONPATH=/app",
                "api",
                "python",
                "/tmp/kavach-e2e/run_offline_kb_sync.py",
            ],
            timeout=120,
        )
        sync_report = json.loads(sync_proc.stdout)
        steps = sync_report.get("steps") or []
        by_src = {s["source"]: s for s in steps}
        for req_src in ("cisa_kev", "nvd", "osv", "debian", "epss"):
            if req_src not in by_src:
                raise AssertionError(f"Offline KB sync missing expected source '{req_src}'. Got: {sorted(by_src)}")
            if by_src[req_src]["status"] != "completed":
                raise AssertionError(f"KB source '{req_src}' did not complete: {by_src[req_src]}")
        counts = ", ".join(f"{s['source']}={s.get('items_upserted')}" for s in steps)
        req_count = len(sync_report["fixture_server_requests"])
        return f"Synced 5 offline feeds ({counts}; {req_count} HTTP requests)"

    # Stage 5: Trigger/wait for matching & assert asset, inventory, CVE, CVSS+source, EPSS, KEV, risk breakdown
    def stage5() -> str:
        _, _, inv = http_json("GET", f"{API_BASE}/api/v1/assets/{ctx['asset_id']}/inventory", token=ctx["token_a"])
        snap = inv.get("latest_snapshot") or {}
        os_info = snap.get("os_info") or {}
        if "debian" not in str(os_info.get("name", "")).lower():
            raise AssertionError(f"Expected Debian OS info, got: {os_info}")
        pkgs = inv.get("packages") or []
        openssl_pkg = next((p for p in pkgs if p.get("name") == "openssl"), None)
        if not openssl_pkg or openssl_pkg.get("version") != EXPECTED_INSTALLED_VER:
            raise AssertionError(f"Expected openssl {EXPECTED_INSTALLED_VER} in inventory, got: {openssl_pkg}")

        _, _, match_run = http_json(
            "POST",
            f"{API_BASE}/api/v1/findings/match",
            expected_status=200,
            token=ctx["token_a"],
            json_body={"asset_ids": [ctx["asset_id"]], "full_rescan": True},
        )

        def _find_cve_finding() -> dict[str, Any] | None:
            _, _, data = http_json(
                "GET",
                f"{API_BASE}/api/v1/findings?asset_id={ctx['asset_id']}&page_size=50",
                token=ctx["token_a"],
            )
            return next((f for f in (data.get("items") or []) if f.get("cve_id") == EXPECTED_CVE), None)

        f_item = poll_until(f"finding for {EXPECTED_CVE}", _find_cve_finding)
        ctx["finding_id"] = str(f_item["id"])
        _, _, detail = http_json("GET", f"{API_BASE}/api/v1/findings/{ctx['finding_id']}", token=ctx["token_a"])

        ev = detail.get("match_evidence") or {}
        assert detail.get("cve_id") == EXPECTED_CVE, f"Wrong CVE: {detail.get('cve_id')}"
        assert ev.get("installed_version") == EXPECTED_INSTALLED_VER, f"Wrong installed_version: {ev}"
        assert ev.get("fixed_version") == EXPECTED_FIXED_VER, f"Wrong fixed_version: {ev}"
        assert ev.get("data_source"), f"Missing data_source in match_evidence: {ev}"
        assert detail.get("cvss_score") == 5.5, f"Wrong cvss_score: {detail.get('cvss_score')}"
        assert str(detail.get("cvss_vector") or "").startswith("CVSS:3.1/"), f"Missing CVSS vector: {detail.get('cvss_vector')}"
        assert detail.get("epss_score") is not None and float(detail["epss_score"]) > 0, f"Missing EPSS: {detail.get('epss_score')}"
        assert detail.get("is_kev") is True, f"Expected is_kev=True, got: {detail.get('is_kev')}"
        score = float(detail.get("risk_score") or -1)
        assert 0.0 <= score <= 100.0, f"risk_score out of bounds: {score}"
        assert detail.get("risk_breakdown"), f"Missing risk_breakdown: {detail.get('risk_breakdown')}"

        # Strict assertion per contract: CVSS source must be present (do NOT weaken!)
        cvss_source = detail.get("cvss_source") or ev.get("cvss_source")
        if not cvss_source:
            raise AssertionError(
                "PRODUCT DEFECT: FindingDetailResponse/match_evidence exposes cvss_score and cvss_vector "
                "but has no cvss_source field identifying which feed supplied the CVSS score "
                f"(match_run={match_run.get('findings_created')}, risk={score})."
            )
        return f"Matched {EXPECTED_CVE} risk={score:.1f} cvss={detail['cvss_score']} ({cvss_source}) epss={detail['epss_score']} kev=True"

    # Stage 6: Assessment & PDF/CSV/JSON exports with SHA-256 and total checks
    def stage6() -> str:
        _, _, a1 = http_json(
            "POST",
            f"{API_BASE}/api/v1/assessments",
            expected_status=201,
            token=ctx["token_a"],
            json_body={
                "title": "E2E Baseline Assessment",
                "scope_type": "assets",
                "asset_ids": [ctx["asset_id"]],
            },
        )
        ctx["assessment_1_id"] = str(a1["id"])
        expected_total = len(a1.get("findings_snapshot") or [])
        if expected_total < 1:
            raise AssertionError("Baseline assessment captured 0 findings.")

        digests: list[str] = []
        for fmt in ("pdf", "csv", "json"):
            _, _, rep = http_json(
                "POST",
                f"{API_BASE}/api/v1/assessments/{ctx['assessment_1_id']}/reports",
                expected_status=201,
                token=ctx["token_a"],
                json_body={"report_type": "technical_asset", "format": fmt},
            )
            rep_id = str(rep["id"])
            ctx[f"report_{fmt}_id"] = rep_id
            st, hdrs, body = http_request(
                "GET",
                f"{API_BASE}/api/v1/assessments/reports/{rep_id}/download",
                token=ctx["token_a"],
            )
            assert st == 200, f"Download {fmt} failed with HTTP {st}"
            actual_sha = sha256_hex(body)
            assert actual_sha == rep["content_sha256"], f"{fmt} SHA-256 mismatch vs metadata"
            assert hdrs.get("x-content-sha256") == actual_sha, f"{fmt} X-Content-SHA256 header mismatch"
            if fmt == "pdf":
                assert body.startswith(b"%PDF-"), "PDF export missing %PDF- header"
            elif fmt == "json":
                doc = json.loads(body.decode("utf-8"))
                json_count = sum(len(a.get("findings") or []) for a in (doc.get("assets") or []))
                assert json_count == expected_total, f"JSON findings {json_count} != snapshot {expected_total}"
            elif fmt == "csv":
                csv_count = count_csv_finding_rows(body)
                assert csv_count == expected_total, f"CSV rows {csv_count} != snapshot {expected_total}"
            digests.append(f"{fmt}:{actual_sha[:8]}")
        return f"Assessment a1={ctx['assessment_1_id']} total={expected_total} exports={','.join(digests)}"

    # Stage 7: Upgrade openssl, re-run agent, verify auto-close & assessment diff=fixed
    def stage7() -> str:
        run_agent_container(
            image=AGENT_IMAGE,
            network=ctx["docker_network"],
            hostname=AGENT_HOSTNAME,
            volume=AGENT_VOLUME,
            env_vars={
                "KAVACH_SERVER_URL": "http://api:8000",
                "KAVACH_SET_OPENSSL_VERSION": EXPECTED_FIXED_VER,
            },
        )
        http_json(
            "POST",
            f"{API_BASE}/api/v1/findings/match",
            expected_status=200,
            token=ctx["token_a"],
            json_body={"asset_ids": [ctx["asset_id"]], "full_rescan": True},
        )

        def _is_closed() -> dict[str, Any] | None:
            _, _, det = http_json("GET", f"{API_BASE}/api/v1/findings/{ctx['finding_id']}", token=ctx["token_a"])
            return det if det.get("status") in ("fixed", "verified") else None

        closed = poll_until("finding auto-close to fixed/verified", _is_closed)
        _, _, a2 = http_json(
            "POST",
            f"{API_BASE}/api/v1/assessments",
            expected_status=201,
            token=ctx["token_a"],
            json_body={
                "title": "E2E Post-Upgrade Assessment",
                "scope_type": "assets",
                "asset_ids": [ctx["asset_id"]],
                "previous_assessment_id": ctx["assessment_1_id"],
            },
        )
        _, _, diff = http_json(
            "GET",
            f"{API_BASE}/api/v1/assessments/{a2['id']}/diff?against_assessment_id={ctx['assessment_1_id']}",
            token=ctx["token_a"],
        )
        fixed_items = [i for i in (diff.get("items") or []) if i.get("change_type") == "fixed" and i.get("cve_id") == EXPECTED_CVE]
        if not fixed_items:
            raise AssertionError(f"Expected {EXPECTED_CVE} as 'fixed' in assessment diff, got: {diff}")
        return f"Finding status={closed['status']}; diff fixed_count={diff.get('fixed_count')}"

    # Stage 8: Tenant B isolation across assets, inventory, agents, findings, assessments, reports
    def stage8() -> str:
        checks = [
            f"/api/v1/assets/{ctx['asset_id']}",
            f"/api/v1/assets/{ctx['asset_id']}/inventory",
            f"/api/v1/findings/{ctx['finding_id']}",
            f"/api/v1/assessments/{ctx['assessment_1_id']}",
            f"/api/v1/assessments/{ctx['assessment_1_id']}/diff",
            f"/api/v1/assessments/reports/{ctx['report_json_id']}/download",
        ]
        for path in checks:
            st, _, _ = http_request("GET", f"{API_BASE}{path}", token=ctx["token_b"])
            if st != 404:
                raise AssertionError(f"Tenant B accessed {path}: expected 404, got HTTP {st}")
        _, _, b_agents = http_json("GET", f"{API_BASE}/api/v1/agents", token=ctx["token_b"])
        if any(str(a.get("id")) == ctx["agent_id"] for a in (b_agents.get("items") or [])):
            raise AssertionError("Tenant B agent list leaked Tenant A agent.")
        _, _, b_findings = http_json("GET", f"{API_BASE}/api/v1/findings?page_size=50", token=ctx["token_b"])
        if any(str(f.get("id")) == ctx["finding_id"] for f in (b_findings.get("items") or [])):
            raise AssertionError("Tenant B findings list leaked Tenant A finding.")
        return f"Verified 404/exclusion across {len(checks) + 2} endpoints for Tenant B"

    try:
        for num, name, fn in [
            (1, "Seed tenants & MFA login", stage1),
            (2, "Create enrollment token", stage2),
            (3, "Enroll Go agent (Debian 12)", stage3),
            (4, "Offline KB sync (5 feeds)", stage4),
            (5, "Ingest, match & assert evidence", stage5),
            (6, "Assessment & PDF/CSV/JSON exports", stage6),
            (7, "Upgrade package & verify auto-close", stage7),
            (8, "Tenant B isolation", stage8),
        ]:
            ok = run_stage(num, name, fn)
            # Only short-circuit downstream stages if prerequisite identifiers don't exist
            if not ok and num in (1, 2, 3, 4):
                break
            if not ok and num == 5 and "finding_id" not in ctx:
                break
    finally:
        run_cmd(["docker", "volume", "rm", "-f", AGENT_VOLUME], check=False)
        run_cmd(["docker", "compose", "exec", "-T", "api", "rm", "-rf", "/tmp/kavach-e2e"], check=False)

    _print_summary(results)
    return 0 if len(results) == 8 and all(r.status == "PASS" for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
