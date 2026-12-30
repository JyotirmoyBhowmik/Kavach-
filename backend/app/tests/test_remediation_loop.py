from __future__ import annotations

import unittest
from datetime import UTC, datetime

from app.services.remediation_loop import (
    AgentCandidate,
    ScanScopeCandidate,
    VerificationMethod,
    VerificationStatus,
    compute_agent_coverage,
    compute_reopen_metrics,
    evaluate_verification_outcome,
    select_verification_plan,
)


class RemediationLoopTests(unittest.TestCase):
    def test_select_verification_plan_prefers_active_agent_then_authorized_rescan_then_next_scan(
        self,
    ) -> None:
        # Active agent preferred over offline agent
        plan_agent = select_verification_plan(
            asset_id="asset-1",
            asset_name="api-01",
            asset_ip="10.10.1.5",
            asset_hostname="api-01.internal",
            finding_scanner="tenable",
            agents=[
                AgentCandidate(
                    agent_id="ag-off", asset_id="asset-1", status="offline", hostname="api-01-b"
                ),
                AgentCandidate(
                    agent_id="ag-on",
                    asset_id="asset-1",
                    status="active",
                    hostname="api-01.internal",
                ),
            ],
            scopes=[
                ScanScopeCandidate(
                    scope_id="sc-1",
                    collector_id="col-1",
                    collector_status="active",
                    owner_group_id="grp-1",
                    name="Corp Prod",
                    status="approved",
                    cidrs=("10.10.1.0/24",),
                    allowed_engines=("nuclei", "nmap"),
                )
            ],
        )
        self.assertEqual(plan_agent.method, VerificationMethod.AGENT_INVENTORY)
        self.assertEqual(plan_agent.status, VerificationStatus.SCHEDULED)
        self.assertEqual(plan_agent.agent_id, "ag-on")
        self.assertEqual(plan_agent.target_summary, "agent:api-01.internal")

        # Denylist overrides allowlist -> falls back to next approved scope or next_scan
        plan_denied_scope = select_verification_plan(
            asset_id="asset-2",
            asset_name="db-01",
            asset_ip="10.10.2.50",
            asset_hostname="db-01.internal",
            finding_scanner="nuclei",
            agents=[],
            scopes=[
                ScanScopeCandidate(
                    scope_id="sc-denied",
                    collector_id="col-1",
                    collector_status="active",
                    owner_group_id="grp-1",
                    name="Prod CIDR",
                    status="approved",
                    cidrs=("10.10.2.0/24",),
                    allowlist_cidrs=("10.10.2.0/24",),
                    denylist_cidrs=("10.10.2.50/32",),
                    allowed_engines=("nuclei",),
                )
            ],
        )
        self.assertEqual(plan_denied_scope.method, VerificationMethod.NEXT_SCAN)

        # Approved scope + active collector + IP in allowlist schedules targeted agentless rescan
        plan_rescan = select_verification_plan(
            asset_id="asset-2",
            asset_name="db-01",
            asset_ip="10.10.2.50",
            asset_hostname="db-01.internal",
            finding_scanner="nuclei",
            agents=[],
            scopes=[
                ScanScopeCandidate(
                    scope_id="sc-pending",
                    collector_id="col-1",
                    collector_status="active",
                    owner_group_id="grp-1",
                    name="Pending",
                    status="pending_approval",
                    cidrs=("10.10.2.0/24",),
                    allowed_engines=("nuclei",),
                ),
                ScanScopeCandidate(
                    scope_id="sc-ok",
                    collector_id="col-2",
                    collector_status="active",
                    owner_group_id="grp-1",
                    name="Approved Prod",
                    status="approved",
                    cidrs=("10.10.2.0/24",),
                    allowlist_cidrs=("10.10.2.0/24",),
                    allowed_engines=("nmap", "nuclei"),
                    max_rate_limit_rps=50,
                    max_concurrency=10,
                ),
            ],
        )
        self.assertEqual(plan_rescan.method, VerificationMethod.AGENTLESS_RESCAN)
        self.assertEqual(plan_rescan.engine, "nuclei")
        self.assertEqual(plan_rescan.targets, {"cidrs": ["10.10.2.50/32"]})
        self.assertEqual(plan_rescan.rate_limit_rps, 20)
        self.assertEqual(plan_rescan.concurrency, 3)

    def test_evaluate_verification_outcome_handles_verify_hold_regression_and_exceptions(
        self,
    ) -> None:
        now = datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)

        # Disappeared & no other active sources -> auto-verify
        verified = evaluate_verification_outcome(
            current_finding_status="fixed",
            detected_in_observation=False,
            other_active_sources=(),
            method=VerificationMethod.AGENT_INVENTORY.value,
            cve_or_id="CVE-2024-3094",
            asset_name="api-01",
            evidence_details={"snapshot_id": "snap-9", "package": "openssl"},
            observed_at=now,
        )
        self.assertEqual(verified.outcome, "verified")
        self.assertEqual(verified.next_finding_status, "verified")
        self.assertEqual(verified.verification_status, VerificationStatus.VERIFIED)
        self.assertTrue(verified.evidence["evidence_cleared"])
        self.assertEqual(verified.reopened_increment, 0)

        # Disappeared in one source, but another scanner still sees it -> wait
        wait_other = evaluate_verification_outcome(
            current_finding_status="fixed",
            detected_in_observation=False,
            other_active_sources=("tenable",),
            method=VerificationMethod.AGENTLESS_RESCAN.value,
            observed_at=now,
        )
        self.assertEqual(wait_other.outcome, "unchanged")
        self.assertEqual(wait_other.next_finding_status, "fixed")
        self.assertEqual(wait_other.verification_status, VerificationStatus.SCHEDULED)

        # Detected again while verified -> auto-reopen + reset SLA
        regressed = evaluate_verification_outcome(
            current_finding_status="verified",
            detected_in_observation=True,
            method=VerificationMethod.AGENT_INVENTORY.value,
            cve_or_id="CVE-2024-3094",
            asset_name="api-01",
            evidence_details={"installed_version": "3.0.11"},
            observed_at=now,
        )
        self.assertEqual(regressed.outcome, "regressed")
        self.assertEqual(regressed.next_finding_status, "reopened")
        self.assertEqual(regressed.verification_status, VerificationStatus.REGRESSED)
        self.assertEqual(regressed.reopened_increment, 1)
        self.assertTrue(regressed.reset_sla)
        self.assertTrue(regressed.evidence["regression_detected"])
        self.assertEqual(regressed.evidence["previous_status"], "verified")

        # Exception hold statuses never auto-reopen on fresh observation
        held = evaluate_verification_outcome(
            current_finding_status="risk_accepted",
            detected_in_observation=True,
            observed_at=now,
        )
        self.assertEqual(held.outcome, "unchanged")
        self.assertEqual(held.next_finding_status, "risk_accepted")
        self.assertEqual(held.reopened_increment, 0)

    def test_compute_reopen_metrics_and_agent_coverage(self) -> None:
        reopen = compute_reopen_metrics(
            [
                ("open", 0),
                ("fixed", 0),
                ("verified", 0),
                ("reopened", 1),
                ("verified", 2),  # fixed -> regressed twice -> re-verified
            ]
        )
        self.assertEqual(reopen.ever_resolved_count, 4)
        self.assertEqual(reopen.reopened_findings_count, 2)
        self.assertEqual(reopen.total_reopened_events, 3)
        self.assertEqual(reopen.reopen_rate_pct, 50.0)

        coverage = compute_agent_coverage(
            ["a1", "a2", "a3", "a4"],
            [
                ("a1", "active"),
                (
                    "a1",
                    "offline",
                ),  # duplicate asset with multiple agents counts once in covered assets
                ("a2", "offline"),
                ("a3", "revoked"),  # revoked agent does not count as covered
                ("deleted-asset", "active"),  # deleted asset ignored
            ],
        )
        self.assertEqual(coverage.total_assets, 4)
        self.assertEqual(coverage.assets_with_agent, 2)
        self.assertEqual(coverage.assets_without_agent, 2)
        self.assertEqual(coverage.active_agents, 2)
        self.assertEqual(coverage.offline_agents, 2)
        self.assertEqual(coverage.coverage_pct, 50.0)


if __name__ == "__main__":
    unittest.main()
