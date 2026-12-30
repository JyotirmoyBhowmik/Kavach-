"""Pure stdlib unit tests for agent schedules, signed scan-now, offline detection, and coverage."""

from __future__ import annotations

from typing import Any

import sys
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.services.agent_operations import (
    AgentSnapshot,
    AssetSnapshot,
    GroupScheduleSpec,
    apply_group_schedule_to_policy,
    build_signed_scan_now_directive,
    compare_agent_versions,
    compute_jittered_interval_seconds,
    derive_asset_discovery_source,
    evaluate_bulk_offline_alerts,
    is_agent_offline_by_threshold,
    make_hmac_test_signer,
    summarize_agent_coverage,
    validate_group_schedule,
    verify_signed_scan_now_directive,
)


class AgentScheduleTests(unittest.TestCase):
    def test_default_6h_schedule_is_valid(self) -> None:
        spec = GroupScheduleSpec()
        self.assertEqual(spec.inventory_interval_seconds, 21600)
        self.assertEqual(spec.jitter_percent, 15)
        self.assertEqual(validate_group_schedule(spec), [])

    def test_invalid_schedule_bounds_rejected(self) -> None:
        bad = GroupScheduleSpec(
            inventory_interval_seconds=60,
            snapshot_interval_hours=1,
            heartbeat_interval_seconds=5,
            jitter_percent=50,
            offline_threshold_seconds=10,
            bulk_offline_min_count=1,
            bulk_offline_percent=5,
            config_version=0,
        )
        errors = validate_group_schedule(bad)
        self.assertEqual(len(errors), 8)

    def test_deterministic_jitter_within_bounds_and_zero_exact(self) -> None:
        base = 21600
        self.assertEqual(compute_jittered_interval_seconds(base, 0, "agent-1"), base)

        low = round(base * 0.85)
        high = round(base * 1.15)
        values = [compute_jittered_interval_seconds(base, 15, f"agent-{i}") for i in range(100)]
        for v in values:
            self.assertGreaterEqual(v, low)
            self.assertLessEqual(v, high)
        # Same seed must yield same interval; distinct seeds should spread.
        self.assertEqual(
            compute_jittered_interval_seconds(base, 15, "agent-42"),
            compute_jittered_interval_seconds(base, 15, "agent-42"),
        )
        self.assertGreater(len(set(values)), 10)

    def test_apply_group_schedule_overlays_signed_policy_monotonically(self) -> None:
        base_policy = {
            "schedule": {"heartbeat_interval_seconds": 60, "delta_interval_seconds": 900},
            "features": {"cis": True},
        }
        spec = GroupScheduleSpec(
            inventory_interval_seconds=21600,
            snapshot_interval_hours=12,
            heartbeat_interval_seconds=120,
            jitter_percent=20,
            config_version=7,
        )
        merged, version = apply_group_schedule_to_policy(base_policy, 3, spec)
        self.assertEqual(version, 7)
        self.assertEqual(merged["schedule"]["delta_interval_seconds"], 21600)
        self.assertEqual(merged["schedule"]["snapshot_interval_hours"], 12)
        self.assertEqual(merged["schedule"]["heartbeat_interval_seconds"], 120)
        self.assertEqual(merged["schedule"]["jitter_percent"], 20)
        self.assertTrue(merged["features"]["cis"])

        # Version never moves backwards when agent already has newer version.
        _, kept_version = apply_group_schedule_to_policy(base_policy, 12, spec)
        self.assertEqual(kept_version, 12)

        # Disabled schedule leaves policy untouched.
        disabled = GroupScheduleSpec(enabled=False, config_version=99)
        unchanged, unchanged_ver = apply_group_schedule_to_policy(base_policy, 4, disabled)
        self.assertEqual(unchanged_ver, 4)
        self.assertEqual(unchanged["schedule"]["delta_interval_seconds"], 900)


class ScanNowDirectiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)
        self.sign_fn, self.verify_fn = make_hmac_test_signer("unit-test-secret", key_id="kid-test")

    def _build(
        self, ttl_seconds: int = 600, nonce: str = "nonce_0123456789abcdef"
    ) -> dict[str, Any]:
        return build_signed_scan_now_directive(
            agent_id="agent-1",
            tenant_id="tenant-1",
            owner_group_id="group-1",
            now=self.now,
            sign_fn=self.sign_fn,
            ttl_seconds=ttl_seconds,
            nonce=nonce,
            key_id="kid-test",
            algorithm="hmac-sha256-test",
        )

    def test_valid_directive_accepted_and_single_signature_key(self) -> None:
        directive = self._build()
        ok, err = verify_signed_scan_now_directive(
            directive=directive,
            expected_agent_id="agent-1",
            expected_tenant_id="tenant-1",
            expected_owner_group_id="group-1",
            seen_nonces=set(),
            now=self.now + timedelta(seconds=60),
            verify_fn=self.verify_fn,
            expected_algorithm="hmac-sha256-test",
        )
        self.assertTrue(ok)
        self.assertIsNone(err)
        self.assertEqual(directive["action"], "scan_now")
        self.assertEqual(directive["collector_profile"], "readonly_default")

    def test_expired_directive_rejected(self) -> None:
        directive = self._build(ttl_seconds=120)
        ok, err = verify_signed_scan_now_directive(
            directive=directive,
            expected_agent_id="agent-1",
            expected_tenant_id="tenant-1",
            expected_owner_group_id="group-1",
            seen_nonces=set(),
            now=self.now + timedelta(seconds=121),
            verify_fn=self.verify_fn,
            expected_algorithm="hmac-sha256-test",
        )
        self.assertFalse(ok)
        self.assertIn("expired", err or "")

    def test_replayed_nonce_rejected(self) -> None:
        directive = self._build(nonce="replay_nonce_0123456789")
        ok, err = verify_signed_scan_now_directive(
            directive=directive,
            expected_agent_id="agent-1",
            expected_tenant_id="tenant-1",
            expected_owner_group_id="group-1",
            seen_nonces={"replay_nonce_0123456789"},
            now=self.now + timedelta(seconds=5),
            verify_fn=self.verify_fn,
            expected_algorithm="hmac-sha256-test",
        )
        self.assertFalse(ok)
        self.assertIn("replayed", err or "")

    def test_future_issued_at_rejected(self) -> None:
        future_directive = build_signed_scan_now_directive(
            agent_id="agent-1",
            tenant_id="tenant-1",
            owner_group_id="group-1",
            now=self.now + timedelta(seconds=120),
            sign_fn=self.sign_fn,
            nonce="future_nonce_0123456789",
            key_id="kid-test",
            algorithm="hmac-sha256-test",
        )
        ok, err = verify_signed_scan_now_directive(
            directive=future_directive,
            expected_agent_id="agent-1",
            expected_tenant_id="tenant-1",
            expected_owner_group_id="group-1",
            seen_nonces=set(),
            now=self.now,
            verify_fn=self.verify_fn,
            expected_algorithm="hmac-sha256-test",
        )
        self.assertFalse(ok)
        self.assertIn("future", err or "")

    def test_identity_mismatch_and_tampering_rejected(self) -> None:
        directive = self._build()
        ok, err = verify_signed_scan_now_directive(
            directive=directive,
            expected_agent_id="agent-2",
            expected_tenant_id="tenant-1",
            expected_owner_group_id="group-1",
            seen_nonces=set(),
            now=self.now,
            verify_fn=self.verify_fn,
            expected_algorithm="hmac-sha256-test",
        )
        self.assertFalse(ok)
        self.assertIn("mismatch", err or "")

        tampered = dict(directive)
        tampered["nonce"] = "tampered_nonce_0123456789"
        ok, err = verify_signed_scan_now_directive(
            directive=tampered,
            expected_agent_id="agent-1",
            expected_tenant_id="tenant-1",
            expected_owner_group_id="group-1",
            seen_nonces=set(),
            now=self.now,
            verify_fn=self.verify_fn,
            expected_algorithm="hmac-sha256-test",
        )
        self.assertFalse(ok)
        self.assertIn("signature", err or "")

    def test_non_readonly_profile_and_disallowed_action_rejected(self) -> None:
        directive = self._build()
        bad_profile = dict(directive, collector_profile="shell_exec")
        ok, err = verify_signed_scan_now_directive(
            directive=bad_profile,
            expected_agent_id="agent-1",
            expected_tenant_id="tenant-1",
            expected_owner_group_id="group-1",
            seen_nonces=set(),
            now=self.now,
            verify_fn=self.verify_fn,
            expected_algorithm="hmac-sha256-test",
        )
        self.assertFalse(ok)
        self.assertIn("readonly_default", err or "")

        bad_action = dict(directive, action="run_command")
        ok, err = verify_signed_scan_now_directive(
            directive=bad_action,
            expected_agent_id="agent-1",
            expected_tenant_id="tenant-1",
            expected_owner_group_id="group-1",
            seen_nonces=set(),
            now=self.now,
            verify_fn=self.verify_fn,
            expected_algorithm="hmac-sha256-test",
        )
        self.assertFalse(ok)
        self.assertIn("scan_now", err or "")


class OfflineAndCoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)

    def test_offline_threshold_boundary_and_revoked_ignored(self) -> None:
        at_boundary, secs = is_agent_offline_by_threshold(
            status="active",
            last_seen=self.now - timedelta(seconds=300),
            created_at=self.now - timedelta(days=1),
            threshold_seconds=300,
            now=self.now,
        )
        self.assertFalse(at_boundary)
        self.assertEqual(secs, 300)

        past_boundary, secs = is_agent_offline_by_threshold(
            status="active",
            last_seen=self.now - timedelta(seconds=301),
            created_at=self.now - timedelta(days=1),
            threshold_seconds=300,
            now=self.now,
        )
        self.assertTrue(past_boundary)
        self.assertEqual(secs, 301)

        # Never seen falls back to created_at.
        never_seen, secs = is_agent_offline_by_threshold(
            status="active",
            last_seen=None,
            created_at=self.now - timedelta(seconds=600),
            threshold_seconds=300,
            now=self.now,
        )
        self.assertTrue(never_seen)
        self.assertEqual(secs, 600)

        # Revoked and decommissioned agents are never flagged offline.
        revoked, _ = is_agent_offline_by_threshold(
            status="revoked",
            last_seen=self.now - timedelta(days=30),
            created_at=self.now - timedelta(days=60),
            threshold_seconds=300,
            now=self.now,
        )
        self.assertFalse(revoked)

    def test_bulk_offline_alerts_tenant_group_and_recovery(self) -> None:
        old = self.now - timedelta(seconds=900)
        fresh = self.now - timedelta(seconds=30)
        agents = [
            AgentSnapshot("a1", "as1", "g1", "web-1", "active", "1.2.0", old, old),
            AgentSnapshot("a2", "as2", "g1", "web-2", "active", "1.2.0", old, old),
            AgentSnapshot("a3", "as3", "g1", "web-3", "active", "1.1.0", old, old),
            AgentSnapshot("a4", "as4", "g2", "db-1", "active", "1.2.0", fresh, old),
        ]
        alerts = evaluate_bulk_offline_alerts(
            agents=agents,
            now=self.now,
            default_threshold_seconds=300,
            default_min_count=3,
            default_pct=50,
            group_names={"g1": "Web Tier", "g2": "Data Tier"},
        )
        scopes = {a.scope for a in alerts}
        self.assertEqual(scopes, {"tenant", "group"})
        tenant_alert = next(a for a in alerts if a.scope == "tenant")
        self.assertEqual(tenant_alert.offline_count, 3)
        self.assertEqual(tenant_alert.severity, "critical")
        group_alert = next(a for a in alerts if a.scope == "group")
        self.assertEqual(group_alert.group_id, "g1")
        self.assertEqual(group_alert.group_name, "Web Tier")

        # Recovery clears alerts.
        recovered = [
            AgentSnapshot("a1", "as1", "g1", "web-1", "active", "1.2.0", fresh, old),
            AgentSnapshot("a2", "as2", "g1", "web-2", "active", "1.2.0", fresh, old),
            AgentSnapshot("a3", "as3", "g1", "web-3", "active", "1.1.0", old, old),
            AgentSnapshot("a4", "as4", "g2", "db-1", "active", "1.2.0", fresh, old),
        ]
        self.assertEqual(evaluate_bulk_offline_alerts(agents=recovered, now=self.now), [])

    def test_coverage_summary_versions_sources_and_collector_errors(self) -> None:
        self.assertEqual(compare_agent_versions("1.2.0", "1.10.0"), -1)
        self.assertEqual(compare_agent_versions("v1.2.0", "1.2.0"), 0)
        self.assertEqual(compare_agent_versions("1.2.0", "1.2.0-rc1"), 1)
        self.assertEqual(
            derive_asset_discovery_source({"source": "aws-connector"}, False), "connector"
        )
        self.assertEqual(derive_asset_discovery_source({"import_source": "csv"}, False), "import")
        self.assertEqual(
            derive_asset_discovery_source({"source": "nmap"}, False), "network_discovery"
        )
        self.assertEqual(derive_asset_discovery_source({}, True), "agent")

        old = self.now - timedelta(seconds=900)
        fresh = self.now - timedelta(seconds=60)
        assets = [
            AssetSnapshot("as1", "web-1", "g1", "prod", 5, "agent", fresh),
            AssetSnapshot("as2", "db-1", "g1", "prod", 5, "agent", old),
            AssetSnapshot("as3", "ec2-orphan", "g2", "prod", 4, "connector", None),
            AssetSnapshot("as4", "csv-host", "g2", "staging", 2, "import", None),
        ]
        agents = [
            AgentSnapshot("a1", "as1", "g1", "web-1", "active", "1.3.0", fresh, old),
            AgentSnapshot(
                "a2",
                "as2",
                "g1",
                "db-1",
                "active",
                "1.1.0",
                old,
                old,
                collector_errors=({"collector": "packages", "error_code": "permission_denied"},),
            ),
        ]
        summary = summarize_agent_coverage(assets=assets, agents=agents, now=self.now)
        self.assertEqual(summary["total_assets"], 4)
        self.assertEqual(summary["assets_with_agent"], 2)
        self.assertEqual(summary["assets_without_agent"], 2)
        self.assertEqual(summary["coverage_pct"], 50.0)
        self.assertEqual(summary["latest_agent_version"], "1.3.0")
        self.assertEqual(summary["outdated_agents_count"], 1)
        self.assertEqual(summary["offline_agents_count"], 1)
        self.assertEqual(summary["failed_collectors_count"], 1)
        self.assertEqual(summary["uncovered_by_source"], {"connector": 1, "import": 1})


if __name__ == "__main__":
    unittest.main()
