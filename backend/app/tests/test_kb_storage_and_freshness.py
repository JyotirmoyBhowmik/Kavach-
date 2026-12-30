"""Pure-Python unit tests for KB storage guard, compaction, scoping, pruning, and feed freshness."""

from __future__ import annotations

import json
import sys
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.kb.parsers import (  # noqa: E402
    parse_alpine_secdb_payload,
    parse_cisa_kev_payload,
    parse_csaf_v2_payload,
    parse_debian_tracker_payload,
    parse_nvd_cve_20_payload,
    parse_osv_json_records,
    parse_ubuntu_oval_bytes,
)
from app.services.kb.storage_guard import (  # noqa: E402
    compact_advisory_for_storage,
    estimate_advisory_serialized_bytes,
    estimate_storage_by_feed,
    evaluate_db_size_guard,
    evaluate_feed_freshness,
    select_records_to_prune,
)
from app.services.kb.types import (  # noqa: E402
    NormalizedAffectedRange,
    NormalizedProvenance,
    resolve_effective_kb_scope,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "kb"


def _load_json(name: str) -> object:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class KbStorageAndFreshnessTests(unittest.TestCase):
    def test_scoping_defaults_to_inventory_and_supports_admin_override(self) -> None:
        base_scope = resolve_effective_kb_scope(
            enabled_sources=[
                "osv",
                "nvd",
                "cisa_kev",
                "epss",
                "debian",
                "ubuntu",
                "rocky",
                "alpine",
                "redhat",
                "msrc",
            ],
            inventory_ecosystems=["pypi"],
            inventory_os_tuples=[("linux", "Debian", "12")],
            auto_discover=True,
        )
        self.assertEqual(base_scope.debian_codenames, frozenset({"bookworm"}))
        self.assertIn("deb:debian:12", base_scope.normalized_ecosystems)
        self.assertEqual(base_scope.osv_ecosystems, frozenset({"Debian", "PyPI"}))
        self.assertEqual(base_scope.ubuntu_codenames, frozenset())
        self.assertEqual(base_scope.rocky_majors, frozenset())
        self.assertEqual(base_scope.alpine_branches, frozenset())
        self.assertEqual(base_scope.redhat_majors, frozenset())
        self.assertFalse(base_scope.windows_enabled)

        override_scope = resolve_effective_kb_scope(
            enabled_sources=["osv", "debian", "rocky"],
            inventory_ecosystems=["pypi"],
            inventory_os_tuples=[("linux", "Debian", "12")],
            configured_ecosystems=["npm"],
            configured_distros=["rocky:9"],
            auto_discover=True,
        )
        self.assertIn("PyPI", override_scope.osv_ecosystems)
        self.assertIn("npm", override_scope.osv_ecosystems)
        self.assertIn("Rocky Linux", override_scope.osv_ecosystems)
        self.assertEqual(override_scope.rocky_majors, frozenset({"9"}))
        self.assertIn("debian:12", override_scope.active_distros)
        self.assertIn("rocky:9", override_scope.active_distros)

    def test_compaction_drops_raw_payloads_and_caps_summary_and_references(self) -> None:
        nvd_batch = parse_nvd_cve_20_payload(_load_json("nvd_cve2_sample.json"))
        adv = nvd_batch.advisories[0]
        bloated_range = NormalizedAffectedRange(
            ecosystem="deb:debian:12",
            package_name="xz-utils",
            range_type="DEB",
            distro="debian:12",
            fixed_version="5.4.1-0.2+deb12u1",
            raw_events=({"introduced": "0"}, {"fixed": "5.4.1-0.2+deb12u1"}, {"extra": "x" * 300}),
        )
        bloated_prov = NormalizedProvenance(
            source="nvd",
            source_record_id=adv.advisory_id,
            feed_key="nvd:cve2",
            source_url="https://services.nvd.nist.gov/rest/json/cves/2.0",
            payload_sha256="abc",
            fetched_at=datetime(2026, 4, 1, tzinfo=UTC),
            raw_metadata={
                "vuln_status": "Analyzed",
                "distroversion": "bookworm",
                "unused_blob": "y" * 500,
                "vendor_comments": ["drop me"],
            },
        )
        bloated = replace(
            adv,
            summary="S" * 2000,
            references=tuple(f"https://example.org/ref/{i}" for i in range(15)),
            affected_ranges=(bloated_range,),
            provenance=bloated_prov,
        )

        raw_bytes = estimate_advisory_serialized_bytes(bloated)
        compacted = compact_advisory_for_storage(bloated)
        compact_bytes = estimate_advisory_serialized_bytes(compacted)

        self.assertLess(compact_bytes, raw_bytes)
        self.assertEqual(len(compacted.references), 8)
        self.assertEqual(len(compacted.summary or ""), 1200)
        self.assertTrue((compacted.summary or "").endswith("..."))
        self.assertEqual(compacted.affected_ranges[0].raw_events, ())
        assert compacted.provenance is not None
        self.assertEqual(
            set(compacted.provenance.raw_metadata.keys()),
            {"vuln_status", "distroversion"},
        )

        by_feed = estimate_storage_by_feed([compacted])
        self.assertEqual(by_feed["nvd:cve2"], compact_bytes)

    def test_pruning_with_fixture_feeds_keeps_active_scope_and_kev_drops_rejected_superseded_and_unused(
        self,
    ) -> None:
        deb_advs = parse_debian_tracker_payload(
            _load_json("debian_tracker_sample.json"),
            allowed_codenames=frozenset({"bookworm"}),
        ).advisories
        ubu_advs = parse_ubuntu_oval_bytes(
            (FIXTURES / "ubuntu_oval_sample.xml").read_bytes(),
            codename="jammy",
            is_bzip2=False,
        ).advisories
        rocky_advs = parse_csaf_v2_payload(
            _load_json("rocky_csaf_sample.json"),
            vendor_source="rocky",
            allowed_major_versions=frozenset({"9"}),
        ).advisories
        alpine_advs = parse_alpine_secdb_payload(
            _load_json("alpine_secdb_sample.json"),
            allowed_branches=frozenset({"3.19"}),
        ).advisories
        osv_advs = parse_osv_json_records(
            _load_json("osv_pypi_sample.json"),  # type: ignore[arg-type]
            feed_key="osv:PyPI",
            source_url="https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip",
        ).advisories
        nvd_adv = parse_nvd_cve_20_payload(_load_json("nvd_cve2_sample.json")).advisories[0]
        kev_adv = parse_cisa_kev_payload(_load_json("cisa_kev_sample.json")).advisories[0]

        now = datetime(2026, 4, 10, 12, 0, tzinfo=UTC)
        advisory_rows: list[dict[str, object]] = []
        range_rows: list[dict[str, object]] = []

        def _add(
            row_id: str,
            adv: object,
            *,
            cvss_status: str = "scored",
            is_kev: bool = False,
            modified_at: datetime = now,
        ) -> None:
            advisory_rows.append(
                {
                    "id": row_id,
                    "advisory_id": adv.advisory_id,  # type: ignore[attr-defined]
                    "source": adv.source,  # type: ignore[attr-defined]
                    "cvss_status": cvss_status,
                    "is_kev": is_kev,
                    "modified_at": modified_at,
                    "aliases": adv.aliases,  # type: ignore[attr-defined]
                }
            )
            for idx, rng in enumerate(adv.affected_ranges):  # type: ignore[attr-defined]
                range_rows.append(
                    {
                        "id": f"{row_id}:r{idx}",
                        "advisory_row_id": row_id,
                        "ecosystem": rng.ecosystem,
                        "distro": rng.distro,
                    }
                )

        # Active Debian 12 and PyPI advisories
        for idx, adv in enumerate(deb_advs):
            _add(f"deb-{idx}", adv)
        for idx, adv in enumerate(osv_advs):
            _add(f"osv-{idx}", adv)

        # Out-of-scope distro advisories (Ubuntu, Rocky, Alpine)
        _add("ubu-0", ubu_advs[0])
        _add("rocky-0", rocky_advs[0])
        _add("alpine-0", alpine_advs[0])

        # Rejected NVD CVE and superseded older duplicate of the same CVE
        _add("nvd-rejected", nvd_adv, cvss_status="rejected")
        _add("deb-old", deb_advs[0], modified_at=now - timedelta(days=5))

        # CISA KEV advisory with no active ranges must still be protected
        _add("kev-protected", kev_adv, is_kev=True)

        # Out-of-scope advisory referenced by an active tenant finding must be protected
        _add("rocky-protected", rocky_advs[0])

        plan = select_records_to_prune(
            advisories=advisory_rows,
            ranges=range_rows,
            active_ecosystems=frozenset({"deb:debian:12", "pypi"}),
            active_distros=frozenset({"debian:12"}),
            protected_advisory_ids=frozenset({"rocky-protected"}),
        )

        self.assertIn("nvd-rejected", plan.prune_advisory_ids)
        self.assertIn("deb-old", plan.prune_advisory_ids)
        self.assertIn("ubu-0", plan.prune_advisory_ids)
        self.assertIn("rocky-0", plan.prune_advisory_ids)
        self.assertIn("alpine-0", plan.prune_advisory_ids)
        # crates.io entry from osv_pypi_sample.json is out of scope
        self.assertIn("osv-1", plan.prune_advisory_ids)

        # Active Debian 12, PyPI, KEV, and tenant-referenced advisory must survive
        self.assertNotIn("deb-0", plan.prune_advisory_ids)
        self.assertNotIn("osv-0", plan.prune_advisory_ids)
        self.assertNotIn("kev-protected", plan.prune_advisory_ids)
        self.assertNotIn("rocky-protected", plan.prune_advisory_ids)

        self.assertEqual(plan.rejected_pruned, 1)
        self.assertEqual(plan.superseded_pruned, 1)
        self.assertGreaterEqual(plan.unused_ranges_pruned, 4)

    def test_db_size_guard_thresholds(self) -> None:
        limit = 1024 * 1024 * 1024  # 1 GB Neon Free

        ok = evaluate_db_size_guard(used_bytes=int(limit * 0.45), limit_bytes=limit)
        self.assertEqual(ok.status, "ok")
        self.assertFalse(ok.ingestion_blocked)
        self.assertIsNone(ok.warning_message)

        warn = evaluate_db_size_guard(used_bytes=int(limit * 0.70), limit_bytes=limit)
        self.assertEqual(warn.status, "warning")
        self.assertFalse(warn.ingestion_blocked)
        self.assertIsNotNone(warn.warning_message)
        self.assertIn("70%", warn.warning_message or "")

        blocked = evaluate_db_size_guard(used_bytes=int(limit * 0.92), limit_bytes=limit)
        self.assertEqual(blocked.status, "blocked")
        self.assertTrue(blocked.ingestion_blocked)
        self.assertIsNotNone(blocked.warning_message)
        self.assertIn("92%", blocked.warning_message or "")

    def test_feed_freshness_lag_and_stale_alerts(self) -> None:
        now = datetime(2026, 4, 10, 12, 0, tzinfo=UTC)

        fresh = evaluate_feed_freshness(
            feed_key="nvd:cve2",
            source="nvd",
            scope="global",
            status="ok",
            last_sync_at=now - timedelta(hours=3),
            last_success_at=now - timedelta(hours=3),
            record_count=12000,
            stored_bytes=120_000_000,
            now=now,
        )
        self.assertEqual(fresh.freshness_status, "fresh")
        self.assertFalse(fresh.is_stale)
        self.assertAlmostEqual(fresh.lag_hours or 0.0, 3.0)
        self.assertIsNone(fresh.alert_message)

        stale = evaluate_feed_freshness(
            feed_key="debian:bookworm",
            source="debian",
            scope="debian:12",
            status="ok",
            last_sync_at=now - timedelta(hours=10),
            last_success_at=now - timedelta(hours=10),
            record_count=3400,
            stored_bytes=45_000_000,
            now=now,
        )
        self.assertEqual(stale.freshness_status, "stale")
        self.assertTrue(stale.is_stale)
        self.assertIn("expected every 6h", stale.alert_message or "")

        never = evaluate_feed_freshness(
            feed_key="alpine:3.19",
            source="alpine",
            scope="alpine:3.19",
            status="idle",
            last_sync_at=None,
            last_success_at=None,
            now=now,
        )
        self.assertEqual(never.freshness_status, "never_synced")
        self.assertTrue(never.is_stale)
        self.assertIsNone(never.lag_hours)

        failing = evaluate_feed_freshness(
            feed_key="msrc:cvrf",
            source="msrc",
            scope="windows",
            status="error",
            last_sync_at=now - timedelta(hours=1),
            last_success_at=now - timedelta(hours=2),
            consecutive_failures=3,
            now=now,
        )
        self.assertEqual(failing.freshness_status, "failing")
        self.assertTrue(failing.is_stale)
        self.assertIn("3 consecutive times", failing.alert_message or "")


if __name__ == "__main__":
    unittest.main()
