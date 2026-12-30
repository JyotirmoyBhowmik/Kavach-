"""Known-answer vulnerability matching test suite (>= 50 deterministic fixtures)."""

from __future__ import annotations

import json
import sys
import unittest
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.matching.matcher import (  # noqa: E402
    AffectedRangeInput,
    EndpointContext,
    InstalledPackageInput,
    VexSuppressionInput,
    match_endpoint_inventory,
)

FIXTURE_PATH = (
    Path(__file__).resolve().parent / "fixtures" / "matching" / "known_answer_fixtures.json"
)


def _parse_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _parse_date(raw: str | None) -> date | None:
    if not raw:
        return None
    return date.fromisoformat(raw[:10])


class KnownAnswerMatchingTests(unittest.TestCase):
    fixtures: list[dict[str, Any]]

    @classmethod
    def setUpClass(cls) -> None:
        raw_doc = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
        cls.fixtures = raw_doc["fixtures"]

    def test_minimum_fixture_count(self) -> None:
        self.assertGreaterEqual(len(self.fixtures), 50)

    def test_all_known_answer_fixtures(self) -> None:
        for case in self.fixtures:
            with self.subTest(fixture_id=case["id"], description=case["description"]):
                ep_raw = case["endpoint"]
                endpoint = EndpointContext(
                    asset_id=ep_raw["asset_id"],
                    hostname=ep_raw.get("hostname"),
                    os_family=ep_raw.get("os_family"),
                    os_name=ep_raw.get("os_name"),
                    os_version=ep_raw.get("os_version"),
                    os_arch=ep_raw.get("os_arch"),
                    kernel_release=ep_raw.get("kernel_release"),
                    kernel_build_number=ep_raw.get("kernel_build_number"),
                    kernel_patch_level=ep_raw.get("kernel_patch_level"),
                    distro_slug=ep_raw.get("distro_slug"),
                )
                packages = [
                    InstalledPackageInput(
                        ecosystem=p["ecosystem"],
                        name=p["name"],
                        version=p["version"],
                        release=p.get("release"),
                        epoch=p.get("epoch"),
                        arch=p.get("arch"),
                        source=p.get("source"),
                        purl=p.get("purl"),
                    )
                    for p in case.get("packages", [])
                ]
                ranges = [
                    AffectedRangeInput(
                        advisory_row_id=r["advisory_row_id"],
                        advisory_id=r["advisory_id"],
                        advisory_source=r["advisory_source"],
                        title=r["title"],
                        summary=r.get("summary"),
                        severity=r.get("severity", "info"),
                        cvss_score=r.get("cvss_score"),
                        cvss_vector=r.get("cvss_vector"),
                        cwe=r.get("cwe"),
                        epss_score=r.get("epss_score"),
                        epss_percentile=r.get("epss_percentile"),
                        is_kev=bool(r.get("is_kev", False)),
                        kev_due_date=_parse_date(r.get("kev_due_date")),
                        kev_date_added=_parse_date(r.get("kev_date_added")),
                        cve_ids=tuple(r.get("cve_ids", ())),
                        aliases=tuple(r.get("aliases", ())),
                        references=tuple(r.get("references", ())),
                        ecosystem=r.get("ecosystem", ""),
                        distro=r.get("distro"),
                        package_name=r.get("package_name", ""),
                        package_arch=r.get("package_arch"),
                        range_type=r.get("range_type", "ECOSYSTEM"),
                        introduced_version=r.get("introduced_version"),
                        fixed_version=r.get("fixed_version"),
                        last_affected_version=r.get("last_affected_version"),
                        status=r.get("status", "affected"),
                        kb_article_ids=tuple(r.get("kb_article_ids", ())),
                        target_products=tuple(r.get("target_products", ())),
                    )
                    for r in case.get("ranges", [])
                ]
                vex_list = [
                    VexSuppressionInput(
                        id=v["id"],
                        cve_or_advisory_id=v["cve_or_advisory_id"],
                        state=v.get("state", "not_affected"),
                        justification=v.get("justification"),
                        impact_statement=v.get("impact_statement"),
                        asset_id=v.get("asset_id"),
                        package_name=v.get("package_name"),
                        ecosystem=v.get("ecosystem"),
                        active=bool(v.get("active", True)),
                        expires_at=_parse_dt(v.get("expires_at")),
                    )
                    for v in case.get("vex", [])
                ]
                now_dt = _parse_dt(case.get("now")) or datetime(2026, 4, 15, tzinfo=UTC)

                decisions = match_endpoint_inventory(
                    endpoint=endpoint,
                    packages=packages,
                    affected_ranges=ranges,
                    vex_suppressions=vex_list,
                    now=now_dt,
                )

                expected = case.get("expected", [])
                self.assertEqual(
                    len(decisions),
                    len(expected),
                    f"Expected {len(expected)} findings, got {len(decisions)}: {[d.canonical_id for d in decisions]}",
                )

                by_id = {d.canonical_id: d for d in decisions}
                for exp in expected:
                    cid = exp["canonical_id"]
                    self.assertIn(cid, by_id, f"Missing expected canonical_id {cid}")
                    d = by_id[cid]

                    if "confidence" in exp:
                        self.assertEqual(d.match_confidence, exp["confidence"])
                    if "data_source" in exp:
                        self.assertEqual(d.data_source, exp["data_source"])
                    if "severity" in exp:
                        self.assertEqual(d.severity, exp["severity"])
                    if "is_kev" in exp:
                        self.assertEqual(d.is_kev, exp["is_kev"])
                    if "wont_fix" in exp:
                        self.assertEqual(d.is_wont_fix, exp["wont_fix"])
                    if "fixed_version" in exp:
                        self.assertEqual(
                            d.match_evidence.get("fixed_version"), exp["fixed_version"]
                        )
                    if "installed_version" in exp:
                        self.assertEqual(
                            d.match_evidence.get("installed_version"),
                            exp["installed_version"],
                        )
                    if "matched_on" in exp:
                        self.assertEqual(d.match_evidence.get("matched_on"), exp["matched_on"])
                    if "is_running_kernel" in exp:
                        self.assertEqual(d.is_running_kernel, exp["is_running_kernel"])
                    if "suppressed_by_vex" in exp:
                        self.assertEqual(d.suppressed_by_vex, exp["suppressed_by_vex"])
                    if "vex_suppression_id" in exp:
                        self.assertEqual(d.vex_suppression_id, exp["vex_suppression_id"])
                    if "vex_state" in exp:
                        self.assertEqual(d.vex_state, exp["vex_state"])
                    if "explanation_contains" in exp:
                        self.assertIn(exp["explanation_contains"], d.match_explanation)
                    if "affected_packages_min_count" in exp:
                        self.assertGreaterEqual(
                            len(d.match_evidence.get("affected_packages", [])),
                            exp["affected_packages_min_count"],
                        )
                    # Every finding must always include non-empty evidence & explanation
                    self.assertTrue(d.match_explanation)
                    self.assertIn("installed_version", d.match_evidence)
                    self.assertIn("advisory_id", d.match_evidence)
                    self.assertIn("data_source", d.match_evidence)


if __name__ == "__main__":
    unittest.main()
