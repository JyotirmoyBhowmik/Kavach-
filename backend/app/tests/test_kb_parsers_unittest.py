"""Pure-Python unit tests for all 10 vulnerability KB parsers using real sample feed fixtures."""

from __future__ import annotations

import bz2
import gzip
import io
import json
import sys
import unittest
import zipfile
from datetime import UTC, datetime
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.kb.parsers import (  # noqa: E402
    parse_alpine_secdb_payload,
    parse_cisa_kev_payload,
    parse_csaf_changes_csv,
    parse_csaf_v2_payload,
    parse_debian_tracker_payload,
    parse_epss_csv_bytes,
    parse_msrc_cvrf_json,
    parse_msrc_updates_index,
    parse_nvd_cve_20_payload,
    parse_osv_json_records,
    parse_osv_modified_csv,
    parse_osv_zip_bytes,
    parse_ubuntu_oval_bytes,
    parse_ubuntu_usn_json,
)
from app.services.kb.types import (  # noqa: E402
    KbFeedSecurityError,
    resolve_effective_kb_scope,
    safe_decompress_bz2,
    safe_decompress_gzip,
    safe_xml_fromstring,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "kb"


def _load_json(name: str) -> object:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class KbParsersFixtureTests(unittest.TestCase):
    def test_osv_json_and_zip_parsers_handle_scope_duplicates_malformed_and_xss(self) -> None:
        raw_records = _load_json("osv_pypi_sample.json")
        batch = parse_osv_json_records(
            raw_records,  # type: ignore[arg-type]
            feed_key="osv:PyPI",
            source_url="https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip",
            allowed_ecosystems=frozenset({"PyPI", "pypi"}),
        )
        self.assertEqual(len(batch.advisories), 1)
        self.assertEqual(batch.malformed_count, 2)
        self.assertEqual(batch.duplicate_count, 1)
        self.assertEqual(batch.skipped_scope_count, 1)  # crates.io filtered out

        adv = batch.advisories[0]
        self.assertEqual(adv.advisory_id, "PYSEC-2024-48")
        self.assertIn("CVE-2024-35195", adv.cve_ids)
        self.assertEqual(adv.cvss_score, 5.6)
        self.assertEqual(adv.cwe, "CWE-295")
        self.assertEqual(
            adv.references,
            ("https://github.com/psf/requests/security/advisories/GHSA-9wx4-h78v-vm56",),
        )
        self.assertEqual(len(adv.affected_ranges), 1)
        self.assertEqual(adv.affected_ranges[0].ecosystem, "pypi")
        self.assertEqual(adv.affected_ranges[0].fixed_version, "2.32.0")
        self.assertIsNotNone(adv.provenance)
        assert adv.provenance is not None
        self.assertEqual(adv.provenance.source_license, "CC-BY-4.0")

        # Build an in-memory ZIP from the sample + bad JSON entry + test selective target_ids
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("PYSEC-2024-48.json", json.dumps(raw_records[0]))  # type: ignore[index]
            zf.writestr("corrupt.json", "{not-json")
        zip_batch = parse_osv_zip_bytes(
            buf.getvalue(),
            feed_key="osv:PyPI",
            source_url="https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip",
            allowed_ecosystems=frozenset({"PyPI"}),
        )
        self.assertEqual(len(zip_batch.advisories), 1)
        self.assertEqual(zip_batch.malformed_count, 1)

        csv_rows, csv_malformed = parse_osv_modified_csv(
            (FIXTURES / "osv_modified_id.csv").read_text(encoding="utf-8"),
            since_watermark=datetime(2024, 5, 20, 0, 0, tzinfo=UTC),
        )
        self.assertEqual(len(csv_rows), 1)
        self.assertEqual(csv_rows[0][1], "PYSEC-2024-48.json")
        self.assertEqual(csv_malformed, 3)

    def test_nvd_kev_and_epss_parsers_with_malformed_and_duplicates(self) -> None:
        nvd_batch = parse_nvd_cve_20_payload(_load_json("nvd_cve2_sample.json"))
        self.assertEqual(len(nvd_batch.advisories), 1)
        self.assertEqual(nvd_batch.duplicate_count, 1)
        self.assertEqual(nvd_batch.malformed_count, 2)
        nvd_adv = nvd_batch.advisories[0]
        self.assertEqual(nvd_adv.advisory_id, "CVE-2024-3094")
        self.assertEqual(nvd_adv.cvss_score, 10.0)
        self.assertEqual(nvd_adv.severity, "critical")
        self.assertEqual(nvd_adv.cwe, "CWE-506")
        self.assertEqual(nvd_adv.references, ("https://nvd.nist.gov/vuln/detail/CVE-2024-3094",))

        kev_batch = parse_cisa_kev_payload(_load_json("cisa_kev_sample.json"))
        self.assertEqual(len(kev_batch.advisories), 1)
        self.assertEqual(kev_batch.duplicate_count, 1)
        self.assertEqual(kev_batch.malformed_count, 1)
        self.assertTrue(kev_batch.advisories[0].is_kev)
        self.assertEqual(str(kev_batch.advisories[0].kev_due_date), "2024-04-19")

        csv_raw = (FIXTURES / "epss_scores_sample.csv").read_bytes()
        gz_raw = gzip.compress(csv_raw)
        scores, meta, malformed, dups = parse_epss_csv_bytes(gz_raw, is_gzip=True)
        self.assertEqual(meta["model_version"], "v2025.03.14")
        self.assertAlmostEqual(scores["CVE-2024-3094"][0], 0.97123)
        self.assertAlmostEqual(scores["CVE-2023-44487"][1], 0.99120)
        self.assertEqual(dups, 1)
        self.assertEqual(malformed, 4)

    def test_debian_tracker_parser_respects_active_codename_scope(self) -> None:
        batch = parse_debian_tracker_payload(
            _load_json("debian_tracker_sample.json"),
            allowed_codenames=frozenset({"bookworm", "bullseye"}),
        )
        # Only CVE-2024-0727 and CVE-2023-38545 valid; sid release skipped
        self.assertEqual(
            [a.advisory_id for a in batch.advisories], ["CVE-2023-38545", "CVE-2024-0727"]
        )
        self.assertEqual(batch.skipped_scope_count, 1)
        self.assertGreaterEqual(batch.malformed_count, 2)
        by_id = {a.advisory_id: a for a in batch.advisories}
        self.assertEqual(by_id["CVE-2023-38545"].affected_ranges[0].status, "wont_fix")
        self.assertEqual(by_id["CVE-2024-0727"].severity, "high")
        bookworm_rng = [
            r for r in by_id["CVE-2024-0727"].affected_ranges if r.distro == "debian:12"
        ][0]
        self.assertEqual(bookworm_rng.fixed_version, "3.0.11-1~deb12u2")
        self.assertEqual(bookworm_rng.ecosystem, "deb:debian:12")

    def test_ubuntu_oval_bz2_and_usn_json_parsers(self) -> None:
        xml_bytes = (FIXTURES / "ubuntu_oval_sample.xml").read_bytes()
        bz2_bytes = bz2.compress(xml_bytes)
        batch = parse_ubuntu_oval_bytes(bz2_bytes, codename="jammy", is_bzip2=True)
        self.assertEqual(len(batch.advisories), 1)
        self.assertEqual(batch.duplicate_count, 1)
        self.assertEqual(batch.malformed_count, 1)
        adv = batch.advisories[0]
        self.assertEqual(adv.advisory_id, "USN-6712-1")
        self.assertEqual(adv.cve_ids, ("CVE-2024-0727",))
        self.assertEqual(adv.affected_ranges[0].ecosystem, "deb:ubuntu:22.04")
        self.assertEqual(adv.affected_ranges[0].fixed_version, "3.0.2-0ubuntu1.15")
        self.assertTrue(all(r.startswith("https://") for r in adv.references))

        usn_batch = parse_ubuntu_usn_json(
            {
                "notices": [
                    {
                        "id": "6712-1",
                        "title": "OpenSSL fix",
                        "cves": ["CVE-2024-0727"],
                        "releases": {
                            "jammy": {"sources": {"openssl": {"version": "3.0.2-0ubuntu1.15"}}}
                        },
                    },
                    {"id": "6712-1", "releases": {"jammy": {}}},
                    {
                        "id": "7000-1",
                        "releases": {"focal": {"sources": {"bash": {"version": "5.0"}}}},
                    },
                    "bad",
                ]
            },
            allowed_codenames=frozenset({"jammy"}),
        )
        self.assertEqual(len(usn_batch.advisories), 1)
        self.assertEqual(usn_batch.duplicate_count, 1)
        self.assertEqual(usn_batch.skipped_scope_count, 1)
        self.assertEqual(usn_batch.malformed_count, 1)

    def test_redhat_and_rocky_csaf_parsers_filter_major_releases(self) -> None:
        changes, malformed = parse_csaf_changes_csv(
            (FIXTURES / "redhat_changes.csv").read_text(encoding="utf-8")
        )
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0][1], "2024/rhsa-2024_1234.json")
        self.assertEqual(malformed, 2)

        rh_batch = parse_csaf_v2_payload(
            _load_json("redhat_csaf_sample.json"),
            vendor_source="redhat",
            allowed_major_versions=frozenset({"9"}),
        )
        self.assertEqual(len(rh_batch.advisories), 1)
        adv = rh_batch.advisories[0]
        self.assertEqual(adv.advisory_id, "RHSA-2024:1234")
        self.assertEqual(adv.references, ("https://access.redhat.com/errata/RHSA-2024:1234",))
        self.assertEqual(len(adv.affected_ranges), 1)  # RHEL 7 filtered out
        self.assertEqual(adv.affected_ranges[0].distro, "rhel:9")
        self.assertEqual(adv.affected_ranges[0].package_arch, "x86_64")

        rocky_batch = parse_csaf_v2_payload(
            _load_json("rocky_csaf_sample.json"),
            vendor_source="rocky",
            allowed_major_versions=frozenset({"9"}),
        )
        self.assertEqual(len(rocky_batch.advisories), 1)
        self.assertEqual(rocky_batch.duplicate_count, 1)
        self.assertEqual(rocky_batch.malformed_count, 1)
        self.assertEqual(rocky_batch.advisories[0].affected_ranges[0].distro, "rocky:9")

    def test_alpine_secdb_and_msrc_cvrf_parsers(self) -> None:
        alp_batch = parse_alpine_secdb_payload(
            _load_json("alpine_secdb_sample.json"),
            allowed_branches=frozenset({"3.19"}),
        )
        self.assertEqual(len(alp_batch.advisories), 1)
        self.assertEqual(alp_batch.advisories[0].advisory_id, "CVE-2024-0727")
        self.assertEqual(alp_batch.duplicate_count, 1)
        self.assertEqual(alp_batch.malformed_count, 3)
        self.assertEqual(alp_batch.advisories[0].affected_ranges[0].ecosystem, "apk:alpine:3.19")

        releases, rel_malformed = parse_msrc_updates_index(_load_json("msrc_updates_sample.json"))
        self.assertEqual(len(releases), 1)
        self.assertEqual(releases[0]["id"], "2026-Apr")
        self.assertEqual(rel_malformed, 2)

        msrc_batch = parse_msrc_cvrf_json(
            _load_json("msrc_cvrf_sample.json"),
            allowed_windows_distros=frozenset({"windows:11_23h2", "windows:server_2022"}),
        )
        self.assertEqual(len(msrc_batch.advisories), 1)
        self.assertEqual(msrc_batch.duplicate_count, 1)
        self.assertEqual(msrc_batch.malformed_count, 1)
        adv = msrc_batch.advisories[0]
        self.assertEqual(adv.advisory_id, "CVE-2024-21413")
        self.assertEqual(adv.cvss_score, 9.8)
        self.assertEqual(len(adv.affected_ranges), 2)  # Win10 1809 filtered out
        self.assertEqual(adv.affected_ranges[0].kb_article_ids, ("KB5036893", "KB5035853"))
        self.assertEqual(adv.affected_ranges[0].fixed_version, "10.0.22631.3447")

    def test_security_guards_reject_xxe_and_decompression_bombs(self) -> None:
        xxe_xml = b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>'
        with self.assertRaises(KbFeedSecurityError):
            safe_xml_fromstring(xxe_xml)

        oversized_gzip = gzip.compress(b"A" * 4096)
        with self.assertRaises(KbFeedSecurityError):
            safe_decompress_gzip(oversized_gzip, max_output_bytes=1024)

        oversized_bz2 = bz2.compress(b"B" * 4096)
        with self.assertRaises(KbFeedSecurityError):
            safe_decompress_bz2(oversized_bz2, max_output_bytes=1024)

        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w") as zf:
            zf.writestr("../../escape.json", b"{}")
        with self.assertRaises(KbFeedSecurityError):
            parse_osv_zip_bytes(
                zip_buf.getvalue(),
                feed_key="osv:PyPI",
                source_url="https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip",
            )

    def test_dynamic_scope_resolution_tracks_active_tenant_usage_only(self) -> None:
        scope = resolve_effective_kb_scope(
            enabled_sources=["osv", "debian", "ubuntu", "alpine", "msrc"],
            inventory_ecosystems=["pypi"],
            inventory_os_tuples=[("linux", "Debian", "12"), ("windows", "Windows 11", "23H2")],
            tenant_pinned_distros=["alpine:3.19"],
            auto_discover=True,
        )
        self.assertIn("PyPI", scope.osv_ecosystems)
        self.assertNotIn("crates.io", scope.osv_ecosystems)
        self.assertEqual(scope.debian_codenames, frozenset({"bookworm"}))
        self.assertEqual(scope.alpine_branches, frozenset({"3.19"}))
        self.assertEqual(scope.ubuntu_codenames, frozenset())
        self.assertTrue(scope.windows_enabled)


if __name__ == "__main__":
    unittest.main()
