"""Normalized feed parsers for OSV, NVD, CISA KEV, FIRST EPSS, Debian, Ubuntu, Red Hat, Rocky, Alpine, and MSRC."""

from app.services.kb.parsers.alpine import parse_alpine_secdb_payload
from app.services.kb.parsers.debian import parse_debian_tracker_payload
from app.services.kb.parsers.msrc import parse_msrc_cvrf_json, parse_msrc_updates_index
from app.services.kb.parsers.nvd_kev_epss import (
    parse_cisa_kev_payload,
    parse_epss_csv_bytes,
    parse_nvd_cve_20_payload,
)
from app.services.kb.parsers.osv import (
    normalize_osv_ecosystem,
    parse_osv_json_records,
    parse_osv_modified_csv,
    parse_osv_record,
    parse_osv_zip_bytes,
)
from app.services.kb.parsers.redhat_rocky import parse_csaf_changes_csv, parse_csaf_v2_payload
from app.services.kb.parsers.ubuntu import parse_ubuntu_oval_bytes, parse_ubuntu_usn_json

__all__ = [
    "normalize_osv_ecosystem",
    "parse_alpine_secdb_payload",
    "parse_cisa_kev_payload",
    "parse_csaf_changes_csv",
    "parse_csaf_v2_payload",
    "parse_debian_tracker_payload",
    "parse_epss_csv_bytes",
    "parse_msrc_cvrf_json",
    "parse_msrc_updates_index",
    "parse_nvd_cve_20_payload",
    "parse_osv_json_records",
    "parse_osv_modified_csv",
    "parse_osv_record",
    "parse_osv_zip_bytes",
    "parse_ubuntu_oval_bytes",
    "parse_ubuntu_usn_json",
]
