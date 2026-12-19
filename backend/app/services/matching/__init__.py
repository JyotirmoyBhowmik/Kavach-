"""Pure, stdlib-only vulnerability matching engine & ecosystem version comparators."""

from app.services.matching.comparators import (
    COMBINED_VERSION_RE,
    compare_apk,
    compare_dpkg,
    compare_ecosystem_version,
    compare_pep440,
    compare_rpm,
    compare_semver,
    compare_windows_build,
    compose_package_version,
    extract_kb_ids,
    is_version_in_affected_range,
    normalize_kb_id,
    normalize_windows_build_tuple,
    split_windows_branch,
)

__all__ = [
    "COMBINED_VERSION_RE",
    "compare_apk",
    "compare_dpkg",
    "compare_ecosystem_version",
    "compare_pep440",
    "compare_rpm",
    "compare_semver",
    "compare_windows_build",
    "compose_package_version",
    "extract_kb_ids",
    "is_version_in_affected_range",
    "normalize_kb_id",
    "normalize_windows_build_tuple",
    "split_windows_branch",
]
