"""Pure Python vulnerability matching engine turning endpoint inventory + KB into findings.

Enforces:
1. Distribution-first precedence (Debian/Ubuntu/RHEL/Rocky/Alpine/MSRC beat upstream OSV/NVD
   because distro advisories incorporate vendor security backports).
2. Upstream OSV/NVD fallback ONLY when zero distro-authoritative records cover that
   (CVE/advisory, binary-or-source package, active_distro), annotated with ``low`` confidence.
3. Exact handling of source vs binary packages, epoch/release suffixes, ``unaffected``
   statements blocking upstream false positives, ``wont_fix`` vendor status, VEX-style
   suppressions, kernel vs userland packages (running kernel check), and Windows build/UBR +
   KB supersedence + WUA missing updates.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any, Literal

from app.services.cvss import cvss_source_rank, format_cvss_display
from app.services.matching.comparators import (
    VersionRangeInput,
    compare_windows_build,
    compose_package_version,
    extract_kb_ids,
    is_version_in_affected_range,
    normalize_kb_id,
    split_windows_branch,
)

ConfidenceLevel = Literal["high", "medium", "low"]

DISTRO_AUTHORITATIVE_SOURCES: frozenset[str] = frozenset(
    {"debian", "ubuntu", "redhat", "rocky", "alpine", "msrc"}
)
LANGUAGE_ECOSYSTEMS: frozenset[str] = frozenset(
    {"pypi", "npm", "go", "cargo", "crates.io", "maven", "nuget", "gem", "rubygems"}
)
OS_PACKAGE_ECOSYSTEMS: frozenset[str] = frozenset({"deb", "rpm", "apk", "windows_update"})
SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

_DEBIAN_CODENAME_TO_VER = {
    "buster": "10",
    "bullseye": "11",
    "bookworm": "12",
    "trixie": "13",
    "forky": "14",
}
_UBUNTU_CODENAME_TO_VER = {
    "bionic": "18.04",
    "focal": "20.04",
    "jammy": "22.04",
    "noble": "24.04",
    "oracular": "24.10",
    "plucky": "25.04",
}
_WIN_SLUG_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"Windows\s+11.*?(\d{2}H\d)", re.IGNORECASE), "windows:11_{}"),
    (re.compile(r"Windows\s+10.*?(\d{2}H\d)", re.IGNORECASE), "windows:10_{}"),
    (re.compile(r"Windows\s+Server\s+(\d{4}(?:\s+R2)?)", re.IGNORECASE), "windows:server_{}"),
    (re.compile(r"Windows\s+11", re.IGNORECASE), "windows:11"),
    (re.compile(r"Windows\s+10", re.IGNORECASE), "windows:10"),
)
_KERNEL_PKG_EXACT = frozenset(
    {
        "kernel",
        "kernel-core",
        "kernel-modules",
        "kernel-modules-core",
        "kernel-modules-extra",
        "kernel-default",
        "kernel-uek",
        "kernel-lt",
        "kernel-ml",
        "linux",
        "linux-lts",
        "linux-virt",
        "linux-edge",
        "linux-rpi",
        "linux-vanilla",
        "linux-hardened",
        "linux-image-amd64",
        "linux-image-arm64",
        "linux-image-generic",
        "linux-image-virtual",
        "linux-image-aws",
        "linux-image-azure",
        "linux-image-gcp",
        "linux-generic",
        "linux-virtual",
        "linux-aws",
        "linux-azure",
        "linux-gcp",
    }
)
_KERNEL_PKG_PREFIXES = (
    "linux-image-",
    "linux-signed-",
    "linux-modules-",
    "kernel-image-",
)
_KERNEL_NON_RUNNING_EXCLUSIONS = (
    "linux-libc-dev",
    "kernel-headers",
    "kernel-devel",
    "kernel-tools",
    "linux-headers-",
    "linux-kbuild-",
    "linux-doc",
    "linux-source",
)
_ARCH_SUFFIX_RE = re.compile(r"\.(x86_64|aarch64|amd64|arm64|i686|s390x|ppc64le)$", re.IGNORECASE)
_DEBIAN_ABI_RE = re.compile(r"(\d+\.\d+\.\d+-\d+)")


@dataclass(frozen=True)
class EndpointContext:
    """Normalized endpoint metadata extracted from ``Asset`` / ``Agent`` / ``InventorySnapshot``."""

    asset_id: str
    hostname: str | None = None
    os_family: str | None = None
    os_name: str | None = None
    os_version: str | None = None
    os_arch: str | None = None
    kernel_release: str | None = None
    kernel_build_number: int | str | None = None
    kernel_patch_level: int | str | None = None
    distro_slug: str | None = None


@dataclass(frozen=True)
class InstalledPackageInput:
    """Normalized package inventory item extracted from ``AssetPackage``."""

    ecosystem: str
    name: str
    version: str
    release: str | None = None
    epoch: int | str | None = None
    arch: str | None = None
    source: str | None = None
    purl: str | None = None


@dataclass(frozen=True)
class AffectedRangeInput:
    """Normalized KB advisory + affected package range joined from ``KbAdvisory`` & ``KbAffectedPackage``."""

    advisory_row_id: str
    advisory_id: str
    advisory_source: str
    title: str
    summary: str | None = None
    severity: str = "info"
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_version: str | None = None
    cvss_source: str | None = None
    cvss_retrieved_at: datetime | None = None
    cvss_status: str = "pending"
    cvss_mismatch: bool = False
    cvss_calculated_score: float | None = None
    cvss_v4_score: float | None = None
    cvss_v4_vector: str | None = None
    distro_severity: str | None = None
    distro_severity_source: str | None = None
    cwe: str | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    is_kev: bool = False
    kev_due_date: date | None = None
    kev_date_added: date | None = None
    cve_ids: tuple[str, ...] = ()
    aliases: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    ecosystem: str = ""
    distro: str | None = None
    package_name: str = ""
    package_arch: str | None = None
    range_type: str = "ECOSYSTEM"
    introduced_version: str | None = None
    fixed_version: str | None = None
    last_affected_version: str | None = None
    status: str = "affected"
    kb_article_ids: tuple[str, ...] = ()
    target_products: tuple[str, ...] = ()


@dataclass(frozen=True)
class VexSuppressionInput:
    """Tenant-scoped VEX suppression statement evaluated during matching."""

    id: str
    cve_or_advisory_id: str
    state: str = "not_affected"
    justification: str | None = None
    impact_statement: str | None = None
    asset_id: str | None = None
    package_name: str | None = None
    ecosystem: str | None = None
    active: bool = True
    expires_at: datetime | None = None


@dataclass(frozen=True)
class MatchDecision:
    """Single deterministic vulnerability match decision for ``(asset, canonical_vulnerability)``."""

    asset_id: str
    canonical_id: str
    advisory_row_id: str
    advisory_id: str
    cve_id: str | None
    title: str
    summary: str | None
    severity: str
    cvss_score: float | None
    cvss_vector: str | None
    cwe: str | None
    epss_score: float | None
    epss_percentile: float | None
    is_kev: bool
    kev_due_date: date | None
    kev_date_added: date | None
    references: tuple[str, ...]
    data_source: str
    match_confidence: ConfidenceLevel
    match_explanation: str
    match_evidence: dict[str, Any]
    formatted_evidence: str
    location: str
    is_wont_fix: bool = False
    is_running_kernel: bool | None = None
    suppressed_by_vex: bool = False
    vex_suppression_id: str | None = None
    vex_state: str | None = None
    vex_justification: str | None = None
    cvss_version: str | None = None
    cvss_source: str | None = None
    cvss_retrieved_at: datetime | None = None
    cvss_status: str = "pending"
    cvss_mismatch: bool = False
    cvss_calculated_score: float | None = None
    cvss_v4_score: float | None = None
    cvss_v4_vector: str | None = None
    distro_severity: str | None = None
    distro_severity_source: str | None = None


@dataclass(frozen=True)
class _CandidateHit:
    canonical_key: str
    advisory_cve: str | None
    rng: AffectedRangeInput
    pkg: InstalledPackageInput | None
    installed_version: str
    matched_on: str  # 'binary_package' | 'source_package' | 'windows_build' | 'wua_missing'
    is_distro_authoritative: bool
    is_kernel_package: bool
    is_running_kernel: bool | None
    confidence: ConfidenceLevel
    explanation_detail: str
    missing_kbs: tuple[str, ...] = ()
    installed_kbs: tuple[str, ...] = ()


def normalize_endpoint_distro(ctx: EndpointContext) -> str | None:
    """Resolve canonical active distro slug (e.g. ``debian:12``, ``ubuntu:22.04``, ``windows:11_23h2``)."""
    if ctx.distro_slug:
        return ctx.distro_slug.strip().lower()

    name = (ctx.os_name or "").strip().lower()
    ver = (ctx.os_version or "").strip().lower()
    fam = (ctx.os_family or "").strip().lower()

    if fam == "windows" or "windows" in name:
        combined = f"{ctx.os_name or ''} {ctx.os_version or ''}".replace("_", " ").strip()
        for pat, tmpl in _WIN_SLUG_RULES:
            m = pat.search(combined)
            if m:
                if m.groups():
                    return tmpl.format(re.sub(r"\s+", "_", m.group(1).strip().lower()))
                slug = tmpl
                if slug == "windows:11":
                    if ".26200" in combined:
                        return "windows:11_25h2"
                    if ".26100" in combined:
                        return "windows:11_24h2"
                    if ".22631" in combined:
                        return "windows:11_23h2"
                    if ".22621" in combined:
                        return "windows:11_22h2"
                    if ".22000" in combined:
                        return "windows:11_21h2"
                return slug
        return "windows"

    if "debian" in name:
        ver_clean = ver.lstrip("v")
        major = ver_clean.split(".", 1)[0]
        if major in _DEBIAN_CODENAME_TO_VER:
            major = _DEBIAN_CODENAME_TO_VER[major]
        return f"debian:{major}" if major else "debian"

    if "ubuntu" in name:
        ver_clean = ver.lstrip("v")
        if ver_clean in _UBUNTU_CODENAME_TO_VER:
            ver_clean = _UBUNTU_CODENAME_TO_VER[ver_clean]
        parts = [p for p in ver_clean.split(".") if p]
        mm = ".".join(parts[:2]) if len(parts) >= 2 else ver_clean
        return f"ubuntu:{mm}" if mm else "ubuntu"

    if "rocky" in name:
        major = ver.split(".", 1)[0]
        return f"rocky:{major}" if major.isdigit() else "rocky"

    if "red hat" in name or "redhat" in name or "rhel" in name:
        major = ver.split(".", 1)[0]
        return f"rhel:{major}" if major.isdigit() else "rhel"

    if "alpine" in name:
        ver_clean = ver.lstrip("v")
        parts = [p for p in ver_clean.split(".") if p]
        branch = ".".join(parts[:2]) if len(parts) >= 2 else ver_clean
        return f"alpine:{branch}" if branch else "alpine"

    return None


def _base_ecosystem(raw_ecosystem: str | None) -> str:
    eco = (raw_ecosystem or "").strip().lower()
    if eco.startswith("deb:") or eco in ("debian", "ubuntu", "dpkg"):
        return "deb"
    if eco.startswith("rpm:") or eco in ("rhel", "redhat", "rocky"):
        return "rpm"
    if eco.startswith("apk:") or eco == "alpine":
        return "apk"
    if eco == "crates.io":
        return "cargo"
    if eco == "rubygems":
        return "gem"
    if eco in ("pip", "python"):
        return "pypi"
    if eco == "golang":
        return "go"
    return eco


def _is_range_distro_authoritative(rng: AffectedRangeInput) -> bool:
    src = (rng.advisory_source or "").strip().lower()
    if src in DISTRO_AUTHORITATIVE_SOURCES:
        return True
    rt = (rng.range_type or "").strip().upper()
    return bool(rng.distro and (src == "osv" or rt in ("DPKG", "RPM", "APK", "MSRC_KB")))


def _canonical_vuln_key(rng: AffectedRangeInput) -> tuple[str, str | None]:
    """Return ``(canonical_key, primary_cve_id)`` grouping distro & upstream advisories together."""
    adv_up = (rng.advisory_id or "").strip().upper()
    if adv_up.startswith("CVE-"):
        return adv_up, adv_up
    if len(rng.cve_ids) == 1:
        cve = rng.cve_ids[0].strip().upper()
        return cve, cve
    if rng.cve_ids:
        # Check if advisory aliases or summary contains a matching primary CVE; keep CVE sorted first
        # Note: if a multi-CVE RHSA has multiple CVEs, each advisory row preserves its advisory_id,
        # while the coverage index registers ALL rng.cve_ids to suppress upstream duplicates.
        return (
            rng.cve_ids[0].strip().upper() if adv_up.startswith(("RHSA", "USN", "DSA")) else adv_up
        ), rng.cve_ids[0].strip().upper()
    for al in rng.aliases:
        al_u = al.strip().upper()
        if al_u.startswith("CVE-"):
            return al_u, al_u
    return adv_up, None


def _all_cve_keys(rng: AffectedRangeInput) -> tuple[str, ...]:
    keys: list[str] = []
    seen: set[str] = set()
    for item in (rng.advisory_id, *rng.cve_ids, *rng.aliases):
        up = (item or "").strip().upper()
        if up and up not in seen:
            seen.add(up)
            keys.append(up)
    return tuple(keys)


def _format_comparison_result(
    *,
    installed_version: str,
    fixed_version: str | None,
    last_affected_version: str | None,
    status_from_source: str,
    range_type: str,
    missing_kbs: tuple[str, ...],
) -> str:
    """Build a human-readable version comparison verdict for finding evidence."""
    if missing_kbs:
        return (
            f"{installed_version} missing required KB(s) {', '.join(missing_kbs)} "
            f"[{range_type}]"
        )
    if fixed_version:
        return f"{installed_version} < {fixed_version} (vulnerable, {range_type})"
    if last_affected_version:
        return f"{installed_version} <= {last_affected_version} (vulnerable, {range_type})"
    if status_from_source == "wont_fix":
        return f"{installed_version} affected (no vendor fix planned, wont_fix)"
    return f"{installed_version} matches affected range ({status_from_source}, {range_type})"


def is_kernel_package(pkg: InstalledPackageInput) -> bool:
    """Return True if an installed Linux package represents a kernel binary/image package."""
    name = (pkg.name or "").strip().lower()
    src = (pkg.source or "").strip().lower()
    if any(name.startswith(excl) or name == excl for excl in _KERNEL_NON_RUNNING_EXCLUSIONS):
        return False
    if name in _KERNEL_PKG_EXACT or any(name.startswith(pref) for pref in _KERNEL_PKG_PREFIXES):
        return True
    if src in ("linux", "kernel") or src.startswith("linux-signed") or src.startswith("linux-hwe"):
        # Exclude tools/headers if source is linux
        if any(
            tok in name
            for tok in (
                "image",
                "kernel",
                "generic",
                "virtual",
                "lts",
                "virt",
                "aws",
                "azure",
                "gcp",
            )
        ):
            return True
    return False


def _evaluate_running_kernel(
    pkg: InstalledPackageInput,
    composed_ver: str,
    kernel_release: str | None,
) -> bool | None:
    """Determine if a kernel package matches the active booted ``kernel_release``.

    Returns ``True`` if running, ``False`` if confirmed non-running dormant kernel,
    or ``None`` if kernel_release wasn't collected.
    """
    if not kernel_release:
        return None
    kr = kernel_release.strip()
    if not kr:
        return None
    kr_clean = _ARCH_SUFFIX_RE.sub("", kr).lower()
    pkg_name = (pkg.name or "").strip().lower()
    ver_clean = (composed_ver or "").strip().lower()

    # RHEL / Rocky / Alma / Fedora: kernel_release == '5.14.0-362.24.1.el9_3.x86_64',
    # pkg version == '5.14.0-362.24.1.el9_3'
    if ver_clean and (kr_clean == ver_clean or kr_clean.startswith(f"{ver_clean}.")):
        return True
    if ".el" in kr_clean or ".fc" in kr_clean or ".el" in ver_clean or ".fc" in ver_clean:
        return False

    # Debian / Ubuntu ABI inside package name: linux-image-6.1.0-18-amd64
    m_pkg_abi = _DEBIAN_ABI_RE.search(pkg_name)
    m_kr_abi = _DEBIAN_ABI_RE.search(kr_clean)
    if m_pkg_abi and m_kr_abi:
        return m_pkg_abi.group(1) == m_kr_abi.group(1)

    # Alpine: linux-lts 6.6.32-r0 vs kernel_release 6.6.32-0-lts
    upstream_prefix = ver_clean.split("-", 1)[0].split("+", 1)[0]
    kr_upstream = kr_clean.split("-", 1)[0].split("+", 1)[0]
    if (
        upstream_prefix
        and kr_upstream
        and upstream_prefix == kr_upstream
        and ("-r" in ver_clean or "-lts" in kr_clean or "-virt" in kr_clean or "-edge" in kr_clean)
    ):
        return True

    # Meta-packages like linux-image-generic / linux-image-amd64 represent the active kernel track
    if pkg_name in (
        "linux-image-amd64",
        "linux-image-arm64",
        "linux-image-generic",
        "linux-image-virtual",
        "linux-generic",
        "linux-virtual",
        "linux-aws",
        "linux-azure",
        "linux-gcp",
    ):
        return True

    # If installed kernel upstream X.Y differs clearly from running X.Y, mark non-running
    if upstream_prefix and any(ch.isdigit() for ch in kr_clean):
        return False
    return None


def _distro_matches(active_distro: str | None, rng_distro: str | None) -> bool:
    if not rng_distro:
        return True
    if not active_distro:
        return False
    ad = active_distro.strip().lower()
    rd = rng_distro.strip().lower()
    if ad == rd:
        return True
    # Windows coarse vs build-specific slug matching (e.g. 'windows' vs 'windows:11_23h2',
    # or 'windows:11' vs 'windows:11_23h2')
    if ad.startswith("windows") and rd.startswith("windows"):
        if ad == "windows" or rd == "windows":
            return True
        if ad == "windows:11" and rd.startswith("windows:11"):
            return True
        if rd == "windows:11" and ad.startswith("windows:11"):
            return True
        if ad == "windows:10" and rd.startswith("windows:10"):
            return True
        if rd == "windows:10" and ad.startswith("windows:10"):
            return True
        return bool(ad.startswith(rd) or rd.startswith(ad))
    # Debian/Ubuntu/RHEL coarse distro without version matches specific distro version
    return bool(":" not in rd and ad.startswith(f"{rd}:"))


def _arch_matches(pkg_arch: str | None, rng_arch: str | None) -> bool:
    if not rng_arch or rng_arch.lower() in ("all", "noarch", "any", "*"):
        return True
    if not pkg_arch:
        return True
    pa = pkg_arch.strip().lower()
    ra = rng_arch.strip().lower()
    aliases = {"amd64": "x86_64", "x86_64": "amd64", "arm64": "aarch64", "aarch64": "arm64"}
    return pa == ra or aliases.get(pa) == ra


def _ecosystem_matches_package(
    pkg_eco_raw: str, rng: AffectedRangeInput, active_distro: str | None
) -> bool:
    pkg_base = _base_ecosystem(pkg_eco_raw)
    rng_base = _base_ecosystem(rng.ecosystem)
    if pkg_base != rng_base:
        # Allow generic/c/c++ NVD/OSV fallback ranges on OS packages if advisory has no distro
        return bool(
            rng_base in ("generic", "c/c++", "osv", "nvd")
            and not rng.distro
            and pkg_base in ("deb", "rpm", "apk")
        )
    # If package itself had an explicit distro qualifier (e.g. deb:debian:12), respect it
    if ":" in pkg_eco_raw and pkg_eco_raw.lower().count(":") >= 2:
        pkg_distro = pkg_eco_raw.lower().split(":", 1)[1]
        if rng.distro and rng.distro.lower() != pkg_distro:
            return False
    return _distro_matches(active_distro, rng.distro)


def _extract_windows_build_string(ctx: EndpointContext) -> str | None:
    if ctx.kernel_build_number is not None and str(ctx.kernel_build_number).strip().isdigit():
        ubr = (
            str(ctx.kernel_patch_level).strip()
            if ctx.kernel_patch_level is not None and str(ctx.kernel_patch_level).strip().isdigit()
            else "0"
        )
        return f"10.0.{int(str(ctx.kernel_build_number).strip())}.{int(ubr)}"
    if ctx.kernel_release:
        return ctx.kernel_release.strip()
    if ctx.os_version and "." in ctx.os_version and any(c.isdigit() for c in ctx.os_version):
        return ctx.os_version.strip()
    return None


def _windows_target_matches_endpoint(
    rng: AffectedRangeInput,
    endpoint_build: str | None,
    active_distro: str | None,
    ctx: EndpointContext,
) -> bool:
    if not _distro_matches(active_distro, rng.distro):
        return False
    # If MSRC specifies a FixedBuild like 10.0.22631.3447 and we know the endpoint build branch
    # (10.0.22631 or 10.0.19045), require same major.minor.build branch!
    if endpoint_build and rng.fixed_version:
        ep_branch = split_windows_branch(endpoint_build)
        fix_branch = split_windows_branch(rng.fixed_version)
        if ep_branch is not None and fix_branch is not None and ep_branch != fix_branch:
            return False
    # If no fixed_version and target_products exist, check os_name compatibility when available
    if rng.target_products and ctx.os_name:
        os_low = ctx.os_name.lower().replace("_", " ")
        targets_low = " ".join(rng.target_products).lower()
        if "server" in os_low and "server" not in targets_low and "windows 1" in targets_low:
            return False
        if (
            "windows 11" in os_low
            and "windows 11" not in targets_low
            and ("windows 10" in targets_low or "server" in targets_low)
        ):
            return False
        if (
            "windows 10" in os_low
            and "windows 10" not in targets_low
            and ("windows 11" in targets_low or "server" in targets_low)
        ):
            return False
    return True


def _confidence_downgrade(conf: ConfidenceLevel) -> ConfidenceLevel:
    if conf == "high":
        return "medium"
    return "low"


def _confidence_for_hit(
    *,
    is_distro_auth: bool,
    ecosystem_base: str,
    matched_on: str,
    is_running_kernel: bool | None,
    has_fix_version: bool,
) -> ConfidenceLevel:
    if is_distro_auth:
        conf: ConfidenceLevel = "high"
    elif ecosystem_base in LANGUAGE_ECOSYSTEMS or ecosystem_base in ("windows_msi", "windows_appx"):
        conf = "high" if has_fix_version else "medium"
    else:
        # Upstream NVD/OSV fallback against an OS package when distro tracker lacks coverage
        conf = "low"

    if is_running_kernel is False:
        conf = _confidence_downgrade(conf)
    if matched_on == "generic_name_fallback" and conf == "high":
        conf = "medium"
    return conf


def _find_matching_vex(
    vex_suppressions: tuple[VexSuppressionInput, ...],
    *,
    asset_id: str,
    advisory_keys: tuple[str, ...],
    package_names: set[str],
    ecosystems: set[str],
    now: datetime,
) -> VexSuppressionInput | None:
    keys_upper = {k.upper() for k in advisory_keys if k}
    best: VexSuppressionInput | None = None
    for sup in vex_suppressions:
        if not sup.active:
            continue
        if sup.expires_at is not None:
            exp = (
                sup.expires_at
                if sup.expires_at.tzinfo is not None
                else sup.expires_at.replace(tzinfo=UTC)
            )
            if exp <= now:
                continue
        if sup.asset_id and sup.asset_id != asset_id:
            continue
        if sup.cve_or_advisory_id.strip().upper() not in keys_upper:
            continue
        if sup.package_name and sup.package_name.strip().lower() not in package_names:
            continue
        if sup.ecosystem and _base_ecosystem(sup.ecosystem) not in ecosystems:
            continue
        # Prefer asset-specific + package-specific over global
        if best is None:
            best = sup
        else:
            best_spec = (1 if best.asset_id else 0) + (1 if best.package_name else 0)
            cur_spec = (1 if sup.asset_id else 0) + (1 if sup.package_name else 0)
            if cur_spec > best_spec:
                best = sup
    return best


def _format_decision(
    *,
    endpoint: EndpointContext,
    canonical_id: str,
    hits: list[_CandidateHit],
    vex: VexSuppressionInput | None,
) -> MatchDecision:
    # Choose primary highest-confidence / highest-severity hit
    rank = {"high": 3, "medium": 2, "low": 1}
    sorted_hits = sorted(
        hits,
        key=lambda h: (
            1 if h.is_distro_authoritative else 0,
            rank.get(h.confidence, 0),
            SEVERITY_RANK.get((h.rng.severity or "info").lower(), 0),
            h.rng.advisory_id,
        ),
        reverse=True,
    )
    primary = sorted_hits[0]
    rng = primary.rng

    # Compute aggregate metadata across hits
    best_sev = max(
        hits,
        key=lambda h: SEVERITY_RANK.get((h.rng.severity or "info").lower(), 0),
    ).rng.severity
    # Authoritative CVSS: highest-authority source (NVD > CNA > vendor > OSV), never naive max().
    scored_hits = [
        h for h in hits if h.rng.cvss_score is not None and h.rng.cvss_status != "rejected"
    ]
    rejected_hit = next((h for h in hits if h.rng.cvss_status == "rejected"), None)
    if scored_hits:
        cvss_hit = max(
            scored_hits,
            key=lambda h: (
                cvss_source_rank(h.rng.cvss_source),
                1 if h.rng.cvss_version == "3.1" else 0,
            ),
        )
        best_cvss = cvss_hit.rng.cvss_score
        best_cvss_vector = cvss_hit.rng.cvss_vector
        best_cvss_version = cvss_hit.rng.cvss_version
        best_cvss_source = cvss_hit.rng.cvss_source
        best_cvss_retrieved_at = cvss_hit.rng.cvss_retrieved_at
        best_cvss_status = "scored"
        best_cvss_mismatch = cvss_hit.rng.cvss_mismatch
        best_cvss_calc = cvss_hit.rng.cvss_calculated_score
    elif rejected_hit is not None:
        best_cvss = None
        best_cvss_vector = None
        best_cvss_version = None
        best_cvss_source = rejected_hit.rng.cvss_source
        best_cvss_retrieved_at = rejected_hit.rng.cvss_retrieved_at
        best_cvss_status = "rejected"
        best_cvss_mismatch = False
        best_cvss_calc = None
    else:
        best_cvss = None
        best_cvss_vector = None
        best_cvss_version = None
        best_cvss_source = None
        best_cvss_retrieved_at = None
        best_cvss_status = "pending"
        best_cvss_mismatch = False
        best_cvss_calc = None
    v4_hit = next((h for h in hits if h.rng.cvss_v4_score is not None), None)
    best_v4_score = v4_hit.rng.cvss_v4_score if v4_hit else None
    best_v4_vector = v4_hit.rng.cvss_v4_vector if v4_hit else None
    distro_hit = next((h for h in sorted_hits if h.rng.distro_severity), None)
    best_distro_sev = distro_hit.rng.distro_severity if distro_hit else None
    best_distro_sev_src = distro_hit.rng.distro_severity_source if distro_hit else None
    best_epss = max(
        (h.rng.epss_score for h in hits if h.rng.epss_score is not None),
        default=rng.epss_score,
    )
    best_epss_pct = max(
        (h.rng.epss_percentile for h in hits if h.rng.epss_percentile is not None),
        default=rng.epss_percentile,
    )
    is_kev = any(h.rng.is_kev for h in hits) or rng.is_kev
    kev_due = next(
        (h.rng.kev_due_date for h in hits if h.rng.kev_due_date is not None), rng.kev_due_date
    )
    kev_added = next(
        (h.rng.kev_date_added for h in hits if h.rng.kev_date_added is not None), rng.kev_date_added
    )

    refs: list[str] = []
    seen_refs: set[str] = set()
    for h in sorted_hits:
        for r in h.rng.references:
            if r not in seen_refs:
                seen_refs.add(r)
                refs.append(r)

    affected_pkg_evidence: list[dict[str, Any]] = []
    seen_pkg_ev: set[tuple[str, str, str]] = set()
    for h in sorted_hits:
        pkg_name = h.pkg.name if h.pkg else (h.rng.package_name or "windows-os")
        pkg_ver = h.installed_version
        key = (pkg_name.lower(), pkg_ver, h.rng.advisory_id)
        if key in seen_pkg_ev:
            continue
        seen_pkg_ev.add(key)
        affected_pkg_evidence.append(
            {
                "ecosystem": h.pkg.ecosystem if h.pkg else h.rng.ecosystem,
                "distro": normalize_endpoint_distro(endpoint) or h.rng.distro,
                "package_name": pkg_name,
                "source_package": h.pkg.source if h.pkg else None,
                "installed_version": pkg_ver,
                "fixed_version": h.rng.fixed_version,
                "comparison_result": _format_comparison_result(
                    installed_version=pkg_ver,
                    fixed_version=h.rng.fixed_version,
                    last_affected_version=h.rng.last_affected_version,
                    status_from_source=h.rng.status,
                    range_type=h.rng.range_type,
                    missing_kbs=h.missing_kbs,
                ),
                "advisory_id": h.rng.advisory_id,
                "data_source": h.rng.advisory_source,
                "range_type": h.rng.range_type,
                "status_from_source": h.rng.status,
                "matched_on": h.matched_on,
                "kb_article_ids": list(h.rng.kb_article_ids),
                "is_kernel_package": h.is_kernel_package,
                "is_running_kernel": h.is_running_kernel,
            }
        )

    is_wont_fix = all(h.rng.status == "wont_fix" for h in hits)
    suppressed = vex is not None and vex.state in ("not_affected", "fixed")

    base_expl = primary.explanation_detail
    if is_wont_fix:
        base_expl = f"{base_expl} Upstream/distro status is wont_fix with no vendor patch planned."
    if primary.is_running_kernel is False:
        base_expl = (
            f"{base_expl} Note: Installed kernel package is not the running kernel "
            f"({endpoint.kernel_release or 'unknown'}); lower runtime exposure unless booted."
        )
    if vex is not None:
        just = f" ({vex.justification})" if vex.justification else ""
        stmt = f": {vex.impact_statement}" if vex.impact_statement else ""
        base_expl = f"{base_expl} VEX statement [{vex.state}{just}]{stmt}."

    match_evidence: dict[str, Any] = {
        "canonical_id": canonical_id,
        "advisory_id": rng.advisory_id,
        "cve_id": primary.advisory_cve,
        "data_source": rng.advisory_source,
        "distro": normalize_endpoint_distro(endpoint),
        "installed_version": primary.installed_version,
        "fixed_version": rng.fixed_version,
        "last_affected_version": rng.last_affected_version,
        "comparison_result": _format_comparison_result(
            installed_version=primary.installed_version,
            fixed_version=rng.fixed_version,
            last_affected_version=rng.last_affected_version,
            status_from_source=rng.status,
            range_type=rng.range_type,
            missing_kbs=primary.missing_kbs,
        ),
        "package_name": primary.pkg.name if primary.pkg else rng.package_name,
        "source_package": primary.pkg.source if primary.pkg else None,
        "ecosystem": primary.pkg.ecosystem if primary.pkg else rng.ecosystem,
        "range_type": rng.range_type,
        "matched_on": primary.matched_on,
        "distro_authoritative": primary.is_distro_authoritative,
        "status_from_source": rng.status,
        "wont_fix": is_wont_fix,
        "is_kernel_package": primary.is_kernel_package,
        "is_running_kernel": primary.is_running_kernel,
        "running_kernel": endpoint.kernel_release,
        "kb_article_ids": list(rng.kb_article_ids),
        "installed_kbs": list(primary.installed_kbs),
        "missing_kbs": list(primary.missing_kbs),
        "affected_packages": affected_pkg_evidence,
        "cvss_score": best_cvss,
        "cvss_vector": best_cvss_vector,
        "cvss_version": best_cvss_version,
        "cvss_source": best_cvss_source,
        "cvss_status": best_cvss_status,
        "cvss_display": format_cvss_display(best_cvss, best_cvss_status),
        "distro_severity": best_distro_sev,
        "distro_severity_source": best_distro_sev_src,
    }
    if vex is not None:
        match_evidence["vex"] = {
            "suppression_id": vex.id,
            "state": vex.state,
            "justification": vex.justification,
            "impact_statement": vex.impact_statement,
        }

    pkg_label = primary.pkg.name if primary.pkg else (endpoint.os_name or "Windows OS")
    if primary.pkg and primary.pkg.source and primary.matched_on == "source_package":
        location = f"{primary.pkg.ecosystem}:{pkg_label} (src:{primary.pkg.source})"
    elif primary.pkg:
        location = f"{primary.pkg.ecosystem}:{pkg_label}"
    else:
        location = f"windows_update:{pkg_label}"

    formatted_evidence = (
        f"advisory={rng.advisory_id} source={rng.advisory_source} "
        f"installed={primary.installed_version} "
        f"fixed={rng.fixed_version or ('none (wont_fix)' if is_wont_fix else 'unpatched')} "
        f"confidence={primary.confidence}"
    )

    return MatchDecision(
        asset_id=endpoint.asset_id,
        canonical_id=canonical_id,
        advisory_row_id=rng.advisory_row_id,
        advisory_id=rng.advisory_id,
        cve_id=primary.advisory_cve,
        title=rng.title,
        summary=rng.summary,
        severity=best_sev,
        cvss_score=best_cvss,
        cvss_vector=best_cvss_vector,
        cwe=rng.cwe,
        epss_score=best_epss,
        epss_percentile=best_epss_pct,
        is_kev=is_kev,
        kev_due_date=kev_due,
        kev_date_added=kev_added,
        references=tuple(refs[:25]),
        data_source=rng.advisory_source,
        match_confidence=primary.confidence,
        match_explanation=base_expl.strip(),
        match_evidence=match_evidence,
        formatted_evidence=formatted_evidence,
        location=location[:512],
        is_wont_fix=is_wont_fix,
        is_running_kernel=primary.is_running_kernel,
        suppressed_by_vex=suppressed,
        cvss_version=best_cvss_version,
        cvss_source=best_cvss_source,
        cvss_retrieved_at=best_cvss_retrieved_at,
        cvss_status=best_cvss_status,
        cvss_mismatch=best_cvss_mismatch,
        cvss_calculated_score=best_cvss_calc,
        cvss_v4_score=best_v4_score,
        cvss_v4_vector=best_v4_vector,
        distro_severity=best_distro_sev,
        distro_severity_source=best_distro_sev_src,
        vex_suppression_id=vex.id if suppressed and vex else None,
        vex_state=vex.state if vex else None,
        vex_justification=vex.justification if vex else None,
    )


def match_endpoint_inventory(
    *,
    endpoint: EndpointContext,
    packages: tuple[InstalledPackageInput, ...] | list[InstalledPackageInput],
    affected_ranges: tuple[AffectedRangeInput, ...] | list[AffectedRangeInput],
    vex_suppressions: tuple[VexSuppressionInput, ...] | list[VexSuppressionInput] = (),
    now: datetime | None = None,
) -> list[MatchDecision]:
    """Evaluate all installed packages & OS build/KB state for one endpoint against KB ranges.

    Distro-first precedence guarantees:
    1. Index all distro-authoritative records for the endpoint's ``active_distro`` by
       ``(cve_or_adv_key, package_name_or_source)``.
    2. Evaluate distro-authoritative ranges first. Track every ``(cve_or_adv_key, pkg_key)``
       covered by a distro statement (whether ``vulnerable``, ``fixed`` via backport,
       ``unaffected``, or ``wont_fix``).
    3. Evaluate upstream OSV/NVD ranges ONLY when NO distro-authoritative statement covers
       that ``(cve_or_adv_key, pkg_key)`` on the endpoint's OS distro. Upstream fallback
       hits against OS packages receive ``confidence='low'``.
    4. Group hits per canonical CVE/advisory to produce one deterministic ``MatchDecision``
       per vulnerability on the endpoint, applying active VEX suppressions.
    """
    ts = now or datetime.now(UTC)
    active_distro = normalize_endpoint_distro(endpoint)
    is_windows = (endpoint.os_family or "").strip().lower() == "windows" or (
        active_distro is not None and active_distro.startswith("windows")
    )
    endpoint_win_build = _extract_windows_build_string(endpoint) if is_windows else None

    # Pre-index Windows installed KBs and WUA missing KBs
    installed_kbs: set[str] = set()
    wua_missing_kbs: set[str] = set()
    regular_packages: list[InstalledPackageInput] = []

    for pkg in packages:
        eco_l = (pkg.ecosystem or "").strip().lower()
        src_l = (pkg.source or "").strip().lower()
        if eco_l == "windows_update":
            if src_l == "wua_missing":
                for kb in (*extract_kb_ids(pkg.name), *extract_kb_ids(pkg.version)):
                    wua_missing_kbs.add(kb)
            else:
                for kb in (*extract_kb_ids(pkg.name), *extract_kb_ids(pkg.version)):
                    installed_kbs.add(kb)
                # Keep non-KB entries if any
        else:
            regular_packages.append(pkg)

    # Index packages by normalized binary name and normalized source name
    pkgs_by_key: dict[str, list[InstalledPackageInput]] = defaultdict(list)
    for pkg in regular_packages:
        name_l = (pkg.name or "").strip().lower()
        if name_l:
            pkgs_by_key[name_l].append(pkg)
        src_l = (pkg.source or "").strip().lower()
        if src_l and src_l != name_l:
            pkgs_by_key[src_l].append(pkg)

    # Separate distro-authoritative ranges vs upstream fallback ranges
    distro_ranges: list[AffectedRangeInput] = []
    upstream_ranges: list[AffectedRangeInput] = []
    for rng in affected_ranges:
        if _is_range_distro_authoritative(rng):
            distro_ranges.append(rng)
        else:
            upstream_ranges.append(rng)

    # Track every (cve_or_adv_key, pkg_or_source_name) covered by ANY distro statement
    # (whether vulnerable, patched/backported, or explicitly unaffected).
    distro_covered_pairs: set[tuple[str, str]] = set()
    distro_covered_windows_keys: set[str] = set()
    hits_by_canonical: dict[str, list[_CandidateHit]] = defaultdict(list)
    advisory_keys_by_canonical: dict[str, set[str]] = defaultdict(set)

    def _record_distro_coverage(rng: AffectedRangeInput, pkg_names: tuple[str, ...]) -> None:
        all_keys = _all_cve_keys(rng)
        if rng.ecosystem == "windows_update" or rng.range_type.upper() == "MSRC_KB":
            for k in all_keys:
                distro_covered_windows_keys.add(k)
        for k in all_keys:
            for pn in pkg_names:
                if pn:
                    distro_covered_pairs.add((k, pn.lower()))

    def _evaluate_package_range(
        rng: AffectedRangeInput,
        *,
        is_distro_auth: bool,
    ) -> None:
        rng_pkg = (rng.package_name or "").strip().lower()
        if not rng_pkg:
            return

        # Windows OS MSRC_KB / KB logic
        if is_windows and (
            rng.ecosystem == "windows_update" or rng.range_type.upper() == "MSRC_KB"
        ):
            if not _windows_target_matches_endpoint(
                rng, endpoint_win_build, active_distro, endpoint
            ):
                return
            all_win_keys = _all_cve_keys(rng)
            if is_distro_auth:
                _record_distro_coverage(rng, (rng_pkg, "windows_os"))
            elif any(k in distro_covered_windows_keys for k in all_win_keys):
                return

            canon_key, primary_cve = _canonical_vuln_key(rng)
            advisory_keys_by_canonical[canon_key].update(all_win_keys)

            if (rng.status or "").strip().lower() == "unaffected":
                return

            rng_kbs = tuple(
                kb for kb in (normalize_kb_id(k) for k in rng.kb_article_ids) if kb is not None
            )
            matched_installed_kbs = tuple(kb for kb in rng_kbs if kb in installed_kbs)
            if matched_installed_kbs:
                # Required KB or superseding cumulative update is already installed!
                return

            matched_missing_kbs = tuple(kb for kb in rng_kbs if kb in wua_missing_kbs)
            build_vuln = False
            build_checked = False
            if endpoint_win_build and rng.fixed_version:
                build_checked = True
                if compare_windows_build(endpoint_win_build, rng.fixed_version) < 0:
                    build_vuln = True
                else:
                    # OS build/UBR is already at or above FixedBuild -> patched!
                    return
            elif (
                not rng.fixed_version
                and rng.status in ("affected", "wont_fix")
                and (rng_kbs or rng.target_products)
            ):
                build_vuln = True

            if not (matched_missing_kbs or build_vuln):
                return

            matched_on = (
                "wua_missing" if matched_missing_kbs and not build_checked else "windows_build"
            )
            win_conf: ConfidenceLevel = "high" if is_distro_auth else "low"
            if matched_missing_kbs and build_checked:
                expl = (
                    f"Windows build {endpoint_win_build} is below MSRC fixed build "
                    f"{rng.fixed_version} and WUA reports missing {', '.join(matched_missing_kbs)} "
                    f"({rng.advisory_id})."
                )
            elif matched_missing_kbs:
                expl = (
                    f"Windows Update Agent reports {', '.join(matched_missing_kbs)} is missing "
                    f"for {rng.advisory_id} ({rng.advisory_source})."
                )
            else:
                expl = (
                    f"Windows build {endpoint_win_build or endpoint.os_version} is below fixed build "
                    f"{rng.fixed_version or 'unpatched'} and none of the remediating KBs "
                    f"({', '.join(rng_kbs) or 'none listed'}) are installed ({rng.advisory_id})."
                )

            hits_by_canonical[canon_key].append(
                _CandidateHit(
                    canonical_key=canon_key,
                    advisory_cve=primary_cve,
                    rng=rng,
                    pkg=None,
                    installed_version=endpoint_win_build or (endpoint.os_version or "unknown"),
                    matched_on=matched_on,
                    is_distro_authoritative=is_distro_auth,
                    is_kernel_package=False,
                    is_running_kernel=None,
                    confidence=win_conf,
                    explanation_detail=expl,
                    missing_kbs=matched_missing_kbs,
                    installed_kbs=tuple(sorted(installed_kbs)),
                )
            )
            return

        # Standard package matching (Linux deb/rpm/apk, Windows MSI/Appx, Language PyPI/npm/Go/Cargo/Maven/NuGet/Gem)
        matched_pkgs = pkgs_by_key.get(rng_pkg)
        if not matched_pkgs:
            return

        for pkg in matched_pkgs:
            if not _ecosystem_matches_package(pkg.ecosystem, rng, active_distro):
                continue
            if not _arch_matches(pkg.arch, rng.package_arch):
                continue

            pkg_name_l = (pkg.name or "").strip().lower()
            pkg_src_l = (pkg.source or "").strip().lower()
            pkg_names_for_cov = tuple(n for n in (pkg_name_l, pkg_src_l) if n)
            all_keys = _all_cve_keys(rng)

            if is_distro_auth:
                _record_distro_coverage(rng, pkg_names_for_cov)
            else:
                # Distro-first gate: if ANY distro-authoritative advisory exists for this
                # (CVE, binary-or-source pkg) on this active distro, suppress upstream OSV/NVD!
                if any((k, n) in distro_covered_pairs for k in all_keys for n in pkg_names_for_cov):
                    continue
                if is_windows and any(k in distro_covered_windows_keys for k in all_keys):
                    continue

            composed_ver = compose_package_version(
                pkg.version,
                epoch=pkg.epoch,
                release=pkg.release,
            )
            verdict = is_version_in_affected_range(
                composed_ver,
                VersionRangeInput(
                    range_type=rng.range_type,
                    ecosystem=rng.ecosystem or pkg.ecosystem,
                    introduced_version=rng.introduced_version,
                    fixed_version=rng.fixed_version,
                    last_affected_version=rng.last_affected_version,
                    status=rng.status,
                ),
            )
            if verdict != "vulnerable":
                continue

            matched_on = (
                "source_package"
                if (pkg_src_l == rng_pkg and pkg_name_l != rng_pkg)
                else "binary_package"
            )
            kernel_pkg = is_kernel_package(pkg)
            running_kernel = (
                _evaluate_running_kernel(pkg, composed_ver, endpoint.kernel_release)
                if kernel_pkg
                else None
            )
            eco_base = _base_ecosystem(pkg.ecosystem)
            conf = _confidence_for_hit(
                is_distro_auth=is_distro_auth,
                ecosystem_base=eco_base,
                matched_on=matched_on,
                is_running_kernel=running_kernel,
                has_fix_version=bool(rng.fixed_version),
            )

            pkg_desc = (
                f"{pkg.name} (source {pkg.source})"
                if matched_on == "source_package" and pkg.source
                else pkg.name
            )
            if is_distro_auth:
                expl = (
                    f"{pkg_desc} {composed_ver} is below {rng.advisory_source} advisory "
                    f"{rng.advisory_id} fixed version {rng.fixed_version or 'unpatched'}"
                    + (f" on {active_distro}." if active_distro else ".")
                )
            elif eco_base in LANGUAGE_ECOSYSTEMS or eco_base in ("windows_msi", "windows_appx"):
                expl = (
                    f"{pkg_desc} ({eco_base}) {composed_ver} matches {rng.advisory_source.upper()} "
                    f"advisory {rng.advisory_id} "
                    f"(fixed in {rng.fixed_version or 'none'})."
                )
            else:
                expl = (
                    f"Upstream {rng.advisory_source.upper()} advisory {rng.advisory_id} matched "
                    f"{pkg_desc} {composed_ver} (fixed in {rng.fixed_version or 'unknown'}); "
                    f"no distro-specific backport data was found for {active_distro or 'this OS'} (lower confidence)."
                )

            canon_key, primary_cve = _canonical_vuln_key(rng)
            advisory_keys_by_canonical[canon_key].update(all_keys)
            hits_by_canonical[canon_key].append(
                _CandidateHit(
                    canonical_key=canon_key,
                    advisory_cve=primary_cve,
                    rng=rng,
                    pkg=pkg,
                    installed_version=composed_ver,
                    matched_on=matched_on,
                    is_distro_authoritative=is_distro_auth,
                    is_kernel_package=kernel_pkg,
                    is_running_kernel=running_kernel,
                    confidence=conf,
                    explanation_detail=expl,
                )
            )

    # Pass 1: Evaluate all distro-authoritative ranges first (records coverage even when fixed/unaffected)
    for rng in distro_ranges:
        _evaluate_package_range(rng, is_distro_auth=True)

    # Pass 2: Evaluate upstream ranges ONLY when no distro statement covers that (CVE, pkg)
    for rng in upstream_ranges:
        _evaluate_package_range(rng, is_distro_auth=False)

    # Consolidate canonical hits & evaluate VEX suppressions
    sup_tuple = tuple(vex_suppressions)
    decisions: list[MatchDecision] = []
    for canon_key in sorted(hits_by_canonical.keys()):
        hits = hits_by_canonical[canon_key]
        pkg_names = {
            name
            for h in hits
            for name in (
                (h.pkg.name.lower() if h.pkg else h.rng.package_name.lower()),
                (h.pkg.source.lower() if h.pkg and h.pkg.source else ""),
            )
            if name
        }
        ecosystems = {_base_ecosystem(h.pkg.ecosystem if h.pkg else h.rng.ecosystem) for h in hits}
        adv_keys = tuple(sorted(advisory_keys_by_canonical.get(canon_key, {canon_key})))
        vex = _find_matching_vex(
            sup_tuple,
            asset_id=endpoint.asset_id,
            advisory_keys=adv_keys,
            package_names=pkg_names,
            ecosystems=ecosystems,
            now=ts,
        )
        decisions.append(
            _format_decision(
                endpoint=endpoint,
                canonical_id=canon_key,
                hits=hits,
                vex=vex,
            )
        )

    return decisions
