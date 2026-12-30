"""Shared normalized types, security guards, and ecosystem/distro scoping helpers for KB ingestion."""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import json
import re
import zipfile
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any
from urllib.parse import urlsplit

_DefusedET: Any
_StdET: Any
try:
    from defusedxml import ElementTree as _DefusedET  # type: ignore[no-redef]
except (
    ModuleNotFoundError
):  # pragma: no cover - fallback when defusedxml isn't installed in offline test env
    import xml.etree.ElementTree as _StdET  # type: ignore[no-redef]

    _DefusedET = None
else:
    _StdET = None

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,8}\b", re.IGNORECASE)
UNSAFE_XML_PATTERN = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
DEBIAN_CODENAME_BY_VERSION: dict[str, str] = {
    "10": "buster",
    "11": "bullseye",
    "12": "bookworm",
    "13": "trixie",
    "14": "forky",
}
DEBIAN_VERSION_BY_CODENAME: dict[str, str] = {v: k for k, v in DEBIAN_CODENAME_BY_VERSION.items()}

UBUNTU_CODENAME_BY_VERSION: dict[str, str] = {
    "18.04": "bionic",
    "20.04": "focal",
    "22.04": "jammy",
    "24.04": "noble",
    "24.10": "oracular",
    "25.04": "plucky",
}
UBUNTU_VERSION_BY_CODENAME: dict[str, str] = {v: k for k, v in UBUNTU_CODENAME_BY_VERSION.items()}

AGENT_TO_OSV_ECOSYSTEM: dict[str, str] = {
    "pypi": "PyPI",
    "npm": "npm",
    "go": "Go",
    "cargo": "crates.io",
    "crates.io": "crates.io",
    "maven": "Maven",
    "nuget": "NuGet",
    "gem": "RubyGems",
    "rubygems": "RubyGems",
}


class KbFeedSecurityError(ValueError):
    """Raised when an external KB feed violates SSRF, XML, or decompression safety limits."""


def canonical_cve(raw: str | None) -> str | None:
    if not raw:
        return None
    m = CVE_PATTERN.search(raw.strip().upper())
    return m.group(0).upper() if m else None


def extract_cve_list(advisory_id: str, aliases: Sequence[str]) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for candidate in (advisory_id, *aliases):
        c = canonical_cve(candidate)
        if c and c not in seen:
            seen.add(c)
            found.append(c)
    return found


def sanitize_http_urls(raw_urls: Sequence[str], *, limit: int = 25) -> list[str]:
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in raw_urls:
        candidate = (raw or "").strip()
        if not candidate or len(candidate) > 512:
            continue
        parsed = urlsplit(candidate)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            continue
        if candidate not in seen:
            seen.add(candidate)
            cleaned.append(candidate)
            if len(cleaned) >= limit:
                break
    return cleaned


def parse_iso_datetime(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def parse_iso_date(raw: Any) -> date | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        return date.fromisoformat(raw.strip()[:10])
    except ValueError:
        return None


def severity_from_cvss(score: float | None, raw_sev: str | None = None) -> str:
    cleaned = (raw_sev or "").strip().lower()
    if cleaned in ("critical", "high", "medium", "low", "info"):
        return cleaned
    if cleaned in ("important",):
        return "high"
    if cleaned in ("moderate",):
        return "medium"
    if cleaned in ("none", "unimportant", "negligible"):
        return "info"
    if score is None:
        return "info"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def sha256_canonical_json(payload: Any) -> str:
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def safe_xml_fromstring(raw_xml: bytes, *, max_bytes: int = 32 * 1024 * 1024) -> Any:
    """Parse XML strictly rejecting DOCTYPE/ENTITY declarations (XXE/billion-laughs safe)."""
    if len(raw_xml) > max_bytes:
        raise KbFeedSecurityError(f"XML payload exceeds limit of {max_bytes} bytes.")
    if UNSAFE_XML_PATTERN.search(raw_xml[:16384]) or UNSAFE_XML_PATTERN.search(raw_xml):
        raise KbFeedSecurityError("Rejected unsafe XML containing DOCTYPE or ENTITY declarations.")
    if _DefusedET is not None:
        return _DefusedET.fromstring(raw_xml)
    assert _StdET is not None
    return _StdET.fromstring(raw_xml)


def safe_decompress_gzip(raw_bytes: bytes, *, max_output_bytes: int = 64 * 1024 * 1024) -> bytes:
    """Decompress gzip stream while capping uncompressed size to defeat gzip bombs."""
    out = bytearray()
    with gzip.GzipFile(fileobj=io.BytesIO(raw_bytes), mode="rb") as gz:
        while True:
            chunk = gz.read(65536)
            if not chunk:
                break
            if len(out) + len(chunk) > max_output_bytes:
                raise KbFeedSecurityError(
                    f"Decompressed gzip stream exceeded {max_output_bytes} bytes."
                )
            out.extend(chunk)
    return bytes(out)


def safe_decompress_bz2(raw_bytes: bytes, *, max_output_bytes: int = 64 * 1024 * 1024) -> bytes:
    """Decompress bzip2 stream while capping uncompressed size to defeat bz2 bombs."""
    decomp = bz2.BZ2Decompressor()
    out = bytearray()
    mv = memoryview(raw_bytes)
    offset = 0
    chunk_size = 65536
    while offset < len(mv):
        remaining = max_output_bytes - len(out)
        piece = decomp.decompress(mv[offset : offset + chunk_size], max_length=remaining + 1)
        out.extend(piece)
        if len(out) > max_output_bytes:
            raise KbFeedSecurityError(
                f"Decompressed bzip2 stream exceeded {max_output_bytes} bytes."
            )
        while not decomp.needs_input and not decomp.eof:
            remaining = max_output_bytes - len(out)
            extra = decomp.decompress(b"", max_length=remaining + 1)
            if not extra:
                break
            out.extend(extra)
            if len(out) > max_output_bytes:
                raise KbFeedSecurityError(
                    f"Decompressed bzip2 stream exceeded {max_output_bytes} bytes."
                )
        offset += chunk_size
    return bytes(out)


def safe_iter_zip_entries(
    raw_zip: bytes,
    *,
    max_entries: int = 25000,
    max_total_uncompressed_bytes: int = 96 * 1024 * 1024,
) -> Iterator[tuple[str, bytes]]:
    """Safely iterate ZIP file entries while bounding file count and total uncompressed size."""
    total_bytes = 0
    with zipfile.ZipFile(io.BytesIO(raw_zip), mode="r") as zf:
        infos = zf.infolist()
        if len(infos) > max_entries:
            raise KbFeedSecurityError(f"ZIP archive contains more than {max_entries} entries.")
        for info in infos:
            if info.is_dir():
                continue
            if ".." in info.filename or info.filename.startswith("/"):
                raise KbFeedSecurityError(f"Unsafe ZIP entry path '{info.filename}'.")
            if info.file_size > max_total_uncompressed_bytes:
                raise KbFeedSecurityError(f"ZIP entry '{info.filename}' exceeds size cap.")
            total_bytes += info.file_size
            if total_bytes > max_total_uncompressed_bytes:
                raise KbFeedSecurityError(
                    f"ZIP archive uncompressed size exceeded {max_total_uncompressed_bytes} bytes."
                )
            with zf.open(info, "r") as handle:
                data = handle.read(max_total_uncompressed_bytes + 1)
                if len(data) > max_total_uncompressed_bytes:
                    raise KbFeedSecurityError("ZIP entry exceeded uncompressed stream cap.")
                yield info.filename, data


@dataclass(frozen=True)
class NormalizedAffectedRange:
    """Normalized affected package range and fixed version per ecosystem/distro."""

    ecosystem: str
    package_name: str
    range_type: str
    distro: str | None = None
    package_arch: str | None = None
    introduced_version: str | None = None
    fixed_version: str | None = None
    last_affected_version: str | None = None
    status: str = "affected"
    kb_article_ids: tuple[str, ...] = ()
    target_products: tuple[str, ...] = ()
    raw_events: tuple[dict[str, Any], ...] = ()

    @property
    def dedup_hash(self) -> str:
        payload = {
            "ecosystem": self.ecosystem.lower(),
            "distro": (self.distro or "").lower() or None,
            "package_name": self.package_name.lower(),
            "package_arch": (self.package_arch or "").lower() or None,
            "range_type": self.range_type.upper(),
            "introduced_version": self.introduced_version,
            "fixed_version": self.fixed_version,
            "last_affected_version": self.last_affected_version,
            "status": self.status,
            "kb_article_ids": sorted(set(self.kb_article_ids)),
            "target_products": sorted(set(self.target_products)),
        }
        return sha256_canonical_json(payload)


@dataclass(frozen=True)
class NormalizedProvenance:
    """Per-source provenance metadata for a normalized KB advisory."""

    source: str
    source_record_id: str
    feed_key: str
    source_url: str
    payload_sha256: str
    fetched_at: datetime
    source_license: str | None = None
    source_published_at: datetime | None = None
    source_modified_at: datetime | None = None
    raw_metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class NormalizedAdvisory:
    """Canonical vendor-agnostic vulnerability advisory emitted by every KB feed parser."""

    advisory_id: str
    source: str
    title: str
    severity: str = "info"
    aliases: tuple[str, ...] = ()
    cve_ids: tuple[str, ...] = ()
    summary: str | None = None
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
    kev_date_added: date | None = None
    kev_due_date: date | None = None
    kev_ransomware_use: str | None = None
    published_at: datetime | None = None
    modified_at: datetime | None = None
    references: tuple[str, ...] = ()
    affected_ranges: tuple[NormalizedAffectedRange, ...] = ()
    provenance: NormalizedProvenance | None = None


@dataclass
class ParseBatchResult:
    """Summary of parsing a single upstream KB feed payload cleanly with error counters."""

    advisories: list[NormalizedAdvisory] = field(default_factory=list)
    malformed_count: int = 0
    duplicate_count: int = 0
    skipped_scope_count: int = 0
    feed_metadata: dict[str, Any] = field(default_factory=dict)


def deduplicate_ranges(
    ranges: Iterable[NormalizedAffectedRange],
) -> tuple[tuple[NormalizedAffectedRange, ...], int]:
    """Deduplicate affected ranges by deterministic ``dedup_hash`` while counting duplicates."""
    seen: set[str] = set()
    unique: list[NormalizedAffectedRange] = []
    dups = 0
    for item in ranges:
        h = item.dedup_hash
        if h in seen:
            dups += 1
            continue
        seen.add(h)
        unique.append(item)
    return tuple(unique), dups


@dataclass(frozen=True)
class EffectiveKbScope:
    """Resolved active ecosystems & distros derived from tenant inventories and explicit pinning."""

    enabled_sources: frozenset[str]
    osv_ecosystems: frozenset[str]
    normalized_ecosystems: frozenset[str]
    debian_codenames: frozenset[str]
    ubuntu_codenames: frozenset[str]
    redhat_majors: frozenset[str]
    rocky_majors: frozenset[str]
    alpine_branches: frozenset[str]
    windows_enabled: bool
    active_distros: frozenset[str]


def _normalize_distro_token(raw: str) -> str:
    return re.sub(r"[^a-z0-9._:-]+", "", (raw or "").strip().lower())


def resolve_effective_kb_scope(
    *,
    enabled_sources: Sequence[str],
    inventory_ecosystems: Sequence[str] = (),
    inventory_os_tuples: Sequence[tuple[str, str, str]] = (),
    configured_ecosystems: Sequence[str] = (),
    configured_distros: Sequence[str] = (),
    tenant_pinned_ecosystems: Sequence[str] = (),
    tenant_pinned_distros: Sequence[str] = (),
    auto_discover: bool = True,
) -> EffectiveKbScope:
    """Resolve the minimal set of ecosystems and distros to ingest based on tenant usage & configuration."""
    sources = frozenset(s.strip().lower() for s in enabled_sources if s and s.strip())
    raw_ecosystems: set[str] = set()
    for eco in (*configured_ecosystems, *tenant_pinned_ecosystems):
        cleaned = (eco or "").strip().lower()
        if cleaned:
            raw_ecosystems.add(cleaned)
    if auto_discover:
        for eco in inventory_ecosystems:
            cleaned = (eco or "").strip().lower()
            if cleaned:
                raw_ecosystems.add(cleaned)

    osv_ecosystems: set[str] = set()
    norm_ecosystems: set[str] = set()
    windows_enabled = False
    for eco in raw_ecosystems:
        if eco in AGENT_TO_OSV_ECOSYSTEM:
            osv_ecosystems.add(AGENT_TO_OSV_ECOSYSTEM[eco])
            norm_ecosystems.add(eco)
        elif eco in ("windows_update", "windows_msi", "windows_appx", "winget", "windows"):
            windows_enabled = True
            norm_ecosystems.add(eco)
        else:
            norm_ecosystems.add(eco)

    debian_codenames: set[str] = set()
    ubuntu_codenames: set[str] = set()
    redhat_majors: set[str] = set()
    rocky_majors: set[str] = set()
    alpine_branches: set[str] = set()
    active_distros: set[str] = set()

    def _absorb_distro(os_name: str, os_version: str, os_family: str = "") -> None:
        nonlocal windows_enabled
        name = _normalize_distro_token(os_name)
        ver = _normalize_distro_token(os_version)
        fam = _normalize_distro_token(os_family)

        if "windows" in name or fam == "windows":
            windows_enabled = True
            norm_ecosystems.add("windows_update")
            # Derive MSRC-compatible family/release slugs from agent os_name/os_version
            # (e.g. os_name="windows_11", os_version="10.0.26200.10253" -> "windows:11", "windows:11_25h2").
            if "server" in name:
                active_distros.add("windows:server")
                yr = re.search(r"(20\d{2})", f"{name} {ver}")
                if yr:
                    active_distros.add(f"windows:server_{yr.group(1)}")
            elif "11" in name or re.search(r"\.2[2-9]\d{3}\b", ver):
                active_distros.add("windows:11")
                if ".26200" in ver:
                    active_distros.add("windows:11_25h2")
                elif ".26100" in ver:
                    active_distros.add("windows:11_24h2")
                elif ".22631" in ver:
                    active_distros.add("windows:11_23h2")
                elif ".22621" in ver:
                    active_distros.add("windows:11_22h2")
                elif ".22000" in ver:
                    active_distros.add("windows:11_21h2")
            elif "10" in name:
                active_distros.add("windows:10")
            else:
                active_distros.add(f"windows:{ver}" if ver else "windows")
            return

        if "debian" in name:
            major = ver.split(".", 1)[0]
            codename = (
                ver if ver in DEBIAN_VERSION_BY_CODENAME else DEBIAN_CODENAME_BY_VERSION.get(major)
            )
            if codename:
                debian_codenames.add(codename)
                norm_ver = DEBIAN_VERSION_BY_CODENAME.get(codename, major or codename)
                active_distros.add(f"debian:{norm_ver}")
                norm_ecosystems.add(f"deb:debian:{norm_ver}")
                osv_ecosystems.add("Debian")
            return

        if "ubuntu" in name:
            parts = ver.split(".")
            mm = ".".join(parts[:2]) if len(parts) >= 2 else ver
            codename = (
                ver if ver in UBUNTU_VERSION_BY_CODENAME else UBUNTU_CODENAME_BY_VERSION.get(mm)
            )
            if codename:
                ubuntu_codenames.add(codename)
                norm_ver = UBUNTU_VERSION_BY_CODENAME.get(codename, mm or codename)
                active_distros.add(f"ubuntu:{norm_ver}")
                norm_ecosystems.add(f"deb:ubuntu:{norm_ver}")
                osv_ecosystems.add("Ubuntu")
            return

        if "rocky" in name:
            major = ver.split(".", 1)[0]
            if major.isdigit():
                rocky_majors.add(major)
                active_distros.add(f"rocky:{major}")
                norm_ecosystems.add(f"rpm:rocky:{major}")
                osv_ecosystems.add("Rocky Linux")
            return

        if "redhat" in name or "rhel" in name or "red hat" in os_name.lower():
            major = ver.split(".", 1)[0]
            if major.isdigit():
                redhat_majors.add(major)
                active_distros.add(f"rhel:{major}")
                norm_ecosystems.add(f"rpm:rhel:{major}")
                osv_ecosystems.add("Red Hat")
            return

        if "alpine" in name:
            ver_clean = ver.lstrip("v")
            parts = ver_clean.split(".")
            branch = ".".join(parts[:2]) if len(parts) >= 2 else ver_clean
            if branch and branch[0].isdigit():
                alpine_branches.add(branch)
                active_distros.add(f"alpine:{branch}")
                norm_ecosystems.add(f"apk:alpine:{branch}")
                osv_ecosystems.add("Alpine")

    for raw_distro in (*configured_distros, *tenant_pinned_distros):
        cleaned = (raw_distro or "").strip()
        if not cleaned:
            continue
        if ":" in cleaned:
            d_name, d_ver = cleaned.split(":", 1)
            _absorb_distro(d_name, d_ver)
        else:
            _absorb_distro(cleaned, "")

    if auto_discover:
        for os_family, os_name, os_version in inventory_os_tuples:
            _absorb_distro(os_name, os_version, os_family)

    return EffectiveKbScope(
        enabled_sources=sources,
        osv_ecosystems=frozenset(osv_ecosystems),
        normalized_ecosystems=frozenset(norm_ecosystems),
        debian_codenames=frozenset(debian_codenames),
        ubuntu_codenames=frozenset(ubuntu_codenames),
        redhat_majors=frozenset(redhat_majors),
        rocky_majors=frozenset(rocky_majors),
        alpine_branches=frozenset(alpine_branches),
        windows_enabled=windows_enabled,
        active_distros=frozenset(active_distros),
    )
