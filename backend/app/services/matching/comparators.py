"""Pure Python stdlib ecosystem version comparators for Kavach vulnerability matching.

Zero external dependencies so unit tests and known-answer suites run natively
under ``python3 -m unittest`` as well as ``pytest`` and inside serverless workers.

Implemented comparators:
- ``compare_dpkg``: Debian Policy section 5.6.12 (``epoch:upstream-revision``)
- ``compare_rpm``: RPM ``rpmvercmp`` (``epoch:version-release``, ``~`` and ``^`` operators)
- ``compare_apk``: Alpine APK (numeric/letter/``_alpha``..``_p`` suffixes + ``-rN`` revision)
- ``compare_pep440``: Python PEP 440 (``epoch!release[a/b/rc][.post][.dev][+local]``)
- ``compare_semver``: SemVer 2.0 / npm / Go / Cargo / Maven-like tuples
- ``compare_windows_build``: Microsoft 4-part OS build & UBR tuples + KB normalization
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Literal

RangeCheckVerdict = Literal["vulnerable", "not_vulnerable", "indeterminate"]

COMBINED_VERSION_RE = re.compile(r"^(?:(\d+):)?(.+?)(?:-([^-]+))?$")
_KB_ID_RE = re.compile(r"\bKB?(\d{6,8})\b", re.IGNORECASE)
_KB_PREFIX_RE = re.compile(r"\bKB(\d{6,8})\b", re.IGNORECASE)
_PEP440_RE = re.compile(
    r"^\s*v?"
    r"(?:(?P<epoch>\d+)!)?"
    r"(?P<release>\d+(?:\.\d+)*)"
    r"(?P<pre>[-_.]?(?:a|alpha|b|beta|c|rc|pre|preview)[-_.]?\d*)?"
    r"(?P<post>(?:[-_.]?(?:post|rev|r)[-_.]?\d+|-\d+))?"
    r"(?P<dev>[-_.]?dev[-_.]?\d*)?"
    r"(?:\+(?P<local>[a-zA-Z0-9._-]+))?"
    r"\s*$",
    re.IGNORECASE,
)
_APK_REV_RE = re.compile(r"^(?P<base>.+?)-r(?P<rev>\d+)$")
_APK_SUFFIX_RANKS: dict[str, int] = {
    "alpha": -4,
    "beta": -3,
    "pre": -2,
    "rc": -1,
    "": 0,
    "cvs": 1,
    "svn": 1,
    "git": 1,
    "hg": 1,
    "p": 2,
}
_APK_SUFFIX_RE = re.compile(
    r"^(alpha|beta|pre|rc|cvs|svn|git|hg|p)(\d*)$",
    re.IGNORECASE,
)
_GENERIC_TOKEN_RE = re.compile(r"\d+|[a-zA-Z]+")


def _cmp_int(a: int, b: int) -> int:
    return (a > b) - (a < b)


def compose_package_version(
    version: str | None,
    *,
    epoch: int | str | None = None,
    release: str | None = None,
) -> str:
    """Safely combine split ``epoch``, ``version``, and ``release`` fields without duplication.

    Linux agents sometimes send ``epoch=1, version='1.2.3', release='4.el9'`` OR embed the
    epoch/release directly inside ``version`` (``'1:1.2.3-4.el9'``). This normalizes both cleanly.
    """
    raw = (version or "").strip()
    if not raw:
        return ""

    # Strip existing epoch prefix if present cleanly
    existing_epoch: str | None = None
    body = raw
    colon_idx = raw.find(":")
    if colon_idx > 0 and raw[:colon_idx].isdigit():
        existing_epoch = raw[:colon_idx]
        body = raw[colon_idx + 1 :]

    eff_epoch: str | None = existing_epoch
    if eff_epoch is None and epoch is not None:
        epoch_str = str(epoch).strip()
        if epoch_str.isdigit() and int(epoch_str) > 0:
            eff_epoch = epoch_str

    rel_clean = (release or "").strip()
    if rel_clean and f"-{rel_clean}" not in body and not body.endswith(f"-{rel_clean}"):
        # Only append release when body doesn't already carry a debian/rpm revision
        if "-" not in body:
            body = f"{body}-{rel_clean}"

    return f"{eff_epoch}:{body}" if eff_epoch else body


# ---------------------------------------------------------------------------
# DPKG (Debian / Ubuntu)
# ---------------------------------------------------------------------------


def _split_dpkg_epoch_upstream_rev(raw: str) -> tuple[int, str, str]:
    s = (raw or "").strip()
    epoch = 0
    if ":" in s:
        ep_part, rest = s.split(":", 1)
        if ep_part.isdigit():
            epoch = int(ep_part)
            s = rest
    if "-" in s:
        upstream, revision = s.rsplit("-", 1)
    else:
        upstream, revision = s, ""
    return epoch, upstream, revision


def _dpkg_char_order(ch: str) -> int:
    if ch == "~":
        return -1
    if ch == "":
        return 0
    if ch.isascii() and ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _dpkg_cmp_part(a: str, b: str) -> int:
    ia = 0
    ib = 0
    la = len(a)
    lb = len(b)

    while ia < la or ib < lb:
        # 1. Compare non-digit prefix lexically using Debian char order
        while (ia < la and not a[ia].isdigit()) or (ib < lb and not b[ib].isdigit()):
            ca = a[ia] if (ia < la and not a[ia].isdigit()) else ""
            cb = b[ib] if (ib < lb and not b[ib].isdigit()) else ""
            oa = _dpkg_char_order(ca)
            ob = _dpkg_char_order(cb)
            if oa != ob:
                return _cmp_int(oa, ob)
            if ia < la and not a[ia].isdigit():
                ia += 1
            if ib < lb and not b[ib].isdigit():
                ib += 1

        # 2. Extract digit runs (leading zeros ignored -> integer compare)
        da_start = ia
        while ia < la and a[ia].isdigit():
            ia += 1
        db_start = ib
        while ib < lb and b[ib].isdigit():
            ib += 1

        va = int(a[da_start:ia]) if ia > da_start else 0
        vb = int(b[db_start:ib]) if ib > db_start else 0
        if va != vb:
            return _cmp_int(va, vb)

    return 0


def compare_dpkg(v1: str, v2: str) -> int:
    """Compare two Debian/Ubuntu package versions strictly per Debian Policy §5.6.12.

    Returns ``-1`` if ``v1 < v2``, ``0`` if ``v1 == v2``, ``1`` if ``v1 > v2``.
    """
    e1, u1, r1 = _split_dpkg_epoch_upstream_rev(v1)
    e2, u2, r2 = _split_dpkg_epoch_upstream_rev(v2)
    if e1 != e2:
        return _cmp_int(e1, e2)
    up_cmp = _dpkg_cmp_part(u1, u2)
    if up_cmp != 0:
        return up_cmp
    return _dpkg_cmp_part(r1, r2)


# ---------------------------------------------------------------------------
# RPM (RHEL / Rocky / Fedora / CentOS)
# ---------------------------------------------------------------------------


def _split_rpm_evr(raw: str) -> tuple[int, str, str]:
    s = (raw or "").strip()
    epoch = 0
    if ":" in s:
        ep_part, rest = s.split(":", 1)
        if ep_part.isdigit():
            epoch = int(ep_part)
            s = rest
    if "-" in s:
        version, release = s.rsplit("-", 1)
    else:
        version, release = s, ""
    return epoch, version, release


def _is_rpm_sep(ch: str) -> bool:
    return not (ch.isascii() and ch.isalnum()) and ch not in ("~", "^")


def _rpmvercmp(a: str, b: str) -> int:
    if a == b:
        return 0
    la = len(a)
    lb = len(b)
    ia = 0
    ib = 0

    while ia < la or ib < lb:
        while ia < la and _is_rpm_sep(a[ia]):
            ia += 1
        while ib < lb and _is_rpm_sep(b[ib]):
            ib += 1

        # '~' sorts before everything, even end-of-string
        ca = a[ia] if ia < la else ""
        cb = b[ib] if ib < lb else ""
        if ca == "~" or cb == "~":
            if ca != "~":
                return 1
            if cb != "~":
                return -1
            ia += 1
            ib += 1
            continue

        # '^' sorts after empty string, before any other non-caret segment
        if ca == "^" or cb == "^":
            if ia >= la:
                return -1
            if ib >= lb:
                return 1
            if ca != "^":
                return 1
            if cb != "^":
                return -1
            ia += 1
            ib += 1
            continue

        if ia >= la or ib >= lb:
            break

        is_num = a[ia].isdigit()
        if is_num:
            sa = ia
            while ia < la and a[ia].isdigit():
                ia += 1
            sb = ib
            while ib < lb and b[ib].isdigit():
                ib += 1
            if ib == sb:
                # digits beat alpha
                return 1
            num_a = a[sa:ia].lstrip("0") or "0"
            num_b = b[sb:ib].lstrip("0") or "0"
            if len(num_a) != len(num_b):
                return _cmp_int(len(num_a), len(num_b))
            if num_a != num_b:
                return 1 if num_a > num_b else -1
        else:
            sa = ia
            while ia < la and a[ia].isascii() and a[ia].isalpha():
                ia += 1
            sb = ib
            while ib < lb and b[ib].isascii() and b[ib].isalpha():
                ib += 1
            if ib == sb:
                # alpha loses to digits
                return -1
            seg_a = a[sa:ia]
            seg_b = b[sb:ib]
            if seg_a != seg_b:
                return 1 if seg_a > seg_b else -1

    if ia >= la and ib >= lb:
        return 0
    return -1 if ia >= la else 1


def compare_rpm(v1: str, v2: str) -> int:
    """Compare two RPM EVR strings strictly following ``rpmvercmp`` rules."""
    e1, ver1, rel1 = _split_rpm_evr(v1)
    e2, ver2, rel2 = _split_rpm_evr(v2)
    if e1 != e2:
        return _cmp_int(e1, e2)
    ver_cmp = _rpmvercmp(ver1, ver2)
    if ver_cmp != 0:
        return ver_cmp
    if rel1 == "" and rel2 == "":
        return 0
    return _rpmvercmp(rel1, rel2)


# ---------------------------------------------------------------------------
# APK (Alpine Linux)
# ---------------------------------------------------------------------------


def _parse_apk_version(raw: str) -> tuple[list[tuple[int, int | str]], int, int]:
    """Parse Alpine APK version into ``(tokens, suffix_rank, suffix_num, rev)``."""
    s = (raw or "").strip()
    rev = 0
    m_rev = _APK_REV_RE.match(s)
    if m_rev:
        s = m_rev.group("base")
        rev = int(m_rev.group("rev"))

    # Separate trailing _suffix if present (e.g. 1.2.3_alpha2 or 1.2.3_p1)
    suffix_rank = 0
    suffix_num = 0
    if "_" in s:
        base_part, suf_part = s.rsplit("_", 1)
        m_suf = _APK_SUFFIX_RE.match(suf_part)
        if m_suf:
            s = base_part
            suffix_rank = _APK_SUFFIX_RANKS.get(m_suf.group(1).lower(), 0)
            suffix_num = int(m_suf.group(2)) if m_suf.group(2) else 0

    # Tokenize dot/letter segments into sortable tuples
    # Type tag: 0 = numeric integer, 1 = letter string (so 1.2a: (0,1), (0,2), (1,'a'))
    tokens: list[tuple[int, int | str]] = []
    for part in _GENERIC_TOKEN_RE.findall(s):
        if part.isdigit():
            tokens.append((0, int(part)))
        else:
            tokens.append((1, part.lower()))

    return tokens, (suffix_rank, suffix_num), rev  # type: ignore[return-value]


def compare_apk(v1: str, v2: str) -> int:
    """Compare two Alpine ``apk`` versions (dot segments, letter suffixes, ``_alpha``..``_p``, ``-rN``)."""
    t1, suf1, r1 = _parse_apk_version(v1)
    t2, suf2, r2 = _parse_apk_version(v2)

    max_len = max(len(t1), len(t2))
    for idx in range(max_len):
        a = t1[idx] if idx < len(t1) else (0, 0)
        b = t2[idx] if idx < len(t2) else (0, 0)
        if a[0] != b[0]:
            # Numeric segment > alpha segment when matched at same position; except missing trailing letter < letter
            if idx >= len(t1):
                return -1
            if idx >= len(t2):
                return 1
            return -1 if a[0] == 1 else 1
        if a[1] != b[1]:
            return 1 if a[1] > b[1] else -1  # type: ignore[operator]

    if suf1 != suf2:
        return 1 if suf1 > suf2 else -1
    return _cmp_int(r1, r2)


# ---------------------------------------------------------------------------
# PEP 440 (PyPI)
# ---------------------------------------------------------------------------


def _pep440_key(raw: str) -> tuple[Any, ...] | None:
    m = _PEP440_RE.match(raw or "")
    if not m:
        return None
    epoch = int(m.group("epoch") or 0)
    rel_parts = [int(p) for p in m.group("release").split(".")]
    while len(rel_parts) > 1 and rel_parts[-1] == 0:
        rel_parts.pop()
    release = tuple(rel_parts)

    pre_raw = m.group("pre")
    post_raw = m.group("post")
    dev_raw = m.group("dev")
    local_raw = m.group("local")

    # Pre-release normalization
    if pre_raw:
        pm = re.search(r"(alpha|beta|preview|pre|rc|a|b|c)[-_.]?(\d*)", pre_raw, re.IGNORECASE)
        tag = pm.group(1).lower() if pm else "rc"
        if tag in ("alpha", "a"):
            pre_tag = "a"
        elif tag in ("beta", "b"):
            pre_tag = "b"
        else:
            pre_tag = "rc"
        pre_num = int(pm.group(2) or 0) if pm else 0
        pre_key: tuple[int, str, int] = (0, pre_tag, pre_num)
    elif dev_raw and not post_raw:
        # Pure .devN without pre/post sorts BEFORE pre-releases
        pre_key = (-1, "", 0)
    else:
        pre_key = (1, "", 0)

    if post_raw:
        post_digits = re.search(r"(\d+)$", post_raw)
        post_key: tuple[int, int] = (1, int(post_digits.group(1)) if post_digits else 0)
    else:
        post_key = (0, 0)

    if dev_raw:
        dev_digits = re.search(r"(\d+)$", dev_raw)
        dev_key: tuple[int, int] = (0, int(dev_digits.group(1)) if dev_digits else 0)
    else:
        # Absent dev sorts AFTER any dev
        dev_key = (1, 0)

    if local_raw:
        local_segs = [
            (0, int(seg), "") if seg.isdigit() else (1, 0, seg.lower())
            for seg in re.split(r"[._-]+", local_raw)
            if seg
        ]
        local_key: tuple[int, tuple[Any, ...]] = (1, tuple(local_segs))
    else:
        local_key = (0, ())

    return (epoch, release, pre_key, post_key, dev_key, local_key)


def compare_pep440(v1: str, v2: str) -> int:
    """Compare two Python PEP 440 version strings."""
    k1 = _pep440_key(v1)
    k2 = _pep440_key(v2)
    if k1 is not None and k2 is not None:
        if k1 == k2:
            return 0
        return 1 if k1 > k2 else -1
    return compare_semver(v1, v2)


# ---------------------------------------------------------------------------
# SemVer 2.0 / npm / Go / Cargo / Maven-style
# ---------------------------------------------------------------------------


_MAVEN_FINAL_TAGS = frozenset({"final", "release", "ga"})
_PRE_TAG_ORDER = {
    "dev": 0,
    "snapshot": 1,
    "alpha": 2,
    "a": 2,
    "beta": 3,
    "b": 3,
    "milestone": 4,
    "m": 4,
    "pre": 5,
    "rc": 6,
    "cr": 6,
}


def _parse_semver_like(raw: str) -> tuple[tuple[int, ...], tuple[str, ...]]:
    s = (raw or "").strip()
    if len(s) > 1 and s[0] in ("v", "V") and s[1].isdigit():
        s = s[1:]
    # Strip build metadata (+...)
    if "+" in s:
        s = s.split("+", 1)[0]

    pre_str = ""
    core_str = s
    if "-" in s:
        core_str, pre_str = s.split("-", 1)

    # Support Maven .RELEASE / .Final / .M1 suffixes on core
    core_tokens = [tok for tok in re.split(r"[._]", core_str) if tok]
    core_nums: list[int] = []
    trailing_tags: list[str] = []
    for tok in core_tokens:
        if tok.isdigit() and not trailing_tags:
            core_nums.append(int(tok))
        else:
            low = tok.lower()
            if low not in _MAVEN_FINAL_TAGS:
                trailing_tags.append(tok)

    while len(core_nums) < 3:
        core_nums.append(0)
    while len(core_nums) > 3 and core_nums[-1] == 0:
        core_nums.pop()

    pre_parts: list[str] = []
    for raw_part in trailing_tags + ([p for p in pre_str.split(".") if p] if pre_str else []):
        pre_parts.append(raw_part)

    return tuple(core_nums), tuple(pre_parts)


def compare_semver(v1: str, v2: str) -> int:
    """Compare SemVer 2.0, npm, Go, Cargo, NuGet, and Maven-like versions."""
    c1, p1 = _parse_semver_like(v1)
    c2, p2 = _parse_semver_like(v2)

    # Compare numeric core padded to equal length
    max_c = max(len(c1), len(c2))
    c1_pad = c1 + (0,) * (max_c - len(c1))
    c2_pad = c2 + (0,) * (max_c - len(c2))
    if c1_pad != c2_pad:
        return 1 if c1_pad > c2_pad else -1

    # Final release > prerelease
    if not p1 and not p2:
        return 0
    if not p1 and p2:
        return 1
    if p1 and not p2:
        return -1

    for seg1, seg2 in zip(p1, p2, strict=False):
        d1 = seg1.isdigit()
        d2 = seg2.isdigit()
        if d1 and d2:
            i1, i2 = int(seg1), int(seg2)
            if i1 != i2:
                return _cmp_int(i1, i2)
        elif d1 and not d2:
            # Per SemVer 2.0 §11.4.3: numeric identifiers always have lower precedence than non-numeric
            return -1
        elif not d1 and d2:
            return 1
        else:
            l1, l2 = seg1.lower(), seg2.lower()
            if l1 in _PRE_TAG_ORDER and l2 in _PRE_TAG_ORDER:
                r1, r2 = _PRE_TAG_ORDER[l1], _PRE_TAG_ORDER[l2]
                if r1 != r2:
                    return _cmp_int(r1, r2)
            if seg1 != seg2:
                return 1 if seg1 > seg2 else -1

    return _cmp_int(len(p1), len(p2))


# ---------------------------------------------------------------------------
# Windows Builds & KB Articles
# ---------------------------------------------------------------------------


def normalize_windows_build_tuple(raw: str | None) -> tuple[int, int, int, int] | None:
    """Parse a Windows build/UBR version string (e.g. ``10.0.22631.4317``) into 4 ints."""
    text = (raw or "").strip()
    if not text:
        return None
    # Extract leading dotted numeric sequence
    m = re.search(r"(\d+(?:\.\d+){1,3})", text)
    if not m:
        return None
    parts = [int(p) for p in m.group(1).split(".")]
    if len(parts) == 2:
        # e.g. 22631.4317 shorthand -> 10.0.22631.4317
        if parts[0] >= 10240:
            return (10, 0, parts[0], parts[1])
        return (parts[0], parts[1], 0, 0)
    if len(parts) == 3:
        return (parts[0], parts[1], parts[2], 0)
    if len(parts) == 4:
        return (parts[0], parts[1], parts[2], parts[3])
    return None


def split_windows_branch(raw: str | None) -> tuple[int, int, int] | None:
    """Return ``(major, minor, build)`` branch tuple from a Windows build string."""
    t = normalize_windows_build_tuple(raw)
    if t is None:
        return None
    return (t[0], t[1], t[2])


def compare_windows_build(v1: str, v2: str) -> int:
    """Compare two Windows version/build+UBR tuples."""
    t1 = normalize_windows_build_tuple(v1)
    t2 = normalize_windows_build_tuple(v2)
    if t1 is not None and t2 is not None:
        if t1 == t2:
            return 0
        return 1 if t1 > t2 else -1
    return compare_semver(v1, v2)


def normalize_kb_id(raw: str | None) -> str | None:
    """Normalize a KB identifier into canonical ``KB<digits>`` form (e.g. ``KB5036893``)."""
    text = (raw or "").strip()
    if not text:
        return None
    m = _KB_PREFIX_RE.search(text)
    if m:
        return f"KB{m.group(1)}"
    m2 = _KB_ID_RE.search(text)
    if m2 and text.strip().isdigit():
        return f"KB{m2.group(1)}"
    return None


def extract_kb_ids(raw: str | None) -> tuple[str, ...]:
    """Extract all unique canonical ``KBxxxxxxx`` strings from freeform text."""
    if not raw:
        return ()
    found: list[str] = []
    seen: set[str] = set()
    for match in _KB_PREFIX_RE.finditer(raw):
        kb = f"KB{match.group(1)}"
        if kb not in seen:
            seen.add(kb)
            found.append(kb)
    if not found and raw.strip().isdigit() and 6 <= len(raw.strip()) <= 8:
        found.append(f"KB{raw.strip()}")
    return tuple(found)


# ---------------------------------------------------------------------------
# Unified Dispatcher & Range Evaluator
# ---------------------------------------------------------------------------


def _select_comparator(range_type: str, ecosystem: str) -> str:
    rt = (range_type or "").strip().upper()
    eco = (ecosystem or "").strip().lower()
    if rt == "DPKG" or eco == "deb" or eco.startswith("deb:"):
        return "dpkg"
    if rt == "RPM" or eco == "rpm" or eco.startswith("rpm:"):
        return "rpm"
    if rt == "APK" or eco == "apk" or eco.startswith("apk:"):
        return "apk"
    if rt == "MSRC_KB" or eco in ("windows_update", "windows"):
        return "windows"
    if eco in ("pypi", "pip", "python"):
        return "pep440"
    if eco in ("maven", "java"):
        return "maven"
    if rt == "SEMVER" or eco in (
        "npm",
        "go",
        "golang",
        "cargo",
        "crates.io",
        "nuget",
        "dotnet",
        "composer",
        "packagist",
        "gem",
        "rubygems",
        "windows_msi",
        "windows_appx",
    ):
        return "semver"
    return "semver"


_MAVEN_QUAL_ORDER: dict[str, int] = {
    "alpha": 1,
    "a": 1,
    "beta": 2,
    "b": 2,
    "milestone": 3,
    "m": 3,
    "rc": 4,
    "cr": 4,
    "snapshot": 5,
    "": 6,
    "ga": 6,
    "final": 6,
    "release": 6,
    "sp": 7,
}


def compare_maven(v1: str, v2: str) -> int:
    """Compare Maven artifact versions honoring alpha/beta/rc/snapshot < GA < sp ordering."""

    def _parts(raw: str) -> tuple[list[int], int, int]:
        s = (raw or "").strip().lower()
        nums_str, sep, qual = s.partition("-")
        nums = [int(t) for t in re.findall(r"\d+", nums_str)]
        if not sep:
            return nums, _MAVEN_QUAL_ORDER[""], 0
        m = re.match(r"([a-z]+)[._-]?(\d*)", qual)
        if m:
            q_rank = _MAVEN_QUAL_ORDER.get(m.group(1), 6)
            q_num = int(m.group(2)) if m.group(2) else 0
            return nums, q_rank, q_num
        return nums, 6, 0

    n1, q1, qn1 = _parts(v1)
    n2, q2, qn2 = _parts(v2)
    max_len = max(len(n1), len(n2))
    n1.extend([0] * (max_len - len(n1)))
    n2.extend([0] * (max_len - len(n2)))
    if n1 != n2:
        return (n1 > n2) - (n1 < n2)
    if q1 != q2:
        return (q1 > q2) - (q1 < q2)
    return (qn1 > qn2) - (qn1 < qn2)


def compare_ecosystem_version(
    range_type: str,
    ecosystem: str,
    v1: str,
    v2: str,
) -> int:
    """Compare two version strings using the proper ecosystem semantics."""
    kind = _select_comparator(range_type, ecosystem)
    if kind == "dpkg":
        return compare_dpkg(v1, v2)
    if kind == "rpm":
        return compare_rpm(v1, v2)
    if kind == "apk":
        return compare_apk(v1, v2)
    if kind == "pep440":
        return compare_pep440(v1, v2)
    if kind == "maven":
        return compare_maven(v1, v2)
    if kind == "windows":
        return compare_windows_build(v1, v2)
    return compare_semver(v1, v2)


@dataclass(frozen=True)
class VersionRangeInput:
    """Pure version-range bounds extracted from ``KbAffectedPackage``."""

    range_type: str
    ecosystem: str
    introduced_version: str | None = None
    fixed_version: str | None = None
    last_affected_version: str | None = None
    status: str = "affected"


def is_version_in_affected_range(
    installed_version: str,
    pkg_range: VersionRangeInput,
) -> RangeCheckVerdict:
    """Evaluate whether ``installed_version`` falls within an advisory's affected bounds.

    Rules follow OSV & vendor security-tracker semantics:
    - ``status == 'unaffected'`` -> ``not_vulnerable`` (distro explicitly confirms not affected)
    - ``introduced_version`` is inclusive lower bound (``'0'`` matches all versions from start)
    - ``fixed_version`` is exclusive upper bound (``installed < fixed`` -> vulnerable,
      ``installed >= fixed`` -> not vulnerable)
    - ``last_affected_version`` is inclusive upper bound when ``fixed_version`` is absent
      (``installed <= last_affected`` -> vulnerable, ``installed > last_affected`` -> not vulnerable)
    - Unbounded ``status == 'affected'`` or ``status == 'wont_fix'`` with no upper fix bound
      matches if lower bound passes (or no lower bound was set).
    """
    status = (pkg_range.status or "affected").strip().lower()
    if status == "unaffected":
        return "not_vulnerable"

    inst = (installed_version or "").strip()
    if not inst:
        return "indeterminate"

    rt = pkg_range.range_type
    eco = pkg_range.ecosystem
    intro = (pkg_range.introduced_version or "").strip() or None
    fixed = (pkg_range.fixed_version or "").strip() or None
    last_aff = (pkg_range.last_affected_version or "").strip() or None

    # Handle GIT commit ranges conservatively (cannot order raw SHA hashes numerically)
    if rt.upper() == "GIT" and intro != "0":
        if fixed and inst == fixed:
            return "not_vulnerable"
        return "indeterminate"

    # Lower bound check
    if intro is not None and intro != "0":
        if compare_ecosystem_version(rt, eco, inst, intro) < 0:
            return "not_vulnerable"

    # Fixed bound (exclusive upper bound: installed < fixed)
    if fixed is not None:
        if compare_ecosystem_version(rt, eco, inst, fixed) < 0:
            return "vulnerable"
        return "not_vulnerable"

    # Last affected bound (inclusive upper bound: installed <= last_affected)
    if last_aff is not None:
        if compare_ecosystem_version(rt, eco, inst, last_aff) <= 0:
            return "vulnerable"
        return "not_vulnerable"

    # Vendor explicitly marked affected or won't fix across this branch with no fix yet
    if status in ("affected", "wont_fix"):
        return "vulnerable"

    return "indeterminate"
