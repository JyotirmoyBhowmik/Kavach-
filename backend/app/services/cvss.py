"""Single authoritative CVSS v3.1 calculator, vector parser/validator, and source selector.

Rules enforced across KB ingestion, NVD enrichment, matching, and API serialization:
1. Authoritative CVSS is NVD base score and vector (v3.1, and v4.0 where present).
2. Fall back to a CNA or vendor score (clearly labelled with its source) when NVD has none.
3. Never invent or default a score; missing CVSS stays ``None`` with status ``"pending"``.
4. Rejected CVEs stay ``None`` with status ``"rejected"``.
5. Distro severity (Debian/Ubuntu/Red Hat/MSRC) is kept separate and never presented as CVSS.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

CVSS_PENDING_LABEL = "CVSS pending"
CVSS_REJECTED_LABEL = "Rejected"

_V3_REQUIRED_KEYS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_V3_ALLOWED: dict[str, dict[str, str]] = {
    "AV": {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"},
    "AC": {"L": "Low", "H": "High"},
    "PR": {"N": "None", "L": "Low", "H": "High"},
    "UI": {"N": "None", "R": "Required"},
    "S": {"U": "Unchanged", "C": "Changed"},
    "C": {"H": "High", "L": "Low", "N": "None"},
    "I": {"H": "High", "L": "Low", "N": "None"},
    "A": {"H": "High", "L": "Low", "N": "None"},
}
_V3_LABELS: dict[str, str] = {
    "AV": "Attack Vector",
    "AC": "Attack Complexity",
    "PR": "Privileges Required",
    "UI": "User Interaction",
    "S": "Scope",
    "C": "Confidentiality Impact",
    "I": "Integrity Impact",
    "A": "Availability Impact",
}

_V4_ALLOWED: dict[str, dict[str, str]] = {
    "AV": {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"},
    "AC": {"L": "Low", "H": "High"},
    "AT": {"N": "None", "P": "Present"},
    "PR": {"N": "None", "L": "Low", "H": "High"},
    "UI": {"N": "None", "P": "Passive", "A": "Active"},
    "VC": {"H": "High", "L": "Low", "N": "None"},
    "VI": {"H": "High", "L": "Low", "N": "None"},
    "VA": {"H": "High", "L": "Low", "N": "None"},
    "SC": {"H": "High", "L": "Low", "N": "None"},
    "SI": {"H": "High", "L": "Low", "N": "None"},
    "SA": {"H": "High", "L": "Low", "N": "None"},
}
_V4_LABELS: dict[str, str] = {
    "AV": "Attack Vector",
    "AC": "Attack Complexity",
    "AT": "Attack Requirements",
    "PR": "Privileges Required",
    "UI": "User Interaction",
    "VC": "Vulnerable System Confidentiality",
    "VI": "Vulnerable System Integrity",
    "VA": "Vulnerable System Availability",
    "SC": "Subsequent System Confidentiality",
    "SI": "Subsequent System Integrity",
    "SA": "Subsequent System Availability",
}

_AV_W = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC_W = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
_UI_W = {"N": 0.85, "R": 0.62}
_CIA_W = {"H": 0.56, "L": 0.22, "N": 0.0}


@dataclass(frozen=True)
class CvssMetadata:
    """Authoritative CVSS record selected for a CVE or advisory."""

    status: str = "pending"  # "scored" | "pending" | "rejected"
    version: str | None = None
    vector: str | None = None
    base_score: float | None = None
    source: str | None = None
    retrieved_at: datetime | None = None
    calculated_score: float | None = None
    mismatch: bool = False
    v4_score: float | None = None
    v4_vector: str | None = None
    base_severity: str | None = None


def _roundup_v31(value: float) -> float:
    """Exact FIRST.org CVSS v3.1 Roundup function avoiding IEEE-754 drift."""
    int_input = round(value * 100000)
    return (
        int_input / 100000.0
        if int_input % 10000 == 0
        else (math.floor(int_input / 10000) + 1) / 10.0
    )


def _clamp_score(raw: Any) -> float | None:
    if raw is None:
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None
    return round(val, 1) if 0.0 <= val <= 10.0 else None


def parse_cvss_vector(vector: str | None) -> tuple[str, dict[str, str]] | None:
    """Parse a CVSS v3.0/v3.1/v4.0 vector string into ``(version, metrics_dict)``."""
    if not vector or not isinstance(vector, str):
        return None
    parts = vector.strip().split("/")
    if not parts or not parts[0].startswith("CVSS:"):
        return None
    version = parts[0][5:].strip()
    if version not in ("3.0", "3.1", "4.0"):
        return None
    metrics: dict[str, str] = {}
    for token in parts[1:]:
        if ":" not in token:
            return None
        k, v = (s.strip().upper() for s in token.split(":", 1))
        if not k or not v or k in metrics:
            return None
        metrics[k] = v
    return version, metrics


def validate_cvss_v31_vector(vector: str | None) -> tuple[bool, dict[str, str] | None, str | None]:
    """Strictly validate a CVSS v3.1 base vector string."""
    parsed = parse_cvss_vector(vector)
    if parsed is None:
        return False, None, "Vector must start with CVSS:3.1/ and contain KEY:VALUE tokens."
    version, metrics = parsed
    if version != "3.1":
        return False, None, f"Expected CVSS 3.1 vector, got {version}."
    for key in _V3_REQUIRED_KEYS:
        if key not in metrics:
            return False, None, f"Missing required CVSS v3.1 metric '{key}'."
        if metrics[key] not in _V3_ALLOWED[key]:
            return False, None, f"Invalid value '{metrics[key]}' for CVSS v3.1 metric '{key}'."
    return True, metrics, None


def calculate_cvss_v31_base_score(vector: str | None) -> float | None:
    """Calculate the FIRST.org CVSS v3.1 Base Score from a vector string, or ``None`` if invalid."""
    ok, m, _err = validate_cvss_v31_vector(vector)
    if not ok or m is None:
        return None
    scope = m["S"]
    pr = (_PR_C if scope == "C" else _PR_U)[m["PR"]]
    iss = 1.0 - ((1.0 - _CIA_W[m["C"]]) * (1.0 - _CIA_W[m["I"]]) * (1.0 - _CIA_W[m["A"]]))
    impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    exploitability = 8.22 * _AV_W[m["AV"]] * _AC_W[m["AC"]] * pr * _UI_W[m["UI"]]
    if impact <= 0.0:
        return 0.0
    raw = (
        min(impact + exploitability, 10.0)
        if scope == "U"
        else min(1.08 * (impact + exploitability), 10.0)
    )
    return _roundup_v31(raw)


def check_cvss_mismatch(
    *,
    version: str | None,
    vector: str | None,
    reported_score: float | None,
) -> tuple[float | None, bool]:
    """Compare reported base score against calculated CVSS v3.1 score (v4.0 math is not approximated)."""
    if version != "3.1" or not vector:
        return None, False
    calc = calculate_cvss_v31_base_score(vector)
    if calc is None or reported_score is None:
        return calc, False
    return calc, abs(round(reported_score, 1) - round(calc, 1)) > 0.0


def build_cvss_breakdown(vector: str | None) -> list[dict[str, str]]:
    """Return human-readable metric breakdown entries for a CVSS v3.0/v3.1/v4.0 vector."""
    parsed = parse_cvss_vector(vector)
    if parsed is None:
        return []
    version, metrics = parsed
    labels, allowed = (_V4_LABELS, _V4_ALLOWED) if version == "4.0" else (_V3_LABELS, _V3_ALLOWED)
    return [
        {
            "metric": k,
            "label": label,
            "code": metrics[k],
            "value": allowed[k].get(metrics[k], metrics[k]),
        }
        for k, label in labels.items()
        if k in metrics
    ]


def format_cvss_display(score: float | None, status: str | None = None) -> str:
    """Format CVSS for API/UI display: never render missing CVSS as 0."""
    if (status or "").strip().lower() == "rejected":
        return CVSS_REJECTED_LABEL
    return CVSS_PENDING_LABEL if score is None else f"{float(score):.1f}"


def normalize_nvd_metric_source(raw_source: str | None, metric_type: str | None = None) -> str:
    """Label NVD vs CNA/ADP metric sources transparently."""
    src = (raw_source or "").strip().lower()
    if src in ("nvd@nist.gov", "nvd") or (
        not src and (metric_type or "").strip().lower() == "primary"
    ):
        return "nvd"
    if src.startswith(("cna:", "vendor:")) or src in ("osv", "ghsa"):
        return src[:64]
    if src:
        return f"cna:{src.split('@', 1)[0]}"[:64]
    return "cna:unknown"


def cvss_source_rank(source: str | None) -> int:
    """Authority rank for merging CVSS scores (higher wins; never let CNA overwrite NVD)."""
    src = (source or "").strip().lower()
    if src in ("nvd", "nvd@nist.gov"):
        return 100
    if src.startswith("cna:"):
        return 60
    if src.startswith("vendor:") or src in ("redhat", "rocky", "msrc"):
        return 50
    if src in ("osv", "ghsa"):
        return 30
    return 10 if src else 0


def should_replace_cvss(
    *,
    existing_source: str | None,
    existing_score: float | None,
    existing_status: str | None,
    new_source: str | None,
    new_score: float | None,
    new_status: str | None = None,
) -> bool:
    """Single rule governing whether incoming CVSS replaces existing CVSS."""
    if (new_status or "").strip().lower() == "rejected":
        return (
            cvss_source_rank(new_source) >= cvss_source_rank(existing_source)
            or existing_status != "rejected"
        )
    if new_score is None:
        return False
    if existing_score is None or (existing_status or "").strip().lower() == "pending":
        return True
    new_rank, old_rank = cvss_source_rank(new_source), cvss_source_rank(existing_source)
    return False if (old_rank >= 100 and new_rank < 100) else new_rank >= old_rank


def _extract_metric_entry(entry: dict[str, Any], default_version: str) -> dict[str, Any] | None:
    cvss_data = entry.get("cvssData") if isinstance(entry.get("cvssData"), dict) else {}
    score = _clamp_score(cvss_data.get("baseScore"))
    vector = str(cvss_data.get("vectorString") or "").strip()[:128] or None
    if score is None and vector is None:
        return None
    source = normalize_nvd_metric_source(entry.get("source"), entry.get("type"))
    return {
        "version": str(cvss_data.get("version") or default_version).strip() or default_version,
        "score": score,
        "vector": vector,
        "source": source,
        "base_severity": str(cvss_data.get("baseSeverity") or entry.get("baseSeverity") or "")
        .strip()
        .lower()
        or None,
        "is_nvd": source == "nvd",
        "is_primary": str(entry.get("type") or "").strip().lower() == "primary",
    }


def select_authoritative_nvd_cvss(
    cve_obj: dict[str, Any],
    *,
    retrieved_at: datetime | None = None,
) -> CvssMetadata:
    """Select authoritative CVSS from an NVD CVE 2.0 ``cve`` object (NVD v3.1/v4.0 > CNA > pending)."""
    ts = retrieved_at or datetime.now(UTC)
    if str(cve_obj.get("vulnStatus") or "").strip().lower() == "rejected":
        return CvssMetadata(status="rejected", retrieved_at=ts)

    metrics = cve_obj.get("metrics") if isinstance(cve_obj.get("metrics"), dict) else {}
    by_version: dict[str, list[dict[str, Any]]] = {"3.1": [], "4.0": [], "3.0": []}
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV40", "4.0"), ("cvssMetricV30", "3.0")):
        for entry in metrics.get(key) or []:
            if (
                isinstance(entry, dict)
                and (parsed := _extract_metric_entry(entry, ver)) is not None
            ):
                by_version[ver].append(parsed)

    def _pick_nvd(entries: list[dict[str, Any]]) -> dict[str, Any] | None:
        return next((e for e in entries if e["is_nvd"] and e["score"] is not None), None)

    def _pick_cna(entries: list[dict[str, Any]]) -> dict[str, Any] | None:
        return next(
            (e for e in entries if not e["is_nvd"] and e["is_primary"] and e["score"] is not None),
            next((e for e in entries if not e["is_nvd"] and e["score"] is not None), None),
        )

    v4_chosen = _pick_nvd(by_version["4.0"]) or _pick_cna(by_version["4.0"])
    v4_score = v4_chosen["score"] if v4_chosen else None
    v4_vector = v4_chosen["vector"] if v4_chosen else None

    chosen = next((m for ver in ("3.1", "4.0", "3.0") if (m := _pick_nvd(by_version[ver]))), None)
    if chosen is None:
        chosen = next(
            (m for ver in ("3.1", "4.0", "3.0") if (m := _pick_cna(by_version[ver]))), None
        )
    if chosen is None:
        return CvssMetadata(
            status="pending", retrieved_at=ts, v4_score=v4_score, v4_vector=v4_vector
        )

    calc, mismatch = check_cvss_mismatch(
        version=chosen["version"],
        vector=chosen["vector"],
        reported_score=chosen["score"],
    )
    return CvssMetadata(
        status="scored",
        version=chosen["version"],
        vector=chosen["vector"],
        base_score=chosen["score"],
        source=chosen["source"],
        retrieved_at=ts,
        calculated_score=calc,
        mismatch=mismatch,
        v4_score=v4_score,
        v4_vector=v4_vector,
        base_severity=chosen["base_severity"],
    )


def vendor_cvss_metadata(
    *,
    score: float | None,
    vector: str | None,
    source: str,
    retrieved_at: datetime | None = None,
) -> CvssMetadata:
    """Build CVSS metadata for vendor/OSV advisories without ever inventing a score."""
    ts = retrieved_at or datetime.now(UTC)
    clamped = _clamp_score(score)
    if clamped is None:
        return CvssMetadata(status="pending", retrieved_at=ts)
    parsed = parse_cvss_vector(vector)
    version = parsed[0] if parsed else None
    calc, mismatch = check_cvss_mismatch(version=version, vector=vector, reported_score=clamped)
    return CvssMetadata(
        status="scored",
        version=version,
        vector=vector.strip()[:128] if vector else None,
        base_score=clamped,
        source=source[:64],
        retrieved_at=ts,
        calculated_score=calc,
        mismatch=mismatch,
    )
