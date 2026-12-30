"""Authoritative CVSS v3.1 & v4.0 calculator, vector parser, and adjusted scoring.

Rules enforced across KB ingestion, NVD enrichment, matching, and API serialization:
1. Authoritative CVSS is NVD base score and vector (v3.1, and v4.0 where present).
2. Fall back to a CNA or vendor score (clearly labelled with its source) when NVD has none.
3. Never invent or default a score; missing CVSS stays ``None`` with status ``"pending"``.
4. Rejected CVEs stay ``None`` with status ``"rejected"``.
5. Distro severity (Debian/Ubuntu/Red Hat/MSRC) is kept separate and never presented as CVSS.
6. Asset-context adjusted scores (v3.1 temporal/environmental and v4.0 threat/environmental)
   are always returned alongside the base score with explicit provenance.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from app.services.cvss_v4_lookup import CVSS40_LOOKUP, MAX_COMPOSED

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
    # Temporal
    "E": {
        "X": "Not Defined",
        "U": "Unproven",
        "P": "Proof-of-Concept",
        "F": "Functional",
        "H": "High",
    },
    "RL": {
        "X": "Not Defined",
        "O": "Official Fix",
        "T": "Temporary Fix",
        "W": "Workaround",
        "U": "Unavailable",
    },
    "RC": {"X": "Not Defined", "U": "Unknown", "R": "Reasonable", "C": "Confirmed"},
    # Environmental
    "CR": {"X": "Not Defined", "L": "Low", "M": "Medium", "H": "High"},
    "IR": {"X": "Not Defined", "L": "Low", "M": "Medium", "H": "High"},
    "AR": {"X": "Not Defined", "L": "Low", "M": "Medium", "H": "High"},
    "MAV": {"X": "Not Defined", "N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"},
    "MAC": {"X": "Not Defined", "L": "Low", "H": "High"},
    "MPR": {"X": "Not Defined", "N": "None", "L": "Low", "H": "High"},
    "MUI": {"X": "Not Defined", "N": "None", "R": "Required"},
    "MS": {"X": "Not Defined", "U": "Unchanged", "C": "Changed"},
    "MC": {"X": "Not Defined", "H": "High", "L": "Low", "N": "None"},
    "MI": {"X": "Not Defined", "H": "High", "L": "Low", "N": "None"},
    "MA": {"X": "Not Defined", "H": "High", "L": "Low", "N": "None"},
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
    "E": "Exploit Code Maturity",
    "RL": "Remediation Level",
    "RC": "Report Confidence",
    "CR": "Confidentiality Requirement",
    "IR": "Integrity Requirement",
    "AR": "Availability Requirement",
    "MAV": "Modified Attack Vector",
}

_V4_REQUIRED_KEYS = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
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
    "E": {"X": "Not Defined", "A": "Attacked", "P": "POC", "U": "Unreported"},
    "CR": {"X": "Not Defined", "H": "High", "M": "Medium", "L": "Low"},
    "IR": {"X": "Not Defined", "H": "High", "M": "Medium", "L": "Low"},
    "AR": {"X": "Not Defined", "H": "High", "M": "Medium", "L": "Low"},
    "MAV": {"X": "Not Defined", "N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"},
    "MAC": {"X": "Not Defined", "L": "Low", "H": "High"},
    "MAT": {"X": "Not Defined", "N": "None", "P": "Present"},
    "MPR": {"X": "Not Defined", "N": "None", "L": "Low", "H": "High"},
    "MUI": {"X": "Not Defined", "N": "None", "P": "Passive", "A": "Active"},
    "MVC": {"X": "Not Defined", "H": "High", "L": "Low", "N": "None"},
    "MVI": {"X": "Not Defined", "H": "High", "L": "Low", "N": "None"},
    "MVA": {"X": "Not Defined", "H": "High", "L": "Low", "N": "None"},
    "MSC": {"X": "Not Defined", "H": "High", "L": "Low", "N": "None"},
    "MSI": {"X": "Not Defined", "S": "Safety", "H": "High", "L": "Low", "N": "None"},
    "MSA": {"X": "Not Defined", "S": "Safety", "H": "High", "L": "Low", "N": "None"},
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
    "E": "Exploit Maturity",
    "CR": "Confidentiality Requirement",
    "IR": "Integrity Requirement",
    "AR": "Availability Requirement",
    "MAV": "Modified Attack Vector",
}

_AV_W = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC_W = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
_UI_W = {"N": 0.85, "R": 0.62}
_CIA_W = {"H": 0.56, "L": 0.22, "N": 0.0}

_V3_E_W = {"X": 1.0, "U": 0.91, "P": 0.94, "F": 0.97, "H": 1.0}
_V3_RL_W = {"X": 1.0, "O": 0.95, "T": 0.96, "W": 0.97, "U": 1.0}
_V3_RC_W = {"X": 1.0, "U": 0.92, "R": 0.96, "C": 1.0}
_V3_REQ_W = {"X": 1.0, "L": 0.5, "M": 1.0, "H": 1.5}

_V4_LEVELS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
    "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
    "UI": {"N": 0.0, "P": 0.1, "A": 0.2},
    "AC": {"L": 0.0, "H": 0.1},
    "AT": {"N": 0.0, "P": 0.1},
    "VC": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VI": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SC": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "IR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "AR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "E": {"U": 0.2, "P": 0.1, "A": 0.0},
}


@dataclass(frozen=True)
class CvssMetadata:
    """Authoritative CVSS record selected for a CVE or advisory."""

    status: str = "pending"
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


@dataclass(frozen=True)
class AdjustedCvssResult:
    """Base vs. asset-context-adjusted CVSS score with explicit provenance."""

    version: str
    base_score: float
    adjusted_score: float
    base_vector: str
    adjusted_vector: str
    provenance: dict[str, Any]
    breakdown: list[dict[str, str]]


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
    """Strictly validate a CVSS v3.1 base (plus optional temporal/env) vector string."""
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
    for key, val in metrics.items():
        if key in _V3_ALLOWED and val not in _V3_ALLOWED[key]:
            return False, None, f"Invalid value '{val}' for CVSS v3.1 metric '{key}'."
    return True, metrics, None


def validate_cvss_v40_vector(vector: str | None) -> tuple[bool, dict[str, str] | None, str | None]:
    """Strictly validate a CVSS v4.0 base (plus optional threat/env) vector string."""
    parsed = parse_cvss_vector(vector)
    if parsed is None:
        return False, None, "Vector must start with CVSS:4.0/ and contain KEY:VALUE tokens."
    version, metrics = parsed
    if version != "4.0":
        return False, None, f"Expected CVSS 4.0 vector, got {version}."
    for key in _V4_REQUIRED_KEYS:
        if key not in metrics:
            return False, None, f"Missing required CVSS v4.0 metric '{key}'."
        if metrics[key] not in _V4_ALLOWED[key]:
            return False, None, f"Invalid value '{metrics[key]}' for CVSS v4.0 metric '{key}'."
    for key, val in metrics.items():
        if key in _V4_ALLOWED and val not in _V4_ALLOWED[key]:
            return False, None, f"Invalid value '{val}' for CVSS v4.0 metric '{key}'."
    return True, metrics, None


def calculate_cvss_v31_base_score(vector: str | None) -> float | None:
    """Calculate the FIRST.org CVSS v3.1 Base Score from a vector string."""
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


def calculate_cvss_v31_temporal_score(vector: str | None) -> float | None:
    """Calculate CVSS v3.1 Temporal Score (applies E, RL, RC)."""
    base = calculate_cvss_v31_base_score(vector)
    parsed = parse_cvss_vector(vector)
    if base is None or parsed is None:
        return None
    _ver, m = parsed
    e_w = _V3_E_W.get(m.get("E", "X"), 1.0)
    rl_w = _V3_RL_W.get(m.get("RL", "X"), 1.0)
    rc_w = _V3_RC_W.get(m.get("RC", "X"), 1.0)
    return _roundup_v31(base * e_w * rl_w * rc_w)


def calculate_cvss_v31_environmental_score(vector: str | None) -> float | None:
    """Calculate CVSS v3.1 Environmental Score (CR/IR/AR, modified base metrics, E/RL/RC)."""
    ok, m, _err = validate_cvss_v31_vector(vector)
    if not ok or m is None:
        return None

    def _eff(mod_key: str, base_key: str) -> str:
        val = m.get(mod_key, "X")
        return m[base_key] if val == "X" else val

    ms = _eff("MS", "S")
    mc = _CIA_W[_eff("MC", "C")]
    mi = _CIA_W[_eff("MI", "I")]
    ma = _CIA_W[_eff("MA", "A")]
    cr = _V3_REQ_W.get(m.get("CR", "X"), 1.0)
    ir = _V3_REQ_W.get(m.get("IR", "X"), 1.0)
    ar = _V3_REQ_W.get(m.get("AR", "X"), 1.0)

    miss = min(1.0 - ((1.0 - cr * mc) * (1.0 - ir * mi) * (1.0 - ar * ma)), 0.915)
    if ms == "U":
        m_impact = 6.42 * miss
    else:
        m_impact = 7.52 * (miss - 0.029) - 3.25 * ((miss * 0.9731 - 0.02) ** 13)
    if m_impact <= 0.0:
        return 0.0

    pr = (_PR_C if ms == "C" else _PR_U)[_eff("MPR", "PR")]
    m_expl = (
        8.22 * _AV_W[_eff("MAV", "AV")] * _AC_W[_eff("MAC", "AC")] * pr * _UI_W[_eff("MUI", "UI")]
    )
    e_w = _V3_E_W.get(m.get("E", "X"), 1.0)
    rl_w = _V3_RL_W.get(m.get("RL", "X"), 1.0)
    rc_w = _V3_RC_W.get(m.get("RC", "X"), 1.0)
    raw = min(m_impact + m_expl, 10.0) if ms == "U" else min(1.08 * (m_impact + m_expl), 10.0)
    return _roundup_v31(_roundup_v31(raw) * e_w * rl_w * rc_w)


def _v4_eff(m: dict[str, str], key: str) -> str:
    mod_map = {
        "AV": "MAV",
        "AC": "MAC",
        "AT": "MAT",
        "PR": "MPR",
        "UI": "MUI",
        "VC": "MVC",
        "VI": "MVI",
        "VA": "MVA",
        "SC": "MSC",
        "SI": "MSI",
        "SA": "MSA",
    }
    if key in mod_map:
        mv = m.get(mod_map[key], "X")
        if mv != "X":
            return mv
    val = m.get(key, "X")
    if key in ("E",) and val == "X":
        return "A"
    if key in ("CR", "IR", "AR") and val == "X":
        return "H"
    return val


def _v4_macro_vector(m: dict[str, str]) -> str:
    av, pr, ui = _v4_eff(m, "AV"), _v4_eff(m, "PR"), _v4_eff(m, "UI")
    ac, at = _v4_eff(m, "AC"), _v4_eff(m, "AT")
    vc, vi, va = _v4_eff(m, "VC"), _v4_eff(m, "VI"), _v4_eff(m, "VA")
    sc, si, sa = _v4_eff(m, "SC"), _v4_eff(m, "SI"), _v4_eff(m, "SA")
    msi, msa = m.get("MSI", "X"), m.get("MSA", "X")
    cr, ir, ar = _v4_eff(m, "CR"), _v4_eff(m, "IR"), _v4_eff(m, "AR")
    e = _v4_eff(m, "E")

    if av == "N" and pr == "N" and ui == "N":
        eq1 = "0"
    elif (
        (av == "N" or pr == "N" or ui == "N")
        and not (av == "N" and pr == "N" and ui == "N")
        and av != "P"
    ):
        eq1 = "1"
    else:
        eq1 = "2"

    eq2 = "0" if (ac == "L" and at == "N") else "1"

    if vc == "H" and vi == "H":
        eq3 = "0"
    elif not (vc == "H" and vi == "H") and (vc == "H" or vi == "H" or va == "H"):
        eq3 = "1"
    else:
        eq3 = "2"

    if msi == "S" or msa == "S":
        eq4 = "0"
    elif sc == "H" or si == "H" or sa == "H":
        eq4 = "1"
    else:
        eq4 = "2"

    if e == "A":
        eq5 = "0"
    elif e == "P":
        eq5 = "1"
    else:
        eq5 = "2"

    if (cr == "H" and vc == "H") or (ir == "H" and vi == "H") or (ar == "H" and va == "H"):
        eq6 = "0"
    else:
        eq6 = "1"

    return f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6}"


def _parse_max_vector(encoded: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for tok in encoded.strip("/").split("/"):
        if ":" in tok:
            k, v = tok.split(":", 1)
            out[k] = v
    return out


def _v4_max_vectors(eq: str, val: int, sub_val: int = 0) -> list[dict[str, str]]:
    raw = (
        MAX_COMPOSED["eq3"][val][sub_val]  # type: ignore[index]
        if eq == "eq3"
        else MAX_COMPOSED[eq][val]
    )
    return [_parse_max_vector(s) for s in raw]


def calculate_cvss_v40_score(vector: str | None) -> float | None:
    """Calculate the official FIRST.org CVSS v4.0 score via MacroVector lookup & interpolation."""
    ok, m, _err = validate_cvss_v40_vector(vector)
    if not ok or m is None:
        return None

    # Zero impact short-circuit per FIRST spec.
    if all(_v4_eff(m, k) == "N" for k in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0

    macro = _v4_macro_vector(m)
    value = CVSS40_LOOKUP.get(macro)
    if value is None:
        return None

    eq1, eq2, eq3, eq4, eq5, eq6 = (int(ch) for ch in macro)
    next_eq = [
        f"{eq1 + 1}{eq2}{eq3}{eq4}{eq5}{eq6}",
        f"{eq1}{eq2 + 1}{eq3}{eq4}{eq5}{eq6}",
        (
            f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6 + 1}"
            if (eq3 == 1 and eq6 == 0)
            else (
                f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}"
                if (eq3 == 0 and eq6 == 1)
                else f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}"
            )
        ),
        f"{eq1}{eq2}{eq3}{eq4 + 1}{eq5}{eq6}",
        f"{eq1}{eq2}{eq3}{eq4}{eq5 + 1}{eq6}",
    ]
    # Exact FIRST spec EQ3+EQ6 combined lower macrovectors
    if eq3 == 0 and eq6 == 0:
        cand_left = CVSS40_LOOKUP.get(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}")
        cand_right = CVSS40_LOOKUP.get(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
        lower_scores = [
            CVSS40_LOOKUP.get(next_eq[0]),
            CVSS40_LOOKUP.get(next_eq[1]),
            (
                max(cand_left, cand_right)
                if (cand_left is not None and cand_right is not None)
                else (cand_left or cand_right)
            ),
            CVSS40_LOOKUP.get(next_eq[3]),
            CVSS40_LOOKUP.get(next_eq[4]),
        ]
    elif eq3 == 1 and eq6 == 0:
        lower_scores = [
            CVSS40_LOOKUP.get(next_eq[0]),
            CVSS40_LOOKUP.get(next_eq[1]),
            CVSS40_LOOKUP.get(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}"),
            CVSS40_LOOKUP.get(next_eq[3]),
            CVSS40_LOOKUP.get(next_eq[4]),
        ]
    else:
        lower_scores = [CVSS40_LOOKUP.get(nv) for nv in next_eq]

    max_vecs = [
        _v4_max_vectors("eq1", eq1),
        _v4_max_vectors("eq2", eq2),
        _v4_max_vectors("eq3", eq3, eq6),
        _v4_max_vectors("eq4", eq4),
        _v4_max_vectors("eq5", eq5),
    ]
    eq_max_dist = [
        (eq1 + 1) * 0.1 if eq1 < 2 else 0.1,
        0.1,
        0.1,
        0.1,
        0.1,
    ]
    # Compute normalized proportional distance for each equivalence class.
    norm_distances: list[float] = []
    for idx, (mv_list, lower) in enumerate(zip(max_vecs, lower_scores, strict=True)):
        if lower is None:
            continue
        avail_diff = value - lower
        if avail_diff <= 0:
            continue
        best_dist: float | None = None
        for mv in mv_list:
            diffs = [
                _V4_LEVELS[k].get(_v4_eff(m, k), 0.0) - _V4_LEVELS[k].get(v, 0.0)
                for k, v in mv.items()
                if k in _V4_LEVELS
            ]
            if all(d >= 0 for d in diffs):
                total_d = sum(diffs)
                if best_dist is None or total_d < best_dist:
                    best_dist = total_d
        if best_dist is not None and eq_max_dist[idx] > 0:
            max_sev = max(eq_max_dist[idx], best_dist)
            norm_distances.append(avail_diff * (best_dist / max_sev))

    mean_dist = (sum(norm_distances) / len(norm_distances)) if norm_distances else 0.0
    adjusted = value - mean_dist
    return max(0.0, min(10.0, round(adjusted, 1)))


def compute_adjusted_cvss(
    vector: str | None,
    asset_context: dict[str, str] | None = None,
    *,
    base_source: str = "nvd",
) -> AdjustedCvssResult | None:
    """Compute base vs. context-adjusted CVSS score (v3.1 or v4.0) with full provenance."""
    parsed = parse_cvss_vector(vector)
    if parsed is None or vector is None:
        return None
    version, base_metrics = parsed
    ctx = {k.upper(): v.upper() for k, v in (asset_context or {}).items() if v}

    merged = dict(base_metrics)
    applied_overrides: dict[str, str] = {}
    allowed_keys = _V4_ALLOWED if version == "4.0" else _V3_ALLOWED
    for key in ("CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI", "E", "RL", "RC"):
        if key in ctx and key in allowed_keys and ctx[key] in allowed_keys[key]:
            merged[key] = ctx[key]
            applied_overrides[key] = ctx[key]

    adj_vector = f"CVSS:{version}/" + "/".join(f"{k}:{v}" for k, v in merged.items())
    if version == "4.0":
        base_score = calculate_cvss_v40_score(vector)
        adj_score = calculate_cvss_v40_score(adj_vector)
    else:
        base_score = calculate_cvss_v31_base_score(vector)
        adj_score = calculate_cvss_v31_environmental_score(adj_vector)

    if base_score is None or adj_score is None:
        return None

    return AdjustedCvssResult(
        version=version,
        base_score=base_score,
        adjusted_score=adj_score,
        base_vector=vector,
        adjusted_vector=adj_vector,
        provenance={
            "base_source": base_source,
            "base_vector": vector,
            "context_overrides": applied_overrides,
            "calculated_at": datetime.now(UTC).isoformat(),
        },
        breakdown=build_cvss_breakdown(adj_vector),
    )


def check_cvss_mismatch(
    *,
    version: str | None,
    vector: str | None,
    reported_score: float | None,
) -> tuple[float | None, bool]:
    """Compare reported base score against calculated CVSS v3.1 or v4.0 score."""
    if not vector:
        return None, False
    if version == "3.1":
        calc = calculate_cvss_v31_base_score(vector)
    elif version == "4.0":
        calc = calculate_cvss_v40_score(vector)
    else:
        return None, False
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
    """Select authoritative CVSS from an NVD CVE 2.0 ``cve`` object (NVD > CNA > pending)."""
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
