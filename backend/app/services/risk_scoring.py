from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from typing import Any

from app.models.scan import FindingStatus

EXPRT_SCORE_MAP: dict[str, float] = {
    "CRITICAL": 95.0,
    "HIGH": 75.0,
    "MEDIUM": 50.0,
    "LOW": 25.0,
    "UNKNOWN": 0.0,
}

VPR_REF_PATTERN = re.compile(r"^vpr:(\d+(?:\.\d+)?)$", re.IGNORECASE)
EXPRT_REF_PATTERN = re.compile(r"^exprt:([A-Za-z0-9._-]+)$", re.IGNORECASE)
INSPECTOR_REF_PATTERN = re.compile(r"^inspector_score:(\d+(?:\.\d+)?)$", re.IGNORECASE)

CLOSED_SLA_STATUSES: frozenset[str] = frozenset(
    {
        FindingStatus.FIXED.value,
        FindingStatus.VERIFIED.value,
        FindingStatus.FALSE_POSITIVE.value,
        FindingStatus.RISK_ACCEPTED.value,
        FindingStatus.ACCEPTED_RISK.value,
    }
)


@dataclass(frozen=True)
class RiskScoringWeights:
    """Configurable per-tenant weights for composite finding risk scoring (0-100)."""

    cvss: float = 25.0
    epss: float = 20.0
    kev: float = 15.0
    vendor_score: float = 15.0
    asset_criticality: float = 15.0
    internet_exposure: float = 10.0

    def __post_init__(self) -> None:
        values = (
            self.cvss,
            self.epss,
            self.kev,
            self.vendor_score,
            self.asset_criticality,
            self.internet_exposure,
        )
        if any(v < 0 for v in values):
            raise ValueError("All risk scoring weights must be non-negative.")
        if sum(values) <= 0:
            raise ValueError("Sum of risk scoring weights must be strictly positive.")

    @property
    def total(self) -> float:
        return (
            self.cvss
            + self.epss
            + self.kev
            + self.vendor_score
            + self.asset_criticality
            + self.internet_exposure
        )

    def normalized_ratios(self) -> dict[str, float]:
        denom = self.total
        return {
            "cvss": self.cvss / denom,
            "epss": self.epss / denom,
            "kev": self.kev / denom,
            "vendor_score": self.vendor_score / denom,
            "asset_criticality": self.asset_criticality / denom,
            "internet_exposure": self.internet_exposure / denom,
        }


DEFAULT_RISK_WEIGHTS = RiskScoringWeights()


@dataclass(frozen=True)
class SlaPolicy:
    """Tenant SLA remediation deadlines (in days from first_seen_at) per risk tier."""

    critical_days: int = 7
    high_days: int = 14
    medium_days: int = 30
    low_days: int = 90
    kev_sla_override: bool = True

    def __post_init__(self) -> None:
        if (
            self.critical_days < 1
            or self.high_days < 1
            or self.medium_days < 1
            or self.low_days < 1
        ):
            raise ValueError("All SLA day thresholds must be at least 1 day.")


DEFAULT_SLA_POLICY = SlaPolicy()


@dataclass(frozen=True)
class VendorScoreInput:
    """Vendor-specific prioritization rating (Tenable VPR, AWS Inspector score, CrowdStrike ExPRT, etc.)."""

    source: str
    label: str
    raw_value: float | str


@dataclass(frozen=True)
class RiskScoreInputs:
    """Complete input vector for the pure Kavach risk scoring function."""

    cvss_score: float | None = None
    cvss_status: str | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    is_kev: bool = False
    kev_due_date: date | None = None
    vendor_scores: tuple[VendorScoreInput, ...] = ()
    asset_criticality: int = 3
    internet_exposed: bool = False


@dataclass(frozen=True)
class RiskFactorBreakdown:
    """Transparent per-factor contribution explaining how the 0-100 risk score was computed."""

    factor: str
    label: str
    raw_value: str
    normalized_score: float
    weight: float
    effective_weight_pct: float
    contribution: float
    available: bool
    explanation: str
    excluded: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "factor": self.factor,
            "label": self.label,
            "raw_value": self.raw_value,
            "normalized_score": self.normalized_score,
            "weight": self.weight,
            "effective_weight_pct": self.effective_weight_pct,
            "contribution": self.contribution,
            "available": self.available,
            "excluded": self.excluded,
            "explanation": self.explanation,
        }


@dataclass(frozen=True)
class RiskScoreResult:
    """Computed 0-100 risk score, derived risk tier, and full factor-by-factor breakdown."""

    score: float
    tier: str
    factors: tuple[RiskFactorBreakdown, ...]
    vendor_scores_used: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "tier": self.tier,
            "factors": [f.to_dict() for f in self.factors],
            "vendor_scores": list(self.vendor_scores_used),
        }


def risk_tier_for_score(score: float) -> str:
    """Map a 0-100 composite risk score to its operational priority tier."""
    if score >= 80.0:
        return "critical"
    if score >= 60.0:
        return "high"
    if score >= 40.0:
        return "medium"
    return "low"


def normalize_vendor_score(item: VendorScoreInput) -> tuple[float, str]:
    """Normalize a vendor threat score (VPR, Inspector score, CrowdStrike ExPRT, etc.) to 0-100."""
    raw = item.raw_value
    if isinstance(raw, str):
        cleaned = raw.strip().upper()
        if cleaned in EXPRT_SCORE_MAP:
            return EXPRT_SCORE_MAP[cleaned], f"{item.label} {cleaned}"
        try:
            numeric = float(cleaned)
        except ValueError:
            return 0.0, f"{item.label} {raw}"
    else:
        numeric = float(raw)

    if numeric < 0:
        numeric = 0.0

    # VPR, AWS Inspector score, and most CVSS-aligned vendor scores use 0-10 scale
    if numeric <= 10.0:
        normalized = min(100.0, round(numeric * 10.0, 2))
        return normalized, f"{item.label} {numeric:.1f}/10"
    normalized = min(100.0, round(numeric, 2))
    return normalized, f"{item.label} {numeric:.1f}/100"


def extract_vendor_scores(
    *,
    references: Iterable[str] = (),
    finding_sources: Sequence[Any] = (),
) -> tuple[VendorScoreInput, ...]:
    """Extract normalized vendor threat score inputs from Vulnerability.references and FindingSource rows."""
    extracted: list[VendorScoreInput] = []
    seen_keys: set[tuple[str, str]] = set()

    for ref in references or ():
        text = str(ref).strip()
        vpr_match = VPR_REF_PATTERN.match(text)
        if vpr_match:
            val = float(vpr_match.group(1))
            key = ("tenable", f"vpr:{val:.1f}")
            if key not in seen_keys:
                seen_keys.add(key)
                extracted.append(
                    VendorScoreInput(source="tenable", label="Tenable VPR", raw_value=val)
                )
            continue
        exprt_match = EXPRT_REF_PATTERN.match(text)
        if exprt_match:
            rating = exprt_match.group(1).upper()
            key = ("crowdstrike", f"exprt:{rating}")
            if key not in seen_keys:
                seen_keys.add(key)
                extracted.append(
                    VendorScoreInput(
                        source="crowdstrike", label="CrowdStrike ExPRT", raw_value=rating
                    )
                )
            continue
        insp_match = INSPECTOR_REF_PATTERN.match(text)
        if insp_match:
            val = float(insp_match.group(1))
            key = ("aws_inspector", f"inspector:{val:.1f}")
            if key not in seen_keys:
                seen_keys.add(key)
                extracted.append(
                    VendorScoreInput(source="aws_inspector", label="AWS Inspector", raw_value=val)
                )

    source_labels = {
        "tenable": "Tenable VPR",
        "aws_inspector": "AWS Inspector",
        "crowdstrike": "CrowdStrike ExPRT",
        "microsoft_defender": "Defender Score",
    }
    for row in finding_sources or ():
        score_val = getattr(row, "source_score", None)
        if score_val is None:
            continue
        src = str(getattr(row, "source", "vendor") or "vendor").strip().lower()
        label = source_labels.get(src, f"{src.replace('_', ' ').title()} Score")
        # Avoid duplicate if identical source+value already captured from references
        key = (src, f"{float(score_val):.1f}")
        if key not in seen_keys and not any(k[0] == src for k in seen_keys):
            seen_keys.add(key)
            extracted.append(VendorScoreInput(source=src, label=label, raw_value=float(score_val)))

    return tuple(extracted)


def compute_finding_risk_score(
    inputs: RiskScoreInputs,
    weights: RiskScoringWeights | None = None,
) -> RiskScoreResult:
    """Pure, deterministic 0-100 risk scoring function with full factor breakdown.

    Inputs:
    - ``cvss_score`` (0.0-10.0)
    - ``epss_score`` (0.0-1.0, optional percentile)
    - ``is_kev`` (CISA Known Exploited Vulnerability boolean + optional due date)
    - ``vendor_scores`` (Tenable VPR, AWS Inspector score, CrowdStrike ExPRT, etc.)
    - ``asset_criticality`` (1-5 business tier)
    - ``internet_exposed`` (True/False)

    Each factor is normalized onto ``[0.0, 100.0]`` and multiplied by its normalized
    tenant weight so the contributions transparently sum to the final 0-100 score.
    """
    active_weights = weights or DEFAULT_RISK_WEIGHTS
    ratios = active_weights.normalized_ratios()

    # 1. CVSS Base Score (0-10 -> 0-100). When missing/pending/rejected, exclude explicitly.
    cvss_status_l = (inputs.cvss_status or "").strip().lower()
    if inputs.cvss_score is not None and cvss_status_l != "rejected":
        clamped_cvss = max(0.0, min(10.0, float(inputs.cvss_score)))
        cvss_norm = round(clamped_cvss * 10.0, 2)
        cvss_raw = f"{clamped_cvss:.1f} / 10.0"
        cvss_avail = True
        cvss_excluded = False
        cvss_expl = (
            f"CVSS base score {clamped_cvss:.1f} scales to {cvss_norm:.0f}/100 technical severity."
        )
    elif cvss_status_l == "rejected":
        cvss_norm = 0.0
        cvss_raw = "Rejected"
        cvss_avail = False
        cvss_excluded = True
        cvss_expl = "CVE is rejected; CVSS factor is excluded and remaining weights are re-normalized to 100%."
    else:
        cvss_norm = 0.0
        cvss_raw = "CVSS pending"
        cvss_avail = False
        cvss_excluded = True
        cvss_expl = "CVSS pending — excluded from risk scoring and remaining weights are re-normalized to 100%."

    # 2. EPSS Exploit Prediction Scoring System (0.0-1.0 -> 0-100)
    if inputs.epss_score is not None:
        clamped_epss = max(0.0, min(1.0, float(inputs.epss_score)))
        epss_norm = round(clamped_epss * 100.0, 2)
        pct_text = (
            f" ({inputs.epss_percentile * 100.0:.1f}th pct)"
            if inputs.epss_percentile is not None
            else ""
        )
        epss_raw = f"{clamped_epss * 100.0:.1f}%{pct_text}"
        epss_avail = True
        epss_expl = f"EPSS estimates a {clamped_epss * 100.0:.1f}% probability of exploitation in the next 30 days{pct_text}."
    else:
        epss_norm = 0.0
        epss_raw = "Not available"
        epss_avail = False
        epss_expl = "No FIRST EPSS score available for this vulnerability yet."

    # 3. CISA KEV Active Exploitation Flag (True -> 100, False -> 0)
    if inputs.is_kev:
        kev_norm = 100.0
        due_str = f" (due {inputs.kev_due_date.isoformat()})" if inputs.kev_due_date else ""
        kev_raw = f"Yes — Active KEV{due_str}"
        kev_avail = True
        kev_expl = f"Listed in CISA Known Exploited Vulnerabilities catalog{due_str}; full KEV risk weight applied."
    else:
        kev_norm = 0.0
        kev_raw = "Not in CISA KEV"
        kev_avail = True
        kev_expl = "Not listed in the CISA KEV catalog."

    # 4. Vendor Threat Intelligence Scores (VPR, AWS Inspector, CrowdStrike ExPRT)
    vendor_entries: list[dict[str, Any]] = []
    if inputs.vendor_scores:
        best_vendor_norm = 0.0
        display_parts: list[str] = []
        best_label = ""
        for item in inputs.vendor_scores:
            norm_v, formatted = normalize_vendor_score(item)
            vendor_entries.append(
                {
                    "source": item.source,
                    "label": item.label,
                    "raw_value": str(item.raw_value),
                    "normalized_score": norm_v,
                }
            )
            display_parts.append(formatted)
            if norm_v >= best_vendor_norm:
                best_vendor_norm = norm_v
                best_label = formatted
        vendor_norm = round(best_vendor_norm, 2)
        vendor_raw = " · ".join(display_parts)
        vendor_avail = True
        vendor_expl = (
            f"Highest vendor threat rating is {best_label} ({vendor_norm:.0f}/100 normalized)."
        )
    else:
        vendor_norm = 0.0
        vendor_raw = "None reported"
        vendor_avail = False
        vendor_expl = "No vendor-specific threat score (Tenable VPR, Inspector score, or CrowdStrike ExPRT) attached."

    # 5. Asset Business Criticality (1-5 -> 20, 40, 60, 80, 100)
    clamped_crit = max(1, min(5, int(inputs.asset_criticality)))
    crit_norm = float(clamped_crit * 20)
    crit_raw = f"Tier {clamped_crit} / 5"
    crit_expl = (
        f"Asset business criticality tier {clamped_crit}/5 maps to {crit_norm:.0f}/100 impact."
    )

    # 6. Internet Exposure (True -> 100, False -> 0)
    if inputs.internet_exposed:
        exp_norm = 100.0
        exp_raw = "Internet-exposed"
        exp_expl = (
            "Asset is directly reachable from the public internet; full exposure weight applied."
        )
    else:
        exp_norm = 0.0
        exp_raw = "Internal only"
        exp_expl = "Asset is internal-only with no direct internet exposure."

    raw_specs = [
        (
            "cvss",
            "CVSS Base Score",
            cvss_raw,
            cvss_norm,
            active_weights.cvss,
            ratios["cvss"],
            cvss_avail,
            cvss_excluded,
            cvss_expl,
        ),
        (
            "epss",
            "EPSS Exploit Probability",
            epss_raw,
            epss_norm,
            active_weights.epss,
            ratios["epss"],
            epss_avail,
            False,
            epss_expl,
        ),
        (
            "kev",
            "CISA KEV Exploitation",
            kev_raw,
            kev_norm,
            active_weights.kev,
            ratios["kev"],
            kev_avail,
            False,
            kev_expl,
        ),
        (
            "vendor_score",
            "Vendor Threat Score",
            vendor_raw,
            vendor_norm,
            active_weights.vendor_score,
            ratios["vendor_score"],
            vendor_avail,
            False,
            vendor_expl,
        ),
        (
            "asset_criticality",
            "Asset Criticality",
            crit_raw,
            crit_norm,
            active_weights.asset_criticality,
            ratios["asset_criticality"],
            True,
            False,
            crit_expl,
        ),
        (
            "internet_exposure",
            "Internet Exposure",
            exp_raw,
            exp_norm,
            active_weights.internet_exposure,
            ratios["internet_exposure"],
            True,
            False,
            exp_expl,
        ),
    ]

    # Re-normalize remaining active weights whenever CVSS is explicitly excluded.
    active_weight_sum = sum(
        raw_w for _k, _l, _rv, _nv, raw_w, _r, _a, excl, _e in raw_specs if not excl
    )
    if active_weight_sum <= 0.0:
        active_weight_sum = 1.0

    factors: list[RiskFactorBreakdown] = []
    total_score = 0.0
    for key, label, raw_val, norm_val, raw_w, _ratio, avail, excl, expl in raw_specs:
        eff_ratio = 0.0 if excl else (raw_w / active_weight_sum)
        contribution = 0.0 if excl else round(norm_val * eff_ratio, 2)
        total_score += contribution
        factors.append(
            RiskFactorBreakdown(
                factor=key,
                label=label,
                raw_value=raw_val,
                normalized_score=norm_val,
                weight=round(raw_w, 2),
                effective_weight_pct=round(eff_ratio * 100.0, 1),
                contribution=contribution,
                available=avail,
                excluded=excl,
                explanation=expl,
            )
        )

    final_score = round(max(0.0, min(100.0, total_score)), 1)
    return RiskScoreResult(
        score=final_score,
        tier=risk_tier_for_score(final_score),
        factors=tuple(factors),
        vendor_scores_used=tuple(vendor_entries),
    )


def compute_sla_due(
    *,
    risk_score: float,
    first_seen_at: datetime,
    status: str,
    is_kev: bool = False,
    kev_due_date: date | None = None,
    sla_policy: SlaPolicy | None = None,
) -> datetime | None:
    """Compute the remediation SLA due timestamp from risk tier, first_seen_at, and CISA KEV due date.

    - Closed/suppressed findings (``fixed``, ``false_positive``, ``accepted_risk``) have no active SLA (``None``).
    - Active findings receive a deadline based on their risk tier (Critical/High/Medium/Low).
    - When ``is_kev`` is True with a ``kev_due_date`` and ``kev_sla_override`` is enabled,
      the SLA due date is capped at ``min(tier_sla_due, kev_due_date 23:59:59 UTC)``.
    """
    if (status or "").strip().lower() in CLOSED_SLA_STATUSES:
        return None

    policy = sla_policy or DEFAULT_SLA_POLICY
    tier = risk_tier_for_score(risk_score)
    days_by_tier = {
        "critical": policy.critical_days,
        "high": policy.high_days,
        "medium": policy.medium_days,
        "low": policy.low_days,
    }
    anchor = (
        first_seen_at if first_seen_at.tzinfo is not None else first_seen_at.replace(tzinfo=UTC)
    )
    computed_due = anchor + timedelta(days=days_by_tier[tier])

    if is_kev and kev_due_date is not None and policy.kev_sla_override:
        kev_deadline = datetime.combine(kev_due_date, time(23, 59, 59), tzinfo=UTC)
        return min(computed_due, kev_deadline)

    return computed_due
