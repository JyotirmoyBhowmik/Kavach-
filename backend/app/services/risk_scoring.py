"""Exploit- and context-aware finding risk scoring with full factor explanations.

Supports:
- CISA KEV (including ``known_ransomware_use`` flag and due date)
- FIRST EPSS (score, percentile, optional 30-day trend delta)
- Public exploit indicators (Exploit-DB, Nuclei, Metasploit) with ``source`` & ``retrieved_at``
- Vendor threat ratings (Tenable VPR, AWS Inspector, CrowdStrike ExPRT)
- Agent runtime context (service running, listening ports, public bind, host role tags)
- Compensating controls (EDR active, firewall active)
- Business criticality & internet exposure

Every optional factor is explicitly excluded (and remaining weights re-normalized to 100%)
whenever its evidence is missing — preserving exact backwards compatibility and never
inventing evidence.
"""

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
PUBLIC_BIND_PREFIXES: tuple[str, ...] = ("0.0.0.0:", "[::]:", ":::", "*:")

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
class ExploitIndicator:
    """Single public-exploit indicator from an open source (never invented)."""

    source: str  # e.g. "exploit_db", "nuclei", "metasploit"
    identifier: str  # e.g. "EDB-51234", "CVE-2024-3094.yaml"
    retrieved_at: datetime | None = None
    url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "identifier": self.identifier,
            "retrieved_at": self.retrieved_at.isoformat() if self.retrieved_at else None,
            "url": self.url,
        }


@dataclass(frozen=True)
class RuntimeContextInput:
    """Endpoint runtime & compensating-control telemetry collected by the agent."""

    service_running: bool | None = None
    listening_ports: tuple[str, ...] = ()
    public_interface_bound: bool | None = None
    host_role_tags: tuple[str, ...] = ()
    internet_exposed_from_cloud: bool | None = None
    edr_active: bool | None = None
    firewall_active: bool | None = None

    @property
    def is_public_bind(self) -> bool | None:
        if self.public_interface_bound is not None:
            return self.public_interface_bound
        if not self.listening_ports:
            return None
        return any(port.strip().startswith(PUBLIC_BIND_PREFIXES) for port in self.listening_ports)

    @property
    def has_runtime_signal(self) -> bool:
        return (
            self.service_running is not None
            or len(self.listening_ports) > 0
            or self.public_interface_bound is not None
        )

    @property
    def has_control_signal(self) -> bool:
        return self.edr_active is not None or self.firewall_active is not None


@dataclass(frozen=True)
class RiskScoringWeights:
    """Configurable per-tenant weights for composite finding risk scoring (0-100)."""

    cvss: float = 25.0
    epss: float = 20.0
    kev: float = 15.0
    vendor_score: float = 15.0
    asset_criticality: float = 15.0
    internet_exposure: float = 10.0
    public_exploit: float = 12.0
    runtime_context: float = 18.0
    compensating_controls: float = 10.0

    def __post_init__(self) -> None:
        values = (
            self.cvss,
            self.epss,
            self.kev,
            self.vendor_score,
            self.asset_criticality,
            self.internet_exposure,
            self.public_exploit,
            self.runtime_context,
            self.compensating_controls,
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
            + self.public_exploit
            + self.runtime_context
            + self.compensating_controls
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
            "public_exploit": self.public_exploit / denom,
            "runtime_context": self.runtime_context / denom,
            "compensating_controls": self.compensating_controls / denom,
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
    """Vendor-specific prioritization rating (Tenable VPR, AWS Inspector, ExPRT, etc.)."""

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
    epss_trend_30d: float | None = None
    epss_retrieved_at: datetime | None = None
    is_kev: bool = False
    kev_due_date: date | None = None
    kev_ransomware_use: str | None = None
    kev_retrieved_at: datetime | None = None
    exploit_indicators: tuple[ExploitIndicator, ...] = ()
    vendor_scores: tuple[VendorScoreInput, ...] = ()
    asset_criticality: int = 3
    internet_exposed: bool = False
    runtime_context: RuntimeContextInput | None = None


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
    source: str | None = None
    retrieved_at: str | None = None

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
            "source": self.source,
            "retrieved_at": self.retrieved_at,
        }


@dataclass(frozen=True)
class RiskScoreResult:
    """Computed 0-100 risk score, derived risk tier, ranked reasons, and factor breakdown."""

    score: float
    tier: str
    factors: tuple[RiskFactorBreakdown, ...]
    vendor_scores_used: tuple[dict[str, Any], ...] = ()
    reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "tier": self.tier,
            "reasons": list(self.reasons),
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
    """Normalize a vendor threat score (VPR, Inspector, CrowdStrike ExPRT) to 0-100."""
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
    """Extract normalized vendor threat scores from references and FindingSource rows."""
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
        key = (src, f"{float(score_val):.1f}")
        if key not in seen_keys and not any(k[0] == src for k in seen_keys):
            seen_keys.add(key)
            extracted.append(VendorScoreInput(source=src, label=label, raw_value=float(score_val)))

    return tuple(extracted)


def compute_finding_risk_score(
    inputs: RiskScoreInputs,
    weights: RiskScoringWeights | None = None,
) -> RiskScoreResult:
    """Pure, deterministic, exploit- and context-aware 0-100 risk scoring function."""
    active_weights = weights or DEFAULT_RISK_WEIGHTS
    reasons_ranked: list[tuple[float, str]] = []

    # 1. CVSS Base Score (0-10 -> 0-100). Excluded explicitly when missing or rejected.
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
        cvss_expl = (
            "CVE is rejected; CVSS factor is excluded and remaining weights are re-normalized."
        )
    else:
        cvss_norm = 0.0
        cvss_raw = "CVSS pending"
        cvss_avail = False
        cvss_excluded = True
        cvss_expl = (
            "CVSS pending — excluded from risk scoring and remaining weights are re-normalized."
        )

    # 2. EPSS (score 0-1, optional percentile and 30-day trend)
    epss_ts = inputs.epss_retrieved_at.isoformat() if inputs.epss_retrieved_at else None
    if inputs.epss_score is not None:
        clamped_epss = max(0.0, min(1.0, float(inputs.epss_score)))
        trend_boost = 0.0
        trend_str = ""
        if inputs.epss_trend_30d is not None:
            trend_val = float(inputs.epss_trend_30d)
            if trend_val > 0:
                trend_boost = min(15.0, trend_val * 50.0)
            trend_str = f", 30d {trend_val:+.2f}"
        epss_norm = round(min(100.0, clamped_epss * 100.0 + trend_boost), 2)
        pct_text = (
            f" ({inputs.epss_percentile * 100.0:.1f}th pct)"
            if inputs.epss_percentile is not None
            else ""
        )
        epss_raw = f"{clamped_epss * 100.0:.1f}%{pct_text}{trend_str}"
        epss_avail = True
        epss_expl = (
            f"EPSS estimates {clamped_epss * 100.0:.1f}% exploitation probability "
            f"in the next 30 days{pct_text}{trend_str}."
        )
    else:
        epss_norm = 0.0
        epss_raw = "Not available"
        epss_avail = False
        epss_expl = "No FIRST EPSS score available for this vulnerability yet."

    # 3. CISA KEV Active Exploitation Flag (+ known ransomware use boost)
    kev_ts = inputs.kev_retrieved_at.isoformat() if inputs.kev_retrieved_at else None
    ransomware_known = (inputs.kev_ransomware_use or "").strip().lower() == "known"
    if inputs.is_kev:
        kev_norm = 100.0
        due_str = f" (due {inputs.kev_due_date.isoformat()})" if inputs.kev_due_date else ""
        rw_str = " · known ransomware use" if ransomware_known else ""
        kev_raw = f"Yes — Active KEV{due_str}{rw_str}"
        kev_avail = True
        kev_expl = f"Listed in CISA KEV catalog{due_str}{rw_str}; full KEV risk weight applied."
    else:
        kev_norm = 0.0
        kev_raw = "Not in CISA KEV"
        kev_avail = True
        kev_expl = "Not listed in the CISA KEV catalog."

    # 4. Vendor Threat Intelligence Scores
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
        vendor_expl = "No vendor-specific threat score attached."

    # 5. Asset Business Criticality (1-5 -> 20..100)
    clamped_crit = max(1, min(5, int(inputs.asset_criticality)))
    crit_norm = float(clamped_crit * 20)
    crit_raw = f"Tier {clamped_crit} / 5"
    crit_expl = (
        f"Asset business criticality tier {clamped_crit}/5 maps to {crit_norm:.0f}/100 impact."
    )

    # 6. Internet Exposure (tag / cloud data overrides boolean if provided)
    rt = inputs.runtime_context
    effective_exposed = (
        rt.internet_exposed_from_cloud
        if rt is not None and rt.internet_exposed_from_cloud is not None
        else inputs.internet_exposed
    )
    if effective_exposed:
        exp_norm = 100.0
        exp_raw = "Internet-exposed"
        exp_expl = "Asset is directly reachable from the public internet."
    else:
        exp_norm = 0.0
        exp_raw = "Internal only"
        exp_expl = "Asset is internal-only with no direct internet exposure."

    # 7. Public Exploit Indicators (OPTIONAL — excluded when empty so no evidence is invented)
    if inputs.exploit_indicators:
        src_names = sorted({ind.source for ind in inputs.exploit_indicators})
        pub_norm = min(100.0, 60.0 + 20.0 * len(src_names))
        pub_raw = ", ".join(
            f"{ind.source}:{ind.identifier}" for ind in inputs.exploit_indicators[:4]
        )
        pub_avail = True
        pub_excl = False
        pub_source = ",".join(src_names)
        latest_ts = max(
            (ind.retrieved_at for ind in inputs.exploit_indicators if ind.retrieved_at),
            default=None,
        )
        pub_ts = latest_ts.isoformat() if latest_ts else None
        pub_expl = f"Public exploit/template evidence found in {', '.join(src_names)}."
    else:
        pub_norm = 0.0
        pub_raw = "No evidence provided"
        pub_avail = False
        pub_excl = True
        pub_source = None
        pub_ts = None
        pub_expl = "No public exploit indicator feed data present — excluded from scoring."

    # 8. Agent Runtime Context (OPTIONAL — excluded when agent did not report runtime state)
    rt_reason_parts: list[str] = []
    if rt is not None and rt.has_runtime_signal:
        rt_score = 10.0  # installed only baseline
        if rt.service_running is True:
            rt_score = max(rt_score, 60.0)
            rt_reason_parts.append("running as service")
        elif rt.service_running is False:
            rt_score = 10.0
            rt_reason_parts.append("service stopped / installed only")
        if rt.listening_ports:
            port_str = ", ".join(rt.listening_ports[:3])
            if rt.is_public_bind:
                rt_score = 100.0
                rt_reason_parts.append(f"listening on {port_str}")
            else:
                rt_score = max(rt_score, 70.0)
                rt_reason_parts.append(f"listening locally on {port_str}")
        elif rt.is_public_bind is True:
            rt_score = 100.0
            rt_reason_parts.append("bound to public interface")
        rt_norm = rt_score
        rt_raw = "; ".join(rt_reason_parts) or "Installed only"
        rt_avail = True
        rt_excl = False
        rt_expl = f"Agent runtime telemetry reports: {rt_raw}."
    else:
        rt_norm = 0.0
        rt_raw = "Not collected"
        rt_avail = False
        rt_excl = True
        rt_expl = "No agent runtime service/port telemetry — excluded from scoring."

    # 9. Compensating Controls (OPTIONAL — EDR / firewall reduce risk score when active)
    if rt is not None and rt.has_control_signal:
        active_controls: list[str] = []
        if rt.edr_active is True:
            active_controls.append("EDR active")
        if rt.firewall_active is True:
            active_controls.append("firewall active")
        if len(active_controls) == 2:
            ctrl_norm = 10.0
        elif len(active_controls) == 1:
            ctrl_norm = 45.0
        else:
            ctrl_norm = 100.0
        ctrl_raw = ", ".join(active_controls) if active_controls else "No active controls"
        ctrl_avail = True
        ctrl_excl = False
        ctrl_expl = f"Compensating controls: {ctrl_raw}."
    else:
        ctrl_norm = 0.0
        ctrl_raw = "Not collected"
        ctrl_avail = False
        ctrl_excl = True
        ctrl_expl = "No EDR/firewall check data — excluded from scoring."

    raw_specs: list[tuple[str, str, str, float, float, bool, bool, str, str | None, str | None]] = [
        (
            "cvss",
            "CVSS Base Score",
            cvss_raw,
            cvss_norm,
            active_weights.cvss,
            cvss_avail,
            cvss_excluded,
            cvss_expl,
            "nvd/cvss",
            None,
        ),
        (
            "epss",
            "EPSS Exploit Probability",
            epss_raw,
            epss_norm,
            active_weights.epss,
            epss_avail,
            False,
            epss_expl,
            "first_epss",
            epss_ts,
        ),
        (
            "kev",
            "CISA KEV Exploitation",
            kev_raw,
            kev_norm,
            active_weights.kev,
            kev_avail,
            False,
            kev_expl,
            "cisa_kev",
            kev_ts,
        ),
        (
            "vendor_score",
            "Vendor Threat Score",
            vendor_raw,
            vendor_norm,
            active_weights.vendor_score,
            vendor_avail,
            False,
            vendor_expl,
            "vendor",
            None,
        ),
        (
            "asset_criticality",
            "Asset Criticality",
            crit_raw,
            crit_norm,
            active_weights.asset_criticality,
            True,
            False,
            crit_expl,
            "asset",
            None,
        ),
        (
            "internet_exposure",
            "Internet Exposure",
            exp_raw,
            exp_norm,
            active_weights.internet_exposure,
            True,
            False,
            exp_expl,
            "asset_tags",
            None,
        ),
        (
            "public_exploit",
            "Public Exploit Indicators",
            pub_raw,
            pub_norm,
            active_weights.public_exploit,
            pub_avail,
            pub_excl,
            pub_expl,
            pub_source,
            pub_ts,
        ),
        (
            "runtime_context",
            "Agent Runtime Context",
            rt_raw,
            rt_norm,
            active_weights.runtime_context,
            rt_avail,
            rt_excl,
            rt_expl,
            "agent_runtime",
            None,
        ),
        (
            "compensating_controls",
            "Compensating Controls",
            ctrl_raw,
            ctrl_norm,
            active_weights.compensating_controls,
            ctrl_avail,
            ctrl_excl,
            ctrl_expl,
            "agent_checks",
            None,
        ),
    ]

    active_weight_sum = sum(
        raw_w for _k, _l, _rv, _nv, raw_w, _a, excl, _e, _s, _t in raw_specs if not excl
    )
    if active_weight_sum <= 0.0:
        active_weight_sum = 1.0

    factors: list[RiskFactorBreakdown] = []
    total_score = 0.0
    for key, label, raw_val, norm_val, raw_w, avail, excl, expl, src, ts in raw_specs:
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
                source=src,
                retrieved_at=ts,
            )
        )
        if not excl and contribution > 0:
            if key == "kev" and inputs.is_kev:
                tag = "KEV (known ransomware use)" if ransomware_known else "KEV"
                reasons_ranked.append((contribution, tag))
            elif key == "epss" and inputs.epss_score is not None:
                trend_note = (
                    f" ({inputs.epss_trend_30d:+.2f} 30d)"
                    if inputs.epss_trend_30d is not None
                    else ""
                )
                reasons_ranked.append((contribution, f"EPSS {inputs.epss_score:.2f}{trend_note}"))
            elif key == "public_exploit" and inputs.exploit_indicators:
                srcs = "/".join(sorted({i.source for i in inputs.exploit_indicators}))
                reasons_ranked.append((contribution, f"public exploit ({srcs})"))
            elif key == "runtime_context" and rt_reason_parts:
                for part in rt_reason_parts:
                    reasons_ranked.append((contribution, part))
            elif key == "internet_exposure" and effective_exposed:
                reasons_ranked.append((contribution, "internet-exposed"))
            elif key == "cvss" and inputs.cvss_score is not None:
                reasons_ranked.append((contribution, f"CVSS {inputs.cvss_score:.1f}"))

    reasons_ranked.sort(key=lambda pair: pair[0], reverse=True)
    final_score = round(max(0.0, min(100.0, total_score)), 1)
    return RiskScoreResult(
        score=final_score,
        tier=risk_tier_for_score(final_score),
        factors=tuple(factors),
        vendor_scores_used=tuple(vendor_entries),
        reasons=tuple(text for _c, text in reasons_ranked),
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
    """Compute the remediation SLA due timestamp from risk tier, first_seen_at, and KEV due date."""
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
