from __future__ import annotations

import math
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Any
from uuid import UUID

OPEN_RATING_STATUSES: frozenset[str] = frozenset(
    {"open", "assigned", "in_progress", "reopened", "possibly_fixed"}
)

GRADE_ORDER: tuple[str, ...] = ("A", "B", "C", "D", "F")


@dataclass(frozen=True)
class RatingConfig:
    """Per-tenant configurable security rating weights, diminishing caps, and grade thresholds."""

    risk_score_weight: float = 1.0
    kev_extra_weight: float = 30.0
    exposure_extra_weight: float = 15.0
    low_diminishing_cap: float = 12.0
    medium_diminishing_cap: float = 25.0
    high_diminishing_cap: float = 45.0
    critical_diminishing_cap: float = 70.0
    grade_a_min: float = 90.0
    grade_b_min: float = 80.0
    grade_c_min: float = 70.0
    grade_d_min: float = 60.0

    def __post_init__(self) -> None:
        validate_rating_config(self)


def validate_rating_config(cfg: RatingConfig) -> None:
    """Validate weights, diminishing caps, and strictly descending A-F grade thresholds."""
    numeric_fields = (
        ("risk_score_weight", cfg.risk_score_weight, 0.0, 5.0),
        ("kev_extra_weight", cfg.kev_extra_weight, 0.0, 60.0),
        ("exposure_extra_weight", cfg.exposure_extra_weight, 0.0, 40.0),
        ("low_diminishing_cap", cfg.low_diminishing_cap, 1.0, 40.0),
        ("medium_diminishing_cap", cfg.medium_diminishing_cap, 1.0, 60.0),
        ("high_diminishing_cap", cfg.high_diminishing_cap, 1.0, 80.0),
        ("critical_diminishing_cap", cfg.critical_diminishing_cap, 1.0, 100.0),
        ("grade_a_min", cfg.grade_a_min, 1.0, 100.0),
        ("grade_b_min", cfg.grade_b_min, 1.0, 99.0),
        ("grade_c_min", cfg.grade_c_min, 1.0, 98.0),
        ("grade_d_min", cfg.grade_d_min, 1.0, 97.0),
    )
    for name, val, lo, hi in numeric_fields:
        if not math.isfinite(val):
            raise ValueError(f"{name} must be a finite number.")
        if val < lo or val > hi:
            raise ValueError(f"{name} must be between {lo} and {hi}.")

    if (
        cfg.risk_score_weight <= 0.0
        and cfg.kev_extra_weight <= 0.0
        and cfg.exposure_extra_weight <= 0.0
    ):
        raise ValueError("At least one rating weight must be strictly positive.")

    if not (
        cfg.low_diminishing_cap
        <= cfg.medium_diminishing_cap
        <= cfg.high_diminishing_cap
        <= cfg.critical_diminishing_cap
    ):
        raise ValueError(
            "Diminishing caps must be non-decreasing: low <= medium <= high <= critical."
        )

    if not (cfg.grade_a_min > cfg.grade_b_min > cfg.grade_c_min > cfg.grade_d_min > 0.0):
        raise ValueError("Grade thresholds must strictly decrease: A > B > C > D > 0.")


DEFAULT_RATING_CONFIG = RatingConfig()


@dataclass(frozen=True)
class RatingFindingInput:
    """Minimal pure input per finding needed to compute an asset security rating."""

    risk_score: float
    status: str = "open"
    is_kev: bool = False
    internet_exposed: bool = False


@dataclass(frozen=True)
class RatingContribution:
    """Transparent breakdown line explaining one penalty component subtracted from 100."""

    component: str
    label: str
    finding_count: int
    raw_strength: float
    cap: float
    penalty_points: float
    explanation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "component": self.component,
            "label": self.label,
            "finding_count": self.finding_count,
            "raw_strength": self.raw_strength,
            "cap": self.cap,
            "penalty_points": self.penalty_points,
            "explanation": self.explanation,
        }


@dataclass(frozen=True)
class AssetRatingResult:
    """Computed 0-100 posture rating, A-F grade, counts, and per-component breakdown."""

    score: float
    grade: str
    open_findings_count: int
    kev_count: int
    internet_exposed_count: int
    total_penalty: float
    raw_penalty: float
    contributions: tuple[RatingContribution, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "grade": self.grade,
            "open_findings_count": self.open_findings_count,
            "kev_count": self.kev_count,
            "internet_exposed_count": self.internet_exposed_count,
            "total_penalty": self.total_penalty,
            "raw_penalty": self.raw_penalty,
            "contributions": [c.to_dict() for c in self.contributions],
        }


@dataclass(frozen=True)
class ScopeAssetRatingInput:
    """Weighted asset rating entry rolled up into a group, domain, or tenant rating."""

    score: float
    grade: str
    criticality: int = 3
    open_findings_count: int = 0
    kev_count: int = 0
    internet_exposed_count: int = 0


@dataclass(frozen=True)
class ScopeRatingSummary:
    """Criticality-weighted rollup rating across assets in a tenant, domain, or group."""

    score: float
    grade: str
    asset_count: int
    open_findings_count: int
    kev_count: int
    internet_exposed_count: int
    worst_asset_score: float | None
    grade_distribution: dict[str, int]


@dataclass(frozen=True)
class DailyRatingSnapshotPoint:
    """Single day entry in a contiguous 30d/90d rating trend series."""

    snapshot_date: date
    score: float
    grade: str
    asset_count: int
    open_findings_count: int
    kev_count: int
    observed: bool = True


def grade_for_score(score: float, config: RatingConfig | None = None) -> str:
    """Map a 0-100 security posture score to an A-F letter grade."""
    cfg = config or DEFAULT_RATING_CONFIG
    clamped = max(0.0, min(100.0, float(score)))
    if clamped >= cfg.grade_a_min:
        return "A"
    if clamped >= cfg.grade_b_min:
        return "B"
    if clamped >= cfg.grade_c_min:
        return "C"
    if clamped >= cfg.grade_d_min:
        return "D"
    return "F"


def _saturating_penalty(raw_strength: float, *, cap: float, scale: float) -> float:
    if raw_strength <= 0.0 or cap <= 0.0:
        return 0.0
    return cap * (1.0 - math.exp(-raw_strength / scale))


def compute_asset_rating(
    findings: Iterable[RatingFindingInput],
    *,
    config: RatingConfig | None = None,
    internet_exposed: bool = False,
) -> AssetRatingResult:
    """Compute a 0-100 posture score (100=cleanest) and A-F grade from an asset's open findings.

    Uses per-tier saturating exponential curves so many low findings hit a hard diminishing
    ceiling (default 12 pts) and can never outweigh even one critical KEV finding.
    """
    cfg = config or DEFAULT_RATING_CONFIG
    open_items = [f for f in findings if (f.status or "").strip().lower() in OPEN_RATING_STATUSES]

    if not open_items:
        zero_specs = (
            (
                "critical_risk",
                "Critical Findings (80–100)",
                cfg.critical_diminishing_cap,
                "No open critical findings.",
            ),
            (
                "high_risk",
                "High Findings (60–79)",
                cfg.high_diminishing_cap,
                "No open high findings.",
            ),
            (
                "medium_risk",
                "Medium Findings (40–59)",
                cfg.medium_diminishing_cap,
                "No open medium findings.",
            ),
            ("low_risk", "Low Findings (0–39)", cfg.low_diminishing_cap, "No open low findings."),
            (
                "kev_surcharge",
                "Known-Exploited (KEV)",
                cfg.kev_extra_weight,
                "No open CISA KEV findings.",
            ),
            (
                "exposure_surcharge",
                "Internet-Exposed Risk",
                cfg.exposure_extra_weight,
                "No internet-exposed open findings.",
            ),
        )
        return AssetRatingResult(
            score=100.0,
            grade=grade_for_score(100.0, cfg),
            open_findings_count=0,
            kev_count=0,
            internet_exposed_count=0,
            total_penalty=0.0,
            raw_penalty=0.0,
            contributions=tuple(
                RatingContribution(k, lbl, 0, 0.0, cap, 0.0, msg) for k, lbl, cap, msg in zero_specs
            ),
        )

    buckets: dict[str, list[float]] = {"critical": [], "high": [], "medium": [], "low": []}
    kev_strength = 0.0
    kev_count = 0
    exp_strength = 0.0
    exp_count = 0

    for item in open_items:
        risk = max(0.0, min(100.0, float(item.risk_score)))
        ratio = risk / 100.0
        if risk >= 80.0:
            buckets["critical"].append(ratio)
        elif risk >= 60.0:
            buckets["high"].append(ratio)
        elif risk >= 40.0:
            buckets["medium"].append(ratio)
        else:
            buckets["low"].append(ratio)

        if item.is_kev:
            kev_count += 1
            kev_strength += 0.6 + 0.4 * ratio

        if item.internet_exposed or internet_exposed:
            exp_count += 1
            exp_strength += ratio * ratio

    tier_specs = (
        (
            "critical",
            "critical_risk",
            "Critical Findings (80–100)",
            cfg.critical_diminishing_cap,
            1.1,
        ),
        ("high", "high_risk", "High Findings (60–79)", cfg.high_diminishing_cap, 2.2),
        ("medium", "medium_risk", "Medium Findings (40–59)", cfg.medium_diminishing_cap, 4.0),
        ("low", "low_risk", "Low Findings (0–39)", cfg.low_diminishing_cap, 10.0),
    )

    contributions: list[RatingContribution] = []
    raw_penalty = 0.0

    for tier_key, comp_key, label, cap, scale in tier_specs:
        vals = buckets[tier_key]
        raw_sum = sum(vals)
        scaled_cap = round(cap * cfg.risk_score_weight, 2)
        pen = round(_saturating_penalty(raw_sum, cap=cap * cfg.risk_score_weight, scale=scale), 2)
        raw_penalty += pen
        if not vals:
            expl = f"No open {tier_key} findings."
        elif tier_key == "low":
            expl = (
                f"{len(vals)} open low finding(s); diminishing returns cap total low penalty at "
                f"{scaled_cap:.1f} pts so volume cannot outweigh a critical finding."
            )
        else:
            expl = (
                f"{len(vals)} open {tier_key} finding(s) contributing {pen:.1f} pts "
                f"(saturating cap {scaled_cap:.1f} pts)."
            )
        contributions.append(
            RatingContribution(
                component=comp_key,
                label=label,
                finding_count=len(vals),
                raw_strength=round(raw_sum, 3),
                cap=scaled_cap,
                penalty_points=pen,
                explanation=expl,
            )
        )

    kev_pen = round(_saturating_penalty(kev_strength, cap=cfg.kev_extra_weight, scale=1.0), 2)
    raw_penalty += kev_pen
    contributions.append(
        RatingContribution(
            component="kev_surcharge",
            label="Known-Exploited (KEV)",
            finding_count=kev_count,
            raw_strength=round(kev_strength, 3),
            cap=round(cfg.kev_extra_weight, 2),
            penalty_points=kev_pen,
            explanation=(
                f"{kev_count} actively exploited CISA KEV finding(s) add {kev_pen:.1f} pts extra penalty."
                if kev_count > 0
                else "No open CISA KEV findings."
            ),
        )
    )

    exp_pen = round(_saturating_penalty(exp_strength, cap=cfg.exposure_extra_weight, scale=1.0), 2)
    raw_penalty += exp_pen
    contributions.append(
        RatingContribution(
            component="exposure_surcharge",
            label="Internet-Exposed Risk",
            finding_count=exp_count,
            raw_strength=round(exp_strength, 3),
            cap=round(cfg.exposure_extra_weight, 2),
            penalty_points=exp_pen,
            explanation=(
                f"{exp_count} internet-exposed open finding(s) add {exp_pen:.1f} pts extra penalty (severity-weighted)."
                if exp_count > 0
                else "No internet-exposed open findings."
            ),
        )
    )

    raw_penalty = round(raw_penalty, 2)
    total_penalty = round(max(0.0, min(100.0, raw_penalty)), 2)
    score = round(max(0.0, min(100.0, 100.0 - total_penalty)), 1)
    return AssetRatingResult(
        score=score,
        grade=grade_for_score(score, cfg),
        open_findings_count=len(open_items),
        kev_count=kev_count,
        internet_exposed_count=exp_count,
        total_penalty=total_penalty,
        raw_penalty=raw_penalty,
        contributions=tuple(contributions),
    )


def compute_scope_rating(
    asset_ratings: Sequence[ScopeAssetRatingInput],
    *,
    config: RatingConfig | None = None,
) -> ScopeRatingSummary:
    """Aggregate asset ratings into a criticality-weighted group, domain, or tenant rating."""
    cfg = config or DEFAULT_RATING_CONFIG
    dist = {g: 0 for g in GRADE_ORDER}
    if not asset_ratings:
        return ScopeRatingSummary(
            score=100.0,
            grade=grade_for_score(100.0, cfg),
            asset_count=0,
            open_findings_count=0,
            kev_count=0,
            internet_exposed_count=0,
            worst_asset_score=None,
            grade_distribution=dist,
        )

    weighted_sum = 0.0
    total_weight = 0.0
    open_total = 0
    kev_total = 0
    exp_total = 0
    worst = 100.0

    for item in asset_ratings:
        weight = float(max(1, min(5, int(item.criticality))))
        clamped_score = max(0.0, min(100.0, float(item.score)))
        weighted_sum += clamped_score * weight
        total_weight += weight
        open_total += max(0, int(item.open_findings_count))
        kev_total += max(0, int(item.kev_count))
        exp_total += max(0, int(item.internet_exposed_count))
        worst = min(worst, clamped_score)
        g = item.grade if item.grade in dist else grade_for_score(clamped_score, cfg)
        dist[g] += 1

    score = round(weighted_sum / total_weight, 1) if total_weight > 0 else 100.0
    return ScopeRatingSummary(
        score=score,
        grade=grade_for_score(score, cfg),
        asset_count=len(asset_ratings),
        open_findings_count=open_total,
        kev_count=kev_total,
        internet_exposed_count=exp_total,
        worst_asset_score=round(worst, 1),
        grade_distribution=dist,
    )


def build_rating_trend_90d(
    snapshots: Sequence[DailyRatingSnapshotPoint],
    *,
    today: date,
    days: int = 90,
    fallback_score: float = 100.0,
    fallback_grade: str | None = None,
    fallback_asset_count: int = 0,
    fallback_open_count: int = 0,
    fallback_kev_count: int = 0,
    config: RatingConfig | None = None,
) -> list[DailyRatingSnapshotPoint]:
    """Produce a contiguous N-day daily rating trend, carry-forwarding observed snapshots."""
    cfg = config or DEFAULT_RATING_CONFIG
    window = max(1, min(365, int(days)))
    start = today - timedelta(days=window - 1)
    by_day: dict[date, DailyRatingSnapshotPoint] = {s.snapshot_date: s for s in snapshots}

    last_seen: DailyRatingSnapshotPoint | None = None
    prior_days = sorted(d for d in by_day if d < start)
    if prior_days:
        last_seen = by_day[prior_days[-1]]

    resolved_fallback_grade = fallback_grade or grade_for_score(fallback_score, cfg)
    result: list[DailyRatingSnapshotPoint] = []
    for offset in range(window):
        day = start + timedelta(days=offset)
        if day in by_day:
            point = by_day[day]
            last_seen = point
            result.append(point)
        elif last_seen is not None:
            result.append(
                DailyRatingSnapshotPoint(
                    snapshot_date=day,
                    score=last_seen.score,
                    grade=last_seen.grade,
                    asset_count=last_seen.asset_count,
                    open_findings_count=last_seen.open_findings_count,
                    kev_count=last_seen.kev_count,
                    observed=False,
                )
            )
        else:
            result.append(
                DailyRatingSnapshotPoint(
                    snapshot_date=day,
                    score=round(max(0.0, min(100.0, fallback_score)), 1),
                    grade=resolved_fallback_grade,
                    asset_count=fallback_asset_count,
                    open_findings_count=fallback_open_count,
                    kev_count=fallback_kev_count,
                    observed=False,
                )
            )
    return result


def rating_scope_key(scope_type: str, scope_id: UUID | None) -> str:
    """Build deterministic scope key for rating_snapshots uniqueness."""
    normalized = scope_type.strip().lower()
    if normalized == "tenant" or scope_id is None:
        return "tenant"
    return f"{normalized}:{scope_id}"
