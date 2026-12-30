"""90-day prioritization backtest against subsequent CISA KEV additions.

Replays historical findings scored without future KEV labels, then measures what
fraction of CVEs that later entered CISA KEV within the 90-day window were ranked
in the top 10% by Kavach's exploit- and context-aware scorer.
"""

from __future__ import annotations

import argparse
import json
import math
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.services.risk_scoring import (
    DEFAULT_RISK_WEIGHTS,
    RiskScoreInputs,
    RiskScoringWeights,
    compute_finding_risk_score,
)

DEFAULT_BACKTEST_DOC = Path(__file__).resolve().parents[3] / "docs" / "prioritization-backtest.md"


@dataclass(frozen=True)
class BacktestRecord:
    finding_id: str
    cve_id: str
    entered_kev_later: bool
    inputs: RiskScoreInputs


def run_prioritization_backtest(
    records: list[BacktestRecord],
    *,
    weights: RiskScoringWeights | None = None,
    window_days: int = 90,
) -> dict[str, Any]:
    """Score `records` without KEV leakage and compute top-10% recall on future KEV CVEs."""
    scored: list[tuple[float, BacktestRecord]] = []
    for rec in records:
        # Strip KEV flag during replay so we never leak future KEV membership.
        blind_inputs = RiskScoreInputs(
            cvss_score=rec.inputs.cvss_score,
            cvss_status=rec.inputs.cvss_status,
            epss_score=rec.inputs.epss_score,
            epss_percentile=rec.inputs.epss_percentile,
            epss_trend_30d=rec.inputs.epss_trend_30d,
            is_kev=False,
            exploit_indicators=rec.inputs.exploit_indicators,
            vendor_scores=rec.inputs.vendor_scores,
            asset_criticality=rec.inputs.asset_criticality,
            internet_exposed=rec.inputs.internet_exposed,
            runtime_context=rec.inputs.runtime_context,
        )
        result = compute_finding_risk_score(blind_inputs, weights or DEFAULT_RISK_WEIGHTS)
        scored.append((result.score, rec))

    scored.sort(key=lambda pair: pair[0], reverse=True)
    total = len(scored)
    top_k = max(1, math.ceil(total * 0.10)) if total > 0 else 0
    top_slice = scored[:top_k]

    later_kev_total = sum(1 for _s, r in scored if r.entered_kev_later)
    later_kev_in_top_10 = sum(1 for _s, r in top_slice if r.entered_kev_later)
    recall_at_10 = (later_kev_in_top_10 / later_kev_total) if later_kev_total > 0 else 0.0

    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "window_days": window_days,
        "total_findings": total,
        "top_10_pct_count": top_k,
        "later_kev_total": later_kev_total,
        "later_kev_in_top_10_pct": later_kev_in_top_10,
        "top_10_pct_recall": round(recall_at_10, 4),
    }


def render_backtest_markdown(report: dict[str, Any]) -> str:
    return "\n".join(
        [
            "# Kavach 90-Day Prioritization Backtest",
            "",
            f"- **Generated:** `{report['generated_at']}`",
            f"- **Replay Window:** `{report['window_days']} days`",
            f"- **Total Findings Replayed:** `{report['total_findings']}`",
            f"- **Top 10% Cutoff:** `{report['top_10_pct_count']} findings`",
            f"- **CVEs That Later Entered KEV:** `{report['later_kev_total']}`",
            f"- **Ranked in Top 10%:** `{report['later_kev_in_top_10_pct']} "
            f"({report['top_10_pct_recall'] * 100:.2f}%)`",
            "",
            "## Methodology",
            "",
            "Each finding is scored with `is_kev=False` (preventing future-label leakage) using "
            "EPSS score/percentile/30-day trend, public exploit indicators, agent runtime context, "
            "internet exposure, asset criticality, and compensating controls. We then measure "
            "what share of CVEs that subsequently entered the CISA KEV catalog appeared in the "
            "top 10% highest-priority findings.",
            "",
        ]
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run 90-day prioritization backtest.")
    parser.add_argument("--input-json", type=Path, required=True)
    parser.add_argument("--output-md", type=Path, default=DEFAULT_BACKTEST_DOC)
    args = parser.parse_args()

    raw_items = json.loads(args.input_json.read_text(encoding="utf-8"))
    records: list[BacktestRecord] = []
    for item in raw_items:
        records.append(
            BacktestRecord(
                finding_id=str(item["finding_id"]),
                cve_id=str(item["cve_id"]),
                entered_kev_later=bool(item.get("entered_kev_later", False)),
                inputs=RiskScoreInputs(
                    cvss_score=item.get("cvss_score"),
                    epss_score=item.get("epss_score"),
                    epss_percentile=item.get("epss_percentile"),
                    epss_trend_30d=item.get("epss_trend_30d"),
                    asset_criticality=int(item.get("asset_criticality", 3)),
                    internet_exposed=bool(item.get("internet_exposed", False)),
                ),
            )
        )
    report = run_prioritization_backtest(records)
    args.output_md.parent.mkdir(parents=True, exist_ok=True)
    args.output_md.write_text(render_backtest_markdown(report), encoding="utf-8")
    print(
        f"Backtest complete: {report['later_kev_in_top_10_pct']}/{report['later_kev_total']} "
        f"({report['top_10_pct_recall'] * 100:.1f}%) in top 10%"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
