"""Known-answer fixtures and backtest tests for exploit- and context-aware prioritization."""

from __future__ import annotations

from datetime import UTC, date, datetime

from app.services.prioritization_backtest import BacktestRecord, run_prioritization_backtest
from app.services.risk_scoring import (
    ExploitIndicator,
    RiskScoreInputs,
    RuntimeContextInput,
    compute_finding_risk_score,
)


def test_kev_idle_internal_vs_medium_cvss_exposed_running_service() -> None:
    now = datetime.now(UTC)
    idle_kev = compute_finding_risk_score(
        RiskScoreInputs(
            cvss_score=9.8,
            epss_score=0.25,
            is_kev=True,
            kev_due_date=date(2026, 12, 31),
            kev_ransomware_use="Unknown",
            kev_retrieved_at=now,
            asset_criticality=1,
            internet_exposed=False,
            runtime_context=RuntimeContextInput(
                service_running=False,
                listening_ports=(),
                edr_active=True,
                firewall_active=True,
            ),
        )
    )
    exposed_running = compute_finding_risk_score(
        RiskScoreInputs(
            cvss_score=6.5,
            epss_score=0.92,
            epss_percentile=0.99,
            epss_trend_30d=0.22,
            epss_retrieved_at=now,
            is_kev=False,
            exploit_indicators=(
                ExploitIndicator(source="exploit_db", identifier="EDB-51234", retrieved_at=now),
                ExploitIndicator(
                    source="nuclei",
                    identifier="CVE-2026-0001.yaml",
                    retrieved_at=now,
                ),
            ),
            asset_criticality=5,
            internet_exposed=True,
            runtime_context=RuntimeContextInput(
                service_running=True,
                listening_ports=("0.0.0.0:443",),
                edr_active=False,
                firewall_active=False,
            ),
        )
    )

    assert exposed_running.score > idle_kev.score
    assert any("KEV" in r for r in idle_kev.reasons)
    assert any("listening on 0.0.0.0:443" in r for r in exposed_running.reasons)
    assert any("EPSS 0.92" in r for r in exposed_running.reasons)
    assert any("running as service" in r for r in exposed_running.reasons)


def test_missing_optional_factors_are_explicitly_excluded() -> None:
    result = compute_finding_risk_score(
        RiskScoreInputs(
            cvss_score=None,
            epss_score=0.5,
            is_kev=False,
            asset_criticality=3,
            internet_exposed=False,
        )
    )
    by_factor = {f.factor: f for f in result.factors}
    assert by_factor["cvss"].excluded is True
    assert by_factor["public_exploit"].excluded is True
    assert by_factor["runtime_context"].excluded is True
    assert by_factor["compensating_controls"].excluded is True
    active_pct = sum(f.effective_weight_pct for f in result.factors if not f.excluded)
    assert abs(active_pct - 100.0) < 0.5


def test_90_day_backtest_computes_top_10_pct_recall() -> None:
    records = [
        BacktestRecord(
            finding_id=f"f-{i}",
            cve_id=f"CVE-2026-{i:04d}",
            entered_kev_later=(i == 0),
            inputs=RiskScoreInputs(
                cvss_score=8.0 if i == 0 else 4.0,
                epss_score=0.95 if i == 0 else 0.02,
                epss_trend_30d=0.30 if i == 0 else 0.0,
                asset_criticality=5 if i == 0 else 2,
                internet_exposed=(i == 0),
            ),
        )
        for i in range(10)
    ]
    report = run_prioritization_backtest(records)
    assert report["total_findings"] == 10
    assert report["top_10_pct_count"] == 1
    assert report["later_kev_total"] == 1
    assert report["later_kev_in_top_10_pct"] == 1
    assert report["top_10_pct_recall"] == 1.0
