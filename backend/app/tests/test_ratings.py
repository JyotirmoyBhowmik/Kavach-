from __future__ import annotations

import sys
import unittest
from datetime import date, timedelta
from pathlib import Path
from uuid import uuid4

BACKEND_ROOT = Path(__file__).resolve().parents[2]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.services.ratings import (  # noqa: E402
    DEFAULT_RATING_CONFIG,
    DailyRatingSnapshotPoint,
    RatingConfig,
    RatingFindingInput,
    ScopeAssetRatingInput,
    build_rating_trend_90d,
    compute_asset_rating,
    compute_scope_rating,
    grade_for_score,
    rating_scope_key,
    validate_rating_config,
)


class AssetRatingKnownAnswerTests(unittest.TestCase):
    def test_no_findings_scores_100_grade_a(self) -> None:
        result = compute_asset_rating([])
        self.assertEqual(result.score, 100.0)
        self.assertEqual(result.grade, "A")
        self.assertEqual(result.open_findings_count, 0)
        self.assertEqual(result.kev_count, 0)
        self.assertEqual(result.internet_exposed_count, 0)
        self.assertEqual(result.total_penalty, 0.0)
        self.assertEqual(result.raw_penalty, 0.0)
        self.assertEqual(len(result.contributions), 6)
        self.assertTrue(all(c.penalty_points == 0.0 for c in result.contributions))

    def test_fully_patched_asset_scores_100_grade_a(self) -> None:
        patched = [
            RatingFindingInput(risk_score=98.0, status="fixed", is_kev=True, internet_exposed=True),
            RatingFindingInput(
                risk_score=90.0, status="verified", is_kev=True, internet_exposed=True
            ),
            RatingFindingInput(risk_score=75.0, status="false_positive"),
            RatingFindingInput(risk_score=65.0, status="risk_accepted"),
            RatingFindingInput(risk_score=50.0, status="accepted_risk"),
        ]
        result = compute_asset_rating(patched, internet_exposed=True)
        self.assertEqual(result.score, 100.0)
        self.assertEqual(result.grade, "A")
        self.assertEqual(result.open_findings_count, 0)
        self.assertEqual(result.total_penalty, 0.0)

    def test_one_critical_kev_outweighs_200_and_2000_low_findings(self) -> None:
        one_critical_kev = compute_asset_rating(
            [
                RatingFindingInput(
                    risk_score=92.0, status="open", is_kev=True, internet_exposed=False
                )
            ]
        )
        two_hundred_lows = compute_asset_rating(
            [RatingFindingInput(risk_score=20.0, status="open") for _ in range(200)]
        )
        two_thousand_lows = compute_asset_rating(
            [RatingFindingInput(risk_score=20.0, status="open") for _ in range(2000)]
        )

        self.assertLess(one_critical_kev.score, two_hundred_lows.score)
        self.assertEqual(one_critical_kev.grade, "F")
        self.assertLess(one_critical_kev.score, 50.0)
        self.assertGreaterEqual(two_hundred_lows.score, 88.0)
        self.assertEqual(two_hundred_lows.grade, "B")
        self.assertGreaterEqual(two_thousand_lows.score, 88.0)
        self.assertLessEqual(
            two_hundred_lows.total_penalty, DEFAULT_RATING_CONFIG.low_diminishing_cap
        )

        low_contrib = next(c for c in two_hundred_lows.contributions if c.component == "low_risk")
        self.assertEqual(low_contrib.finding_count, 200)
        self.assertLessEqual(low_contrib.penalty_points, DEFAULT_RATING_CONFIG.low_diminishing_cap)

    def test_kev_and_internet_exposure_apply_extra_penalties(self) -> None:
        base = compute_asset_rating(
            [
                RatingFindingInput(
                    risk_score=85.0, status="open", is_kev=False, internet_exposed=False
                )
            ]
        )
        with_kev = compute_asset_rating(
            [
                RatingFindingInput(
                    risk_score=85.0, status="open", is_kev=True, internet_exposed=False
                )
            ]
        )
        with_exp = compute_asset_rating(
            [
                RatingFindingInput(
                    risk_score=85.0, status="open", is_kev=False, internet_exposed=True
                )
            ]
        )
        with_both = compute_asset_rating(
            [RatingFindingInput(risk_score=85.0, status="open", is_kev=True, internet_exposed=True)]
        )
        asset_level_exp = compute_asset_rating(
            [
                RatingFindingInput(
                    risk_score=85.0, status="open", is_kev=False, internet_exposed=False
                )
            ],
            internet_exposed=True,
        )

        self.assertLess(with_kev.score, base.score)
        self.assertLess(with_exp.score, base.score)
        self.assertLess(with_both.score, with_kev.score)
        self.assertLess(with_both.score, with_exp.score)
        self.assertEqual(asset_level_exp.score, with_exp.score)
        self.assertEqual(asset_level_exp.internet_exposed_count, 1)

    def test_breakdown_contributions_sum_to_raw_penalty_and_match_score(self) -> None:
        mixed = [
            RatingFindingInput(risk_score=95.0, status="open", is_kev=True, internet_exposed=True),
            RatingFindingInput(risk_score=70.0, status="assigned"),
            RatingFindingInput(risk_score=50.0, status="in_progress"),
            RatingFindingInput(risk_score=25.0, status="reopened"),
            RatingFindingInput(risk_score=15.0, status="possibly_fixed"),
        ]
        result = compute_asset_rating(mixed)
        summed = round(sum(c.penalty_points for c in result.contributions), 2)
        self.assertAlmostEqual(summed, result.raw_penalty, places=2)
        expected_score = round(max(0.0, min(100.0, 100.0 - result.total_penalty)), 1)
        self.assertEqual(result.score, expected_score)
        self.assertEqual(result.open_findings_count, 5)


class RatingConfigValidationTests(unittest.TestCase):
    def test_rejects_invalid_weights_caps_and_thresholds(self) -> None:
        bad_cases = [
            {"risk_score_weight": -0.1},
            {"risk_score_weight": 0.0, "kev_extra_weight": 0.0, "exposure_extra_weight": 0.0},
            {"kev_extra_weight": 61.0},
            {"exposure_extra_weight": 41.0},
            {"low_diminishing_cap": 30.0, "medium_diminishing_cap": 20.0},
            {"medium_diminishing_cap": 50.0, "high_diminishing_cap": 45.0},
            {"high_diminishing_cap": 75.0, "critical_diminishing_cap": 70.0},
            {"grade_a_min": 80.0, "grade_b_min": 80.0},
            {"grade_b_min": 65.0, "grade_c_min": 70.0},
            {"grade_c_min": 60.0, "grade_d_min": 60.0},
            {"grade_d_min": 0.0},
            {"risk_score_weight": float("nan")},
        ]
        for kwargs in bad_cases:
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                RatingConfig(**kwargs)

    def test_custom_thresholds_change_grade(self) -> None:
        strict = RatingConfig(
            grade_a_min=98.0, grade_b_min=92.0, grade_c_min=85.0, grade_d_min=75.0
        )
        validate_rating_config(strict)
        self.assertEqual(grade_for_score(90.0, DEFAULT_RATING_CONFIG), "A")
        self.assertEqual(grade_for_score(90.0, strict), "C")
        self.assertEqual(grade_for_score(74.9, strict), "F")


class ScopeRollupAndTrendTests(unittest.TestCase):
    def test_empty_scope_scores_100_grade_a(self) -> None:
        summary = compute_scope_rating([])
        self.assertEqual(summary.score, 100.0)
        self.assertEqual(summary.grade, "A")
        self.assertEqual(summary.asset_count, 0)
        self.assertIsNone(summary.worst_asset_score)
        self.assertEqual(summary.grade_distribution, {"A": 0, "B": 0, "C": 0, "D": 0, "F": 0})

    def test_criticality_weighted_rollup(self) -> None:
        assets = [
            ScopeAssetRatingInput(
                score=40.0,
                grade="F",
                criticality=5,
                open_findings_count=3,
                kev_count=1,
                internet_exposed_count=2,
            ),
            ScopeAssetRatingInput(
                score=100.0,
                grade="A",
                criticality=1,
                open_findings_count=0,
                kev_count=0,
                internet_exposed_count=0,
            ),
        ]
        summary = compute_scope_rating(assets)
        # (40*5 + 100*1) / 6 = 50.0
        self.assertEqual(summary.score, 50.0)
        self.assertEqual(summary.grade, "F")
        self.assertEqual(summary.asset_count, 2)
        self.assertEqual(summary.open_findings_count, 3)
        self.assertEqual(summary.kev_count, 1)
        self.assertEqual(summary.internet_exposed_count, 2)
        self.assertEqual(summary.worst_asset_score, 40.0)
        self.assertEqual(summary.grade_distribution["F"], 1)
        self.assertEqual(summary.grade_distribution["A"], 1)

    def test_90_day_trend_carries_forward_snapshots(self) -> None:
        today = date(2026, 12, 21)
        prior_day = today - timedelta(days=95)
        mid_day = today - timedelta(days=30)
        snapshots = [
            DailyRatingSnapshotPoint(
                snapshot_date=prior_day,
                score=72.0,
                grade="C",
                asset_count=5,
                open_findings_count=8,
                kev_count=1,
                observed=True,
            ),
            DailyRatingSnapshotPoint(
                snapshot_date=mid_day,
                score=86.5,
                grade="B",
                asset_count=5,
                open_findings_count=3,
                kev_count=0,
                observed=True,
            ),
        ]
        trend = build_rating_trend_90d(snapshots, today=today, days=90)
        self.assertEqual(len(trend), 90)
        self.assertEqual(trend[0].snapshot_date, today - timedelta(days=89))
        self.assertEqual(trend[0].score, 72.0)
        self.assertFalse(trend[0].observed)
        mid_point = next(p for p in trend if p.snapshot_date == mid_day)
        self.assertTrue(mid_point.observed)
        self.assertEqual(mid_point.score, 86.5)
        self.assertEqual(trend[-1].snapshot_date, today)
        self.assertEqual(trend[-1].score, 86.5)
        self.assertFalse(trend[-1].observed)

    def test_rating_scope_key(self) -> None:
        scope_id = uuid4()
        self.assertEqual(rating_scope_key("tenant", None), "tenant")
        self.assertEqual(rating_scope_key("tenant", scope_id), "tenant")
        self.assertEqual(rating_scope_key("domain", scope_id), f"domain:{scope_id}")
        self.assertEqual(rating_scope_key("Group", scope_id), f"group:{scope_id}")


if __name__ == "__main__":
    unittest.main()
