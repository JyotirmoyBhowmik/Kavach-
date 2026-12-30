"""Unit tests for the vulnerability-matching accuracy lab corpus, harness, and gate."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.tests.accuracy.harness import (
    DEFAULT_CORPUS_PATH,
    DEFAULT_SCORECARD_PATH,
    DEFAULT_THRESHOLDS_PATH,
    run_accuracy_lab,
)

REQUIRED_DISTROS: frozenset[str] = frozenset(
    {
        "debian:11",
        "debian:12",
        "ubuntu:20.04",
        "ubuntu:22.04",
        "ubuntu:24.04",
        "rocky:8",
        "rocky:9",
        "rhel:8",
        "rhel:9",
        "alpine:3.18",
        "alpine:3.19",
        "alpine:3.20",
        "windows:11_23h2",
        "windows:server_2022",
    }
)

REQUIRED_TRAPS: frozenset[str] = frozenset(
    {
        "backported_fix",
        "source_vs_binary",
        "epoch",
        "kernel",
        "not_affected",
        "wont_fix",
        "windows_build",
    }
)


def test_corpus_covers_required_distros_and_traps() -> None:
    corpus = json.loads(DEFAULT_CORPUS_PATH.read_text(encoding="utf-8"))
    cases = list(corpus.get("cases", []))
    assert len(cases) >= 14
    assert corpus.get("corpus_date")
    assert corpus.get("feed_versions")

    distros = {str(c["distro"]) for c in cases}
    traps = {str(c["package_class"]) for c in cases}
    assert REQUIRED_DISTROS.issubset(distros)
    assert REQUIRED_TRAPS.issubset(traps)


def test_accuracy_harness_meets_thresholds(tmp_path: Path) -> None:
    report_out = tmp_path / "latest_report.json"
    scorecard_out = tmp_path / "accuracy-scorecard.md"
    report = run_accuracy_lab(
        corpus_path=DEFAULT_CORPUS_PATH,
        thresholds_path=DEFAULT_THRESHOLDS_PATH,
        report_path=report_out,
        scorecard_path=scorecard_out,
        check_thresholds=True,
    )
    assert report["gate_passed"] is True
    assert report["overall"]["cases"] >= 14
    assert report_out.exists()
    assert scorecard_out.exists()
    assert "Precision" in scorecard_out.read_text(encoding="utf-8")


def test_accuracy_gate_fails_on_unreachable_threshold(tmp_path: Path) -> None:
    bad_thresholds = tmp_path / "thresholds.json"
    bad_thresholds.write_text(
        json.dumps(
            {
                "overall": {
                    "min_precision": 1.01,
                    "min_recall": 1.01,
                    "max_false_positive_rate": 0.0,
                },
                "per_distro": {},
                "accepted_mismatches": [],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(SystemExit):
        run_accuracy_lab(
            corpus_path=DEFAULT_CORPUS_PATH,
            thresholds_path=bad_thresholds,
            report_path=None,
            scorecard_path=None,
            check_thresholds=True,
        )


def test_scorecard_doc_exists() -> None:
    assert DEFAULT_SCORECARD_PATH.exists()
