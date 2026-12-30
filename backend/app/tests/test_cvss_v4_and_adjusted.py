"""Tests for CVSS v4.0 MacroVector scoring, v3.1 temporal/env, adjusted context & edge cases."""

from __future__ import annotations

import pytest

from app.services.cvss import (
    calculate_cvss_v31_base_score,
    calculate_cvss_v31_environmental_score,
    calculate_cvss_v31_temporal_score,
    calculate_cvss_v40_score,
    check_cvss_mismatch,
    compute_adjusted_cvss,
    validate_cvss_v40_vector,
)

# Published FIRST.org CVSS v4.0 reference vectors (base scores).
FIRST_V40_REFERENCE_VECTORS: list[tuple[str, float]] = [
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0),
    ("CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 1.0),
]


@pytest.mark.parametrize(("vector", "expected"), FIRST_V40_REFERENCE_VECTORS)
def test_cvss_v40_reference_vectors(vector: str, expected: float) -> None:
    ok, _metrics, err = validate_cvss_v40_vector(vector)
    assert ok is True, err
    assert calculate_cvss_v40_score(vector) == expected


def test_cvss_v40_invalid_vectors_rejected() -> None:
    bad_vectors = [
        None,
        "",
        "CVSS:4.0/AV:N/AC:L",  # missing required metrics
        "CVSS:4.0/AV:Z/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",  # invalid AV
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # wrong version
    ]
    for vec in bad_vectors:
        ok, _metrics, _err = validate_cvss_v40_vector(vec)
        assert ok is False
        assert calculate_cvss_v40_score(vec) is None


def test_cvss_v31_temporal_and_environmental_scores() -> None:
    base_vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert calculate_cvss_v31_base_score(base_vec) == 9.8

    temp_vec = f"{base_vec}/E:P/RL:O/RC:C"
    temp_score = calculate_cvss_v31_temporal_score(temp_vec)
    assert temp_score is not None
    assert temp_score < 9.8

    env_vec = f"{base_vec}/CR:L/IR:L/AR:L/MAV:L"
    env_score = calculate_cvss_v31_environmental_score(env_vec)
    assert env_score is not None
    assert env_score < 9.8


def test_compute_adjusted_cvss_returns_provenance_and_breakdown() -> None:
    v31_vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    res = compute_adjusted_cvss(
        v31_vec,
        {"CR": "L", "IR": "L", "AR": "L", "MAV": "L"},
        base_source="nvd",
    )
    assert res is not None
    assert res.base_score == 9.8
    assert res.adjusted_score < res.base_score
    assert res.provenance["base_source"] == "nvd"
    assert res.provenance["context_overrides"]["MAV"] == "L"
    assert res.breakdown

    v40_vec = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    res4 = compute_adjusted_cvss(v40_vec, {"E": "U", "CR": "L"}, base_source="nvd")
    assert res4 is not None
    assert res4.version == "4.0"
    assert res4.adjusted_score <= res4.base_score


def test_check_cvss_mismatch_supports_v40() -> None:
    v40_vec = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    calc, mismatch = check_cvss_mismatch(version="4.0", vector=v40_vec, reported_score=9.3)
    assert calc == 9.3
    assert mismatch is False

    calc2, mismatch2 = check_cvss_mismatch(version="4.0", vector=v40_vec, reported_score=5.0)
    assert calc2 == 9.3
    assert mismatch2 is True
