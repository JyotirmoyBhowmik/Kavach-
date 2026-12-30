"""Validate CVSS v4.0 calculator against the official FIRST.org reference vector fixture.

When `backend/app/tests/fixtures/cvss_v4_first_vectors.json` is present (or
`STRICT_CVSS_VECTORS=1` is set in CI to download it), every vector must match to 0.1 precision.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from app.services.cvss import calculate_cvss_v40_score

LOCAL_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "cvss_v4_first_vectors.json"
FIRST_VECTORS_URL = (
    "https://raw.githubusercontent.com/FIRSTdotorg/cvss-v4-calculator/main/tests/test-vectors.json"
)


def _load_first_vectors() -> list[tuple[str, float]]:
    if LOCAL_FIXTURE.exists():
        raw = json.loads(LOCAL_FIXTURE.read_text(encoding="utf-8"))
    elif os.environ.get("STRICT_CVSS_VECTORS") == "1":
        req = urllib.request.Request(  # noqa: S310
            FIRST_VECTORS_URL, headers={"User-Agent": "Kavach-CVSS-Test/1.0"}
        )
        with urllib.request.urlopen(req, timeout=20.0) as resp:  # noqa: S310
            raw = json.loads(resp.read().decode("utf-8"))
    else:
        return []

    pairs: list[tuple[str, float]] = []
    items = raw if isinstance(raw, list) else raw.get("vectors", [])
    for entry in items:
        if isinstance(entry, dict):
            vec = entry.get("vector") or entry.get("vectorString")
            score = entry.get("score") if entry.get("score") is not None else entry.get("baseScore")
            if isinstance(vec, str) and score is not None:
                pairs.append((vec, float(score)))
    return pairs


def test_first_cvss_v4_official_vectors() -> None:
    try:
        vectors = _load_first_vectors()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        pytest.fail(f"STRICT_CVSS_VECTORS=1 failed to download FIRST vectors: {exc}")

    if not vectors:
        pytest.skip(
            "Local FIRST cvss_v4_first_vectors.json not present and STRICT_CVSS_VECTORS != 1."
        )

    mismatches: list[str] = []
    for vec, expected in vectors:
        actual = calculate_cvss_v40_score(vec)
        if actual != round(expected, 1):
            mismatches.append(f"{vec}: expected {expected:.1f}, got {actual}")
    assert not mismatches, f"{len(mismatches)} CVSS v4.0 mismatches:\n" + "\n".join(
        mismatches[:20]
    )
