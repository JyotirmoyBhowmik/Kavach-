"""Refresh accuracy lab corpus metadata from live vendor advisory feeds.

Designed for the nightly GitHub Actions workflow (`accuracy-corpus-refresh.yml`).
Pulls live metadata/versions from Debian Security Tracker, Ubuntu USN, Red Hat CSAF,
Alpine secdb, and Microsoft MSRC CVRF APIs. Never invents feed evidence: unreachable
endpoints record `status: "error"` with the real failure reason and keep prior values.
Optionally merges confirmed false-positive corpus cases via `--merge-cases`.
"""

from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.tests.accuracy.harness import (
    DEFAULT_CORPUS_PATH,
    DEFAULT_REPORT_PATH,
    DEFAULT_SCORECARD_PATH,
    DEFAULT_THRESHOLDS_PATH,
    run_accuracy_lab,
)

UPSTREAM_FEEDS: dict[str, str] = {
    "debian_tracker": "https://security-tracker.debian.org/tracker/data/json",
    "ubuntu_usn": "https://ubuntu.com/security/notices.json?limit=5",
    "redhat_csaf": "https://access.redhat.com/hydra/rest/securitydata/csaf.json?per_page=5",
    "alpine_secdb": "https://secdb.alpinelinux.org/v3.20/main.json",
    "msrc_cvrf": "https://api.msrc.microsoft.com/cvrf/v3.0/updates",
}


def _fetch_feed_metadata(name: str, url: str, timeout: float = 15.0) -> dict[str, Any]:
    """Fetch live feed freshness metadata (ETag / Last-Modified / top advisory id)."""
    retrieved_at = datetime.now(UTC).isoformat()
    req = urllib.request.Request(  # noqa: S310
        url,
        headers={"User-Agent": "Kavach-Accuracy-Lab/1.0", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            etag = resp.headers.get("ETag")
            last_modified = resp.headers.get("Last-Modified")
            # For very large feeds like Debian tracker JSON, read a bounded prefix or headers.
            sample_id: str | None = None
            if name != "debian_tracker":
                raw = resp.read(262144).decode("utf-8", errors="replace")
                try:
                    parsed = json.loads(raw)
                    if name == "ubuntu_usn" and isinstance(parsed, dict):
                        notices = parsed.get("notices") or []
                        if notices:
                            sample_id = str(notices[0].get("id") or "")
                    elif name == "redhat_csaf" and isinstance(parsed, list) and parsed:
                        sample_id = str(parsed[0].get("CVE") or parsed[0].get("RHSA") or "")
                    elif name == "alpine_secdb" and isinstance(parsed, dict):
                        sample_id = str(parsed.get("distroversion") or "")
                    elif name == "msrc_cvrf" and isinstance(parsed, dict):
                        vals = parsed.get("value") or []
                        if vals:
                            sample_id = str(vals[-1].get("ID") or "")
                except ValueError:
                    sample_id = None
            version_label = sample_id or etag or last_modified or f"http-{resp.status}"
            return {
                "source_url": url,
                "status": "ok",
                "retrieved_at": retrieved_at,
                "version": version_label,
                "etag": etag,
                "last_modified": last_modified,
            }
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {
            "source_url": url,
            "status": "error",
            "retrieved_at": retrieved_at,
            "error": str(exc),
        }


def fetch_all_upstream_feeds(*, timeout: float = 15.0) -> dict[str, dict[str, Any]]:
    """Query all configured upstream vendor advisory feeds."""
    return {
        name: _fetch_feed_metadata(name, url, timeout=timeout)
        for name, url in UPSTREAM_FEEDS.items()
    }


def refresh_corpus(
    *,
    corpus_path: Path,
    thresholds_path: Path,
    report_path: Path,
    scorecard_path: Path,
    merge_cases_path: Path | None = None,
    pull_feeds: bool = True,
) -> dict[str, Any]:
    """Pull live vendor feed versions, merge optional cases, and regenerate scorecard."""
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    if merge_cases_path is not None and merge_cases_path.exists():
        extra_cases = json.loads(merge_cases_path.read_text(encoding="utf-8"))
        existing_ids = {str(c.get("id")) for c in corpus.get("cases", [])}
        if isinstance(extra_cases, list):
            for case in extra_cases:
                case_id = str(case.get("id", ""))
                if case_id and case_id not in existing_ids:
                    corpus.setdefault("cases", []).append(case)
                    existing_ids.add(case_id)

    now = datetime.now(UTC)
    if pull_feeds:
        feed_meta = fetch_all_upstream_feeds()
        feed_versions = dict(corpus.get("feed_versions") or {})
        for name, meta in feed_meta.items():
            if meta.get("status") == "ok" and meta.get("version"):
                feed_versions[name] = f"{meta['version']} (fetched {now.date().isoformat()})"
        corpus["feed_versions"] = feed_versions
        corpus["feed_metadata"] = feed_meta

    corpus["corpus_date"] = now.date().isoformat()
    corpus["last_refreshed_at"] = now.isoformat()
    corpus_path.write_text(json.dumps(corpus, indent=2) + "\n", encoding="utf-8")

    return run_accuracy_lab(
        corpus_path=corpus_path,
        thresholds_path=thresholds_path,
        report_path=report_path,
        scorecard_path=scorecard_path,
        check_thresholds=False,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Refresh accuracy corpus and scorecard.")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS_PATH)
    parser.add_argument("--thresholds", type=Path, default=DEFAULT_THRESHOLDS_PATH)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT_PATH)
    parser.add_argument("--scorecard", type=Path, default=DEFAULT_SCORECARD_PATH)
    parser.add_argument("--merge-cases", type=Path, default=None)
    parser.add_argument("--no-pull-feeds", action="store_true")
    args = parser.parse_args()

    report = refresh_corpus(
        corpus_path=args.corpus,
        thresholds_path=args.thresholds,
        report_path=args.report,
        scorecard_path=args.scorecard,
        merge_cases_path=args.merge_cases,
        pull_feeds=not args.no_pull_feeds,
    )
    overall = report["overall"]
    print(
        f"Refreshed corpus ({report['corpus_date']}): "
        f"precision={overall['precision']:.4f} "
        f"recall={overall['recall']:.4f} "
        f"fpr={overall['false_positive_rate']:.4f}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
