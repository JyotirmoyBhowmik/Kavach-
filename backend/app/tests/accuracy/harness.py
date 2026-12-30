"""Vulnerability-matching accuracy lab harness and scorecard generator.

Runs the real ``match_endpoint_inventory`` engine against the ground-truth corpus in
``corpus.json``, computes precision, recall, and false-positive rate overall, per distro,
and per package class, emits mismatch diffs, writes ``latest_report.json`` and
``docs/accuracy-scorecard.md``, and enforces configurable thresholds from ``thresholds.json``.
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.services.matching.matcher import (
    AffectedRangeInput,
    EndpointContext,
    InstalledPackageInput,
    VexSuppressionInput,
    match_endpoint_inventory,
)

ACCURACY_DIR = Path(__file__).resolve().parent
REPO_ROOT = ACCURACY_DIR.parents[3]
DEFAULT_CORPUS_PATH = ACCURACY_DIR / "corpus.json"
DEFAULT_THRESHOLDS_PATH = ACCURACY_DIR / "thresholds.json"
DEFAULT_REPORT_PATH = ACCURACY_DIR / "latest_report.json"
DEFAULT_SCORECARD_PATH = REPO_ROOT / "docs" / "accuracy-scorecard.md"


def _compute_metrics(tp: int, fp: int, fn: int, tn: int) -> dict[str, Any]:
    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return {
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "true_negatives": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "false_positive_rate": round(fpr, 4),
    }


def _build_endpoint(raw: dict[str, Any]) -> EndpointContext:
    return EndpointContext(
        asset_id=str(raw["asset_id"]),
        hostname=raw.get("hostname"),
        os_family=raw.get("os_family"),
        os_name=raw.get("os_name"),
        os_version=raw.get("os_version"),
        os_arch=raw.get("os_arch"),
        kernel_release=raw.get("kernel_release"),
        kernel_build_number=raw.get("kernel_build_number"),
        kernel_patch_level=raw.get("kernel_patch_level"),
        distro_slug=raw.get("distro_slug"),
    )


def _build_packages(case: dict[str, Any]) -> list[InstalledPackageInput]:
    packages: list[InstalledPackageInput] = []
    for raw in case.get("packages", []):
        packages.append(
            InstalledPackageInput(
                ecosystem=str(raw["ecosystem"]),
                name=str(raw["name"]),
                version=str(raw["version"]),
                release=raw.get("release"),
                epoch=raw.get("epoch"),
                arch=raw.get("arch"),
                source=raw.get("source"),
                purl=raw.get("purl"),
            )
        )
    # Surface installed Windows KBs as pseudo-packages so matcher can evaluate KB presence.
    for kb_id in case.get("installed_kbs", []):
        packages.append(
            InstalledPackageInput(
                ecosystem="windows_update",
                name=str(kb_id),
                version=str(kb_id),
            )
        )
    return packages


def _build_ranges(case: dict[str, Any]) -> list[AffectedRangeInput]:
    ranges: list[AffectedRangeInput] = []
    for raw in case.get("advisory_ranges", []):
        ranges.append(
            AffectedRangeInput(
                advisory_row_id=str(raw["advisory_row_id"]),
                advisory_id=str(raw["advisory_id"]),
                advisory_source=str(raw["advisory_source"]),
                title=str(raw.get("title") or raw["advisory_id"]),
                summary=raw.get("summary"),
                severity=str(raw.get("severity") or "medium"),
                cve_ids=tuple(str(c) for c in raw.get("cve_ids", [])),
                aliases=tuple(str(a) for a in raw.get("aliases", [])),
                ecosystem=str(raw.get("ecosystem") or ""),
                distro=raw.get("distro"),
                package_name=str(raw.get("package_name") or ""),
                package_arch=raw.get("package_arch"),
                range_type=str(raw.get("range_type") or "ECOSYSTEM"),
                introduced_version=raw.get("introduced_version"),
                fixed_version=raw.get("fixed_version"),
                last_affected_version=raw.get("last_affected_version"),
                status=str(raw.get("status") or "affected"),
                kb_article_ids=tuple(str(k) for k in raw.get("kb_article_ids", [])),
            )
        )
    return ranges


def _build_vex(case: dict[str, Any]) -> list[VexSuppressionInput]:
    items: list[VexSuppressionInput] = []
    for raw in case.get("vex_suppressions", []):
        items.append(
            VexSuppressionInput(
                id=str(raw["id"]),
                cve_or_advisory_id=str(raw["cve_or_advisory_id"]),
                state=str(raw.get("state") or "not_affected"),
                justification=raw.get("justification"),
                impact_statement=raw.get("impact_statement"),
                asset_id=raw.get("asset_id"),
                package_name=raw.get("package_name"),
                ecosystem=raw.get("ecosystem"),
                active=bool(raw.get("active", True)),
            )
        )
    return items


def _render_scorecard_markdown(report: dict[str, Any]) -> str:
    overall = report["overall"]
    thresholds = report["thresholds"].get("overall", {})
    lines = [
        "# Kavach Vulnerability-Matching Accuracy Scorecard",
        "",
        f"> **Status:** `{'PASS' if report.get('gate_passed') else 'FAIL'}` | "
        f"**Generated:** `{report['generated_at']}` | "
        f"**Corpus Date:** `{report['corpus_date']}`",
        "",
        "## Feed Versions",
        "",
    ]
    for name, version in sorted(report.get("feed_versions", {}).items()):
        lines.append(f"- `{name}`: `{version}`")

    lines.extend(
        [
            "",
            "## Overall Metrics",
            "",
            "| Metric | Actual | Threshold |",
            "| --- | ---: | ---: |",
            f"| Precision | `{overall['precision'] * 100:.2f}%` | "
            f"`>= {float(thresholds.get('min_precision', 0.95)) * 100:.1f}%` |",
            f"| Recall | `{overall['recall'] * 100:.2f}%` | "
            f"`>= {float(thresholds.get('min_recall', 0.95)) * 100:.1f}%` |",
            f"| False-Positive Rate | `{overall['false_positive_rate'] * 100:.2f}%` | "
            f"`<= {float(thresholds.get('max_false_positive_rate', 0.05)) * 100:.1f}%` |",
            f"| Cases / TP / FP / FN / TN | `{overall['cases']} / "
            f"{overall['true_positives']} / {overall['false_positives']} / "
            f"{overall['false_negatives']} / {overall['true_negatives']}` | — |",
            "",
            "## Per-Distro Accuracy",
            "",
            "| Distro | Cases | TP | FP | FN | TN | Precision | Recall | FPR |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for distro, m in sorted(report.get("per_distro", {}).items()):
        lines.append(
            f"| `{distro}` | {m['cases']} | {m['true_positives']} | {m['false_positives']} | "
            f"{m['false_negatives']} | {m['true_negatives']} | "
            f"{m['precision'] * 100:.2f}% | {m['recall'] * 100:.2f}% | "
            f"{m['false_positive_rate'] * 100:.2f}% |"
        )

    lines.extend(
        [
            "",
            "## Per-Package-Class Accuracy",
            "",
            "| Package Class | Cases | TP | FP | FN | TN | Precision | Recall | FPR |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for pkg_cls, m in sorted(report.get("per_package_class", {}).items()):
        lines.append(
            f"| `{pkg_cls}` | {m['cases']} | {m['true_positives']} | {m['false_positives']} | "
            f"{m['false_negatives']} | {m['true_negatives']} | "
            f"{m['precision'] * 100:.2f}% | {m['recall'] * 100:.2f}% | "
            f"{m['false_positive_rate'] * 100:.2f}% |"
        )

    lines.extend(["", "## Mismatch Diff", ""])
    mismatches = report.get("mismatches", [])
    if not mismatches:
        lines.append("No mismatches detected against the ground-truth corpus.")
    else:
        lines.append("| Case ID | Distro | Class | Type | CVE | Accepted Reason |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for mm in mismatches:
            reason = mm.get("accepted_reason") or "unaccepted"
            lines.append(
                f"| `{mm['case_id']}` | `{mm['distro']}` | `{mm['package_class']}` | "
                f"`{mm['kind']}` | `{mm['cve_id']}` | {reason} |"
            )

    failures = report.get("gate_failures", [])
    if failures:
        lines.extend(["", "## Gate Failures", ""])
        for failure in failures:
            lines.append(f"- {failure}")
    lines.append("")
    return "\n".join(lines)


def run_accuracy_lab(
    *,
    corpus_path: Path = DEFAULT_CORPUS_PATH,
    thresholds_path: Path = DEFAULT_THRESHOLDS_PATH,
    report_path: Path | None = DEFAULT_REPORT_PATH,
    scorecard_path: Path | None = DEFAULT_SCORECARD_PATH,
    check_thresholds: bool = False,
) -> dict[str, Any]:
    """Execute the accuracy harness and optionally write report + scorecard files."""
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    thresholds = json.loads(thresholds_path.read_text(encoding="utf-8"))
    accepted_map: dict[tuple[str, str, str], str] = {
        (
            str(item["case_id"]),
            str(item["cve_id"]).upper(),
            str(item["kind"]),
        ): str(item.get("reason") or "accepted")
        for item in thresholds.get("accepted_mismatches", [])
    }

    overall_counts = [0, 0, 0, 0]
    distro_counts: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0, 0])
    distro_cases: dict[str, int] = defaultdict(int)
    class_counts: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0, 0])
    class_cases: dict[str, int] = defaultdict(int)
    mismatches: list[dict[str, Any]] = []
    accepted_mismatches: list[dict[str, Any]] = []

    cases: list[dict[str, Any]] = list(corpus.get("cases", []))
    for case in cases:
        case_id = str(case["id"])
        distro = str(case["distro"])
        pkg_class = str(case["package_class"])
        endpoint = _build_endpoint(case["endpoint"])
        packages = _build_packages(case)
        ranges = _build_ranges(case)
        vex = _build_vex(case)

        decisions = match_endpoint_inventory(
            endpoint=endpoint,
            packages=packages,
            affected_ranges=ranges,
            vex_suppressions=vex,
        )
        predicted = {
            str(d.cve_id or d.advisory_id).upper()
            for d in decisions
            if not d.suppressed_by_vex
        }
        expected = {str(c).upper() for c in case.get("expected_cves", [])}
        candidates = {str(c).upper() for c in case.get("candidate_cves", [])}
        universe = predicted | expected | candidates

        distro_cases[distro] += 1
        class_cases[pkg_class] += 1

        for cve in sorted(universe):
            in_pred = cve in predicted
            in_exp = cve in expected
            if in_pred and in_exp:
                idx = 0
            elif in_pred and not in_exp:
                idx = 1
                kind = "false_positive"
                rec = {
                    "case_id": case_id,
                    "distro": distro,
                    "package_class": pkg_class,
                    "kind": kind,
                    "cve_id": cve,
                    "expected": sorted(expected),
                    "predicted": sorted(predicted),
                    "source_url": case.get("source_url"),
                    "accepted_reason": accepted_map.get((case_id, cve, kind)),
                }
                mismatches.append(rec)
                if rec["accepted_reason"]:
                    accepted_mismatches.append(rec)
            elif not in_pred and in_exp:
                idx = 2
                kind = "false_negative"
                rec = {
                    "case_id": case_id,
                    "distro": distro,
                    "package_class": pkg_class,
                    "kind": kind,
                    "cve_id": cve,
                    "expected": sorted(expected),
                    "predicted": sorted(predicted),
                    "source_url": case.get("source_url"),
                    "accepted_reason": accepted_map.get((case_id, cve, kind)),
                }
                mismatches.append(rec)
                if rec["accepted_reason"]:
                    accepted_mismatches.append(rec)
            else:
                idx = 3

            overall_counts[idx] += 1
            distro_counts[distro][idx] += 1
            class_counts[pkg_class][idx] += 1

    overall_metrics = _compute_metrics(*overall_counts)
    overall_metrics["cases"] = len(cases)

    per_distro: dict[str, dict[str, Any]] = {}
    for distro, counts in sorted(distro_counts.items()):
        m = _compute_metrics(*counts)
        m["cases"] = distro_cases[distro]
        per_distro[distro] = m

    per_class: dict[str, dict[str, Any]] = {}
    for pkg_cls, counts in sorted(class_counts.items()):
        m = _compute_metrics(*counts)
        m["cases"] = class_cases[pkg_cls]
        per_class[pkg_cls] = m

    gate_failures: list[str] = []
    ov_th = thresholds.get("overall", {})
    if overall_metrics["precision"] < float(ov_th.get("min_precision", 0.95)):
        gate_failures.append(
            f"Overall precision {overall_metrics['precision']:.4f} < "
            f"{float(ov_th.get('min_precision', 0.95)):.4f}"
        )
    if overall_metrics["recall"] < float(ov_th.get("min_recall", 0.95)):
        gate_failures.append(
            f"Overall recall {overall_metrics['recall']:.4f} < "
            f"{float(ov_th.get('min_recall', 0.95)):.4f}"
        )
    if overall_metrics["false_positive_rate"] > float(
        ov_th.get("max_false_positive_rate", 0.05)
    ):
        gate_failures.append(
            f"Overall FPR {overall_metrics['false_positive_rate']:.4f} > "
            f"{float(ov_th.get('max_false_positive_rate', 0.05)):.4f}"
        )

    for distro, d_th in thresholds.get("per_distro", {}).items():
        if distro not in per_distro:
            continue
        dm = per_distro[distro]
        if dm["precision"] < float(d_th.get("min_precision", 0.90)):
            gate_failures.append(
                f"Distro {distro} precision {dm['precision']:.4f} < "
                f"{float(d_th.get('min_precision', 0.90)):.4f}"
            )
        if dm["recall"] < float(d_th.get("min_recall", 0.90)):
            gate_failures.append(
                f"Distro {distro} recall {dm['recall']:.4f} < "
                f"{float(d_th.get('min_recall', 0.90)):.4f}"
            )

    report: dict[str, Any] = {
        "schema_version": 1,
        "status": "passed" if not gate_failures else "failed",
        "generated_at": datetime.now(UTC).isoformat(),
        "corpus_date": corpus.get("corpus_date"),
        "feed_versions": corpus.get("feed_versions", {}),
        "thresholds": thresholds,
        "overall": overall_metrics,
        "per_distro": per_distro,
        "per_package_class": per_class,
        "mismatches": mismatches,
        "accepted_mismatches": accepted_mismatches,
        "gate_passed": not gate_failures,
        "gate_failures": gate_failures,
    }

    if report_path is not None:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if scorecard_path is not None:
        scorecard_path.parent.mkdir(parents=True, exist_ok=True)
        scorecard_path.write_text(_render_scorecard_markdown(report), encoding="utf-8")

    if check_thresholds and gate_failures:
        raise SystemExit(
            "Accuracy gate failed:\n" + "\n".join(f"  - {f}" for f in gate_failures)
        )
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Kavach vulnerability-matching accuracy lab.")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS_PATH)
    parser.add_argument("--thresholds", type=Path, default=DEFAULT_THRESHOLDS_PATH)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT_PATH)
    parser.add_argument("--scorecard", type=Path, default=DEFAULT_SCORECARD_PATH)
    parser.add_argument("--check-thresholds", action="store_true")
    args = parser.parse_args()

    report = run_accuracy_lab(
        corpus_path=args.corpus,
        thresholds_path=args.thresholds,
        report_path=args.report,
        scorecard_path=args.scorecard,
        check_thresholds=args.check_thresholds,
    )
    ov = report["overall"]
    print(
        f"Accuracy Lab: cases={ov['cases']} precision={ov['precision']:.4f} "
        f"recall={ov['recall']:.4f} fpr={ov['false_positive_rate']:.4f} "
        f"mismatches={len(report['mismatches'])}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
