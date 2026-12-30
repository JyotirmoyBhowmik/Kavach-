#!/usr/bin/env python3
"""Kavach CI Scanner CLI — scan a repo or container image, enforce policy, and upload results."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

SEVERITY_RANK: dict[str, int] = {
    "UNKNOWN": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def evaluate_policy(findings: list[dict[str, Any]], fail_on: str) -> list[dict[str, Any]]:
    """Return findings meeting or exceeding the configured severity threshold."""
    threshold = SEVERITY_RANK.get(fail_on.strip().upper(), 4)
    if threshold <= 0:
        return []
    return [
        f
        for f in findings
        if SEVERITY_RANK.get(str(f.get("Severity") or f.get("severity") or "").upper(), 0)
        >= threshold
    ]


def extract_trivy_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for result in report.get("Results") or []:
        if not isinstance(result, dict):
            continue
        for vuln in result.get("Vulnerabilities") or []:
            if isinstance(vuln, dict):
                out.append(vuln)
    return out


def upload_report(api_url: str, api_key: str, report: dict[str, Any]) -> tuple[bool, str]:
    endpoint = f"{api_url.rstrip('/')}/api/v1/sbom/import?format=cyclonedx"
    req = urllib.request.Request(  # noqa: S310
        endpoint,
        data=json.dumps(report).encode("utf-8"),
        method="POST",
        headers={
            "X-API-Key": api_key,
            "Content-Type": "application/json",
            "User-Agent": "kavach-scan-cli/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30.0) as resp:  # noqa: S310
            return True, f"uploaded (HTTP {resp.status})"
    except (urllib.error.URLError, OSError) as exc:
        return False, str(exc)


def main() -> int:
    parser = argparse.ArgumentParser(description="Kavach CI vulnerability scanner & policy gate.")
    parser.add_argument("--target", required=True, help="Path or container image reference.")
    parser.add_argument("--mode", choices=["fs", "image"], default="fs")
    parser.add_argument("--input-json", type=Path, default=None, help="Pre-generated Trivy JSON.")
    parser.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high", "critical"],
        default="high",
    )
    parser.add_argument("--api-url", default=os.environ.get("KAVACH_API_URL", ""))
    parser.add_argument("--api-key", default=os.environ.get("KAVACH_API_KEY", ""))
    args = parser.parse_args()

    if args.input_json and args.input_json.exists():
        report = json.loads(args.input_json.read_text(encoding="utf-8"))
    else:
        trivy = shutil.which("trivy")
        if not trivy:
            print("ERROR: trivy not installed and --input-json not provided.", file=sys.stderr)
            return 2
        proc = subprocess.run(  # noqa: S603
            [trivy, args.mode, "--format", "json", "--quiet", args.target],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            print(proc.stderr or "trivy scan failed", file=sys.stderr)
            return 2
        report = json.loads(proc.stdout)

    findings = extract_trivy_findings(report)
    print(f"Kavach Scan: {len(findings)} finding(s) discovered for {args.target}")

    if args.api_url and args.api_key:
        ok, msg = upload_report(args.api_url, args.api_key, report)
        print(f"Kavach Upload: {msg}")
        if not ok:
            print("WARNING: upload failed", file=sys.stderr)

    if args.fail_on != "none":
        violations = evaluate_policy(findings, args.fail_on)
        if violations:
            print(
                f"POLICY FAILED: {len(violations)} finding(s) >= {args.fail_on.upper()}",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
