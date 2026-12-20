#!/usr/bin/env python3
"""Static expand/contract migration safety guard for zero-downtime deployments.

Scans Alembic migration files (specifically their ``upgrade()`` function) for
destructive DDL that can break concurrently running container replicas during
rolling deployments.

Allowed override for an intentional contract-phase migration (after the prior
release already stopped referencing the dropped/renamed object):
    # allow-contract-phase: <ticket or reason>
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
from pathlib import Path

ALLOW_MARKER = re.compile(r"#\s*allow-contract-phase\s*:\s*\S+", re.IGNORECASE)

DESTRUCTIVE_CALLS: tuple[tuple[str, str], ...] = (
    ("drop_table", "op.drop_table() breaks older replicas reading the table."),
    ("drop_column", "op.drop_column() breaks older replicas selecting the column."),
    ("drop_constraint", "op.drop_constraint() may alter expectations of older replicas."),
    ("drop_index", "op.drop_index() can cause lock/perf regressions during rollout."),
)

DESTRUCTIVE_SQL_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bDROP\s+TABLE\b", re.IGNORECASE), "Raw SQL DROP TABLE is unsafe in expand phase."),
    (re.compile(r"\bDROP\s+COLUMN\b", re.IGNORECASE), "Raw SQL DROP COLUMN is unsafe in expand phase."),
    (re.compile(r"\bRENAME\s+COLUMN\b", re.IGNORECASE), "RENAME COLUMN breaks older replicas."),
    (re.compile(r"\bRENAME\s+TO\b", re.IGNORECASE), "Table/column RENAME breaks older replicas."),
    (
        re.compile(r"\bALTER\s+COLUMN\b[^;]*\bTYPE\b", re.IGNORECASE),
        "ALTER COLUMN ... TYPE rewrites and locks tables.",
    ),
    (
        re.compile(r"\bALTER\s+COLUMN\b[^;]*\bSET\s+NOT\s+NULL\b", re.IGNORECASE),
        "SET NOT NULL can fail writes from older replicas or lock large tables.",
    ),
)


def _upgrade_segment(source: str) -> tuple[int, str]:
    """Extract only the upgrade() function body (downgrade() is allowed to drop)."""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return 1, source if exc else ""

    lines = source.splitlines()
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "upgrade":
            start = node.lineno
            end = getattr(node, "end_lineno", len(lines))
            return start, "\n".join(lines[start - 1 : end])
    return 1, ""


def scan_migration(path: Path) -> list[str]:
    source = path.read_text(encoding="utf-8")
    if ALLOW_MARKER.search(source):
        return []

    start_line, upgrade_src = _upgrade_segment(source)
    if not upgrade_src:
        return []

    findings: list[str] = []
    try:
        mod = ast.parse(upgrade_src)
        for node in ast.walk(mod):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if isinstance(node.func.value, ast.Name) and node.func.value.id == "op":
                    for bad_name, reason in DESTRUCTIVE_CALLS:
                        if node.func.attr == bad_name:
                            line_no = start_line + node.lineno - 1
                            findings.append(f"{path}:{line_no}: op.{bad_name} — {reason}")
                    if node.func.attr == "alter_column":
                        kw_names = {kw.arg for kw in node.keywords}
                        if "type_" in kw_names:
                            line_no = start_line + node.lineno - 1
                            findings.append(
                                f"{path}:{line_no}: op.alter_column(type_=...) — {DESTRUCTIVE_SQL_PATTERNS[4][1]}"
                            )
                        for kw in node.keywords:
                            if kw.arg == "nullable" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                                line_no = start_line + node.lineno - 1
                                findings.append(
                                    f"{path}:{line_no}: op.alter_column(nullable=False) — {DESTRUCTIVE_SQL_PATTERNS[5][1]}"
                                )
                    if node.func.attr == "add_column" and len(node.args) >= 2:
                        col_call = node.args[1]
                        if isinstance(col_call, ast.Call):
                            nullable_false = any(
                                kw.arg == "nullable"
                                and isinstance(kw.value, ast.Constant)
                                and kw.value.value is False
                                for kw in col_call.keywords
                            )
                            has_default = any(
                                kw.arg in ("server_default", "default") for kw in col_call.keywords
                            )
                            if nullable_false and not has_default:
                                line_no = start_line + node.lineno - 1
                                findings.append(
                                    f"{path}:{line_no}: add_column(nullable=False) without server_default breaks older replicas."
                                )
    except SyntaxError:
        findings.append(f"{path}:1: SyntaxError parsing migration upgrade()")

    for pattern, reason in DESTRUCTIVE_SQL_PATTERNS:
        for match in pattern.finditer(upgrade_src):
            rel_line = upgrade_src.count("\n", 0, match.start())
            findings.append(f"{path}:{start_line + rel_line}: {reason}")

    return sorted(set(findings))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check Alembic upgrade() blocks for destructive DDL unsafe for rolling deploys."
    )
    parser.add_argument(
        "paths",
        nargs="+",
        help="Migration file(s) or directory containing Alembic *.py revisions.",
    )
    args = parser.parse_args(argv)

    files: list[Path] = []
    for raw in args.paths:
        p = Path(raw)
        if p.is_dir():
            files.extend(sorted(f for f in p.glob("*.py") if f.name != "__init__.py"))
        elif p.is_file() and p.suffix == ".py" and p.name != "__init__.py":
            files.append(p)

    all_findings: list[str] = []
    for file_path in files:
        all_findings.extend(scan_migration(file_path))

    if all_findings:
        print("Expand/contract migration check FAILED:", file=sys.stderr)
        for item in all_findings:
            print(f"  - {item}", file=sys.stderr)
        print(
            "\nIf this is an intentional contract-phase migration after older code stopped "
            "referencing the object, add '# allow-contract-phase: <reason>' at the top of the file.",
            file=sys.stderr,
        )
        return 1

    print(f"Expand/contract check passed for {len(files)} migration file(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
