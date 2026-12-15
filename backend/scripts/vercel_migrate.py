#!/usr/bin/env python3
"""Run Alembic migrations automatically during Vercel production builds.

Invoked by ``[tool.vercel.scripts]`` in ``backend/pyproject.toml`` after Vercel
installs Python dependencies and before the FastAPI function is packaged.

Safety guarantees:
- Only runs when ``VERCEL_ENV=production`` (or ``--force`` / ``ALLOW_PREVIEW_MIGRATIONS=true``),
  so Vercel preview deployments never mutate the production Neon database.
- Resolves the migration connection string in order:
  ``MIGRATION_DATABASE_URL`` -> ``DATABASE_URL_UNPOOLED`` -> ``DATABASE_URL``.
- Dynamically discovers the latest Alembic head from ``alembic/versions/*.py`` so future
  migrations (0022, 0023, ...) always run automatically. If a stale/orphan migration file
  creates multiple heads in a synced Git repository, it automatically selects the latest
  head on the canonical Kavach lineage (``0001_initial_baseline`` -> ``0007_multi_tenancy_rls``
  -> latest) instead of failing with ``Multiple head revisions``.
- Never prints database URLs or credentials to build logs.
"""

from __future__ import annotations

import argparse
import ast
import importlib.util
import os
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TextIO

BACKEND_DIR = Path(__file__).resolve().parents[1]
ALEMBIC_INI = BACKEND_DIR / "alembic.ini"
ALEMBIC_VERSIONS_DIR = BACKEND_DIR / "alembic" / "versions"
CANONICAL_ANCHOR_REVISION = "0007_multi_tenancy_rls"
MIGRATION_ENV_ORDER: tuple[str, ...] = (
    "MIGRATION_DATABASE_URL",
    "DATABASE_URL_UNPOOLED",
    "DATABASE_URL",
)


def select_migration_env_var(env: Mapping[str, str]) -> str | None:
    """Return the name of the highest-precedence non-empty database URL env var."""
    for name in MIGRATION_ENV_ORDER:
        value = env.get(name, "").strip()
        if value:
            return name
    return None


def _extract_revision_metadata(file_path: Path) -> tuple[str | None, tuple[str, ...]]:
    """Parse ``revision`` and ``down_revision`` from an Alembic migration file via AST."""
    tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
    revision: str | None = None
    down_raw: object = None
    for node in tree.body:
        target_name: str | None = None
        value_node: ast.expr | None = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            if isinstance(node.targets[0], ast.Name):
                target_name = node.targets[0].id
                value_node = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            target_name = node.target.id
            value_node = node.value

        if target_name == "revision" and value_node is not None:
            parsed = ast.literal_eval(value_node)
            if isinstance(parsed, str) and parsed.strip():
                revision = parsed.strip()
        elif target_name == "down_revision" and value_node is not None:
            down_raw = ast.literal_eval(value_node)

    parents: tuple[str, ...]
    if isinstance(down_raw, str) and down_raw.strip():
        parents = (down_raw.strip(),)
    elif isinstance(down_raw, (tuple, list)):
        parents = tuple(str(item).strip() for item in down_raw if str(item).strip())
    else:
        parents = ()
    return revision, parents


def _ancestors_and_depth(
    rev: str,
    parents_map: Mapping[str, tuple[str, ...]],
) -> tuple[set[str], int]:
    """Return the ancestor revision set and longest parent chain depth for a revision."""
    visited: set[str] = set()
    memo_depth: dict[str, int] = {}

    def _walk(node: str, stack: set[str]) -> int:
        if node in memo_depth:
            return memo_depth[node]
        if node in stack:
            return 0
        stack.add(node)
        visited.add(node)
        best = 1
        for parent in parents_map.get(node, ()):
            if parent in parents_map:
                best = max(best, 1 + _walk(parent, stack))
        stack.remove(node)
        memo_depth[node] = best
        return best

    depth = _walk(rev, set())
    return visited, depth


def resolve_target_revision(
    env: Mapping[str, str],
    *,
    versions_dir: Path = ALEMBIC_VERSIONS_DIR,
) -> tuple[str, list[str]]:
    """Determine the Alembic target revision dynamically (returns ``(target, ignored_heads)``)."""
    override = env.get("ALEMBIC_TARGET_REVISION", "").strip()
    if override:
        return override, []

    if not versions_dir.is_dir():
        return "head", []

    parents_map: dict[str, tuple[str, ...]] = {}
    referenced_parents: set[str] = set()
    for py_file in sorted(versions_dir.glob("*.py")):
        if py_file.name == "__init__.py":
            continue
        try:
            rev, parents = _extract_revision_metadata(py_file)
        except (SyntaxError, ValueError):
            continue
        if rev:
            parents_map[rev] = parents
            referenced_parents.update(parents)

    heads = sorted(rev for rev in parents_map if rev not in referenced_parents)
    if len(heads) <= 1:
        return "head", []

    # Multiple heads detected (e.g. a stale migration file left in GitHub):
    # prefer the deepest head descending from the canonical multi-tenancy anchor.
    ranked: list[tuple[int, int, str]] = []
    for head in heads:
        ancestors, depth = _ancestors_and_depth(head, parents_map)
        on_canonical_lineage = 1 if CANONICAL_ANCHOR_REVISION in ancestors else 0
        ranked.append((on_canonical_lineage, depth, head))
    ranked.sort(reverse=True)

    chosen = ranked[0][2]
    ignored = [head for head in heads if head != chosen]
    return chosen, ignored


def should_run_migrations(env: Mapping[str, str], *, force: bool = False) -> tuple[bool, str]:
    """Decide whether migrations should execute in the current build environment."""
    if force:
        return True, "forced via --force"

    vercel_env = env.get("VERCEL_ENV", "").strip().lower()
    if vercel_env == "production":
        return True, "VERCEL_ENV=production"

    allow_preview = env.get("ALLOW_PREVIEW_MIGRATIONS", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    if vercel_env == "preview" and allow_preview:
        return True, "VERCEL_ENV=preview with ALLOW_PREVIEW_MIGRATIONS=true"

    label = vercel_env or "unset"
    return False, f"VERCEL_ENV={label} (only production builds auto-migrate)"


def resolve_python_executable(backend_dir: Path = BACKEND_DIR) -> str:
    """Return a Python interpreter that has Alembic installed."""
    if importlib.util.find_spec("alembic") is not None:
        return sys.executable

    for candidate in (
        backend_dir / ".venv" / "bin" / "python",
        backend_dir / ".venv" / "bin" / "python3",
        backend_dir.parent / ".venv" / "bin" / "python",
    ):
        if candidate.is_file():
            return str(candidate)
    return sys.executable


def run_alembic_upgrade(
    *,
    env: Mapping[str, str] | None = None,
    force: bool = False,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    runner: object | None = None,
    versions_dir: Path = ALEMBIC_VERSIONS_DIR,
) -> int:
    """Execute ``alembic upgrade <target>`` when running a production Vercel build."""
    effective_env = dict(os.environ if env is None else env)
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr

    should_run, reason = should_run_migrations(effective_env, force=force)
    if not should_run:
        out.write(f"[kavach-migrate] Skipping database migration: {reason}.\n")
        out.flush()
        return 0

    selected_var = select_migration_env_var(effective_env)
    if selected_var is None:
        err.write(
            "[kavach-migrate] Error: None of MIGRATION_DATABASE_URL, "
            "DATABASE_URL_UNPOOLED, or DATABASE_URL is set.\n"
        )
        err.flush()
        return 1

    python_exe = resolve_python_executable()
    target_revision, ignored_heads = resolve_target_revision(
        effective_env,
        versions_dir=versions_dir,
    )
    exec_run = runner if callable(runner) else subprocess.run

    if ignored_heads:
        out.write(
            f"[kavach-migrate] Notice: Multiple Alembic heads detected; targeting canonical "
            f"head '{target_revision}' and ignoring orphan head(s): {', '.join(ignored_heads)}.\n"
        )
    out.write(
        f"[kavach-migrate] Upgrading Neon schema to {target_revision} "
        f"({reason}) using {selected_var}...\n"
    )
    out.flush()

    for diag_args in (["current"], ["heads"]):
        exec_run(
            [python_exe, "-m", "alembic", "-c", str(ALEMBIC_INI), *diag_args],
            cwd=str(BACKEND_DIR),
            env=effective_env,
            check=False,
        )

    cmd = [python_exe, "-m", "alembic", "-c", str(ALEMBIC_INI), "upgrade", target_revision]
    result = exec_run(
        cmd,
        cwd=str(BACKEND_DIR),
        env=effective_env,
        check=False,
    )
    returncode = int(getattr(result, "returncode", 1))
    if returncode != 0:
        err.write(
            f"[kavach-migrate] Alembic upgrade {target_revision} failed with exit code {returncode}.\n"
        )
        err.flush()
        return returncode

    out.write(f"[kavach-migrate] Neon database schema is up to date ({target_revision}).\n")
    out.flush()
    return 0


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="vercel_migrate.py",
        description="Run Alembic migrations safely during Vercel production builds.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Run migrations even when VERCEL_ENV is not 'production'.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    raise SystemExit(run_alembic_upgrade(force=bool(args.force)))


if __name__ == "__main__":
    main()
