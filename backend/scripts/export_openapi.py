#!/usr/bin/env python3
"""Export a deterministic OpenAPI 3.1 schema JSON for mobile and web SDK generation.

Usage:
    python scripts/export_openapi.py --output openapi.json
    python scripts/export_openapi.py --check openapi.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))


def _ensure_safe_export_env() -> None:
    """Populate harmless defaults when running offline in CI without runtime secrets."""
    os.environ.setdefault("ENVIRONMENT", "test")
    os.environ.setdefault(
        "DATABASE_URL",
        "postgresql+asyncpg://kavach_app:export_only@localhost:5432/kavach",
    )
    os.environ.setdefault(
        "SECRET_KEY", "openapi-export-placeholder-key-not-for-runtime-use-0123456789"
    )
    os.environ.setdefault("REDIS_URL", "redis://localhost:6379/0")
    os.environ.setdefault("FRONTEND_URL", "https://kavach.jyotirmoyb.com")


def render_openapi_json(*, use_ast_fallback: bool = False) -> str:
    if not use_ast_fallback:
        try:
            _ensure_safe_export_env()
            from app.core.config import get_settings
            from app.main import create_app

            get_settings.cache_clear()
            app = create_app()
            schema = app.openapi()
            return json.dumps(schema, indent=2, sort_keys=True) + "\n"
        except ModuleNotFoundError as exc:
            if exc.name not in {"fastapi", "pydantic", "pydantic_settings", "sqlalchemy"}:
                raise
    from scripts.ast_openapi import render_openapi_json_ast

    return render_openapi_json_ast()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Export Kavach deterministic OpenAPI specification."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=BACKEND_ROOT / "openapi.json",
        help="Destination path for the exported OpenAPI JSON (default: backend/openapi.json).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit non-zero if the file on disk differs from the freshly generated spec.",
    )
    parser.add_argument(
        "--ast",
        action="store_true",
        help="Extract OpenAPI directly from Python AST without requiring runtime FastAPI install.",
    )
    args = parser.parse_args()

    rendered = render_openapi_json(use_ast_fallback=args.ast)
    if args.check:
        if not args.output.exists():
            print(f"OpenAPI spec missing at {args.output}", file=sys.stderr)
            return 1
        existing = args.output.read_text(encoding="utf-8")
        if existing != rendered:
            print(
                f"OpenAPI spec drift detected at {args.output}. "
                "Re-run `python scripts/export_openapi.py` to update.",
                file=sys.stderr,
            )
            return 1
        print(f"OpenAPI spec at {args.output} is up to date.")
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    print(f"Wrote deterministic OpenAPI spec to {args.output} ({len(rendered)} bytes).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
