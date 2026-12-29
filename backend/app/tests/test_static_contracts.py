"""Pure stdlib AST static contract guards preventing known production regressions."""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

BACKEND_APP = Path(__file__).resolve().parents[1]
MIGRATIONS_DIR = BACKEND_APP.parent / "alembic" / "versions"
DEPRECATED_AUDIT_METHODS = frozenset({"record"})
DEPRECATED_ENFORCE_KWARGS = frozenset({"resource_tenant_id", "owner_group_id", "action", "audit_recorder", "request_id"})
DOUBLE_PREFIX_CK_RE = re.compile(r"\bck_([a-z0-9_]+)_ck_\1_", re.IGNORECASE)


def _iter_prod_python_files() -> list[Path]:
    return sorted(
        p for p in BACKEND_APP.rglob("*.py") if "tests" not in p.parts
    )


class StaticContractTests(unittest.TestCase):
    def test_no_deprecated_audit_record_calls(self) -> None:
        violations: list[str] = []
        for path in _iter_prod_python_files():
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in DEPRECATED_AUDIT_METHODS
                    and isinstance(node.func.value, ast.Attribute)
                    and node.func.value.attr in ("_audit", "_audit_repo")
                ):
                    violations.append(f"{path.relative_to(BACKEND_APP)}:{node.lineno}")
        self.assertEqual(
            violations,
            [],
            f"Use AuditRepository.create_event() instead of .record(): {violations}",
        )

    def test_no_stale_enforce_object_access_kwargs(self) -> None:
        violations: list[str] = []
        for path in _iter_prod_python_files():
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == "enforce_object_access_with_audit"
                ):
                    bad = sorted(
                        kw.arg for kw in node.keywords if kw.arg in DEPRECATED_ENFORCE_KWARGS
                    )
                    if bad:
                        violations.append(f"{path.relative_to(BACKEND_APP)}:{node.lineno} {bad}")
        self.assertEqual(
            violations,
            [],
            f"Deprecated kwargs passed to enforce_object_access_with_audit(): {violations}",
        )

    def test_no_new_double_prefixed_check_constraints(self) -> None:
        violations: list[str] = []
        for path in sorted(MIGRATIONS_DIR.glob("*.py")):
            rev_prefix = path.name.split("_", 1)[0]
            if rev_prefix.isdigit() and int(rev_prefix) < 37:
                continue
            text = path.read_text(encoding="utf-8")
            for match in DOUBLE_PREFIX_CK_RE.finditer(text):
                violations.append(f"{path.name}: {match.group(0)}")
        self.assertEqual(
            violations,
            [],
            f"Double-prefixed check constraint found in new migration: {violations}",
        )


if __name__ == "__main__":
    unittest.main()
