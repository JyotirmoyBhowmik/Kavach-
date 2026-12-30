#!/usr/bin/env python3
"""Auto-generate deterministic Markdown REST API documentation directly from FastAPI routers.

Uses Python's AST to parse every APIRouter definition and route decorator across
`backend/app/api/*.py` so docs stay 100% synchronized with the codebase without requiring
live database/Redis credentials. Complements `backend/scripts/export_openapi.py` (OpenAPI 3.1 JSON).

Usage:
  python3 backend/scripts/generate_api_docs.py
  python3 backend/scripts/generate_api_docs.py --output docs/api/API-REFERENCE.md
"""

from __future__ import annotations

import argparse
import ast
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
API_DIR = REPO_ROOT / "backend" / "app" / "api"
DEFAULT_OUTPUT = REPO_ROOT / "docs" / "api" / "API-REFERENCE.md"

HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "options", "head"})
ROOT_MOUNTED_ROUTERS = frozenset({"probe_router", "internal_jobs_router"})


@dataclass(frozen=True)
class RouteDoc:
    module: str
    tag: str
    method: str
    full_path: str
    handler: str
    summary: str
    auth_hint: str


def _literal_str(node: ast.AST | None) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return ""


def _extract_tags(node: ast.AST | None) -> str:
    if isinstance(node, ast.List | ast.Tuple) and node.elts:
        parts = [_literal_str(e) for e in node.elts if _literal_str(e)]
        if parts:
            return ", ".join(parts)
    return ""


def _infer_auth_hint(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    decorator_src = "\n".join(ast.unparse(d) for d in fn.decorator_list)
    arg_src = ast.unparse(fn.args)
    src = f"{decorator_src}\n{arg_src}"
    if "require_role" in src or "require_roles" in src:
        roles = []
        for token in (
            "PLATFORM_ADMIN",
            "TENANT_ADMIN",
            "ANALYST",
            "REMEDIATOR",
            "AUDITOR",
            "EXECUTIVE",
            "ADMIN",
        ):
            if f"Role.{token}" in src:
                roles.append(token.lower())
        if roles:
            return "RBAC (" + ", ".join(roles) + ")"
        return "RBAC"
    if "require_scope" in src or "get_current_principal" in src or "require_authenticated" in src:
        return "JWT / API Key"
    if "verify_internal_job" in src or "x_kavach_signature" in src.lower():
        return "HMAC-SHA256 + Nonce"
    if "collector" in src.lower() and (
        "x_collector" in src.lower() or "authorization" in src.lower()
    ):
        return "Collector Key / HMAC"
    return "Public / Signed Webhook"


def _join_path(prefix: str, path: str) -> str:
    base = prefix.rstrip("/")
    sub = path.strip()
    if not sub:
        return base or "/"
    if not sub.startswith("/"):
        sub = "/" + sub
    combined = f"{base}{sub}" if base else sub
    return combined.replace("//", "/")


def parse_api_file(file_path: Path) -> list[RouteDoc]:
    tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
    router_meta: dict[str, tuple[str, str]] = {}

    # Pass 1: discover APIRouter(prefix=..., tags=[...]) assignments
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            func_name = (
                node.value.func.id
                if isinstance(node.value.func, ast.Name)
                else node.value.func.attr if isinstance(node.value.func, ast.Attribute) else ""
            )
            if func_name == "APIRouter":
                prefix = ""
                tag = file_path.stem
                for kw in node.value.keywords:
                    if kw.arg == "prefix":
                        prefix = _literal_str(kw.value)
                    elif kw.arg == "tags":
                        parsed_tag = _extract_tags(kw.value)
                        if parsed_tag:
                            tag = parsed_tag
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        router_meta[target.id] = (prefix, tag)

    routes: list[RouteDoc] = []
    # Pass 2: inspect route decorators
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        for dec in node.decorator_list:
            if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                continue
            method = dec.func.attr.lower()
            if method not in HTTP_METHODS:
                continue
            if not isinstance(dec.func.value, ast.Name):
                continue
            router_var = dec.func.value.id
            if router_var not in router_meta:
                continue

            router_prefix, router_tag = router_meta[router_var]
            raw_path = _literal_str(dec.args[0]) if dec.args else ""
            if not raw_path:
                for kw in dec.keywords:
                    if kw.arg == "path":
                        raw_path = _literal_str(kw.value)

            mount_prefix = "" if router_var in ROOT_MOUNTED_ROUTERS else "/api/v1"
            full_path = _join_path(_join_path(mount_prefix, router_prefix), raw_path)

            summary = ""
            for kw in dec.keywords:
                if kw.arg == "summary":
                    summary = _literal_str(kw.value)
            if not summary:
                doc = ast.get_docstring(node) or ""
                summary = (
                    doc.splitlines()[0].strip() if doc else node.name.replace("_", " ").capitalize()
                )

            routes.append(
                RouteDoc(
                    module=file_path.stem,
                    tag=router_tag,
                    method=method.upper(),
                    full_path=full_path,
                    handler=node.name,
                    summary=summary.replace("|", "\\|"),
                    auth_hint=_infer_auth_hint(node),
                )
            )
    return routes


def render_markdown(routes: list[RouteDoc]) -> str:
    by_tag: dict[str, list[RouteDoc]] = {}
    for route in routes:
        by_tag.setdefault(route.tag, []).append(route)

    lines: list[str] = [
        "# Kavach VMS — Auto-Generated REST API Reference",
        "",
        "> **Auto-generated** from FastAPI routers in `backend/app/api/*.py` by `backend/scripts/generate_api_docs.py`.",
        "> For the full OpenAPI 3.1 JSON schema (for Swagger UI, ReDoc, or typed SDK generation), run:",
        "> ```bash",
        "> python3 backend/scripts/export_openapi.py --output backend/openapi.json",
        "> ```",
        "> Interactive Swagger UI (`/api/v1/docs`) and ReDoc (`/api/v1/redoc`) are enabled in non-production environments (or when `ENABLE_API_DOCS=true`).",
        "",
        "## Global Conventions",
        "",
        "- **Base URL**: `https://api.<your-domain>` (versioned business routes under `/api/v1`; probes at `/live`, `/health`, `/ready`; signed scheduler at `/internal/jobs/run`).",
        '- **Versioning & Deprecation**: See [`VERSIONING-AND-DEPRECATION.md`](./VERSIONING-AND-DEPRECATION.md). Every response emits `X-API-Version`; deprecated routes emit RFC 8594 `Deprecation`, `Sunset`, and `Link; rel="deprecation"` headers.',
        "- **Authentication**: `Authorization: Bearer <jwt>` (web/mobile), `X-API-Key: kvk_...` (scoped automation keys), or `HttpOnly` refresh cookie + `X-CSRF-Token` + `X-Requested-With` on `/api/v1/auth/refresh` and `/api/v1/auth/logout`.",
        "- **Tenant Isolation**: Every tenant-scoped endpoint derives `tenant_id` strictly from the verified JWT/API key principal and binds PostgreSQL RLS via `SET LOCAL app.tenant_id`.",
        "- **Standard Headers**: `X-API-Version`, `X-Request-ID`, `Retry-After` (on HTTP `429`), `ETag` (conditional `304` responses), `Deprecation`/`Sunset`/`Link` (when deprecated), and strict OWASP security headers.",
        '- **Error Format (RFC 9457)**: Non-2xx responses return `Content-Type: application/problem+json` with `{ "type": "...", "title": "...", "status": 422, "detail": "...", "instance": "...", "code": "...", "request_id": "...", "errors": [{ "field": "...", "loc": [...], "message": "...", "code": "..." }] }`.',
        "",
        f"Total endpoints documented: **{len(routes)}** across **{len(by_tag)}** router groups.",
        "",
    ]

    for tag in sorted(by_tag.keys()):
        group_routes = sorted(by_tag[tag], key=lambda r: (r.full_path, r.method))
        lines.append(f"## {tag}")
        lines.append("")
        lines.append("| Method | Endpoint | Auth / Scope | Summary |")
        lines.append("| --- | --- | --- | --- |")
        for r in group_routes:
            lines.append(f"| `{r.method}` | `{r.full_path}` | {r.auth_hint} | {r.summary} |")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Auto-generate Kavach REST API Markdown reference."
    )
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)

    routes: list[RouteDoc] = []
    for py_file in sorted(API_DIR.glob("*.py")):
        if py_file.name == "__init__.py":
            continue
        routes.extend(parse_api_file(py_file))

    rendered = render_markdown(routes)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    print(f"Generated {args.output} ({len(routes)} endpoints)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
