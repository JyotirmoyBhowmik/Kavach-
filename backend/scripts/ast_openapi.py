#!/usr/bin/env python3
"""Offline deterministic OpenAPI 3.1 schema extractor from backend Python AST."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

BACKEND_ROOT = Path(__file__).resolve().parent.parent
_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete"})
_ROOT_ROUTERS = frozenset({"probe_router", "internal_jobs_router", "agent_machine_v1_router"})
_NON_ALNUM_RE = re.compile(r"[^a-zA-Z0-9]+")
_PATH_PARAM_RE = re.compile(r"\{([a-zA-Z0-9_]+)\}")
_IGNORED_PARAM_TYPES = frozenset({"Request", "Response", "AsyncSession", "Principal", "Settings"})


def _str_val(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _num_val(node: ast.AST | None) -> int | float | None:
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int | float)
        and not isinstance(node.value, bool)
    ):
        return node.value
    if (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, ast.USub)
        and isinstance(node.operand, ast.Constant)
    ) and isinstance(node.operand.value, int | float):
        return -node.operand.value
    return None


def _camel_operation_id(name: str) -> str:
    parts = [p for p in _NON_ALNUM_RE.split(name.strip()) if p] or ["op"]
    return parts[0].lower() + "".join(p[:1].upper() + p[1:].lower() for p in parts[1:])


def _join_path(prefix: str, path: str) -> str:
    base, sub = prefix.rstrip("/"), path.strip()
    if not sub:
        return base or "/"
    if not sub.startswith("/"):
        sub = "/" + sub
    return (f"{base}{sub}" if base else sub).replace("//", "/")


def _collect_types() -> (
    tuple[dict[str, list[Any]], dict[str, tuple[list[str], list[ast.AnnAssign]]]]
):
    enums: dict[str, list[Any]] = {}
    models: dict[str, tuple[list[str], list[ast.AnnAssign]]] = {}
    for folder in ("models", "schemas", "core"):
        for py in sorted((BACKEND_ROOT / "app" / folder).glob("*.py")):
            tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
            for node in tree.body:
                if not isinstance(node, ast.ClassDef):
                    continue
                bases = [ast.unparse(b) for b in node.bases]
                if any("Enum" in b for b in bases):
                    vals = [
                        stmt.value.value
                        for stmt in node.body
                        if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Constant)
                    ]
                    if vals:
                        enums[node.name] = vals
                elif any("BaseModel" in b for b in bases):
                    fields = [
                        s
                        for s in node.body
                        if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name)
                    ]
                    models[node.name] = (bases, fields)
    return enums, models


def _split_union(ann: ast.AST) -> list[ast.AST]:
    if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
        return _split_union(ann.left) + _split_union(ann.right)
    return [ann]


def _ann_to_schema(
    ann: ast.AST, enums: dict[str, list[Any]], models: dict[str, Any]
) -> dict[str, Any]:
    if isinstance(ann, ast.Constant) and ann.value is None:
        return {"type": "null"}
    if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
        parts = [_ann_to_schema(p, enums, models) for p in _split_union(ann)]
        return {"anyOf": parts}
    if isinstance(ann, ast.Subscript) and isinstance(ann.value, ast.Name):
        base = ann.value.id
        sl = ann.slice
        if base == "Annotated" and isinstance(sl, ast.Tuple) and sl.elts:
            return _ann_to_schema(sl.elts[0], enums, models)
        if base == "Optional":
            return {"anyOf": [_ann_to_schema(sl, enums, models), {"type": "null"}]}
        if base == "Union" and isinstance(sl, ast.Tuple):
            return {"anyOf": [_ann_to_schema(p, enums, models) for p in sl.elts]}
        if base in {"list", "List", "Sequence", "set"}:
            return {"type": "array", "items": _ann_to_schema(sl, enums, models)}
        if base in {"dict", "Dict"} and isinstance(sl, ast.Tuple) and len(sl.elts) == 2:
            return {
                "type": "object",
                "additionalProperties": _ann_to_schema(sl.elts[1], enums, models),
            }
        if base == "Literal":
            elts = list(sl.elts) if isinstance(sl, ast.Tuple) else [sl]
            vals = [e.value for e in elts if isinstance(e, ast.Constant)]
            if len(vals) == 1:
                t = (
                    "boolean"
                    if isinstance(vals[0], bool)
                    else "integer" if isinstance(vals[0], int) else "string"
                )
                return {"const": vals[0], "type": t}
            return {"enum": vals, "type": "string"}
    if isinstance(ann, ast.Name):
        n = ann.id
        if n == "str":
            return {"type": "string"}
        if n == "EmailStr":
            return {"type": "string", "format": "email"}
        if n == "UUID":
            return {"type": "string", "format": "uuid"}
        if n == "datetime":
            return {"type": "string", "format": "date-time"}
        if n == "date":
            return {"type": "string", "format": "date"}
        if n == "int":
            return {"type": "integer"}
        if n == "float":
            return {"type": "number"}
        if n == "bool":
            return {"type": "boolean"}
        if n == "Any":
            return {}
        if n == "UploadFile":
            return {"type": "string", "format": "binary"}
        if n in enums or n in models:
            return {"$ref": f"#/components/schemas/{n}"}
    return {"type": "object", "additionalProperties": True}


def _apply_field_meta(
    prop: dict[str, Any], value_node: ast.AST | None
) -> tuple[dict[str, Any], bool]:
    """Apply Field(...) metadata and return (schema, is_required)."""
    if value_node is None:
        return prop, True
    if not (
        isinstance(value_node, ast.Call)
        and isinstance(value_node.func, ast.Name)
        and value_node.func.id in {"Field", "Query", "Header", "Path", "Form", "File", "Body"}
    ):
        return prop, False
    required = True
    if value_node.args:
        arg0 = value_node.args[0]
        if not (isinstance(arg0, ast.Constant) and arg0.value is Ellipsis):
            required = False
    for kw in value_node.keywords:
        if kw.arg in {"default", "default_factory"}:
            if not (
                kw.arg == "default"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is Ellipsis
            ):
                required = False
        elif kw.arg == "description" and (s := _str_val(kw.value)):
            prop["description"] = s
        elif kw.arg == "min_length" and (num := _num_val(kw.value)) is not None:
            prop["minLength"] = num
        elif kw.arg == "max_length" and (num := _num_val(kw.value)) is not None:
            prop["maxLength"] = num
        elif kw.arg == "ge" and (num := _num_val(kw.value)) is not None:
            prop["minimum"] = num
        elif kw.arg == "le" and (num := _num_val(kw.value)) is not None:
            prop["maximum"] = num
    return prop, required


def _build_schemas(
    enums: dict[str, list[Any]], models: dict[str, tuple[list[str], list[ast.AnnAssign]]]
) -> dict[str, Any]:
    schemas: dict[str, Any] = {}
    for name, vals in sorted(enums.items()):
        schemas[name] = {"title": name, "type": "string", "enum": vals}

    def collect_fields(model_name: str, seen: set[str]) -> list[ast.AnnAssign]:
        if model_name in seen or model_name not in models:
            return []
        seen.add(model_name)
        bases, own = models[model_name]
        merged: list[ast.AnnAssign] = []
        for b in bases:
            if b in models:
                merged.extend(collect_fields(b, seen))
        merged.extend(own)
        return merged

    for name in sorted(models.keys()):
        props: dict[str, Any] = {}
        req: list[str] = []
        for field in collect_fields(name, set()):
            fname = field.target.id  # type: ignore[union-attr]
            base_schema = _ann_to_schema(field.annotation, enums, models)
            prop_schema, is_req = _apply_field_meta(dict(base_schema), field.value)
            props[fname] = prop_schema
            if is_req and fname not in req:
                req.append(fname)
        obj: dict[str, Any] = {"title": name, "type": "object", "properties": props}
        if req:
            obj["required"] = req
        schemas[name] = obj
    return schemas


def _status_code_from_ast(node: ast.AST | None) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return str(node.value)
    if isinstance(node, ast.Attribute) and node.attr.startswith("HTTP_"):
        m = re.match(r"HTTP_(\d{3})_", node.attr)
        if m:
            return m.group(1)
    return "200"


def _parse_routes(enums: dict[str, list[Any]], models: dict[str, Any]) -> dict[str, Any]:
    paths: dict[str, dict[str, Any]] = {}
    problem_ref = {"$ref": "#/components/schemas/ProblemDetails"}
    for py in sorted((BACKEND_ROOT / "app" / "api").glob("*.py")):
        if py.name == "__init__.py":
            continue
        tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
        routers: dict[str, tuple[str, list[str]]] = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                fn = (
                    node.value.func.id
                    if isinstance(node.value.func, ast.Name)
                    else getattr(node.value.func, "attr", "")
                )
                if fn == "APIRouter":
                    prefix = ""
                    tags = [py.stem]
                    for kw in node.value.keywords:
                        if kw.arg == "prefix" and (v := _str_val(kw.value)) is not None:
                            prefix = v
                        elif kw.arg == "tags" and isinstance(kw.value, ast.List | ast.Tuple):
                            parsed = [s for e in kw.value.elts if (s := _str_val(e))]
                            if parsed:
                                tags = parsed
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name):
                            routers[tgt.id] = (prefix, tags)

        for node in tree.body:
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            for dec in node.decorator_list:
                if not (
                    isinstance(dec, ast.Call)
                    and isinstance(dec.func, ast.Attribute)
                    and isinstance(dec.func.value, ast.Name)
                ):
                    continue
                method = dec.func.attr.lower()
                router_var = dec.func.value.id
                if method not in _HTTP_METHODS or router_var not in routers:
                    continue
                r_prefix, r_tags = routers[router_var]
                raw_path = _str_val(dec.args[0]) if dec.args else ""
                kw_map = {kw.arg: kw.value for kw in dec.keywords if kw.arg}
                if not raw_path and "path" in kw_map:
                    raw_path = _str_val(kw_map["path"]) or ""
                mount = "" if router_var in _ROOT_ROUTERS else "/api/v1"
                full_path = _join_path(_join_path(mount, r_prefix), raw_path)

                op: dict[str, Any] = {
                    "operationId": _camel_operation_id(node.name),
                    "tags": r_tags,
                }
                if "summary" in kw_map and (s := _str_val(kw_map["summary"])):
                    op["summary"] = s
                if "description" in kw_map and (d := _str_val(kw_map["description"])):
                    op["description"] = d
                if (
                    "deprecated" in kw_map
                    and isinstance(kw_map["deprecated"], ast.Constant)
                    and kw_map["deprecated"].value is True
                ):
                    op["deprecated"] = True

                path_param_names = set(_PATH_PARAM_RE.findall(full_path))
                params: list[dict[str, Any]] = []
                body_schema: dict[str, Any] | None = None
                body_required = True
                form_props: dict[str, Any] = {}
                form_req: list[str] = []

                all_args = list(node.args.posonlyargs) + list(node.args.args)
                defaults = [None] * (len(all_args) - len(node.args.defaults)) + list(
                    node.args.defaults
                )
                for arg, default_node in zip(all_args, defaults, strict=True):
                    if arg.annotation is None:
                        continue
                    ann_name = arg.annotation.id if isinstance(arg.annotation, ast.Name) else ""
                    if ann_name in _IGNORED_PARAM_TYPES:
                        continue
                    if (
                        isinstance(default_node, ast.Call)
                        and isinstance(default_node.func, ast.Name)
                        and default_node.func.id == "Depends"
                    ):
                        continue
                    # Ignore auth dependency hints written as Depends(...) or annotated params
                    def_src = ast.unparse(default_node) if default_node is not None else ""
                    if "Depends(" in def_src:
                        continue
                    schema_obj = _ann_to_schema(arg.annotation, enums, models)
                    schema_obj, is_req = _apply_field_meta(dict(schema_obj), default_node)
                    if arg.arg in path_param_names:
                        params.append(
                            {"name": arg.arg, "in": "path", "required": True, "schema": schema_obj}
                        )
                    elif "File(" in def_src or "Form(" in def_src or ann_name == "UploadFile":
                        form_props[arg.arg] = schema_obj
                        if is_req:
                            form_req.append(arg.arg)
                    elif "Header(" in def_src:
                        alias = arg.arg.replace("_", "-")
                        if isinstance(default_node, ast.Call):
                            for hkw in default_node.keywords:
                                if hkw.arg == "alias" and (a := _str_val(hkw.value)):
                                    alias = a
                        params.append(
                            {
                                "name": alias,
                                "in": "header",
                                "required": is_req,
                                "schema": schema_obj,
                            }
                        )
                    elif "Query(" in def_src or (
                        ann_name not in models and method in {"get", "delete"}
                    ):
                        params.append(
                            {
                                "name": arg.arg,
                                "in": "query",
                                "required": is_req,
                                "schema": schema_obj,
                            }
                        )
                    elif (
                        ann_name in models
                        or "Body(" in def_src
                        or (method in {"post", "put", "patch"} and default_node is None)
                    ):
                        body_schema = schema_obj
                        body_required = is_req
                    else:
                        params.append(
                            {
                                "name": arg.arg,
                                "in": "query",
                                "required": is_req,
                                "schema": schema_obj,
                            }
                        )

                if params:
                    op["parameters"] = params
                if form_props:
                    mp: dict[str, Any] = {"type": "object", "properties": form_props}
                    if form_req:
                        mp["required"] = form_req
                    op["requestBody"] = {
                        "required": True,
                        "content": {"multipart/form-data": {"schema": mp}},
                    }
                elif body_schema is not None:
                    op["requestBody"] = {
                        "required": body_required,
                        "content": {"application/json": {"schema": body_schema}},
                    }

                success_code = _status_code_from_ast(kw_map.get("status_code"))
                resp_model = kw_map.get("response_model")
                responses: dict[str, Any] = {}
                if success_code == "204":
                    responses["204"] = {"description": "Successful Response"}
                elif resp_model is not None:
                    responses[success_code] = {
                        "description": "Successful Response",
                        "content": {
                            "application/json": {
                                "schema": _ann_to_schema(resp_model, enums, models)
                            }
                        },
                    }
                else:
                    responses[success_code] = {
                        "description": "Successful Response",
                        "content": {"application/json": {"schema": {}}},
                    }

                if "responses" in kw_map and isinstance(kw_map["responses"], ast.Dict):
                    for k_node, v_node in zip(
                        kw_map["responses"].keys, kw_map["responses"].values, strict=True
                    ):
                        if isinstance(k_node, ast.Constant) and isinstance(k_node.value, int):
                            sc = str(k_node.value)
                            desc = "Error Response"
                            if isinstance(v_node, ast.Dict):
                                for vk, vv in zip(v_node.keys, v_node.values, strict=True):
                                    if _str_val(vk) == "description" and (ds := _str_val(vv)):
                                        desc = ds
                            if sc.startswith(("4", "5")):
                                responses[sc] = {
                                    "description": desc,
                                    "content": {
                                        "application/problem+json": {"schema": problem_ref}
                                    },
                                }
                            else:
                                responses[sc] = {"description": desc}
                if "422" not in responses and (op.get("requestBody") or params):
                    responses["422"] = {
                        "description": "Validation Error (RFC 9457 Problem Details)",
                        "content": {"application/problem+json": {"schema": problem_ref}},
                    }
                op["responses"] = dict(sorted(responses.items()))
                fn_src = ast.unparse(node)
                sec: list[dict[str, list[Any]]] = []
                if any(
                    tok in fn_src
                    for tok in (
                        "require_role",
                        "require_roles",
                        "require_scope",
                        "get_current_principal",
                    )
                ):
                    sec = [{"BearerAuth": []}, {"ApiKeyAuth": []}]
                if sec:
                    op["security"] = sec
                paths.setdefault(full_path, {})[method] = op
    return dict(sorted(paths.items()))


def build_openapi_from_ast() -> dict[str, Any]:
    enums, models = _collect_types()
    schemas = _build_schemas(enums, models)
    paths = _parse_routes(enums, models)
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "Kavach API",
            "version": "0.1.0",
            "summary": "Multi-tenant Vulnerability Management System API (single source of truth).",
            "description": (
                "Versioned REST API under `/api/v1` for Kavach web, mobile, and automation clients. "
                "Every response returns `X-API-Version: 2026-12-01`, all non-2xx errors return RFC 9457 "
                "`application/problem+json` payloads (`ProblemDetails`) with stable `ErrorCode` values, "
                "`request_id`, and field-level `errors`. See `docs/api/VERSIONING-AND-DEPRECATION.md`."
            ),
            "x-api-version": "2026-12-01",
            "x-api-prefix": "/api/v1",
        },
        "servers": [
            {"url": "https://api.kavach.jyotirmoyb.com", "description": "Production API"},
            {"url": "http://localhost:8000", "description": "Local development API"},
        ],
        "paths": paths,
        "components": {
            "schemas": schemas,
            "securitySchemes": {
                "BearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
                "ApiKeyAuth": {"type": "apiKey", "in": "header", "name": "X-API-Key"},
                "AgentMtlsAuth": {"type": "apiKey", "in": "header", "name": "X-Client-Cert-SHA256"},
            },
            "headers": {
                "X-API-Version": {
                    "description": "API contract version returned on every response.",
                    "schema": {"type": "string", "example": "2026-12-01"},
                },
                "ETag": {
                    "description": "Weak entity tag for conditional GET caching via If-None-Match.",
                    "schema": {"type": "string"},
                },
                "Deprecation": {
                    "description": "RFC 8594 deprecation indicator emitted on deprecated endpoints.",
                    "schema": {"type": "string", "example": "true"},
                },
                "Sunset": {
                    "description": "RFC 8594 HTTP-date after which a deprecated endpoint may be removed.",
                    "schema": {"type": "string"},
                },
            },
        },
    }


def render_openapi_json_ast() -> str:
    return json.dumps(build_openapi_from_ast(), indent=2, sort_keys=True) + "\n"
