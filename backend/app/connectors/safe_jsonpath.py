from __future__ import annotations

import contextlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from app.core.errors import ConnectorError, ErrorCode

MAX_EXPRESSION_LENGTH = 256
MAX_PATH_SEGMENTS = 16
MAX_WILDCARDS_PER_EXPRESSION = 2
MAX_EVALUATION_MATCHES = 500
MAX_ARRAY_INDEX = 10_000

# Property / key names blocked to prevent prototype pollution or Python dunder traversal attempts
FORBIDDEN_KEY_NAMES: frozenset[str] = frozenset(
    {
        "__proto__",
        "prototype",
        "constructor",
        "__class__",
        "__dict__",
        "__globals__",
        "__builtins__",
        "__subclasses__",
        "__mro__",
        "__init__",
        "__import__",
        "__reduce__",
        "__getattribute__",
    }
)

# Disallowed substrings indicative of filter scripts, template injection, or code execution
FORBIDDEN_SUBSTRINGS: tuple[str, ...] = (
    "?(",
    "..",
    "$(",
    "${",
    "{{",
    "}}",
    "`",
    ";",
    "\x00",
    "\r",
    "\n",
    "__",
)

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,127}$")
_INT_RE = re.compile(r"^-?\d{1,5}$")


class SafeJsonPathError(ConnectorError):
    """Raised when a JSONPath expression violates strict safe-subset rules."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message,
            code=ErrorCode.VALIDATION_ERROR,
            status_code=400,
        )


@dataclass(frozen=True, slots=True)
class PathSegment:
    """Single compiled step in a safe JSONPath expression."""

    kind: str  # "key" | "index" | "wildcard"
    key: str | None = None
    index: int | None = None


@dataclass(frozen=True, slots=True)
class CompiledJsonPath:
    """Compiled, side-effect-free JSONPath query over pure JSON dicts and lists."""

    expression: str
    segments: tuple[PathSegment, ...]


def compile_safe_jsonpath(expression: str) -> CompiledJsonPath:
    """Parse and validate a strict, non-executable JSONPath expression.

    Supported read-only subset:
    - Root: ``$``
    - Dot property: ``$.severity``, ``$.cve.id``
    - Quoted bracket property: ``$['cvss.v3']['base-score']``, ``$["Host Name"]``
    - Array index: ``$.cves[0]``, ``$.items[-1]``
    - Array wildcard: ``$.affected[*].package`` (max 2 wildcards per path)

    Explicitly rejected (no code execution / filter scripts / DoS):
    - Filter/script predicates (``?(...)``, ``(...)``, ``@``)
    - Recursive descent (``..``)
    - Template / shell / prototype-pollution / Python dunder tokens
    - Excessive length (>256 chars) or depth (>16 segments)
    """
    if not isinstance(expression, str):
        raise SafeJsonPathError("JSONPath expression must be a string.")

    expr = expression.strip()
    if not expr:
        raise SafeJsonPathError("JSONPath expression cannot be empty.")
    if len(expr) > MAX_EXPRESSION_LENGTH:
        raise SafeJsonPathError(
            f"JSONPath expression exceeds maximum length of {MAX_EXPRESSION_LENGTH} characters."
        )

    for forbidden in FORBIDDEN_SUBSTRINGS:
        if forbidden in expr:
            raise SafeJsonPathError(
                f"Disallowed token '{forbidden}' in JSONPath expression. "
                "Only pure read-only JSONPath traversal is permitted (no scripts, filters, or recursive descent)."
            )

    if any(ch in expr for ch in ("(", ")", "@", "=", "<", ">", "|", "&", "!", "?")):
        raise SafeJsonPathError(
            "Filter expressions, operators, and script predicates are disallowed in JSONPath mappings."
        )

    if not expr.startswith("$"):
        raise SafeJsonPathError("JSONPath expression must start with '$'.")

    segments: list[PathSegment] = []
    wildcards = 0
    pos = 1
    length = len(expr)

    while pos < length:
        if len(segments) >= MAX_PATH_SEGMENTS:
            raise SafeJsonPathError(
                f"JSONPath expression exceeds maximum depth of {MAX_PATH_SEGMENTS} segments."
            )

        ch = expr[pos]
        if ch == ".":
            pos += 1
            if pos >= length:
                raise SafeJsonPathError("JSONPath expression cannot end with a trailing '.'.")
            start = pos
            while pos < length and expr[pos] not in (".", "["):
                pos += 1
            ident = expr[start:pos]
            if not _IDENT_RE.match(ident):
                raise SafeJsonPathError(
                    f"Invalid dot-property segment '{ident}' in JSONPath expression. "
                    "Use bracket notation $['key'] for keys containing spaces or special characters."
                )
            if ident.lower() in FORBIDDEN_KEY_NAMES:
                raise SafeJsonPathError(f"Forbidden key '{ident}' in JSONPath expression.")
            segments.append(PathSegment(kind="key", key=ident))
            continue

        if ch == "[":
            pos += 1
            if pos >= length:
                raise SafeJsonPathError("Unclosed '[' in JSONPath expression.")

            # Wildcard: [*]
            if expr[pos] == "*":
                if pos + 1 >= length or expr[pos + 1] != "]":
                    raise SafeJsonPathError("Invalid wildcard segment; expected '[*]'.")
                wildcards += 1
                if wildcards > MAX_WILDCARDS_PER_EXPRESSION:
                    raise SafeJsonPathError(
                        f"JSONPath expression may contain at most {MAX_WILDCARDS_PER_EXPRESSION} wildcards."
                    )
                segments.append(PathSegment(kind="wildcard"))
                pos += 2
                continue

            # Quoted bracket key: ['...'] or ["..."]
            if expr[pos] in ("'", '"'):
                quote = expr[pos]
                pos += 1
                buf: list[str] = []
                closed = False
                while pos < length:
                    cur = expr[pos]
                    if cur == "\\":
                        if pos + 1 >= length:
                            raise SafeJsonPathError("Incomplete escape sequence in bracket key.")
                        nxt = expr[pos + 1]
                        if nxt not in (quote, "\\"):
                            raise SafeJsonPathError(
                                f"Unsupported escape '\\{nxt}' in JSONPath bracket key."
                            )
                        buf.append(nxt)
                        pos += 2
                        continue
                    if cur == quote:
                        closed = True
                        pos += 1
                        break
                    if ord(cur) < 32:
                        raise SafeJsonPathError(
                            "Control characters are not allowed in JSONPath keys."
                        )
                    buf.append(cur)
                    pos += 1
                if not closed or pos >= length or expr[pos] != "]":
                    raise SafeJsonPathError("Unterminated quoted bracket segment in JSONPath.")
                pos += 1
                key_name = "".join(buf)
                if not key_name or len(key_name) > 128:
                    raise SafeJsonPathError(
                        "JSONPath bracket key must be between 1 and 128 characters."
                    )
                if key_name.lower() in FORBIDDEN_KEY_NAMES:
                    raise SafeJsonPathError(f"Forbidden key '{key_name}' in JSONPath expression.")
                segments.append(PathSegment(kind="key", key=key_name))
                continue

            # Integer array index: [0], [-1]
            end_bracket = expr.find("]", pos)
            if end_bracket == -1:
                raise SafeJsonPathError("Unclosed '[' in JSONPath expression.")
            raw_idx = expr[pos:end_bracket].strip()
            if not _INT_RE.match(raw_idx):
                raise SafeJsonPathError(
                    f"Invalid array index '{raw_idx}' in JSONPath expression. "
                    "Only integer indices, '*', or quoted keys are permitted."
                )
            idx_val = int(raw_idx)
            if abs(idx_val) > MAX_ARRAY_INDEX:
                raise SafeJsonPathError(
                    f"Array index {idx_val} exceeds allowed bound (±{MAX_ARRAY_INDEX})."
                )
            segments.append(PathSegment(kind="index", index=idx_val))
            pos = end_bracket + 1
            continue

        raise SafeJsonPathError(
            f"Unexpected character '{ch}' at position {pos} in JSONPath expression."
        )

    return CompiledJsonPath(expression=expr, segments=tuple(segments))


def evaluate_compiled_jsonpath(
    data: Any,
    compiled: CompiledJsonPath,
    *,
    max_matches: int = MAX_EVALUATION_MATCHES,
) -> list[Any]:
    """Safely evaluate a compiled JSONPath over JSON-compatible dicts and lists only."""
    current: list[Any] = [data]
    for seg in compiled.segments:
        next_nodes: list[Any] = []
        if seg.kind == "key":
            assert seg.key is not None
            for node in current:
                if isinstance(node, Mapping) and seg.key in node:
                    next_nodes.append(node[seg.key])
                    if len(next_nodes) >= max_matches:
                        break
        elif seg.kind == "index":
            assert seg.index is not None
            for node in current:
                if isinstance(node, list | tuple):
                    with contextlib.suppress(IndexError):
                        next_nodes.append(node[seg.index])
                    if len(next_nodes) >= max_matches:
                        break
        elif seg.kind == "wildcard":
            for node in current:
                if isinstance(node, list | tuple):
                    for item in node:
                        next_nodes.append(item)
                        if len(next_nodes) >= max_matches:
                            break
                if len(next_nodes) >= max_matches:
                    break
        current = next_nodes
        if not current:
            break
    return current


def evaluate_safe_jsonpath(
    data: Any,
    expression: str,
    *,
    max_matches: int = MAX_EVALUATION_MATCHES,
) -> list[Any]:
    """Compile and safely evaluate a JSONPath expression without code execution."""
    compiled = compile_safe_jsonpath(expression)
    return evaluate_compiled_jsonpath(data, compiled, max_matches=max_matches)


def extract_first(data: Any, expression: str | None) -> Any:
    if not expression or not expression.strip():
        return None
    matches = evaluate_safe_jsonpath(data, expression, max_matches=1)
    return matches[0] if matches else None


def extract_scalar_str(data: Any, expression: str | None) -> str | None:
    value = extract_first(data, expression)
    if value is None or isinstance(value, dict | list):
        return None
    cleaned = str(value).strip()
    return cleaned if cleaned else None


def extract_str_list(data: Any, expression: str | None, *, limit: int = 50) -> list[str]:
    if not expression or not expression.strip():
        return []
    matches = evaluate_safe_jsonpath(data, expression, max_matches=limit)
    out: list[str] = []
    for item in matches:
        if isinstance(item, list | tuple):
            for sub in item:
                if sub is not None and not isinstance(sub, dict | list):
                    s = str(sub).strip()
                    if s and s not in out:
                        out.append(s)
                        if len(out) >= limit:
                            return out
        elif item is not None and not isinstance(item, dict):
            s = str(item).strip()
            if s and s not in out:
                out.append(s)
                if len(out) >= limit:
                    return out
    return out
