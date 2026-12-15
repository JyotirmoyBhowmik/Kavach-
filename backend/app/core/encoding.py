from __future__ import annotations

import html
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from xml.etree.ElementTree import Element

from app.core.errors import ErrorCode, KavachError

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_SAFE_FILENAME_CHARS_RE = re.compile(r"[^A-Za-z0-9._-]+")
_ALLOWED_REFERENCE_SCHEMES = frozenset({"http", "https"})
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")


def sanitize_download_filename(filename: str | None, *, fallback: str = "download.bin") -> str:
    """Produce a safe ASCII filename for Content-Disposition headers (blocks CRLF/quote/path injection)."""
    raw = _CONTROL_CHARS_RE.sub("", (filename or "").strip())
    base = Path(raw).name if raw else fallback
    cleaned = _SAFE_FILENAME_CHARS_RE.sub("_", base).strip("._")
    if not cleaned:
        cleaned = fallback
    if len(cleaned) > 120:
        stem = Path(cleaned).stem[:95] or "file"
        suffix = Path(cleaned).suffix[:20]
        cleaned = f"{stem}{suffix}"
    return cleaned


def build_content_disposition(filename: str | None, *, fallback: str = "download.bin") -> str:
    """Build a hardened RFC-compliant attachment Content-Disposition header."""
    safe = sanitize_download_filename(filename, fallback=fallback)
    return f'attachment; filename="{safe}"'


def sanitize_reference_url(url: str | None, *, max_length: int = 1024) -> str | None:
    """Allow only http/https reference URLs; strip control chars and reject javascript:/data:/vbscript:."""
    if not url or not isinstance(url, str):
        return None
    cleaned = _CONTROL_CHARS_RE.sub("", url.strip())
    if not cleaned or len(cleaned) > max_length:
        return None
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in _ALLOWED_REFERENCE_SCHEMES:
        return None
    if not parsed.netloc:
        return None
    return cleaned


def sanitize_reference_urls(
    urls: list[str] | tuple[str, ...],
    *,
    limit: int = 10,
) -> tuple[str, ...]:
    """Filter and deduplicate external reference URLs to safe http(s) destinations."""
    safe_urls: list[str] = []
    seen: set[str] = set()
    for candidate in urls:
        safe = sanitize_reference_url(candidate)
        if safe and safe not in seen:
            seen.add(safe)
            safe_urls.append(safe)
            if len(safe_urls) >= limit:
                break
    return tuple(safe_urls)


def sanitize_csv_cell(value: object) -> str:
    """Neutralize CSV/spreadsheet formula injection (OWASP CSV Injection) and strip NUL bytes."""
    text = "" if value is None else str(value).replace("\x00", "")
    stripped = text.lstrip(" ")
    if stripped and stripped[0] in _CSV_FORMULA_PREFIXES:
        return f"'{text}"
    return text


def encode_html_text(value: object) -> str:
    """Strict HTML entity encoding for untrusted text rendered in HTML templates or emails."""
    return html.escape("" if value is None else str(value), quote=True)


def validate_json_depth(
    payload: Any,
    *,
    max_depth: int = 32,
    max_nodes: int = 150_000,
    error_code: str = ErrorCode.VALIDATION_ERROR.value,
) -> None:
    """Iteratively guard parsed JSON against excessive nesting depth or node explosion."""
    stack: list[tuple[Any, int]] = [(payload, 1)]
    seen_nodes = 0
    while stack:
        current, depth = stack.pop()
        seen_nodes += 1
        if depth > max_depth:
            raise KavachError(
                code=error_code,
                message=f"JSON payload exceeds maximum nesting depth of {max_depth}.",
                status_code=422,
            )
        if seen_nodes > max_nodes:
            raise KavachError(
                code=error_code,
                message=f"JSON payload exceeds maximum structure complexity ({max_nodes} nodes).",
                status_code=422,
            )
        if isinstance(current, dict):
            for val in current.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))


def validate_xml_limits(
    root: Element,
    *,
    max_elements: int = 50_000,
    max_depth: int = 32,
    error_code: str = "MALFORMED_NESSUS_XML",
) -> None:
    """Iteratively guard XML trees against element-count or nesting-depth DoS bombs."""
    stack: list[tuple[Element, int]] = [(root, 1)]
    count = 0
    while stack:
        elem, depth = stack.pop()
        count += 1
        if depth > max_depth:
            raise KavachError(
                code=error_code,
                message=f"XML document exceeds maximum nesting depth of {max_depth}.",
                status_code=422,
            )
        if count > max_elements:
            raise KavachError(
                code=error_code,
                message=f"XML document exceeds maximum allowed element count ({max_elements}).",
                status_code=422,
            )
        for child in elem:
            stack.append((child, depth + 1))
