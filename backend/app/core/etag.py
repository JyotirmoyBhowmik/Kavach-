from __future__ import annotations

import hashlib
import json
from typing import Any

from fastapi import Request, Response, status
from pydantic import BaseModel

PRIVATE_REVALIDATE_CACHE_CONTROL = "private, no-cache"


def _canonical_json_bytes(payload: BaseModel | dict[str, Any] | list[Any]) -> bytes:
    if isinstance(payload, BaseModel):
        raw = payload.model_dump(mode="json")
    else:
        raw = payload
    return json.dumps(raw, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def compute_etag(payload: BaseModel | dict[str, Any] | list[Any], *, weak: bool = True) -> str:
    """Compute a deterministic HTTP ETag from a canonical JSON representation of the response."""
    digest = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()[:32]
    return f'W/"{digest}"' if weak else f'"{digest}"'


def _strip_weak_prefix(tag: str) -> str:
    cleaned = tag.strip()
    if cleaned.startswith("W/"):
        return cleaned[2:].strip()
    return cleaned


def if_none_match_matches(if_none_match: str | None, current_etag: str) -> bool:
    """Evaluate RFC 9110 Section 13.1.2 weak ETag comparison for If-None-Match."""
    if not if_none_match:
        return False
    normalized_current = _strip_weak_prefix(current_etag)
    for candidate in if_none_match.split(","):
        token = candidate.strip()
        if not token:
            continue
        if token == "*":
            return True
        if _strip_weak_prefix(token) == normalized_current:
            return True
    return False


def apply_etag_or_304(
    request: Request,
    response: Response,
    payload: BaseModel,
) -> BaseModel | Response:
    """Attach ETag + private cache headers, or return 304 Not Modified when If-None-Match hits."""
    etag = compute_etag(payload, weak=True)
    if if_none_match_matches(request.headers.get("if-none-match"), etag):
        return Response(
            status_code=status.HTTP_304_NOT_MODIFIED,
            headers={
                "ETag": etag,
                "Cache-Control": PRIVATE_REVALIDATE_CACHE_CONTROL,
                "Vary": "Authorization",
            },
        )

    response.headers["ETag"] = etag
    response.headers["Cache-Control"] = PRIVATE_REVALIDATE_CACHE_CONTROL
    response.headers["Vary"] = "Authorization"
    return payload
