from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

from app.core.errors import InvalidCursorError

MAX_CURSOR_LENGTH = 512


@dataclass(frozen=True, slots=True)
class DecodedCursor:
    """Opaque keyset cursor payload carrying a sort value and deterministic UUID tie-breaker."""

    sort_by: str
    sort_dir: str
    sort_value: Any
    item_id: UUID


def _serialize_sort_value(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, UUID):
        return str(value)
    return value


def encode_cursor(
    *,
    sort_by: str,
    sort_dir: str,
    sort_value: Any,
    item_id: UUID,
) -> str:
    """Encode keyset cursor fields into a compact URL-safe base64 token (no padding)."""
    payload = {
        "k": sort_by,
        "d": sort_dir,
        "v": _serialize_sort_value(sort_value),
        "id": str(item_id),
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_cursor(
    cursor: str,
    *,
    expected_sort_by: str,
    expected_sort_dir: str,
    value_type: type = datetime,
) -> DecodedCursor:
    """Decode and strictly validate an opaque pagination cursor."""
    cleaned = cursor.strip()
    if not cleaned or len(cleaned) > MAX_CURSOR_LENGTH:
        raise InvalidCursorError("Pagination cursor is empty or exceeds maximum length.")

    padding = "=" * (-len(cleaned) % 4)
    try:
        decoded_bytes = base64.urlsafe_b64decode(cleaned + padding)
        parsed = json.loads(decoded_bytes.decode("utf-8"))
    except Exception as exc:
        raise InvalidCursorError("Pagination cursor could not be decoded.") from exc

    if not isinstance(parsed, dict):
        raise InvalidCursorError("Pagination cursor payload must be an object.")

    sort_by = parsed.get("k")
    sort_dir = parsed.get("d")
    raw_id = parsed.get("id")
    raw_val = parsed.get("v")

    if sort_by != expected_sort_by or sort_dir != expected_sort_dir:
        raise InvalidCursorError("Pagination cursor does not match the requested sort order.")

    try:
        item_id = UUID(str(raw_id))
    except (ValueError, TypeError) as exc:
        raise InvalidCursorError("Pagination cursor contains an invalid item identifier.") from exc

    typed_value: Any
    try:
        if value_type is datetime:
            if not isinstance(raw_val, str):
                raise ValueError("datetime cursor value must be an ISO-8601 string")
            typed_value = datetime.fromisoformat(raw_val)
        elif value_type is int:
            if isinstance(raw_val, bool) or raw_val is None:
                raise ValueError("bool or null is not an int")
            typed_value = int(raw_val)
        elif value_type is bool:
            if not isinstance(raw_val, bool):
                raise ValueError("bool cursor value must be boolean")
            typed_value = raw_val
        else:
            if raw_val is None:
                raise ValueError("cursor value cannot be null")
            typed_value = str(raw_val)
    except (ValueError, TypeError) as exc:
        raise InvalidCursorError("Pagination cursor contains an invalid sort value.") from exc

    return DecodedCursor(
        sort_by=sort_by,
        sort_dir=sort_dir,
        sort_value=typed_value,
        item_id=item_id,
    )
