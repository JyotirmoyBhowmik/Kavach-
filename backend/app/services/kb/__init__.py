"""Vulnerability Knowledge Base ingestion package."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from app.services.kb.types import (
    EffectiveKbScope,
    KbFeedSecurityError,
    NormalizedAdvisory,
    NormalizedAffectedRange,
    NormalizedProvenance,
    ParseBatchResult,
    resolve_effective_kb_scope,
)

if TYPE_CHECKING:
    from app.services.kb.http_client import (
        ALLOWED_KB_HOSTS_BY_SOURCE,
        KbHttpClient,
        KbHttpError,
        validate_kb_url,
    )

__all__ = [
    "ALLOWED_KB_HOSTS_BY_SOURCE",
    "EffectiveKbScope",
    "KbFeedSecurityError",
    "KbHttpClient",
    "KbHttpError",
    "NormalizedAdvisory",
    "NormalizedAffectedRange",
    "NormalizedProvenance",
    "ParseBatchResult",
    "resolve_effective_kb_scope",
    "validate_kb_url",
]


def __getattr__(name: str) -> Any:
    if name in ("ALLOWED_KB_HOSTS_BY_SOURCE", "KbHttpClient", "KbHttpError", "validate_kb_url"):
        from app.services.kb import http_client

        return getattr(http_client, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
