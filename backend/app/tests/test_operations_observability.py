from __future__ import annotations

import json
import logging

from app.core.logging import (
    JsonLogFormatter,
    actor_id_ctx,
    request_id_ctx,
    scrub_sensitive_value,
    tenant_id_ctx,
)
from app.core.observability import sanitize_sentry_event


def test_structured_log_formatter_includes_context_and_redacts_secrets() -> None:
    req_tok = request_id_ctx.set("req-ops-123")
    tenant_tok = tenant_id_ctx.set("tenant-abc")
    actor_tok = actor_id_ctx.set("user-xyz")
    try:
        formatter = JsonLogFormatter(service="Kavach", environment="production")
        record = logging.LogRecord(
            name="kavach.ops.test",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="Auth header Bearer supersecrettoken12345 and postgresql://admin:mySecretPass@db.neon.tech/neondb",
            args=(),
            exc_info=None,
        )
        record.api_key = "kvk_live_99999999999999"
        record.nested = {"password": "do-not-log-password", "safe_field": "ok"}

        rendered = json.loads(formatter.format(record))
        assert rendered["service"] == "Kavach"
        assert rendered["environment"] == "production"
        assert rendered["request_id"] == "req-ops-123"
        assert rendered["tenant_id"] == "tenant-abc"
        assert rendered["actor_id"] == "user-xyz"
        assert "supersecrettoken12345" not in rendered["message"]
        assert "mySecretPass" not in rendered["message"]
        assert "[REDACTED]" in rendered["message"]
        assert rendered["api_key"] == "[REDACTED]"
        assert rendered["nested"]["password"] == "[REDACTED]"
        assert rendered["nested"]["safe_field"] == "ok"
    finally:
        request_id_ctx.reset(req_tok)
        tenant_id_ctx.reset(tenant_tok)
        actor_id_ctx.reset(actor_tok)


def test_scrub_sensitive_value_handles_kvk_tokens() -> None:
    scrubbed = scrub_sensitive_value("Used key kvk_live_abcdef1234567890 for sync")
    assert "abcdef1234567890" not in scrubbed
    assert "kvk_[REDACTED]" in scrubbed


def test_sentry_before_send_scrubs_headers_and_pii_and_drops_4xx() -> None:
    class _Fake401Error(Exception):
        status_code = 401

    dropped = sanitize_sentry_event(
        {"event_id": "1"},
        hint={"exc_info": (_Fake401Error, _Fake401Error("unauthorized"), None)},
    )
    assert dropped is None

    event = {
        "request": {
            "headers": {
                "Authorization": "Bearer secret-jwt-token-value",
                "X-API-Key": "kvk_live_1234567890",
                "User-Agent": "Kavach-Test/1.0",
            },
            "cookies": "kavach_refresh_token=abc123",
            "data": {"password": "plain-password", "note": "safe"},
        },
        "user": {
            "id": "user-123",
            "email": "admin@example.com",
            "ip_address": "203.0.113.10",
        },
    }
    cleaned = sanitize_sentry_event(event)
    assert cleaned is not None
    assert cleaned["request"]["headers"]["Authorization"] == "[REDACTED]"
    assert cleaned["request"]["headers"]["X-API-Key"] == "[REDACTED]"
    assert cleaned["request"]["headers"]["User-Agent"] == "Kavach-Test/1.0"
    assert cleaned["request"]["cookies"] == "[REDACTED]"
    assert cleaned["request"]["data"]["password"] == "[REDACTED]"
    assert cleaned["user"] == {"id": "user-123"}
