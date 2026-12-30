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


def test_metrics_registry_normalizes_routes_and_renders_prometheus() -> None:
    from app.core.metrics import MetricsRegistry, normalize_route_label

    assert (
        normalize_route_label("/api/v1/assets/550e8400-e29b-41d4-a716-446655440000/findings/42")
        == "/api/v1/assets/{id}/findings/{id}"
    )

    reg = MetricsRegistry()
    reg.record_http_request(
        method="GET",
        route="/api/v1/assets/550e8400-e29b-41d4-a716-446655440000",
        status_code=200,
        duration_seconds=0.042,
    )
    reg.record_ingest_event(kind="heartbeat", outcome="accepted", lag_seconds=0.25)
    reg.record_matching_run(
        trigger="inline_ingest",
        outcome="success",
        duration_seconds=0.18,
        findings_by_outcome={"created": 3},
    )
    reg.record_sync_run(connector_type="tenable", outcome="failed")
    reg.set_queue_depth("matching", 12)
    reg.set_agent_counts(total=100, online=97, offline=3)
    reg.set_db_pool_stats(size=20, checked_out=5)
    reg.set_cert_expiry_seconds("agent_ca", 86400 * 25)

    text = reg.render_prometheus()
    assert (
        'kavach_http_requests_total{method="GET",route="/api/v1/assets/{id}",status_class="2xx"} 1.0'
        in text
    )
    assert 'kavach_ingest_events_total{kind="heartbeat",outcome="accepted"} 1.0' in text
    assert 'kavach_matching_runs_total{outcome="success",trigger="inline_ingest"} 1.0' in text
    assert 'kavach_matching_findings_processed_total{outcome="created"} 3.0' in text
    assert 'kavach_sync_runs_total{connector_type="tenable",outcome="failed"} 1.0' in text
    assert 'kavach_queue_depth{queue="matching"} 12.0' in text
    assert "kavach_agents_online 97.0" in text
    assert "kavach_db_pool_checked_out 5.0" in text
    assert 'kavach_tls_cert_expiry_seconds{cert="agent_ca"}' in text


def test_traceparent_validation_and_generation() -> None:
    from app.core.tracing import parse_or_generate_traceparent

    valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    trace_id, parent_span, span_id, resp = parse_or_generate_traceparent(valid)
    assert trace_id == "4bf92f3577b34da6a3ce929d0e0e4736"
    assert parent_span == "00f067aa0ba902b7"
    assert len(span_id) == 16
    assert resp == f"00-{trace_id}-{span_id}-01"

    # Malformed or all-zero traceparent must be replaced safely
    bad_trace, bad_parent, bad_span, bad_resp = parse_or_generate_traceparent(
        "00-00000000000000000000000000000000-0000000000000000-01"
    )
    assert len(bad_trace) == 32 and bad_trace != "0" * 32
    assert bad_parent == ""
    assert len(bad_span) == 16
    assert bad_resp.startswith(f"00-{bad_trace}-{bad_span}-")


def test_expanded_secret_redaction_covers_proxy_and_mfa_tokens() -> None:
    cleaned = scrub_sensitive_value(
        {
            "x_kavach_proxy_secret": "super-secret",
            "enrollment_token": "enr-12345",
            "totp_code": "123456",
            "metrics_auth_token": "tok-abc",
            "safe": "visible",
        }
    )
    assert cleaned["x_kavach_proxy_secret"] == "[REDACTED]"
    assert cleaned["enrollment_token"] == "[REDACTED]"
    assert cleaned["totp_code"] == "[REDACTED]"
    assert cleaned["metrics_auth_token"] == "[REDACTED]"
    assert cleaned["safe"] == "visible"

    sentry_event = sanitize_sentry_event(
        {
            "request": {
                "headers": {
                    "X-Kavach-Proxy-Secret": "edge-secret",
                    "X-Metrics-Token": "scrape-secret",
                    "Accept": "application/json",
                }
            }
        }
    )
    assert sentry_event is not None
    assert sentry_event["request"]["headers"]["X-Kavach-Proxy-Secret"] == "[REDACTED]"
    assert sentry_event["request"]["headers"]["X-Metrics-Token"] == "[REDACTED]"
    assert sentry_event["request"]["headers"]["Accept"] == "application/json"
