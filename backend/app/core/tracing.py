from __future__ import annotations

import logging
import re
import secrets
from typing import Any

from app.core.config import Settings

logger = logging.getLogger("kavach.tracing")

TRACEPARENT_HEADER = "traceparent"
_TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
_ALL_ZERO_TRACE = "0" * 32
_ALL_ZERO_SPAN = "0" * 16

_otel_initialized = False


def parse_or_generate_traceparent(header_value: str | None) -> tuple[str, str, str, str]:
    """Validate an incoming W3C traceparent header or generate a fresh trace context.

    Returns ``(trace_id, parent_span_id_or_empty, active_span_id, response_traceparent)``.
    """
    active_span_id = secrets.token_hex(8)
    if header_value:
        candidate = header_value.strip().lower()
        match = _TRACEPARENT_RE.fullmatch(candidate)
        if match:
            trace_id, parent_span_id, flags = match.groups()
            if trace_id != _ALL_ZERO_TRACE and parent_span_id != _ALL_ZERO_SPAN:
                return (
                    trace_id,
                    parent_span_id,
                    active_span_id,
                    f"00-{trace_id}-{active_span_id}-{flags}",
                )

    trace_id = secrets.token_hex(16)
    return trace_id, "", active_span_id, f"00-{trace_id}-{active_span_id}-01"


def init_opentelemetry(settings: Settings, app: Any = None) -> bool:
    """Initialize OpenTelemetry OTLP tracing when OTEL_EXPORTER_OTLP_ENDPOINT is configured.

    Safe no-op when unconfigured or when optional OpenTelemetry packages are not installed.
    """
    global _otel_initialized
    endpoint = (settings.otel_exporter_otlp_endpoint or "").strip()
    if not endpoint:
        return False

    try:
        from opentelemetry import trace  # type: ignore[import-not-found]
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import (  # type: ignore[import-not-found]
            OTLPSpanExporter,
        )
        from opentelemetry.sdk.resources import Resource  # type: ignore[import-not-found]
        from opentelemetry.sdk.trace import TracerProvider  # type: ignore[import-not-found]
        from opentelemetry.sdk.trace.export import (
            BatchSpanProcessor,  # type: ignore[import-not-found]
        )
        from opentelemetry.sdk.trace.sampling import (
            TraceIdRatioBased,  # type: ignore[import-not-found]
        )
    except ImportError:
        logger.warning(
            "OTEL_EXPORTER_OTLP_ENDPOINT is set but OpenTelemetry SDK packages are not installed; "
            "continuing with W3C traceparent log correlation only."
        )
        return False

    resource = Resource.create(
        {
            "service.name": settings.otel_service_name or settings.app_name.lower(),
            "service.version": settings.app_version,
            "deployment.environment": settings.app_env,
        }
    )
    provider = TracerProvider(
        resource=resource,
        sampler=TraceIdRatioBased(settings.otel_traces_sample_rate),
    )
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint)))
    trace.set_tracer_provider(provider)

    if app is not None:
        try:
            from opentelemetry.instrumentation.fastapi import (  # type: ignore[import-not-found]
                FastAPIInstrumentor,
            )

            FastAPIInstrumentor.instrument_app(app)
        except ImportError:
            logger.info(
                "FastAPI OpenTelemetry auto-instrumentor not installed; manual spans active."
            )

    _otel_initialized = True
    logger.info(
        "OpenTelemetry OTLP tracing initialized",
        extra={
            "otel_service_name": settings.otel_service_name,
            "otel_traces_sample_rate": settings.otel_traces_sample_rate,
        },
    )
    return True
