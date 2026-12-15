from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Header, Request

from app.core.config import Settings, get_settings
from app.core.errors import ErrorCode, ErrorEnvelope, KavachError
from app.core.rate_limit import extract_client_ip, rate_limit_ip
from app.schemas.scheduler import InternalJobRunRequest, InternalJobRunResponse
from app.services.scheduler_service import SchedulerService

MAX_INTERNAL_JOB_BODY_BYTES: int = 16 * 1024

internal_jobs_router = APIRouter(prefix="/internal/jobs", tags=["internal"])


def get_scheduler_service(
    settings: Settings = Depends(get_settings),
) -> SchedulerService:
    return SchedulerService(settings=settings)


@internal_jobs_router.post(
    "/run",
    response_model=InternalJobRunResponse,
    dependencies=[Depends(rate_limit_ip("internal_jobs", max_requests_override=60))],
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        413: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
        429: {"model": ErrorEnvelope},
        503: {"model": ErrorEnvelope},
    },
    summary=(
        "Execute one time-budgeted serverless sync scheduler tick "
        "(HMAC-SHA256 + timestamp + replay nonce required)"
    ),
)
async def run_internal_sync_jobs(
    request: Request,
    x_kavach_timestamp: str | None = Header(default=None, alias="X-Kavach-Timestamp"),
    x_kavach_nonce: str | None = Header(default=None, alias="X-Kavach-Nonce"),
    x_kavach_signature: str | None = Header(default=None, alias="X-Kavach-Signature"),
    settings: Settings = Depends(get_settings),
    service: SchedulerService = Depends(get_scheduler_service),
) -> InternalJobRunResponse:
    """Trigger one serverless sync-scheduler pass across due connectors.

    Security controls:
    - Per-IP rate limited before HMAC/database work.
    - Requires ``X-Kavach-Timestamp`` (Unix epoch seconds within the replay window),
      ``X-Kavach-Nonce`` (16-128 char single-use token), and
      ``X-Kavach-Signature`` (``sha256=<HMAC-SHA256(INTERNAL_JOB_SECRET, f"{ts}.{nonce}." + raw_body)>``).
    - Fails closed with HTTP 503 if ``INTERNAL_JOB_SECRET`` is unset or too short.
    - Rejects replayed nonces with HTTP 401 ``INTERNAL_JOB_REPLAY_DETECTED``.
    - Uses per-connector PostgreSQL transaction-scoped advisory locks (no Redis, no Celery).
    """
    raw_body = await request.body()
    if len(raw_body) > MAX_INTERNAL_JOB_BODY_BYTES:
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="Internal job request payload exceeds maximum allowed size.",
            status_code=413,
        )

    await service.verify_internal_request(
        raw_body=raw_body,
        timestamp_header=x_kavach_timestamp,
        nonce_header=x_kavach_nonce,
        signature_header=x_kavach_signature,
        endpoint="/internal/jobs/run",
    )

    if raw_body.strip():
        try:
            parsed_json = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message="Internal job request body must be valid JSON.",
                status_code=400,
            ) from exc
        if not isinstance(parsed_json, dict):
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message="Internal job request body must be a JSON object.",
                status_code=400,
            )
        payload = InternalJobRunRequest.model_validate(parsed_json)
    else:
        payload = InternalJobRunRequest()

    client_ip = extract_client_ip(request, settings)
    return await service.run_scheduled_tick(
        payload=payload,
        client_ip=client_ip,
    )
