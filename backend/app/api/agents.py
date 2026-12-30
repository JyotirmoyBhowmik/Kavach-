from __future__ import annotations

import json
import logging
import time
from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, Query, Request, Response, status
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agent_auth import decompress_agent_payload, reject_if_user_jwt_presented
from app.core.config import Settings, get_settings
from app.core.database import get_auth_db_session, set_rls_context
from app.core.errors import AuthenticationError, ErrorCode, ErrorEnvelope, KavachError
from app.core.etag import apply_etag_or_304
from app.core.logging import tenant_id_ctx
from app.core.metrics import metrics_registry
from app.core.rate_limit import (
    AuthRateLimiter,
    extract_client_ip,
    get_auth_rate_limiter,
    rate_limit_ip,
)
from app.repositories.agent_inventory_repository import AgentInventoryRepository
from app.repositories.agent_operations_repository import AgentOperationsRepository
from app.repositories.agent_release_repository import AgentReleaseRepository
from app.repositories.agent_repository import AgentRepository
from app.repositories.agent_snapshot_repository import AgentSnapshotRepository
from app.repositories.audit_repository import AuditRepository
from app.repositories.connector_repository import ConnectorRepository
from app.repositories.iam_repository import IamRepository
from app.repositories.matching_repository import MatchingRepository
from app.schemas.agent import (
    AgentEnrollRequest,
    AgentEnrollResponse,
    AgentHeartbeatRequest,
    AgentHeartbeatResponse,
    AgentInventoryIngestResponse,
    AgentRotateRequest,
    AgentRotateResponse,
    AgentUpdateManifestPollResponse,
    SignedAgentConfigEnvelope,
)
from app.services.agent_inventory_service import AgentInventoryService
from app.services.agent_release_service import AgentReleaseService
from app.services.agent_service import AgentService
from app.services.matching_service import MatchingService

logger = logging.getLogger("kavach.api.agents")

MAX_ENROLL_WIRE_BYTES = 32 * 1024
MAX_HEARTBEAT_WIRE_BYTES = 64 * 1024
MAX_HEARTBEAT_RAW_BYTES = 128 * 1024
MAX_DELTA_WIRE_BYTES = 512 * 1024
MAX_DELTA_RAW_BYTES = 4 * 1024 * 1024
MAX_SNAPSHOT_WIRE_BYTES = 2 * 1024 * 1024
MAX_SNAPSHOT_RAW_BYTES = 16 * 1024 * 1024

agent_machine_v1_router = APIRouter(prefix="/agent/v1", tags=["agents"])


def get_agent_machine_service(
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
    rate_limiter: AuthRateLimiter = Depends(get_auth_rate_limiter),
) -> AgentService:
    return AgentService(
        agent_repo=AgentRepository(session),
        connector_repo=ConnectorRepository(session),
        audit_repo=AuditRepository(session),
        rate_limiter=rate_limiter,
        settings=settings,
        ops_repo=AgentOperationsRepository(session),
    )


def get_agent_inventory_machine_service(
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
) -> AgentInventoryService:
    return AgentInventoryService(
        agent_repo=AgentRepository(session),
        inventory_repo=AgentInventoryRepository(session),
        snapshot_repo=AgentSnapshotRepository(session),
        audit_repo=AuditRepository(session),
        settings=settings,
        ops_repo=AgentOperationsRepository(session),
    )


def get_agent_release_machine_service(
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
) -> AgentReleaseService:
    return AgentReleaseService(
        release_repo=AgentReleaseRepository(session),
        iam_repo=IamRepository(session),
        audit_repo=AuditRepository(session),
        settings=settings,
    )


def _parse_json_model(raw_bytes: bytes, model_cls: type[Any]) -> Any:
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="Request body must be valid UTF-8 JSON.",
            status_code=400,
        ) from exc
    if isinstance(parsed, dict):
        ver = str(parsed.get("schema_version", "1.0"))
        if ver and not ver.startswith("1."):
            raise KavachError(
                code=ErrorCode.UNSUPPORTED_SCHEMA_VERSION,
                message=f"Unsupported schema_version '{ver}'. Expected 1.x.",
                status_code=400,
            )
    try:
        return model_cls.model_validate(parsed)
    except ValidationError as exc:
        details = [
            {
                "field": ".".join(str(p) for p in err.get("loc", ())),
                "loc": [str(p) for p in err.get("loc", ())],
                "message": str(err.get("msg", "Invalid field")),
                "code": str(err.get("type", "value_error")),
            }
            for err in exc.errors()[:25]
        ]
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="Request payload failed schema validation.",
            status_code=422,
            details=details,
        ) from exc


async def _run_inline_inventory_matching(
    *,
    session: AsyncSession,
    settings: Settings,
    agent: object,
    result: AgentInventoryIngestResponse,
) -> None:
    if not settings.matching_auto_match_on_ingest or result.deduplicated or result.replayed:
        return
    match_start = time.perf_counter()
    try:
        async with session.begin_nested():
            await set_rls_context(
                session,
                tenant_id=agent.tenant_id,  # type: ignore[attr-defined]
                bypass_rls=False,
                auth_lookup=False,
            )
            matcher = MatchingService(
                matching_repo=MatchingRepository(session),
                audit_repo=AuditRepository(session),
                settings=settings,
            )
            await matcher.match_asset_inline(
                tenant_id=agent.tenant_id,  # type: ignore[attr-defined]
                asset_id=agent.asset_id,  # type: ignore[attr-defined]
            )
        metrics_registry.record_matching_run(
            trigger="inline_ingest",
            outcome="success",
            duration_seconds=time.perf_counter() - match_start,
        )
    except Exception:
        metrics_registry.record_matching_run(
            trigger="inline_ingest",
            outcome="failed",
            duration_seconds=time.perf_counter() - match_start,
        )
        logger.warning(
            "Inline vulnerability matching after agent ingest failed; deferring to scheduler",
            extra={"agent_id": str(getattr(agent, "id", "")), "asset_id": str(result.asset_id)},
            exc_info=True,
        )


@agent_machine_v1_router.post(
    "/enroll",
    response_model=AgentEnrollResponse,
    dependencies=[
        Depends(rate_limit_ip("agent_enroll", max_requests_override=10, window_seconds_override=60))
    ],
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        413: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
        429: {"model": ErrorEnvelope},
    },
    summary="Exchange a short-lived enrollment token and CSR for an agent mTLS certificate",
)
async def agent_enroll(
    request: Request,
    authorization: str | None = Header(default=None, alias="Authorization"),
    content_encoding: str | None = Header(default=None, alias="Content-Encoding"),
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentService = Depends(get_agent_machine_service),
) -> AgentEnrollResponse:
    raw = await request.body()
    uncompressed = decompress_agent_payload(
        raw_bytes=raw,
        content_encoding=content_encoding,
        max_wire_bytes=MAX_ENROLL_WIRE_BYTES,
        max_decompressed_bytes=MAX_ENROLL_WIRE_BYTES,
    )
    payload = _parse_json_model(uncompressed, AgentEnrollRequest)
    result = await service.enroll(
        payload=payload,
        authorization_header=authorization,
        ip_address=extract_client_ip(request, settings),
    )
    await session.commit()
    return result


def _precheck_agent_auth_headers(
    *,
    client_cert_sha256: str | None,
    agent_id_header: str | None,
    authorization_header: str | None,
) -> None:
    """Cheap pre-decompression guard rejecting anonymous or human-JWT requests before zlib/zstd."""
    reject_if_user_jwt_presented(authorization_header)
    if not client_cert_sha256 and not (agent_id_header and authorization_header):
        raise AuthenticationError(
            "Missing or unrecognized agent credential.",
            code=ErrorCode.AGENT_CERT_INVALID,
        )


@agent_machine_v1_router.post(
    "/rotate",
    response_model=AgentRotateResponse,
    dependencies=[
        Depends(rate_limit_ip("agent_rotate", max_requests_override=30, window_seconds_override=60))
    ],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        413: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
        429: {"model": ErrorEnvelope},
    },
    summary="Rotate endpoint agent mTLS client certificate with grace window",
)
async def agent_rotate(
    request: Request,
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_client_cert_sha256: str | None = Header(default=None, alias="X-Client-Cert-SHA256"),
    x_kavach_proxy_secret: str | None = Header(default=None, alias="X-Kavach-Proxy-Secret"),
    x_kavach_agent_id: str | None = Header(default=None, alias="X-Kavach-Agent-Id"),
    content_encoding: str | None = Header(default=None, alias="Content-Encoding"),
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentService = Depends(get_agent_machine_service),
) -> AgentRotateResponse:
    _precheck_agent_auth_headers(
        client_cert_sha256=x_client_cert_sha256,
        agent_id_header=x_kavach_agent_id,
        authorization_header=authorization,
    )
    mtls_agent = await service.preflight_mtls_auth(
        client_cert_sha256=x_client_cert_sha256,
        proxy_auth_header=x_kavach_proxy_secret,
        rate_limit_scope="rotate",
        max_requests=6,
        window_seconds=3600,
    )
    raw = await request.body()
    uncompressed = decompress_agent_payload(
        raw_bytes=raw,
        content_encoding=content_encoding,
        max_wire_bytes=MAX_ENROLL_WIRE_BYTES,
        max_decompressed_bytes=MAX_ENROLL_WIRE_BYTES,
    )
    agent = mtls_agent or await service.authenticate_agent_request(
        client_cert_sha256=x_client_cert_sha256,
        agent_id_header=x_kavach_agent_id,
        authorization_header=authorization,
        proxy_auth_header=x_kavach_proxy_secret,
        method="POST",
        path=request.url.path,
        raw_body=uncompressed,
        rate_limit_scope="rotate",
        max_requests=6,
        window_seconds=3600,
    )
    payload = _parse_json_model(uncompressed, AgentRotateRequest)
    result = await service.rotate(
        agent=agent, payload=payload, ip_address=extract_client_ip(request, settings)
    )
    await session.commit()
    return result


@agent_machine_v1_router.post(
    "/heartbeat",
    response_model=AgentHeartbeatResponse,
    dependencies=[
        Depends(
            rate_limit_ip("agent_heartbeat", max_requests_override=120, window_seconds_override=60)
        )
    ],
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        413: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
        429: {"model": ErrorEnvelope},
    },
    summary="Report agent liveness, resource use, and collector health",
)
async def agent_heartbeat(
    request: Request,
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_client_cert_sha256: str | None = Header(default=None, alias="X-Client-Cert-SHA256"),
    x_kavach_proxy_secret: str | None = Header(default=None, alias="X-Kavach-Proxy-Secret"),
    x_kavach_agent_id: str | None = Header(default=None, alias="X-Kavach-Agent-Id"),
    content_encoding: str | None = Header(default=None, alias="Content-Encoding"),
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
    service: AgentService = Depends(get_agent_machine_service),
) -> AgentHeartbeatResponse:
    _precheck_agent_auth_headers(
        client_cert_sha256=x_client_cert_sha256,
        agent_id_header=x_kavach_agent_id,
        authorization_header=authorization,
    )
    mtls_agent = await service.preflight_mtls_auth(
        client_cert_sha256=x_client_cert_sha256,
        proxy_auth_header=x_kavach_proxy_secret,
        rate_limit_scope="heartbeat",
        max_requests=4,
        window_seconds=60,
    )
    raw = await request.body()
    uncompressed = decompress_agent_payload(
        raw_bytes=raw,
        content_encoding=content_encoding,
        max_wire_bytes=MAX_HEARTBEAT_WIRE_BYTES,
        max_decompressed_bytes=MAX_HEARTBEAT_RAW_BYTES,
    )
    agent = mtls_agent or await service.authenticate_agent_request(
        client_cert_sha256=x_client_cert_sha256,
        agent_id_header=x_kavach_agent_id,
        authorization_header=authorization,
        proxy_auth_header=x_kavach_proxy_secret,
        method="POST",
        path=request.url.path,
        raw_body=uncompressed,
        rate_limit_scope="heartbeat",
        max_requests=4,
        window_seconds=60,
    )
    tenant_id_ctx.set(str(agent.tenant_id))
    hb_start = time.perf_counter()
    payload = _parse_json_model(uncompressed, AgentHeartbeatRequest)
    result = await service.heartbeat(
        agent=agent, payload=payload, ip_address=extract_client_ip(request, settings)
    )
    await session.commit()
    metrics_registry.record_ingest_event(
        kind="heartbeat",
        outcome="accepted",
        lag_seconds=time.perf_counter() - hb_start,
    )
    return result


@agent_machine_v1_router.post(
    "/inventory",
    response_model=AgentInventoryIngestResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[
        Depends(
            rate_limit_ip("agent_inventory", max_requests_override=60, window_seconds_override=60)
        )
    ],
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        413: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
        429: {"model": ErrorEnvelope},
    },
    summary="Ingest full or delta endpoint inventory (OS, kernel, packages, ports, services, config checks)",
)
async def agent_ingest_inventory(
    request: Request,
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_client_cert_sha256: str | None = Header(default=None, alias="X-Client-Cert-SHA256"),
    x_kavach_proxy_secret: str | None = Header(default=None, alias="X-Kavach-Proxy-Secret"),
    x_kavach_agent_id: str | None = Header(default=None, alias="X-Kavach-Agent-Id"),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    content_encoding: str | None = Header(default=None, alias="Content-Encoding"),
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
    auth_service: AgentService = Depends(get_agent_machine_service),
    inv_service: AgentInventoryService = Depends(get_agent_inventory_machine_service),
) -> AgentInventoryIngestResponse:
    _precheck_agent_auth_headers(
        client_cert_sha256=x_client_cert_sha256,
        agent_id_header=x_kavach_agent_id,
        authorization_header=authorization,
    )
    mtls_agent = await auth_service.preflight_mtls_auth(
        client_cert_sha256=x_client_cert_sha256,
        proxy_auth_header=x_kavach_proxy_secret,
        rate_limit_scope="inventory",
        max_requests=30,
        window_seconds=3600,
    )
    raw = await request.body()
    uncompressed = decompress_agent_payload(
        raw_bytes=raw,
        content_encoding=content_encoding,
        max_wire_bytes=MAX_SNAPSHOT_WIRE_BYTES,
        max_decompressed_bytes=MAX_SNAPSHOT_RAW_BYTES,
    )
    agent = mtls_agent or await auth_service.authenticate_agent_request(
        client_cert_sha256=x_client_cert_sha256,
        agent_id_header=x_kavach_agent_id,
        authorization_header=authorization,
        proxy_auth_header=x_kavach_proxy_secret,
        method="POST",
        path=request.url.path,
        raw_body=uncompressed,
        rate_limit_scope="inventory",
        max_requests=30,
        window_seconds=3600,
    )
    tenant_id_ctx.set(str(agent.tenant_id))
    inv_start = time.perf_counter()
    result = await inv_service.ingest_inventory(
        agent=agent,
        idempotency_key_header=idempotency_key,
        raw_bytes=uncompressed,
        ip_address=extract_client_ip(request, settings),
    )
    await _run_inline_inventory_matching(
        session=session, settings=settings, agent=agent, result=result
    )
    await session.commit()
    outcome = (
        "replayed" if result.replayed else ("deduplicated" if result.deduplicated else "accepted")
    )
    metrics_registry.record_ingest_event(
        kind="inventory",
        outcome=outcome,
        lag_seconds=time.perf_counter() - inv_start,
    )
    return result


@agent_machine_v1_router.post(
    "/inventory/delta",
    response_model=AgentInventoryIngestResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[
        Depends(
            rate_limit_ip(
                "agent_inventory_delta", max_requests_override=60, window_seconds_override=60
            )
        )
    ],
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        413: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
        429: {"model": ErrorEnvelope},
    },
    summary="Ingest compact incremental endpoint inventory delta",
)
async def agent_ingest_inventory_delta(
    request: Request,
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_client_cert_sha256: str | None = Header(default=None, alias="X-Client-Cert-SHA256"),
    x_kavach_proxy_secret: str | None = Header(default=None, alias="X-Kavach-Proxy-Secret"),
    x_kavach_agent_id: str | None = Header(default=None, alias="X-Kavach-Agent-Id"),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    content_encoding: str | None = Header(default=None, alias="Content-Encoding"),
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
    auth_service: AgentService = Depends(get_agent_machine_service),
    inv_service: AgentInventoryService = Depends(get_agent_inventory_machine_service),
) -> AgentInventoryIngestResponse:
    _precheck_agent_auth_headers(
        client_cert_sha256=x_client_cert_sha256,
        agent_id_header=x_kavach_agent_id,
        authorization_header=authorization,
    )
    mtls_agent = await auth_service.preflight_mtls_auth(
        client_cert_sha256=x_client_cert_sha256,
        proxy_auth_header=x_kavach_proxy_secret,
        rate_limit_scope="inventory_delta",
        max_requests=30,
        window_seconds=3600,
    )
    raw = await request.body()
    uncompressed = decompress_agent_payload(
        raw_bytes=raw,
        content_encoding=content_encoding,
        max_wire_bytes=MAX_DELTA_WIRE_BYTES,
        max_decompressed_bytes=MAX_DELTA_RAW_BYTES,
    )
    agent = mtls_agent or await auth_service.authenticate_agent_request(
        client_cert_sha256=x_client_cert_sha256,
        agent_id_header=x_kavach_agent_id,
        authorization_header=authorization,
        proxy_auth_header=x_kavach_proxy_secret,
        method="POST",
        path=request.url.path,
        raw_body=uncompressed,
        rate_limit_scope="inventory_delta",
        max_requests=30,
        window_seconds=3600,
    )
    tenant_id_ctx.set(str(agent.tenant_id))
    delta_start = time.perf_counter()
    result = await inv_service.ingest_inventory(
        agent=agent,
        idempotency_key_header=idempotency_key,
        raw_bytes=uncompressed,
        ip_address=extract_client_ip(request, settings),
    )
    await _run_inline_inventory_matching(
        session=session, settings=settings, agent=agent, result=result
    )
    await session.commit()
    outcome = (
        "replayed" if result.replayed else ("deduplicated" if result.deduplicated else "accepted")
    )
    metrics_registry.record_ingest_event(
        kind="inventory_delta",
        outcome=outcome,
        lag_seconds=time.perf_counter() - delta_start,
    )
    return result


@agent_machine_v1_router.get(
    "/config",
    response_model=SignedAgentConfigEnvelope,
    dependencies=[
        Depends(
            rate_limit_ip("agent_config", max_requests_override=120, window_seconds_override=60)
        )
    ],
    responses={
        304: {"description": "Not Modified (ETag matched If-None-Match)"},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        429: {"model": ErrorEnvelope},
    },
    summary="Fetch Ed25519-signed read-only configuration policy for the authenticated agent",
)
async def agent_get_config(
    request: Request,
    response: Response,
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_client_cert_sha256: str | None = Header(default=None, alias="X-Client-Cert-SHA256"),
    x_kavach_proxy_secret: str | None = Header(default=None, alias="X-Kavach-Proxy-Secret"),
    x_kavach_agent_id: str | None = Header(default=None, alias="X-Kavach-Agent-Id"),
    session: AsyncSession = Depends(get_auth_db_session),
    service: AgentService = Depends(get_agent_machine_service),
) -> SignedAgentConfigEnvelope | Response:
    agent = await service.authenticate_agent_request(
        client_cert_sha256=x_client_cert_sha256,
        agent_id_header=x_kavach_agent_id,
        authorization_header=authorization,
        proxy_auth_header=x_kavach_proxy_secret,
        method="GET",
        path=request.url.path,
        raw_body=b"",
        rate_limit_scope="config",
        max_requests=60,
        window_seconds=3600,
    )
    envelope = await service.get_signed_config_async(agent=agent)
    await session.commit()
    maybe_304 = apply_etag_or_304(
        request,
        response,
        {
            "agent_id": str(agent.id),
            "config_version": envelope.config_version,
            "config": envelope.config.model_dump(mode="json"),
        },
    )
    if isinstance(maybe_304, Response) and maybe_304.status_code == 304:
        return maybe_304
    return envelope


@agent_machine_v1_router.get(
    "/update-manifest",
    response_model=AgentUpdateManifestPollResponse,
    dependencies=[
        Depends(
            rate_limit_ip(
                "agent_update_manifest", max_requests_override=60, window_seconds_override=60
            )
        )
    ],
    responses={
        304: {"description": "Not Modified (ETag matched If-None-Match)"},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
        429: {"model": ErrorEnvelope},
    },
    summary="Fetch Ed25519-signed agent update manifest and staged rollout eligibility",
)
async def agent_get_update_manifest(
    request: Request,
    response: Response,
    os_family: Literal["linux", "windows"] | None = Query(default=None, alias="os"),
    arch: Literal["amd64", "arm64"] | None = Query(default=None),
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_client_cert_sha256: str | None = Header(default=None, alias="X-Client-Cert-SHA256"),
    x_kavach_proxy_secret: str | None = Header(default=None, alias="X-Kavach-Proxy-Secret"),
    x_kavach_agent_id: str | None = Header(default=None, alias="X-Kavach-Agent-Id"),
    session: AsyncSession = Depends(get_auth_db_session),
    auth_service: AgentService = Depends(get_agent_machine_service),
    release_service: AgentReleaseService = Depends(get_agent_release_machine_service),
) -> AgentUpdateManifestPollResponse | Response:
    agent = await auth_service.authenticate_agent_request(
        client_cert_sha256=x_client_cert_sha256,
        agent_id_header=x_kavach_agent_id,
        authorization_header=authorization,
        proxy_auth_header=x_kavach_proxy_secret,
        method="GET",
        path=request.url.path,
        raw_body=b"",
        rate_limit_scope="update_manifest",
        max_requests=30,
        window_seconds=3600,
    )
    target_os = os_family or (
        agent.os_family if agent.os_family in ("linux", "windows") else "linux"
    )
    target_arch = arch or (agent.os_arch if agent.os_arch in ("amd64", "arm64") else "amd64")
    poll_resp = await release_service.poll_update_manifest(
        agent=agent,
        target_os=target_os,
        target_arch=target_arch,
    )
    await session.commit()
    maybe_304 = apply_etag_or_304(
        request,
        response,
        poll_resp.model_dump(mode="json"),
    )
    return maybe_304 if maybe_304 is not None else poll_resp
