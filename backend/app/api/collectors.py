from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_auth_db_session, get_tenant_db_session
from app.core.encryption import CredentialEncryptionService
from app.core.errors import ErrorCode, ErrorEnvelope, KavachError
from app.core.etag import apply_etag_or_304
from app.core.rate_limit import (
    AuthRateLimiter,
    extract_client_ip,
    get_auth_rate_limiter,
    rate_limit_auth,
    rate_limit_ip,
    rate_limit_tenant,
)
from app.core.security import Principal, Role, require_roles
from app.models.collector import CollectorStatus
from app.repositories.agentless_repository import AgentlessRepository
from app.repositories.asset_repository import AssetRepository
from app.repositories.audit_repository import AuditRepository
from app.repositories.collector_repository import CollectorRepository
from app.repositories.connector_repository import ConnectorRepository
from app.repositories.iam_repository import IamRepository
from app.repositories.scan_repository import ScanRepository
from app.schemas.agentless import CollectorJobResultResponse, CollectorPollJobsResponse
from app.schemas.collector import (
    CollectorAlertListResponse,
    CollectorBatchIngestResponse,
    CollectorCreateRequest,
    CollectorCreateResponse,
    CollectorEnrollRequest,
    CollectorEnrollResponse,
    CollectorHeartbeatResponse,
    CollectorListResponse,
    CollectorResponse,
    CollectorRotateResponse,
    CollectorScanIngestResponse,
    CollectorUpdateRequest,
)
from app.services.agentless_service import AgentlessService
from app.services.collector_service import CollectorService
from app.services.jobs import InlineScanTaskDispatcher
from app.services.scan_service import ScanService

MAX_COLLECTOR_BATCH_BYTES: int = 2 * 1024 * 1024  # 2 MiB ceiling for signed batch payloads
MAX_COLLECTOR_SCAN_BYTES: int = 3 * 1024 * 1024  # 3 MiB ceiling for base64-wrapped scan uploads

collectors_v1_router = APIRouter(prefix="/collectors", tags=["collectors"])


def _build_collector_service(
    session: AsyncSession,
    settings: Settings,
    rate_limiter: AuthRateLimiter,
) -> CollectorService:
    scan_service = ScanService(
        scan_repo=ScanRepository(session),
        asset_repo=AssetRepository(session),
        iam_repo=IamRepository(session),
        audit_repo=AuditRepository(session),
        task_dispatcher=InlineScanTaskDispatcher(),
        max_upload_bytes=settings.scan_max_upload_bytes,
    )
    collector_repo = CollectorRepository(session)
    iam_repo = IamRepository(session)
    audit_repo = AuditRepository(session)
    agentless_service = AgentlessService(
        agentless_repo=AgentlessRepository(session),
        collector_repo=collector_repo,
        iam_repo=iam_repo,
        audit_repo=audit_repo,
        settings=settings,
        scan_service=scan_service,
    )
    return CollectorService(
        collector_repo=collector_repo,
        connector_repo=ConnectorRepository(session),
        iam_repo=iam_repo,
        audit_repo=audit_repo,
        encryption_service=CredentialEncryptionService.from_settings(settings),
        rate_limiter=rate_limiter,
        settings=settings,
        scan_service=scan_service,
        agentless_service=agentless_service,
    )


def get_collector_service(
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    rate_limiter: AuthRateLimiter = Depends(get_auth_rate_limiter),
) -> CollectorService:
    return _build_collector_service(session, settings, rate_limiter)


def get_collector_machine_service(
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
    rate_limiter: AuthRateLimiter = Depends(get_auth_rate_limiter),
) -> CollectorService:
    """Service factory for collector machine routes that start with auth_lookup and bind tenant RLS immediately."""
    return _build_collector_service(session, settings, rate_limiter)


def _parse_collector_id_header(raw: str | None) -> UUID:
    if not raw or not raw.strip():
        raise KavachError(
            code=ErrorCode.AUTHENTICATION_REQUIRED,
            message="Missing X-Kavach-Collector-Id header.",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )
    try:
        return UUID(raw.strip())
    except ValueError as exc:
        raise KavachError(
            code=ErrorCode.AUTHENTICATION_REQUIRED,
            message="Invalid X-Kavach-Collector-Id header.",
            status_code=status.HTTP_401_UNAUTHORIZED,
        ) from exc


# --- Machine-to-Machine Collector Endpoints (Outbound HTTPS Only; No User JWT) ---


@collectors_v1_router.post(
    "/enroll",
    response_model=CollectorEnrollResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(rate_limit_auth("collector_enroll"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        429: {"model": ErrorEnvelope},
    },
    summary="Exchange a one-time enrollment token for scoped, rotating collector credentials",
)
async def enroll_collector(
    payload: CollectorEnrollRequest,
    request: Request,
    x_client_cert_sha256: str | None = Header(default=None, alias="X-Client-Cert-SHA256"),
    x_kavach_proxy_secret: str | None = Header(default=None, alias="X-Kavach-Proxy-Secret"),
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
    service: CollectorService = Depends(get_collector_machine_service),
) -> CollectorEnrollResponse:
    client_ip = extract_client_ip(request, settings)
    result = await service.enroll(
        payload=payload,
        client_cert_sha256=x_client_cert_sha256,
        proxy_auth_header=x_kavach_proxy_secret,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@collectors_v1_router.post(
    "/rotate",
    response_model=CollectorRotateResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(rate_limit_ip("collector_rotate", max_requests_override=60))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        413: {"model": ErrorEnvelope},
        429: {"model": ErrorEnvelope},
    },
    summary="Rotate collector API key and HMAC signing secret with zero-downtime grace period",
)
async def rotate_collector_credentials(
    request: Request,
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_kavach_collector_id: str | None = Header(default=None, alias="X-Kavach-Collector-Id"),
    x_kavach_timestamp: str | None = Header(default=None, alias="X-Kavach-Timestamp"),
    x_kavach_signature: str | None = Header(default=None, alias="X-Kavach-Signature"),
    x_client_cert_sha256: str | None = Header(default=None, alias="X-Client-Cert-SHA256"),
    x_kavach_proxy_secret: str | None = Header(default=None, alias="X-Kavach-Proxy-Secret"),
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
    service: CollectorService = Depends(get_collector_machine_service),
) -> CollectorRotateResponse:
    collector_id = _parse_collector_id_header(x_kavach_collector_id)
    raw_body = await request.body()
    if len(raw_body) > 64 * 1024:
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="Rotate payload exceeds maximum allowed size of 65536 bytes.",
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
        )
    client_ip = extract_client_ip(request, settings)
    result = await service.rotate_credentials(
        collector_id=collector_id,
        authorization_header=authorization,
        timestamp_header=x_kavach_timestamp,
        signature_header=x_kavach_signature,
        raw_body=raw_body,
        client_cert_sha256=x_client_cert_sha256,
        proxy_auth_header=x_kavach_proxy_secret,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@collectors_v1_router.post(
    "/heartbeat",
    response_model=CollectorHeartbeatResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(rate_limit_ip("collector_heartbeat", max_requests_override=180))],
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        413: {"model": ErrorEnvelope},
        429: {"model": ErrorEnvelope},
    },
    summary="Receive signed collector heartbeat with version, host info, and disk queue depth",
)
async def collector_heartbeat(
    request: Request,
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_kavach_collector_id: str | None = Header(default=None, alias="X-Kavach-Collector-Id"),
    x_kavach_timestamp: str | None = Header(default=None, alias="X-Kavach-Timestamp"),
    x_kavach_signature: str | None = Header(default=None, alias="X-Kavach-Signature"),
    x_client_cert_sha256: str | None = Header(default=None, alias="X-Client-Cert-SHA256"),
    x_kavach_proxy_secret: str | None = Header(default=None, alias="X-Kavach-Proxy-Secret"),
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
    service: CollectorService = Depends(get_collector_machine_service),
) -> CollectorHeartbeatResponse:
    collector_id = _parse_collector_id_header(x_kavach_collector_id)
    raw_body = await request.body()
    if len(raw_body) > 64 * 1024:
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="Heartbeat payload exceeds maximum allowed size of 65536 bytes.",
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
        )
    client_ip = extract_client_ip(request, settings)
    result = await service.record_heartbeat(
        collector_id=collector_id,
        authorization_header=authorization,
        timestamp_header=x_kavach_timestamp,
        signature_header=x_kavach_signature,
        raw_body=raw_body,
        client_cert_sha256=x_client_cert_sha256,
        proxy_auth_header=x_kavach_proxy_secret,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@collectors_v1_router.post(
    "/ingest/batch",
    response_model=CollectorBatchIngestResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(rate_limit_ip("collector_ingest_batch", max_requests_override=120))],
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        413: {"model": ErrorEnvelope},
        429: {"model": ErrorEnvelope},
    },
    summary="Ingest a signed, idempotent normalized findings batch from a private-network collector",
)
async def collector_ingest_batch(
    request: Request,
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_kavach_collector_id: str | None = Header(default=None, alias="X-Kavach-Collector-Id"),
    x_kavach_timestamp: str | None = Header(default=None, alias="X-Kavach-Timestamp"),
    x_kavach_signature: str | None = Header(default=None, alias="X-Kavach-Signature"),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    x_client_cert_sha256: str | None = Header(default=None, alias="X-Client-Cert-SHA256"),
    x_kavach_proxy_secret: str | None = Header(default=None, alias="X-Kavach-Proxy-Secret"),
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
    service: CollectorService = Depends(get_collector_machine_service),
) -> CollectorBatchIngestResponse:
    collector_id = _parse_collector_id_header(x_kavach_collector_id)
    raw_body = await request.body()
    if len(raw_body) > MAX_COLLECTOR_BATCH_BYTES:
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message=f"Batch payload exceeds maximum allowed size of {MAX_COLLECTOR_BATCH_BYTES} bytes.",
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
        )
    client_ip = extract_client_ip(request, settings)
    result = await service.ingest_signed_batch(
        collector_id=collector_id,
        authorization_header=authorization,
        timestamp_header=x_kavach_timestamp,
        signature_header=x_kavach_signature,
        idempotency_key_header=idempotency_key,
        raw_body=raw_body,
        client_cert_sha256=x_client_cert_sha256,
        proxy_auth_header=x_kavach_proxy_secret,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@collectors_v1_router.post(
    "/ingest/scan",
    response_model=CollectorScanIngestResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(rate_limit_ip("collector_ingest_scan", max_requests_override=60))],
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        413: {"model": ErrorEnvelope},
        429: {"model": ErrorEnvelope},
    },
    summary="Ingest a signed, idempotent scan file (Nessus, Trivy, Nuclei, SARIF, CSV) from a collector",
)
async def collector_ingest_scan(
    request: Request,
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_kavach_collector_id: str | None = Header(default=None, alias="X-Kavach-Collector-Id"),
    x_kavach_timestamp: str | None = Header(default=None, alias="X-Kavach-Timestamp"),
    x_kavach_signature: str | None = Header(default=None, alias="X-Kavach-Signature"),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    x_client_cert_sha256: str | None = Header(default=None, alias="X-Client-Cert-SHA256"),
    x_kavach_proxy_secret: str | None = Header(default=None, alias="X-Kavach-Proxy-Secret"),
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
    service: CollectorService = Depends(get_collector_machine_service),
) -> CollectorScanIngestResponse:
    collector_id = _parse_collector_id_header(x_kavach_collector_id)
    raw_body = await request.body()
    if len(raw_body) > MAX_COLLECTOR_SCAN_BYTES:
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message=f"Scan payload exceeds maximum allowed size of {MAX_COLLECTOR_SCAN_BYTES} bytes.",
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
        )
    client_ip = extract_client_ip(request, settings)
    result = await service.ingest_signed_scan(
        collector_id=collector_id,
        authorization_header=authorization,
        timestamp_header=x_kavach_timestamp,
        signature_header=x_kavach_signature,
        idempotency_key_header=idempotency_key,
        raw_body=raw_body,
        client_cert_sha256=x_client_cert_sha256,
        proxy_auth_header=x_kavach_proxy_secret,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@collectors_v1_router.post(
    "/jobs/poll",
    response_model=CollectorPollJobsResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(rate_limit_ip("collector_jobs_poll", max_requests_override=180))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        413: {"model": ErrorEnvelope},
        429: {"model": ErrorEnvelope},
    },
    summary="Poll signed agentless scan jobs for the authenticated private-network collector",
)
async def poll_collector_scan_jobs(
    request: Request,
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_kavach_collector_id: str | None = Header(default=None, alias="X-Kavach-Collector-Id"),
    x_kavach_timestamp: str | None = Header(default=None, alias="X-Kavach-Timestamp"),
    x_kavach_signature: str | None = Header(default=None, alias="X-Kavach-Signature"),
    x_client_cert_sha256: str | None = Header(default=None, alias="X-Client-Cert-SHA256"),
    x_kavach_proxy_secret: str | None = Header(default=None, alias="X-Kavach-Proxy-Secret"),
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
    service: CollectorService = Depends(get_collector_machine_service),
) -> CollectorPollJobsResponse:
    collector_id = _parse_collector_id_header(x_kavach_collector_id)
    raw_body = await request.body()
    if len(raw_body) > 16 * 1024:
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="Job poll payload exceeds maximum allowed size of 16384 bytes.",
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
        )
    client_ip = extract_client_ip(request, settings)
    result = await service.poll_agentless_jobs(
        collector_id=collector_id,
        authorization_header=authorization,
        timestamp_header=x_kavach_timestamp,
        signature_header=x_kavach_signature,
        raw_body=raw_body,
        client_cert_sha256=x_client_cert_sha256,
        proxy_auth_header=x_kavach_proxy_secret,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@collectors_v1_router.post(
    "/jobs/{job_id}/result",
    response_model=CollectorJobResultResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(rate_limit_ip("collector_jobs_result", max_requests_override=120))],
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        413: {"model": ErrorEnvelope},
        429: {"model": ErrorEnvelope},
    },
    summary="Submit signed agentless scan job output or collector-side rejection",
)
async def submit_collector_scan_job_result(
    job_id: UUID,
    request: Request,
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_kavach_collector_id: str | None = Header(default=None, alias="X-Kavach-Collector-Id"),
    x_kavach_timestamp: str | None = Header(default=None, alias="X-Kavach-Timestamp"),
    x_kavach_signature: str | None = Header(default=None, alias="X-Kavach-Signature"),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    x_client_cert_sha256: str | None = Header(default=None, alias="X-Client-Cert-SHA256"),
    x_kavach_proxy_secret: str | None = Header(default=None, alias="X-Kavach-Proxy-Secret"),
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
    service: CollectorService = Depends(get_collector_machine_service),
) -> CollectorJobResultResponse:
    collector_id = _parse_collector_id_header(x_kavach_collector_id)
    raw_body = await request.body()
    if len(raw_body) > MAX_COLLECTOR_SCAN_BYTES:
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message=f"Job result payload exceeds maximum allowed size of {MAX_COLLECTOR_SCAN_BYTES} bytes.",
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
        )
    client_ip = extract_client_ip(request, settings)
    result = await service.submit_agentless_job_result(
        collector_id=collector_id,
        job_id=job_id,
        authorization_header=authorization,
        timestamp_header=x_kavach_timestamp,
        signature_header=x_kavach_signature,
        idempotency_key_header=idempotency_key,
        raw_body=raw_body,
        client_cert_sha256=x_client_cert_sha256,
        proxy_auth_header=x_kavach_proxy_secret,
        ip_address=client_ip,
    )
    await session.commit()
    return result


# --- Tenant-Scoped Admin & Auditor Endpoints ---


@collectors_v1_router.get(
    "/alerts",
    response_model=CollectorAlertListResponse,
    dependencies=[Depends(rate_limit_tenant("collectors_alerts"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List active offline-collector alerts for the authenticated tenant",
)
async def list_collector_offline_alerts(
    principal: Principal = Depends(
        require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST, Role.AUDITOR)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: CollectorService = Depends(get_collector_service),
) -> CollectorAlertListResponse:
    result = await service.list_offline_alerts(principal=principal)
    await session.commit()
    return result


@collectors_v1_router.get(
    "",
    response_model=CollectorListResponse,
    dependencies=[Depends(rate_limit_tenant("collectors_list"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List tenant-scoped Kavach Collectors with cursor pagination and ETag support",
)
async def list_collectors(
    request: Request,
    response: Response,
    status_filter: CollectorStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=25, ge=1, le=100),
    cursor: str | None = Query(default=None),
    principal: Principal = Depends(
        require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST, Role.AUDITOR)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: CollectorService = Depends(get_collector_service),
) -> CollectorListResponse | Response:
    result = await service.list_collectors(
        principal=principal,
        status_filter=status_filter,
        limit=limit,
        cursor=cursor,
    )
    await session.commit()
    maybe_304 = apply_etag_or_304(request, response, result.model_dump(mode="json"))
    return maybe_304 if maybe_304 is not None else result


@collectors_v1_router.post(
    "",
    response_model=CollectorCreateResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("collectors_create"))],
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Register a Kavach Collector and mint a one-time enrollment token (admin only)",
)
async def create_collector(
    payload: CollectorCreateRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: CollectorService = Depends(get_collector_service),
) -> CollectorCreateResponse:
    client_ip = request.client.host if request.client else None
    result = await service.create_collector(
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@collectors_v1_router.get(
    "/{collector_id}",
    response_model=CollectorResponse,
    dependencies=[Depends(rate_limit_tenant("collectors_read"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Retrieve a single Kavach Collector in the active tenant",
)
async def get_collector(
    collector_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST, Role.AUDITOR)
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: CollectorService = Depends(get_collector_service),
) -> CollectorResponse:
    client_ip = request.client.host if request.client else None
    result = await service.get_collector(
        collector_id=collector_id,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@collectors_v1_router.patch(
    "/{collector_id}",
    response_model=CollectorResponse,
    dependencies=[Depends(rate_limit_tenant("collectors_update"))],
    responses={
        400: {"model": ErrorEnvelope},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Update a Kavach Collector's config, rate limit, or mTLS pin (admin only)",
)
async def update_collector(
    collector_id: UUID,
    payload: CollectorUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: CollectorService = Depends(get_collector_service),
) -> CollectorResponse:
    client_ip = request.client.host if request.client else None
    result = await service.update_collector(
        collector_id=collector_id,
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@collectors_v1_router.post(
    "/{collector_id}/revoke",
    response_model=CollectorResponse,
    dependencies=[Depends(rate_limit_tenant("collectors_revoke"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Revoke a Kavach Collector and immediately invalidate all credentials (admin only)",
)
async def revoke_collector(
    collector_id: UUID,
    request: Request,
    principal: Principal = Depends(require_roles(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    service: CollectorService = Depends(get_collector_service),
) -> CollectorResponse:
    client_ip = request.client.host if request.client else None
    result = await service.revoke_collector(
        collector_id=collector_id,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return result
