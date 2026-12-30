from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Path, Query, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_platform_db_session, get_tenant_db_session
from app.core.errors import ErrorEnvelope
from app.core.etag import apply_etag_or_304
from app.core.rate_limit import extract_client_ip, rate_limit_tenant
from app.core.security import Principal, Role, require_role
from app.models.knowledge_base import KbAlertStatus
from app.repositories.audit_repository import AuditRepository
from app.repositories.kb_repository import KbRepository
from app.repositories.matching_repository import MatchingRepository
from app.schemas.knowledge_base import (
    KbAdvisoryDetailResponse,
    KbAdvisoryListResponse,
    KbFreshnessResponse,
    KbIngestionConfigResponse,
    KbIngestionConfigUpdateRequest,
    KbPruneResponse,
    KbSyncAlertListResponse,
    KbSyncAlertResponse,
    KbSyncStateResponse,
    KbSyncStepResult,
    KbSyncTriggerRequest,
    TenantKbConfigResponse,
    TenantKbConfigUpdateRequest,
)
from app.services.kb_sync_service import KbFeedSyncService, KbQueryService

kb_v1_router = APIRouter(prefix="/kb", tags=["knowledge-base"])


def get_kb_query_service(
    session: AsyncSession = Depends(get_platform_db_session),
    settings: Settings = Depends(get_settings),
) -> KbQueryService:
    kb_repo = KbRepository(session)
    return KbQueryService(
        kb_repo=kb_repo,
        audit_repo=AuditRepository(session),
        settings=settings,
        sync_service=KbFeedSyncService(
            kb_repo=kb_repo,
            settings=settings,
            matching_repo=MatchingRepository(session),
        ),
    )


def get_tenant_kb_query_service(
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> KbQueryService:
    return KbQueryService(
        kb_repo=KbRepository(session),
        audit_repo=AuditRepository(session),
        settings=settings,
    )


@kb_v1_router.get(
    "/advisories",
    response_model=KbAdvisoryListResponse,
    dependencies=[Depends(rate_limit_tenant("scans_read"))],
    responses={304: {"description": "Not Modified"}, 401: {"model": ErrorEnvelope}},
    summary="Search normalized vulnerability KB advisories across OSV, NVD, KEV, EPSS, Linux distros, and MSRC",
)
async def list_kb_advisories(
    request: Request,
    response: Response,
    search: str | None = Query(default=None, max_length=120),
    source: str | None = Query(default=None, max_length=32),
    ecosystem: str | None = Query(default=None, max_length=64),
    severity: str | None = Query(default=None, max_length=16),
    is_kev: bool | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    _principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.AUDITOR,
            Role.ANALYST,
            Role.REMEDIATOR,
        )
    ),
    service: KbQueryService = Depends(get_kb_query_service),
) -> KbAdvisoryListResponse | Response:
    result = await service.search_advisories(
        search=search,
        source=source,
        ecosystem=ecosystem,
        severity=severity,
        is_kev=is_kev,
        limit=limit,
    )
    cached = apply_etag_or_304(request, response, result.model_dump(mode="json"))
    return cached if cached is not None else result


@kb_v1_router.get(
    "/advisories/{advisory_id}",
    response_model=KbAdvisoryDetailResponse,
    dependencies=[Depends(rate_limit_tenant("scans_read"))],
    responses={401: {"model": ErrorEnvelope}, 404: {"model": ErrorEnvelope}},
    summary="Get a normalized KB advisory with affected package ranges, fixed versions, and provenance",
)
async def get_kb_advisory_detail(
    advisory_id: str = Path(..., min_length=1, max_length=128),
    _principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.AUDITOR,
            Role.ANALYST,
            Role.REMEDIATOR,
        )
    ),
    service: KbQueryService = Depends(get_kb_query_service),
) -> KbAdvisoryDetailResponse:
    return await service.get_advisory_detail(advisory_id=advisory_id)


@kb_v1_router.get(
    "/config",
    response_model=KbIngestionConfigResponse,
    dependencies=[Depends(rate_limit_tenant("assets_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Inspect configurable KB ingestion settings and dynamically discovered active ecosystems/distros",
)
async def get_kb_config(
    _principal: Principal = Depends(
        require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.AUDITOR, Role.ANALYST)
    ),
    service: KbQueryService = Depends(get_kb_query_service),
) -> KbIngestionConfigResponse:
    return await service.get_config()


@kb_v1_router.put(
    "/config",
    response_model=KbIngestionConfigResponse,
    dependencies=[Depends(rate_limit_tenant("assets_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Update global KB ingestion enabled sources, target ecosystems/distros, and storage pruning settings (platform admin only)",
)
async def update_kb_config(
    payload: KbIngestionConfigUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN)),
    session: AsyncSession = Depends(get_platform_db_session),
    settings: Settings = Depends(get_settings),
    service: KbQueryService = Depends(get_kb_query_service),
) -> KbIngestionConfigResponse:
    client_ip = extract_client_ip(request, settings)
    updated = await service.update_config(
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return updated


@kb_v1_router.get(
    "/tenant-config",
    response_model=TenantKbConfigResponse,
    dependencies=[Depends(rate_limit_tenant("assets_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Get the active tenant's pinned ecosystems and distros for targeted KB ingestion",
)
async def get_tenant_kb_config(
    principal: Principal = Depends(
        require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.AUDITOR, Role.ANALYST)
    ),
    service: KbQueryService = Depends(get_tenant_kb_query_service),
) -> TenantKbConfigResponse:
    return await service.get_tenant_config(tenant_id=principal.tenant_id)


@kb_v1_router.put(
    "/tenant-config",
    response_model=TenantKbConfigResponse,
    dependencies=[Depends(rate_limit_tenant("assets_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Pin explicit ecosystems or OS distros required by the active tenant (admin only)",
)
async def update_tenant_kb_config(
    payload: TenantKbConfigUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: KbQueryService = Depends(get_tenant_kb_query_service),
) -> TenantKbConfigResponse:
    client_ip = extract_client_ip(request, settings)
    updated = await service.update_tenant_config(
        payload=payload,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return updated


@kb_v1_router.get(
    "/status",
    response_model=list[KbSyncStateResponse],
    dependencies=[Depends(rate_limit_tenant("assets_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List ETag/Last-Modified sync state, counters, and backoff status for all active KB feeds",
)
async def get_kb_sync_status(
    _principal: Principal = Depends(
        require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.AUDITOR, Role.ANALYST)
    ),
    service: KbQueryService = Depends(get_kb_query_service),
) -> list[KbSyncStateResponse]:
    return await service.list_sync_states()


@kb_v1_router.get(
    "/freshness",
    response_model=KbFreshnessResponse,
    dependencies=[Depends(rate_limit_tenant("assets_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="KB freshness dashboard: last sync per feed, lag vs cadence, record counts, stored size, and DB size guard",
)
async def get_kb_freshness(
    _principal: Principal = Depends(
        require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.AUDITOR, Role.ANALYST)
    ),
    service: KbQueryService = Depends(get_kb_query_service),
) -> KbFreshnessResponse:
    return await service.get_freshness_report()


@kb_v1_router.post(
    "/prune",
    response_model=KbPruneResponse,
    dependencies=[Depends(rate_limit_tenant("assets_write"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Prune unused ecosystem/distro ranges, rejected CVEs, superseded duplicates, and orphaned KB rows (platform admin only)",
)
async def prune_kb_storage(
    request: Request,
    principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN)),
    session: AsyncSession = Depends(get_platform_db_session),
    settings: Settings = Depends(get_settings),
    service: KbQueryService = Depends(get_kb_query_service),
) -> KbPruneResponse:
    client_ip = extract_client_ip(request, settings)
    result = await service.prune_storage(principal=principal, ip_address=client_ip)
    await session.commit()
    return result


@kb_v1_router.post(
    "/sync",
    response_model=list[KbSyncStepResult],
    dependencies=[Depends(rate_limit_tenant("assets_write"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Trigger idempotent scoped vulnerability KB sync across due or requested sources (platform admin only)",
)
async def trigger_kb_sync(
    payload: KbSyncTriggerRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN)),
    session: AsyncSession = Depends(get_platform_db_session),
    settings: Settings = Depends(get_settings),
    service: KbQueryService = Depends(get_kb_query_service),
) -> list[KbSyncStepResult]:
    client_ip = extract_client_ip(request, settings)
    results = await service.trigger_sync(
        sources=payload.sources,
        force=payload.force,
        prune_unused=payload.prune_unused,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return results


@kb_v1_router.post(
    "/seed-bundle",
    dependencies=[Depends(rate_limit_tenant("assets_write"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Import the offline KB/CVSS seed bundle so the first scan is not empty (platform admin only)",
)
async def import_kb_seed_bundle(
    payload: dict[str, object] | None = None,
    _principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN)),
    session: AsyncSession = Depends(get_platform_db_session),
) -> dict[str, object]:
    from app.repositories.kb_repository import KbRepository
    from app.services.kb.seed_bundle import import_seed_bundle

    summary = await import_seed_bundle(kb_repo=KbRepository(session), payload=payload)
    await session.commit()
    return {
        "bundle_version": summary.bundle_version,
        "advisories_parsed": summary.advisories_parsed,
        "advisories_upserted": summary.advisories_upserted,
        "epss_scores_applied": summary.epss_scores_applied,
        "malformed_count": summary.malformed_count,
        "cvss_mismatch_count": summary.cvss_mismatch_count,
    }


@kb_v1_router.get(
    "/alerts",
    response_model=KbSyncAlertListResponse,
    dependencies=[Depends(rate_limit_tenant("assets_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List repeated KB feed sync failure alerts",
)
async def list_kb_sync_alerts(
    status: KbAlertStatus | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    _principal: Principal = Depends(
        require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.AUDITOR, Role.ANALYST)
    ),
    service: KbQueryService = Depends(get_kb_query_service),
) -> KbSyncAlertListResponse:
    return await service.list_alerts(status_filter=status, limit=limit)


@kb_v1_router.post(
    "/alerts/{alert_id}/acknowledge",
    response_model=KbSyncAlertResponse,
    dependencies=[Depends(rate_limit_tenant("assets_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Acknowledge a KB feed sync failure alert (platform admin only)",
)
async def acknowledge_kb_sync_alert(
    alert_id: UUID,
    request: Request,
    principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN)),
    session: AsyncSession = Depends(get_platform_db_session),
    settings: Settings = Depends(get_settings),
    service: KbQueryService = Depends(get_kb_query_service),
) -> KbSyncAlertResponse:
    client_ip = extract_client_ip(request, settings)
    alert = await service.acknowledge_alert(
        alert_id=alert_id,
        principal=principal,
        ip_address=client_ip,
    )
    await session.commit()
    return alert
