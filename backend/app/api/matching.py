"""Tenant-scoped FastAPI endpoints for incremental vulnerability matching & VEX suppressions."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_tenant_db_session
from app.core.errors import ErrorEnvelope
from app.core.rate_limit import extract_client_ip, rate_limit_tenant
from app.core.security import Principal, Role, require_role
from app.models.matching import AccuracyFeedbackStatus, MatchTriggerType
from app.repositories.audit_repository import AuditRepository
from app.repositories.matching_repository import MatchingRepository
from app.schemas.matching import (
    AccuracyFeedbackListResponse,
    AccuracyFeedbackResponse,
    AccuracyFeedbackReviewRequest,
    AccuracyScorecardResponse,
    FalsePositiveReportRequest,
    MatchJobStatusResponse,
    MatchRunRequest,
    MatchRunSummaryResponse,
    VexSuppressionCreateRequest,
    VexSuppressionListResponse,
    VexSuppressionResponse,
)
from app.services.matching_service import MatchingService

matching_v1_router = APIRouter(tags=["findings"])


def get_matching_service(
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> MatchingService:
    return MatchingService(
        matching_repo=MatchingRepository(session),
        audit_repo=AuditRepository(session),
        settings=settings,
    )


@matching_v1_router.get(
    "/findings/match/status",
    response_model=MatchJobStatusResponse,
    dependencies=[Depends(rate_limit_tenant("findings_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Inspect incremental vulnerability matching cursor and telemetry for the active tenant",
)
async def get_matching_status(
    principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            Role.AUDITOR,
            required_scopes=("findings:read",),
        )
    ),
    service: MatchingService = Depends(get_matching_service),
) -> MatchJobStatusResponse:
    return await service.get_status(tenant_id=principal.tenant_id)


@matching_v1_router.post(
    "/findings/match",
    response_model=MatchRunSummaryResponse,
    dependencies=[Depends(rate_limit_tenant("findings_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Trigger or resume incremental vulnerability matching against endpoint inventory and KB advisories",
)
async def trigger_vulnerability_matching(
    payload: MatchRunRequest,
    request: Request,
    principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.ANALYST,
            required_scopes=("findings:write",),
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: MatchingService = Depends(get_matching_service),
) -> MatchRunSummaryResponse:
    client_ip = extract_client_ip(request, settings)
    result = await service.run_incremental_matching(
        tenant_id=principal.tenant_id,
        trigger_type=MatchTriggerType.MANUAL.value,
        request=payload,
        actor_user_id=principal.user_id,
        actor_email=principal.email,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@matching_v1_router.get(
    "/vex-suppressions",
    response_model=VexSuppressionListResponse,
    dependencies=[Depends(rate_limit_tenant("findings_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List tenant-scoped VEX statements and exploitability suppressions",
)
async def list_vex_suppressions(
    cve_or_advisory_id: str | None = Query(default=None, max_length=96),
    asset_id: UUID | None = Query(default=None),
    active_only: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=250),
    principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            Role.AUDITOR,
            required_scopes=("findings:read",),
        )
    ),
    service: MatchingService = Depends(get_matching_service),
) -> VexSuppressionListResponse:
    return await service.list_vex_suppressions(
        tenant_id=principal.tenant_id,
        cve_or_advisory_id=cve_or_advisory_id,
        asset_id=asset_id,
        active_only=active_only,
        limit=limit,
    )


@matching_v1_router.post(
    "/vex-suppressions",
    response_model=VexSuppressionResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("findings_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Create a CycloneDX/CSAF-style VEX statement and enqueue/run incremental re-matching",
)
async def create_vex_suppression(
    payload: VexSuppressionCreateRequest,
    request: Request,
    principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.ANALYST,
            required_scopes=("findings:write",),
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: MatchingService = Depends(get_matching_service),
) -> VexSuppressionResponse:
    client_ip = extract_client_ip(request, settings)
    created = await service.create_vex_suppression(
        tenant_id=principal.tenant_id,
        request=payload,
        actor_user_id=principal.user_id,
        actor_email=principal.email,
        ip_address=client_ip,
    )
    await service.run_incremental_matching(
        tenant_id=principal.tenant_id,
        trigger_type=MatchTriggerType.VEX_CHANGE.value,
        request=MatchRunRequest(
            asset_ids=[payload.asset_id] if payload.asset_id else None,
            full_rescan=payload.asset_id is None,
            time_budget_seconds=2.5,
            max_assets=25,
        ),
        actor_user_id=principal.user_id,
        actor_email=principal.email,
        ip_address=client_ip,
    )
    await session.commit()
    return created


@matching_v1_router.delete(
    "/vex-suppressions/{vex_id}",
    response_model=VexSuppressionResponse,
    dependencies=[Depends(rate_limit_tenant("findings_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
    },
    summary="Revoke a tenant-scoped VEX suppression statement and trigger re-matching",
)
async def revoke_vex_suppression(
    vex_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.ANALYST,
            required_scopes=("findings:write",),
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: MatchingService = Depends(get_matching_service),
) -> VexSuppressionResponse:
    client_ip = extract_client_ip(request, settings)
    revoked = await service.revoke_vex_suppression(
        tenant_id=principal.tenant_id,
        vex_id=vex_id,
        actor_user_id=principal.user_id,
        actor_email=principal.email,
        ip_address=client_ip,
    )
    await service.run_incremental_matching(
        tenant_id=principal.tenant_id,
        trigger_type=MatchTriggerType.VEX_CHANGE.value,
        request=MatchRunRequest(
            asset_ids=[revoked.asset_id] if revoked.asset_id else None,
            full_rescan=revoked.asset_id is None,
            time_budget_seconds=2.5,
            max_assets=25,
        ),
        actor_user_id=principal.user_id,
        actor_email=principal.email,
        ip_address=client_ip,
    )
    await session.commit()
    return revoked


@matching_v1_router.post(
    "/findings/{finding_id}/false-positive",
    operation_id="reportFindingFalsePositive",
    response_model=AccuracyFeedbackResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_tenant("findings_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary=(
        "Mark a finding as a false positive, record a tenant-scoped VEX statement, "
        "and queue it for accuracy review"
    ),
)
async def report_finding_false_positive(
    finding_id: UUID,
    payload: FalsePositiveReportRequest,
    request: Request,
    principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            required_scopes=("findings:write",),
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: MatchingService = Depends(get_matching_service),
) -> AccuracyFeedbackResponse:
    client_ip = extract_client_ip(request, settings)
    created = await service.report_false_positive(
        tenant_id=principal.tenant_id,
        finding_id=finding_id,
        request=payload,
        actor_user_id=principal.user_id,
        actor_email=principal.email,
        ip_address=client_ip,
    )
    await session.commit()
    return created


@matching_v1_router.get(
    "/accuracy/feedback",
    operation_id="listAccuracyFeedback",
    response_model=AccuracyFeedbackListResponse,
    dependencies=[Depends(rate_limit_tenant("findings_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="List tenant-scoped false-positive feedback items in the admin review queue",
)
async def list_accuracy_feedback(
    feedback_status: AccuracyFeedbackStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=100, ge=1, le=250),
    principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.AUDITOR,
            required_scopes=("findings:read",),
        )
    ),
    service: MatchingService = Depends(get_matching_service),
) -> AccuracyFeedbackListResponse:
    return await service.list_accuracy_feedback(
        tenant_id=principal.tenant_id,
        status=feedback_status,
        limit=limit,
    )


@matching_v1_router.post(
    "/accuracy/feedback/{feedback_id}/review",
    operation_id="reviewAccuracyFeedback",
    response_model=AccuracyFeedbackResponse,
    dependencies=[Depends(rate_limit_tenant("findings_write"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary=(
        "Confirm or reject a reported false positive; confirmed errors generate a "
        "ready-to-merge accuracy corpus case"
    ),
)
async def review_accuracy_feedback(
    feedback_id: UUID,
    payload: AccuracyFeedbackReviewRequest,
    request: Request,
    principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.ANALYST,
            required_scopes=("findings:write",),
        )
    ),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
    service: MatchingService = Depends(get_matching_service),
) -> AccuracyFeedbackResponse:
    client_ip = extract_client_ip(request, settings)
    reviewed = await service.review_accuracy_feedback(
        tenant_id=principal.tenant_id,
        feedback_id=feedback_id,
        request=payload,
        actor_user_id=principal.user_id,
        actor_email=principal.email,
        ip_address=client_ip,
    )
    await session.commit()
    return reviewed


@matching_v1_router.get(
    "/accuracy/scorecard",
    operation_id="getAccuracyScorecard",
    response_model=AccuracyScorecardResponse,
    dependencies=[Depends(rate_limit_tenant("findings_read"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Return the latest vulnerability-matching accuracy lab scorecard report",
)
async def get_accuracy_scorecard(
    _principal: Principal = Depends(
        require_role(
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            Role.AUDITOR,
            Role.EXECUTIVE,
            required_scopes=("findings:read",),
        )
    ),
    service: MatchingService = Depends(get_matching_service),
) -> AccuracyScorecardResponse:
    return service.get_accuracy_scorecard()
