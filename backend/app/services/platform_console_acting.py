from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from app.core.config import Settings
from app.core.crypto import PLATFORM_ACTING_TTL_MINUTES, create_acting_token
from app.core.errors import AuthorizationError, KavachError, NotFoundError
from app.core.security import Principal
from app.repositories.platform_repository import PlatformRepository
from app.schemas.platform import (
    ActAsExitResponse,
    ActAsSessionResponse,
    ActAsStartRequest,
    ActAsStatusResponse,
)


async def execute_start_acting_session(
    *,
    platform_repo: PlatformRepository,
    settings: Settings,
    record_dual_audit: Any,
    payload: ActAsStartRequest,
    principal: Principal,
    ip_address: str | None = None,
) -> ActAsSessionResponse:
    if not principal.mfa_verified:
        raise AuthorizationError(
            "MFA verification in the current session is required before acting as a tenant."
        )

    clean_reason = payload.reason.strip()
    if len(clean_reason) < 3:
        raise KavachError(
            code="VALIDATION_ERROR",
            message="A non-empty reason is required when starting an acting session.",
            status_code=422,
        )

    target_tenant = await platform_repo.get_tenant_by_id(payload.tenant_id)
    if target_tenant is None:
        raise NotFoundError("Target tenant not found.")

    expires_at = datetime.now(UTC) + timedelta(minutes=PLATFORM_ACTING_TTL_MINUTES)
    session_record = await platform_repo.create_acting_session(
        actor_user_id=principal.user_id,
        actor_email=principal.email,
        actor_tenant_id=principal.home_tenant_id,
        target_tenant_id=target_tenant.id,
        reason=clean_reason[:500],
        read_only=payload.read_only,
        ip_address=ip_address,
        expires_at=expires_at,
    )
    acting_token, expires_in, _ = create_acting_token(
        acting_session_id=session_record.id,
        actor_user_id=principal.user_id,
        actor_tenant_id=principal.home_tenant_id,
        target_tenant_id=target_tenant.id,
        read_only=payload.read_only,
        reason=clean_reason,
        settings=settings,
    )

    mode_label = "read-only" if payload.read_only else "read-write"
    await platform_repo.create_platform_alert(
        alert_type="platform.act_as.started",
        severity="high" if not payload.read_only else "medium",
        title=f"Acting session started on {target_tenant.name} ({mode_label})",
        detail=f"{principal.email} entered {target_tenant.slug} ({mode_label}). Reason: {clean_reason}",
        actor_user_id=principal.user_id,
        actor_email=principal.email,
        target_tenant_id=target_tenant.id,
        acting_session_id=session_record.id,
    )
    await record_dual_audit(
        principal=principal,
        target_tenant_id=target_tenant.id,
        acting_session_id=session_record.id,
        action="platform.act_as.started",
        target_type="acting_session",
        target_id=str(session_record.id),
        reason=clean_reason,
        read_only=payload.read_only,
        http_method="POST",
        http_path="/api/v1/platform/act-as",
        ip_address=ip_address,
        platform_details={
            "target_tenant_slug": target_tenant.slug,
            "target_tenant_name": target_tenant.name,
        },
        tenant_details={
            "acting_session_id": str(session_record.id),
            "acting_reason": clean_reason,
            "acting_read_only": payload.read_only,
            "expires_at": expires_at.isoformat(),
        },
    )
    return ActAsSessionResponse(
        acting_session_id=session_record.id,
        acting_token=acting_token,
        target_tenant_id=target_tenant.id,
        target_tenant_name=target_tenant.name,
        target_tenant_slug=target_tenant.slug,
        reason=clean_reason,
        read_only=payload.read_only,
        expires_at=expires_at,
        expires_in=expires_in,
        actor_user_id=principal.user_id,
        actor_email=principal.email,
    )


async def execute_exit_acting_session(
    *,
    platform_repo: PlatformRepository,
    record_dual_audit: Any,
    principal: Principal,
    session_id_override: UUID | None = None,
    ip_address: str | None = None,
) -> ActAsExitResponse:
    session_id = session_id_override or principal.acting_session_id
    if session_id is None:
        raise NotFoundError("No active acting session found.")

    record = await platform_repo.get_acting_session_by_id(session_id)
    if record is None or record.actor_user_id != principal.user_id:
        raise NotFoundError("Acting session not found.")

    if record.ended_at is None:
        await platform_repo.end_acting_session(record, ended_at=datetime.now(UTC))
        await record_dual_audit(
            principal=principal,
            target_tenant_id=record.target_tenant_id,
            acting_session_id=record.id,
            action="platform.act_as.ended",
            target_type="acting_session",
            target_id=str(record.id),
            reason=record.reason,
            read_only=record.read_only,
            http_method="POST",
            http_path="/api/v1/platform/act-as/exit",
            ip_address=ip_address,
            tenant_details={
                "acting_session_id": str(record.id),
                "acting_reason": record.reason,
                "acting_read_only": record.read_only,
            },
        )
    return ActAsExitResponse(ended=True, acting_session_id=record.id)


async def execute_get_acting_status(
    *,
    platform_repo: PlatformRepository,
    principal: Principal,
) -> ActAsStatusResponse:
    if not principal.is_acting or principal.acting_session_id is None:
        return ActAsStatusResponse(is_acting=False)
    record = await platform_repo.get_acting_session_by_id(principal.acting_session_id)
    tenant = await platform_repo.get_tenant_by_id(principal.tenant_id)
    return ActAsStatusResponse(
        is_acting=True,
        acting_session_id=principal.acting_session_id,
        target_tenant_id=principal.tenant_id,
        target_tenant_name=tenant.name if tenant else None,
        read_only=principal.acting_read_only,
        reason=principal.acting_reason,
        expires_at=record.expires_at if record else None,
    )
