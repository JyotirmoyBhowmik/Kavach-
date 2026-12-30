"""FastAPI endpoints for read-only cloud exposure & DNS-TXT-authorized external attack surface."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_tenant_db_session
from app.core.errors import ErrorEnvelope
from app.core.rate_limit import extract_client_ip
from app.core.security import Principal, Role, require_role
from app.repositories.audit_repository import AuditRepository
from app.services.exposure.cloud_inventory import get_cloud_policy_docs
from app.services.exposure.easm import generate_txt_challenge, verify_txt_records

exposure_v1_router = APIRouter(prefix="/exposure", tags=["exposure"])


class RegisterDomainRequest(BaseModel):
    domain: str = Field(min_length=3, max_length=255)


class VerifyDomainRequest(BaseModel):
    dns_txt_values: list[str] = Field(default_factory=list)
    approve_for_scan: bool = False


class KillSwitchRequest(BaseModel):
    active: bool


@exposure_v1_router.get(
    "/cloud-policies",
    operation_id="getCloudReadonlyPolicies",
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Return least-privilege read-only IAM policy docs for AWS, Azure, and GCP",
)
async def cloud_policies(
    _principal: Principal = Depends(
        require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST, Role.AUDITOR)
    ),
) -> dict[str, Any]:
    return get_cloud_policy_docs()


@exposure_v1_router.post(
    "/domains",
    operation_id="registerExposureDomain",
    status_code=status.HTTP_201_CREATED,
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Register a domain and generate a DNS TXT ownership verification token",
)
async def register_domain(
    payload: RegisterDomainRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    dom = payload.domain.strip().lower().rstrip(".")
    token, txt_record = generate_txt_challenge(dom)
    domain_id = uuid4()
    await session.execute(
        text(
            "INSERT INTO exposure_domains "
            "(id, tenant_id, domain, txt_challenge_token, approved_for_scan, kill_switch_active) "
            "VALUES (:id, :tid, :dom, :tok, false, false)"
        ),
        {"id": domain_id, "tid": principal.tenant_id, "dom": dom, "tok": token},
    )
    await AuditRepository(session).create_event(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.user_id,
        actor_email=principal.email,
        action="exposure.domain_registered",
        target_type="exposure_domain",
        target_id=str(domain_id),
        outcome="success",
        ip_address=extract_client_ip(request, settings),
        details={"domain": dom},
    )
    await session.commit()
    return {
        "id": str(domain_id),
        "domain": dom,
        "txt_record_name": f"_kavach-verify.{dom}",
        "txt_record_value": txt_record,
        "verified": False,
        "approved_for_scan": False,
    }


@exposure_v1_router.post(
    "/domains/{domain_id}/verify",
    operation_id="verifyExposureDomain",
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Verify DNS TXT ownership and optionally record explicit scan approval",
)
async def verify_domain(
    domain_id: UUID,
    payload: VerifyDomainRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    row = (
        await session.execute(
            text(
                "SELECT id, domain, txt_challenge_token FROM exposure_domains "
                "WHERE tenant_id = :tid AND id = :id"
            ),
            {"tid": principal.tenant_id, "id": domain_id},
        )
    ).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Exposure domain not found.")
    if not verify_txt_records(str(row[2]), payload.dns_txt_values):
        await AuditRepository(session).create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="exposure.domain_verify_failed",
            target_type="exposure_domain",
            target_id=str(domain_id),
            outcome="failure",
            ip_address=extract_client_ip(request, settings),
            details={"domain": str(row[1])},
        )
        await session.commit()
        raise HTTPException(
            status_code=422,
            detail="DNS TXT ownership token did not match.",
        )

    now = datetime.now(UTC)
    await session.execute(
        text(
            "UPDATE exposure_domains SET verified_at = :ts, approved_for_scan = :app, "
            "approved_by_email = :email, updated_at = :ts "
            "WHERE tenant_id = :tid AND id = :id"
        ),
        {
            "ts": now,
            "app": payload.approve_for_scan,
            "email": principal.email if payload.approve_for_scan else None,
            "tid": principal.tenant_id,
            "id": domain_id,
        },
    )
    await AuditRepository(session).create_event(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.user_id,
        actor_email=principal.email,
        action="exposure.domain_verified",
        target_type="exposure_domain",
        target_id=str(domain_id),
        outcome="success",
        ip_address=extract_client_ip(request, settings),
        details={"domain": str(row[1]), "approved_for_scan": payload.approve_for_scan},
    )
    await session.commit()
    return {
        "id": str(domain_id),
        "domain": str(row[1]),
        "verified": True,
        "approved_for_scan": payload.approve_for_scan,
    }


@exposure_v1_router.post(
    "/domains/{domain_id}/kill-switch",
    operation_id="toggleExposureKillSwitch",
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Immediately disable or re-enable external scanning for a verified domain",
)
async def toggle_kill_switch(
    domain_id: UUID,
    payload: KillSwitchRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.PLATFORM_ADMIN, Role.TENANT_ADMIN)),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    await session.execute(
        text(
            "UPDATE exposure_domains SET kill_switch_active = :active, updated_at = :ts "
            "WHERE tenant_id = :tid AND id = :id"
        ),
        {
            "active": payload.active,
            "ts": datetime.now(UTC),
            "tid": principal.tenant_id,
            "id": domain_id,
        },
    )
    await AuditRepository(session).create_event(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.user_id,
        actor_email=principal.email,
        action="exposure.kill_switch_updated",
        target_type="exposure_domain",
        target_id=str(domain_id),
        outcome="success",
        ip_address=extract_client_ip(request, settings),
        details={"kill_switch_active": payload.active},
    )
    await session.commit()
    return {"id": str(domain_id), "kill_switch_active": payload.active}
