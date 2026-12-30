"""Service layer for authorized, cryptographically signed agentless scanning."""

from __future__ import annotations

import base64
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from app.core.config import Settings
from app.core.errors import (
    AuthorizationError,
    ConflictError,
    ErrorCode,
    KavachError,
    NotFoundError,
)
from app.core.logging import request_id_ctx
from app.core.security import Principal, Role
from app.models.agentless import (
    AgentlessEngine,
    ScanJob,
    ScanJobStatus,
    ScanSchedule,
    ScanScope,
    ScanScopeStatus,
)
from app.models.asset import Environment
from app.models.collector import CollectorStatus
from app.models.scan import ScannerType, ScanType
from app.repositories.agentless_repository import AgentlessRepository
from app.repositories.audit_repository import AuditRepository
from app.repositories.collector_repository import CollectorRepository
from app.repositories.iam_repository import IamRepository
from app.schemas.agentless import (
    CollectorJobResultRequest,
    CollectorJobResultResponse,
    CollectorPollJobsResponse,
    KillSwitchToggleRequest,
    ScanControlStatusResponse,
    ScanJobListResponse,
    ScanJobResponse,
    ScanJobTriggerRequest,
    ScanScheduleCreateRequest,
    ScanScheduleListResponse,
    ScanScheduleResponse,
    ScanScheduleToggleRequest,
    ScanScopeApproveRequest,
    ScanScopeCreateRequest,
    ScanScopeListResponse,
    ScanScopeRejectRequest,
    ScanScopeResponse,
    TenantDenylistUpdateRequest,
)
from app.services.agentless.authorization import (
    ALWAYS_FORBIDDEN_CIDRS,
    ScopePolicySpec,
    TargetsSpec,
    authorize_scan_request,
    parse_cidr_list,
)
from app.services.agentless.signer import build_signed_scan_job_envelope
from app.services.scan_service import ScanService


def _master_config_key(settings: Settings) -> str:
    raw = (
        settings.collector_config_signing_key
        if settings.collector_config_signing_key is not None
        else settings.secret_key
    )
    return raw.get_secret_value() if hasattr(raw, "get_secret_value") else str(raw)


def _derive_key(master_key: str, tenant_id: UUID, collector_id: UUID) -> str:
    import hashlib
    import hmac

    return hmac.new(
        master_key.encode("utf-8"),
        f"kavach-collector-config-v1:{tenant_id}:{collector_id}".encode(),
        hashlib.sha256,
    ).hexdigest()


def _scope_to_spec(scope: ScanScope) -> ScopePolicySpec:
    return ScopePolicySpec(
        scope_id=str(scope.id),
        status=scope.status,
        cidrs=tuple(scope.cidrs or ()),
        hostnames=tuple(scope.hostnames or ()),
        container_images=tuple(scope.container_images or ()),
        filesystem_paths=tuple(scope.filesystem_paths or ()),
        allowlist_cidrs=tuple(scope.allowlist_cidrs or ()),
        denylist_cidrs=tuple(scope.denylist_cidrs or ()),
        allowlist_hostnames=tuple(scope.allowlist_hostnames or ()),
        denylist_hostnames=tuple(scope.denylist_hostnames or ()),
        allow_public_targets=bool(scope.allow_public_targets),
        public_ownership_attestation=scope.public_ownership_attestation,
        allowed_engines=tuple(scope.allowed_engines or ()),
        allow_intrusive_nuclei=bool(scope.allow_intrusive_nuclei),
        max_rate_limit_rps=int(scope.max_rate_limit_rps),
        max_concurrency=int(scope.max_concurrency),
        scan_window=dict(scope.scan_window or {}),
        authorization_statement=scope.authorization_statement,
    )


def _scope_to_response(scope: ScanScope) -> ScanScopeResponse:
    return ScanScopeResponse(
        id=scope.id,
        tenant_id=scope.tenant_id,
        owner_group_id=scope.owner_group_id,
        name=scope.name,
        description=scope.description,
        cidrs=list(scope.cidrs or ()),
        hostnames=list(scope.hostnames or ()),
        container_images=list(scope.container_images or ()),
        filesystem_paths=list(scope.filesystem_paths or ()),
        allowlist_cidrs=list(scope.allowlist_cidrs or ()),
        denylist_cidrs=list(scope.denylist_cidrs or ()),
        allowlist_hostnames=list(scope.allowlist_hostnames or ()),
        denylist_hostnames=list(scope.denylist_hostnames or ()),
        allow_public_targets=bool(scope.allow_public_targets),
        public_ownership_attestation=scope.public_ownership_attestation,
        allowed_engines=[AgentlessEngine(e) for e in (scope.allowed_engines or [])],
        allow_intrusive_nuclei=bool(scope.allow_intrusive_nuclei),
        max_rate_limit_rps=int(scope.max_rate_limit_rps),
        max_concurrency=int(scope.max_concurrency),
        scan_window=dict(scope.scan_window or {}),
        status=ScanScopeStatus(scope.status),
        authorization_statement=scope.authorization_statement,
        created_by_email=scope.created_by_email,
        approved_by_email=scope.approved_by_email,
        approved_at=scope.approved_at,
        rejection_reason=scope.rejection_reason,
        revoked_at=scope.revoked_at,
        created_at=scope.created_at,
        updated_at=scope.updated_at,
    )


def _schedule_to_response(row: ScanSchedule) -> ScanScheduleResponse:
    return ScanScheduleResponse(
        id=row.id,
        tenant_id=row.tenant_id,
        scope_id=row.scope_id,
        collector_id=row.collector_id,
        name=row.name,
        engine=AgentlessEngine(row.engine),
        targets=dict(row.targets or {}),
        options=dict(row.options or {}),
        allow_intrusive=bool(row.allow_intrusive),
        interval_minutes=int(row.interval_minutes),
        rate_limit_rps=int(row.rate_limit_rps),
        concurrency=int(row.concurrency),
        enabled=bool(row.enabled),
        next_run_at=row.next_run_at,
        last_run_at=row.last_run_at,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _job_to_response(row: ScanJob) -> ScanJobResponse:
    return ScanJobResponse(
        id=row.id,
        tenant_id=row.tenant_id,
        scope_id=row.scope_id,
        collector_id=row.collector_id,
        schedule_id=row.schedule_id,
        engine=AgentlessEngine(row.engine),
        targets=dict(row.targets or {}),
        options=dict(row.options or {}),
        allow_intrusive=bool(row.allow_intrusive),
        rate_limit_rps=int(row.rate_limit_rps),
        concurrency=int(row.concurrency),
        status=ScanJobStatus(row.status),
        job_nonce=row.job_nonce,
        issued_at=row.issued_at,
        expires_at=row.expires_at,
        signed_envelope=dict(row.signed_envelope or {}),
        dispatched_at=row.dispatched_at,
        started_at=row.started_at,
        completed_at=row.completed_at,
        rejection_reason=row.rejection_reason,
        error_message=row.error_message,
        findings_count=int(row.findings_count or 0),
        scan_id=row.scan_id,
        requested_by_email=row.requested_by_email,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


class AgentlessService:
    """Orchestrates authorized agentless scan scopes, signed jobs, kill switches, and results."""

    def __init__(
        self,
        *,
        agentless_repo: AgentlessRepository,
        collector_repo: CollectorRepository,
        iam_repo: IamRepository,
        audit_repo: AuditRepository,
        settings: Settings,
        scan_service: ScanService | None = None,
    ) -> None:
        self._repo = agentless_repo
        self._collector_repo = collector_repo
        self._iam_repo = iam_repo
        self._audit = audit_repo
        self._settings = settings
        self._scan_service = scan_service

    # --- Kill Switch & Tenant Policy Controls ---

    async def get_controls(self, *, tenant_id: UUID) -> ScanControlStatusResponse:
        platform_ctrl = await self._repo.get_platform_control()
        tenant_ctrl = await self._repo.get_or_create_tenant_control(tenant_id=tenant_id)
        return ScanControlStatusResponse(
            tenant_id=tenant_id,
            global_kill_switch=bool(platform_ctrl.global_kill_switch),
            global_kill_switch_reason=platform_ctrl.kill_switch_reason,
            global_kill_switch_activated_at=platform_ctrl.activated_at,
            tenant_kill_switch=bool(tenant_ctrl.kill_switch_active),
            tenant_kill_switch_reason=tenant_ctrl.kill_switch_reason,
            tenant_kill_switch_activated_at=tenant_ctrl.kill_switch_activated_at,
            effective_kill_switch=bool(
                platform_ctrl.global_kill_switch or tenant_ctrl.kill_switch_active
            ),
            default_denylist_cidrs=list(tenant_ctrl.default_denylist_cidrs or ()),
            default_denylist_hostnames=list(tenant_ctrl.default_denylist_hostnames or ()),
            always_forbidden_cidrs=list(ALWAYS_FORBIDDEN_CIDRS),
        )

    async def toggle_tenant_kill_switch(
        self,
        *,
        principal: Principal,
        payload: KillSwitchToggleRequest,
        ip_address: str | None = None,
    ) -> ScanControlStatusResponse:
        await self._require_tenant_admin(
            principal, action="toggle_tenant_kill_switch", ip_address=ip_address
        )
        now = datetime.now(UTC)
        ctrl = await self._repo.get_or_create_tenant_control(tenant_id=principal.tenant_id)
        ctrl.kill_switch_active = payload.active
        ctrl.kill_switch_reason = payload.reason.strip() if payload.reason else None
        ctrl.kill_switch_activated_at = now if payload.active else None
        ctrl.updated_by_user_id = principal.user_id
        ctrl.updated_by_email = principal.email
        await self._repo.save_tenant_control(ctrl)

        cancelled = 0
        if payload.active:
            cancelled = await self._repo.cancel_active_jobs_for_tenant(
                tenant_id=principal.tenant_id,
                reason=ctrl.kill_switch_reason or "Stopped by tenant kill switch.",
            )

        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="agentless.tenant_kill_switch_toggled",
            target_type="tenant",
            target_id=str(principal.tenant_id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "active": payload.active,
                "reason": ctrl.kill_switch_reason,
                "cancelled_jobs": cancelled,
            },
        )
        return await self.get_controls(tenant_id=principal.tenant_id)

    async def toggle_global_kill_switch(
        self,
        *,
        principal: Principal,
        payload: KillSwitchToggleRequest,
        ip_address: str | None = None,
    ) -> ScanControlStatusResponse:
        if principal.role != Role.PLATFORM_ADMIN:
            await self._record_denied(
                principal=principal,
                target_type="platform_scan_controls",
                target_id="global",
                reason="platform_admin_required_for_global_kill_switch",
                ip_address=ip_address,
            )
            raise AuthorizationError(
                "Only platform administrators can toggle the global kill switch."
            )

        now = datetime.now(UTC)
        pctrl = await self._repo.get_platform_control()
        pctrl.global_kill_switch = payload.active
        pctrl.kill_switch_reason = payload.reason.strip() if payload.reason else None
        pctrl.activated_by_email = principal.email
        pctrl.activated_at = now if payload.active else None
        await self._repo.save_platform_control(pctrl)

        cancelled = 0
        if payload.active:
            cancelled = await self._repo.cancel_all_active_jobs_global(
                reason=pctrl.kill_switch_reason or "Stopped by global platform kill switch."
            )

        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="agentless.global_kill_switch_toggled",
            target_type="platform",
            target_id="global",
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "active": payload.active,
                "reason": pctrl.kill_switch_reason,
                "cancelled_jobs": cancelled,
            },
        )
        return await self.get_controls(tenant_id=principal.tenant_id)

    async def update_tenant_denylist(
        self,
        *,
        principal: Principal,
        payload: TenantDenylistUpdateRequest,
        ip_address: str | None = None,
    ) -> ScanControlStatusResponse:
        await self._require_tenant_admin(
            principal, action="update_tenant_denylist", ip_address=ip_address
        )
        try:
            normalized_cidrs = [str(n) for n in parse_cidr_list(payload.default_denylist_cidrs)]
        except ValueError as exc:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message=str(exc),
                status_code=422,
            ) from exc

        normalized_hosts = [
            h.strip().lower().rstrip(".") for h in payload.default_denylist_hostnames if h.strip()
        ]
        ctrl = await self._repo.get_or_create_tenant_control(tenant_id=principal.tenant_id)
        ctrl.default_denylist_cidrs = normalized_cidrs
        ctrl.default_denylist_hostnames = normalized_hosts
        ctrl.updated_by_user_id = principal.user_id
        ctrl.updated_by_email = principal.email
        await self._repo.save_tenant_control(ctrl)

        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="agentless.denylist_updated",
            target_type="tenant",
            target_id=str(principal.tenant_id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "denylist_cidrs": normalized_cidrs,
                "denylist_hostnames": normalized_hosts,
            },
        )
        return await self.get_controls(tenant_id=principal.tenant_id)

    # --- Scan Scopes & Tenant-Admin Approvals ---

    async def list_scopes(
        self,
        *,
        principal: Principal,
        status_filter: ScanScopeStatus | None = None,
    ) -> ScanScopeListResponse:
        allowed_groups = None if principal.has_tenant_wide_read else set(principal.group_ids)
        rows = await self._repo.list_scopes(
            tenant_id=principal.tenant_id,
            allowed_group_ids=allowed_groups,
            status_filter=status_filter.value if status_filter else None,
        )
        return ScanScopeListResponse(
            items=[_scope_to_response(r) for r in rows],
            total=len(rows),
        )

    async def create_scope(
        self,
        *,
        principal: Principal,
        payload: ScanScopeCreateRequest,
        ip_address: str | None = None,
    ) -> ScanScopeResponse:
        group = await self._iam_repo.get_group_by_id(
            tenant_id=principal.tenant_id,
            group_id=payload.owner_group_id,
        )
        if group is None:
            raise NotFoundError("Owner group was not found in the active tenant.")

        dup = await self._repo.get_scope_by_name(tenant_id=principal.tenant_id, name=payload.name)
        if dup is not None:
            raise ConflictError(f"A scan scope named '{payload.name}' already exists.")

        try:
            cidrs = [str(n) for n in parse_cidr_list(payload.cidrs)]
            allowlist_cidrs = [str(n) for n in parse_cidr_list(payload.allowlist_cidrs)]
            denylist_cidrs = [str(n) for n in parse_cidr_list(payload.denylist_cidrs)]
        except ValueError as exc:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message=str(exc),
                status_code=422,
            ) from exc

        if not (cidrs or payload.hostnames or payload.container_images or payload.filesystem_paths):
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message="Scan scope must define at least one CIDR, hostname, container image, or filesystem path.",
                status_code=422,
            )
        if (
            payload.allow_public_targets
            and not (payload.public_ownership_attestation or "").strip()
        ):
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message="Public target authorization requires a public_ownership_attestation statement.",
                status_code=422,
            )

        scope = ScanScope(
            tenant_id=principal.tenant_id,
            owner_group_id=payload.owner_group_id,
            name=payload.name.strip(),
            description=payload.description.strip() if payload.description else None,
            cidrs=cidrs,
            hostnames=[h.strip().lower().rstrip(".") for h in payload.hostnames if h.strip()],
            container_images=[i.strip() for i in payload.container_images if i.strip()],
            filesystem_paths=[p.strip() for p in payload.filesystem_paths if p.strip()],
            allowlist_cidrs=allowlist_cidrs,
            denylist_cidrs=denylist_cidrs,
            allowlist_hostnames=[
                h.strip().lower().rstrip(".") for h in payload.allowlist_hostnames if h.strip()
            ],
            denylist_hostnames=[
                h.strip().lower().rstrip(".") for h in payload.denylist_hostnames if h.strip()
            ],
            allow_public_targets=bool(payload.allow_public_targets),
            public_ownership_attestation=(
                payload.public_ownership_attestation.strip()
                if payload.public_ownership_attestation
                else None
            ),
            allowed_engines=[e.value for e in payload.allowed_engines],
            allow_intrusive_nuclei=bool(payload.allow_intrusive_nuclei),
            max_rate_limit_rps=int(payload.max_rate_limit_rps),
            max_concurrency=int(payload.max_concurrency),
            scan_window=payload.scan_window.model_dump(mode="json"),
            status=ScanScopeStatus.PENDING_APPROVAL.value,
            created_by_user_id=principal.user_id,
            created_by_email=principal.email,
        )
        await self._repo.save_scope(scope)
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="agentless.scope_created",
            target_type="scan_scope",
            target_id=str(scope.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "name": scope.name,
                "cidrs": cidrs,
                "allowed_engines": scope.allowed_engines,
                "allow_public_targets": scope.allow_public_targets,
                "allow_intrusive_nuclei": scope.allow_intrusive_nuclei,
            },
        )
        return _scope_to_response(scope)

    async def approve_scope(
        self,
        *,
        scope_id: UUID,
        principal: Principal,
        payload: ScanScopeApproveRequest,
        ip_address: str | None = None,
    ) -> ScanScopeResponse:
        await self._require_tenant_admin(
            principal, action="approve_scan_scope", ip_address=ip_address
        )
        scope = await self._repo.get_scope_by_id(tenant_id=principal.tenant_id, scope_id=scope_id)
        if scope is None:
            raise NotFoundError("Scan scope not found.")
        if scope.status == ScanScopeStatus.REVOKED.value:
            raise ConflictError("Revoked scan scopes cannot be re-approved; create a new scope.")

        now = datetime.now(UTC)
        scope.status = ScanScopeStatus.APPROVED.value
        scope.authorization_statement = payload.authorization_statement.strip()
        if payload.allow_intrusive_nuclei is not None:
            scope.allow_intrusive_nuclei = bool(payload.allow_intrusive_nuclei)
        scope.approved_by_user_id = principal.user_id
        scope.approved_by_email = principal.email
        scope.approved_at = now
        scope.rejection_reason = None
        await self._repo.save_scope(scope)

        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="agentless.scope_approved",
            target_type="scan_scope",
            target_id=str(scope.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "name": scope.name,
                "authorization_statement": scope.authorization_statement,
                "allow_intrusive_nuclei": scope.allow_intrusive_nuclei,
            },
        )
        return _scope_to_response(scope)

    async def reject_scope(
        self,
        *,
        scope_id: UUID,
        principal: Principal,
        payload: ScanScopeRejectRequest,
        ip_address: str | None = None,
    ) -> ScanScopeResponse:
        await self._require_tenant_admin(
            principal, action="reject_scan_scope", ip_address=ip_address
        )
        scope = await self._repo.get_scope_by_id(tenant_id=principal.tenant_id, scope_id=scope_id)
        if scope is None:
            raise NotFoundError("Scan scope not found.")
        scope.status = ScanScopeStatus.REJECTED.value
        scope.rejection_reason = payload.reason.strip()
        await self._repo.save_scope(scope)
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="agentless.scope_rejected",
            target_type="scan_scope",
            target_id=str(scope.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={"reason": scope.rejection_reason},
        )
        return _scope_to_response(scope)

    async def revoke_scope(
        self,
        *,
        scope_id: UUID,
        principal: Principal,
        payload: ScanScopeRejectRequest,
        ip_address: str | None = None,
    ) -> ScanScopeResponse:
        await self._require_tenant_admin(
            principal, action="revoke_scan_scope", ip_address=ip_address
        )
        scope = await self._repo.get_scope_by_id(tenant_id=principal.tenant_id, scope_id=scope_id)
        if scope is None:
            raise NotFoundError("Scan scope not found.")
        now = datetime.now(UTC)
        scope.status = ScanScopeStatus.REVOKED.value
        scope.revoked_by_user_id = principal.user_id
        scope.revoked_at = now
        scope.rejection_reason = payload.reason.strip()
        await self._repo.save_scope(scope)
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="agentless.scope_revoked",
            target_type="scan_scope",
            target_id=str(scope.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={"reason": scope.rejection_reason},
        )
        return _scope_to_response(scope)

    # --- Scan Schedules ---

    async def list_schedules(self, *, principal: Principal) -> ScanScheduleListResponse:
        rows = await self._repo.list_schedules(tenant_id=principal.tenant_id)
        return ScanScheduleListResponse(
            items=[_schedule_to_response(r) for r in rows],
            total=len(rows),
        )

    async def create_schedule(
        self,
        *,
        principal: Principal,
        payload: ScanScheduleCreateRequest,
        ip_address: str | None = None,
    ) -> ScanScheduleResponse:
        scope = await self._repo.get_scope_by_id(
            tenant_id=principal.tenant_id, scope_id=payload.scope_id
        )
        if scope is None:
            raise NotFoundError("Referenced scan scope was not found.")
        collector = await self._collector_repo.get_by_id(
            tenant_id=principal.tenant_id, collector_id=payload.collector_id
        )
        if collector is None or collector.status == CollectorStatus.REVOKED.value:
            raise NotFoundError("Referenced collector was not found or has been revoked.")
        dup = await self._repo.get_schedule_by_name(
            tenant_id=principal.tenant_id, name=payload.name
        )
        if dup is not None:
            raise ConflictError(f"A scan schedule named '{payload.name}' already exists.")

        platform_ctrl = await self._repo.get_platform_control()
        tenant_ctrl = await self._repo.get_or_create_tenant_control(tenant_id=principal.tenant_id)

        targets = TargetsSpec(
            cidrs=tuple(payload.targets.cidrs),
            hostnames=tuple(payload.targets.hostnames),
            container_images=tuple(payload.targets.container_images),
            filesystem_paths=tuple(payload.targets.filesystem_paths),
        )
        decision = authorize_scan_request(
            scope=_scope_to_spec(scope),
            engine=payload.engine.value,
            targets=targets,
            requested_rate_limit_rps=payload.rate_limit_rps,
            requested_concurrency=payload.concurrency,
            allow_intrusive=payload.allow_intrusive,
            global_kill_switch=bool(platform_ctrl.global_kill_switch),
            tenant_kill_switch=bool(tenant_ctrl.kill_switch_active),
            tenant_denylist_cidrs=tuple(tenant_ctrl.default_denylist_cidrs or ()),
            tenant_denylist_hostnames=tuple(tenant_ctrl.default_denylist_hostnames or ()),
            enforce_window=False,  # Schedules may be created before the future execution window starts
        )
        if not decision.allowed:
            await self._record_denied(
                principal=principal,
                target_type="scan_scope",
                target_id=str(scope.id),
                reason=f"{decision.reason_code}: {decision.reason}",
                ip_address=ip_address,
            )
            raise KavachError(
                code=ErrorCode.FORBIDDEN,
                message=decision.reason,
                status_code=403,
            )

        now = datetime.now(UTC)
        schedule = ScanSchedule(
            tenant_id=principal.tenant_id,
            scope_id=scope.id,
            collector_id=collector.id,
            name=payload.name.strip(),
            engine=payload.engine.value,
            targets={
                "cidrs": list(decision.normalized_targets.cidrs),
                "hostnames": list(decision.normalized_targets.hostnames),
                "container_images": list(decision.normalized_targets.container_images),
                "filesystem_paths": list(decision.normalized_targets.filesystem_paths),
            },
            options=dict(payload.options),
            allow_intrusive=bool(payload.allow_intrusive),
            interval_minutes=int(payload.interval_minutes),
            rate_limit_rps=decision.effective_rate_limit_rps,
            concurrency=decision.effective_concurrency,
            enabled=bool(payload.enabled),
            next_run_at=(
                now + timedelta(minutes=int(payload.interval_minutes)) if payload.enabled else None
            ),
            created_by_user_id=principal.user_id,
        )
        await self._repo.save_schedule(schedule)
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="agentless.schedule_created",
            target_type="scan_schedule",
            target_id=str(schedule.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "engine": schedule.engine,
                "collector_id": str(schedule.collector_id),
                "allow_intrusive": schedule.allow_intrusive,
                "rate_limit_rps": schedule.rate_limit_rps,
            },
        )
        return _schedule_to_response(schedule)

    async def toggle_schedule(
        self,
        *,
        schedule_id: UUID,
        principal: Principal,
        payload: ScanScheduleToggleRequest,
        ip_address: str | None = None,
    ) -> ScanScheduleResponse:
        schedule = await self._repo.get_schedule_by_id(
            tenant_id=principal.tenant_id, schedule_id=schedule_id
        )
        if schedule is None:
            raise NotFoundError("Scan schedule not found.")
        schedule.enabled = bool(payload.enabled)
        if schedule.enabled and schedule.next_run_at is None:
            schedule.next_run_at = datetime.now(UTC) + timedelta(minutes=schedule.interval_minutes)
        await self._repo.save_schedule(schedule)
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="agentless.schedule_toggled",
            target_type="scan_schedule",
            target_id=str(schedule.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={"enabled": schedule.enabled},
        )
        return _schedule_to_response(schedule)

    # --- Signed Scan Job Dispatch & Execution Lifecycle ---

    async def list_jobs(
        self,
        *,
        principal: Principal,
        status_filter: ScanJobStatus | None = None,
        collector_id: UUID | None = None,
        limit: int = 50,
    ) -> ScanJobListResponse:
        rows = await self._repo.list_jobs(
            tenant_id=principal.tenant_id,
            status_filter=status_filter.value if status_filter else None,
            collector_id=collector_id,
            limit=limit,
        )
        return ScanJobListResponse(
            items=[_job_to_response(r) for r in rows],
            total=len(rows),
        )

    async def trigger_job(
        self,
        *,
        principal: Principal,
        payload: ScanJobTriggerRequest,
        schedule_id: UUID | None = None,
        ip_address: str | None = None,
        now: datetime | None = None,
    ) -> ScanJobResponse:
        scope = await self._repo.get_scope_by_id(
            tenant_id=principal.tenant_id, scope_id=payload.scope_id
        )
        if scope is None:
            raise NotFoundError("Referenced scan scope was not found.")
        collector = await self._collector_repo.get_by_id(
            tenant_id=principal.tenant_id, collector_id=payload.collector_id
        )
        if collector is None or collector.status == CollectorStatus.REVOKED.value:
            raise NotFoundError("Referenced collector was not found or has been revoked.")

        current_time = now or datetime.now(UTC)
        platform_ctrl = await self._repo.get_platform_control()
        tenant_ctrl = await self._repo.get_or_create_tenant_control(tenant_id=principal.tenant_id)

        targets = TargetsSpec(
            cidrs=tuple(payload.targets.cidrs),
            hostnames=tuple(payload.targets.hostnames),
            container_images=tuple(payload.targets.container_images),
            filesystem_paths=tuple(payload.targets.filesystem_paths),
        )
        decision = authorize_scan_request(
            scope=_scope_to_spec(scope),
            engine=payload.engine.value,
            targets=targets,
            requested_rate_limit_rps=payload.rate_limit_rps,
            requested_concurrency=payload.concurrency,
            allow_intrusive=payload.allow_intrusive,
            global_kill_switch=bool(platform_ctrl.global_kill_switch),
            tenant_kill_switch=bool(tenant_ctrl.kill_switch_active),
            tenant_denylist_cidrs=tuple(tenant_ctrl.default_denylist_cidrs or ()),
            tenant_denylist_hostnames=tuple(tenant_ctrl.default_denylist_hostnames or ()),
            now_utc=current_time,
            enforce_window=True,
        )
        if not decision.allowed:
            await self._record_denied(
                principal=principal,
                target_type="scan_scope",
                target_id=str(scope.id),
                reason=f"{decision.reason_code}: {decision.reason}",
                ip_address=ip_address,
            )
            raise KavachError(
                code=ErrorCode.FORBIDDEN,
                message=decision.reason,
                status_code=403,
            )

        job_id = uuid4()
        job_nonce = f"job_{secrets.token_urlsafe(24)}"
        expires_at = current_time + timedelta(hours=2)
        normalized_targets_dict: dict[str, Any] = {
            "cidrs": list(decision.normalized_targets.cidrs),
            "hostnames": list(decision.normalized_targets.hostnames),
            "container_images": list(decision.normalized_targets.container_images),
            "filesystem_paths": list(decision.normalized_targets.filesystem_paths),
        }
        scope_policy_snapshot: dict[str, Any] = {
            "scope_id": str(scope.id),
            "status": scope.status,
            "cidrs": list(scope.cidrs or ()),
            "hostnames": list(scope.hostnames or ()),
            "container_images": list(scope.container_images or ()),
            "filesystem_paths": list(scope.filesystem_paths or ()),
            "allowlist_cidrs": list(scope.allowlist_cidrs or ()),
            "denylist_cidrs": list(
                set(scope.denylist_cidrs or []) | set(tenant_ctrl.default_denylist_cidrs or [])
            ),
            "allowlist_hostnames": list(scope.allowlist_hostnames or ()),
            "denylist_hostnames": list(
                set(scope.denylist_hostnames or [])
                | set(tenant_ctrl.default_denylist_hostnames or [])
            ),
            "allow_public_targets": bool(scope.allow_public_targets),
            "public_ownership_attestation": scope.public_ownership_attestation,
            "allowed_engines": list(scope.allowed_engines or ()),
            "allow_intrusive_nuclei": bool(scope.allow_intrusive_nuclei),
            "max_rate_limit_rps": int(scope.max_rate_limit_rps),
            "max_concurrency": int(scope.max_concurrency),
            "scan_window": dict(scope.scan_window or {}),
            "authorization_statement": scope.authorization_statement,
        }

        config_key = _derive_key(
            _master_config_key(self._settings), principal.tenant_id, collector.id
        )
        signed_envelope = build_signed_scan_job_envelope(
            config_verification_key=config_key,
            job_id=str(job_id),
            tenant_id=str(principal.tenant_id),
            collector_id=str(collector.id),
            scope_id=str(scope.id),
            engine=payload.engine.value,
            targets=normalized_targets_dict,
            options=dict(payload.options),
            allow_intrusive=bool(payload.allow_intrusive),
            rate_limit_rps=decision.effective_rate_limit_rps,
            concurrency=decision.effective_concurrency,
            scope_policy=scope_policy_snapshot,
            job_nonce=job_nonce,
            issued_at=current_time,
            expires_at=expires_at,
        )

        job = ScanJob(
            id=job_id,
            tenant_id=principal.tenant_id,
            scope_id=scope.id,
            collector_id=collector.id,
            schedule_id=schedule_id,
            engine=payload.engine.value,
            targets=normalized_targets_dict,
            options=dict(payload.options),
            allow_intrusive=bool(payload.allow_intrusive),
            rate_limit_rps=decision.effective_rate_limit_rps,
            concurrency=decision.effective_concurrency,
            status=ScanJobStatus.QUEUED.value,
            job_nonce=job_nonce,
            issued_at=current_time,
            expires_at=expires_at,
            signed_envelope=signed_envelope,
            requested_by_user_id=principal.user_id,
            requested_by_email=principal.email,
        )
        await self._repo.save_job(job)

        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="agentless.job_queued",
            target_type="scan_job",
            target_id=str(job.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "scope_id": str(scope.id),
                "collector_id": str(collector.id),
                "engine": job.engine,
                "allow_intrusive": job.allow_intrusive,
                "rate_limit_rps": job.rate_limit_rps,
                "job_nonce": job_nonce,
            },
        )
        return _job_to_response(job)

    # --- Collector Machine Job Poll & Result Ingest ---

    async def poll_collector_jobs(
        self,
        *,
        tenant_id: UUID,
        collector_id: UUID,
        now: datetime | None = None,
    ) -> CollectorPollJobsResponse:
        current_time = now or datetime.now(UTC)
        platform_ctrl = await self._repo.get_platform_control()
        tenant_ctrl = await self._repo.get_or_create_tenant_control(tenant_id=tenant_id)
        kill_active = bool(platform_ctrl.global_kill_switch or tenant_ctrl.kill_switch_active)
        kill_reason = (
            platform_ctrl.kill_switch_reason
            if platform_ctrl.global_kill_switch
            else tenant_ctrl.kill_switch_reason
        )
        if kill_active:
            return CollectorPollJobsResponse(
                collector_id=collector_id,
                tenant_id=tenant_id,
                kill_switch_active=True,
                kill_switch_reason=kill_reason or "Kill switch active.",
                server_time=current_time,
                jobs=[],
            )

        queued = await self._repo.list_queued_jobs_for_collector(
            tenant_id=tenant_id,
            collector_id=collector_id,
            now=current_time,
            limit=10,
        )
        dispatched_envelopes: list[dict[str, Any]] = []
        for job in queued:
            job.status = ScanJobStatus.DISPATCHED.value
            job.dispatched_at = current_time
            await self._repo.save_job(job)
            dispatched_envelopes.append(dict(job.signed_envelope or {}))
            await self._audit.create_event(
                tenant_id=tenant_id,
                actor_user_id=None,
                actor_email=f"collector+{collector_id}@system.kavach",
                action="agentless.job_dispatched",
                target_type="scan_job",
                target_id=str(job.id),
                outcome="success",
                request_id=request_id_ctx.get(),
                details={"engine": job.engine, "job_nonce": job.job_nonce},
            )

        return CollectorPollJobsResponse(
            collector_id=collector_id,
            tenant_id=tenant_id,
            kill_switch_active=False,
            kill_switch_reason=None,
            server_time=current_time,
            jobs=dispatched_envelopes,
        )

    async def submit_collector_job_result(
        self,
        *,
        tenant_id: UUID,
        collector_id: UUID,
        collector_owner_group_id: UUID,
        collector_created_by_user_id: UUID | None,
        job_id: UUID,
        payload: CollectorJobResultRequest,
        ip_address: str | None = None,
    ) -> CollectorJobResultResponse:
        job = await self._repo.get_job_by_id(tenant_id=tenant_id, job_id=job_id)
        if job is None or job.collector_id != collector_id:
            raise NotFoundError("Scan job not found for this collector.")

        now = datetime.now(UTC)
        if job.status in (ScanJobStatus.COMPLETED.value, ScanJobStatus.CANCELLED.value):
            return CollectorJobResultResponse(
                job_id=job.id,
                status=ScanJobStatus(job.status),
                scan_id=job.scan_id,
                findings_count=int(job.findings_count or 0),
                received_at=job.completed_at or now,
            )
        if payload.status in (
            ScanJobStatus.REJECTED,
            ScanJobStatus.FAILED,
            ScanJobStatus.CANCELLED,
        ):
            job.status = payload.status.value
            job.rejection_reason = payload.rejection_reason
            job.error_message = payload.error_message
            job.completed_at = now
            await self._repo.save_job(job)
            await self._audit.create_event(
                tenant_id=tenant_id,
                actor_user_id=None,
                actor_email=f"collector+{collector_id}@system.kavach",
                action=f"agentless.job_{payload.status.value}",
                target_type="scan_job",
                target_id=str(job.id),
                outcome="denied" if payload.status == ScanJobStatus.REJECTED else "failure",
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                details={
                    "reason": payload.rejection_reason or payload.error_message,
                    "engine": job.engine,
                },
            )
            return CollectorJobResultResponse(
                job_id=job.id,
                status=ScanJobStatus(job.status),
                received_at=now,
            )

        if self._scan_service is None:
            raise KavachError(
                code=ErrorCode.SERVICE_UNAVAILABLE,
                message="Scan ingestion service unavailable.",
                status_code=503,
            )
        if not payload.content_base64:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message="Completed scan job must include content_base64 scanner output.",
                status_code=400,
            )
        try:
            raw_bytes = base64.b64decode(payload.content_base64, validate=True)
        except Exception as exc:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message="Invalid base64 scanner output.",
                status_code=400,
            ) from exc

        scanner_map = {
            AgentlessEngine.NMAP.value: (ScannerType.NMAP, f"nmap-{job.id}.xml"),
            AgentlessEngine.NUCLEI.value: (ScannerType.NUCLEI, f"nuclei-{job.id}.jsonl"),
            AgentlessEngine.TRIVY.value: (ScannerType.TRIVY, f"trivy-{job.id}.json"),
        }
        scanner_type, filename = scanner_map[job.engine]
        collector_principal = Principal(
            user_id=collector_created_by_user_id or collector_id,
            tenant_id=tenant_id,
            email=f"collector+{collector_id}@system.kavach",
            role=Role.ANALYST,
            group_ids=(collector_owner_group_id,),
        )
        targeted_asset_ids: set[UUID] | None = None
        targets_dict = dict(job.targets or {})
        cidrs = list(targets_dict.get("cidrs") or [])
        hostnames = list(targets_dict.get("hostnames") or [])
        scan_repo = getattr(self._scan_service, "_scan_repo", None)
        if (
            scan_repo is not None
            and hasattr(scan_repo, "resolve_targeted_asset_ids")
            and (cidrs or hostnames)
        ):
            resolved_ids = await scan_repo.resolve_targeted_asset_ids(
                tenant_id=tenant_id,
                cidrs=cidrs,
                hostnames=hostnames,
            )
            if resolved_ids:
                targeted_asset_ids = resolved_ids

        scan_resp = await self._scan_service.upload_scan(
            filename=filename,
            raw_bytes=raw_bytes,
            scanner=scanner_type,
            owner_team_id=collector_owner_group_id,
            scan_type=ScanType.INCREMENTAL,
            default_environment=Environment.PROD,
            principal=collector_principal,
            ip_address=ip_address,
            targeted_asset_ids=targeted_asset_ids,
            verification_job_id=job.id,
        )

        job.status = ScanJobStatus.COMPLETED.value
        job.scan_id = scan_resp.id
        job.findings_count = int(
            scan_resp.new_count + scan_resp.updated_count + scan_resp.reopened_count
        )
        job.completed_at = now
        await self._repo.save_job(job)

        await self._audit.create_event(
            tenant_id=tenant_id,
            actor_user_id=None,
            actor_email=f"collector+{collector_id}@system.kavach",
            action="agentless.job_completed",
            target_type="scan_job",
            target_id=str(job.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "engine": job.engine,
                "scan_id": str(scan_resp.id),
                "new_count": scan_resp.new_count,
                "updated_count": scan_resp.updated_count,
                "reopened_count": scan_resp.reopened_count,
                "failed_count": scan_resp.failed_count,
            },
        )
        return CollectorJobResultResponse(
            job_id=job.id,
            status=ScanJobStatus.COMPLETED,
            scan_id=scan_resp.id,
            findings_count=job.findings_count,
            new_count=scan_resp.new_count,
            updated_count=scan_resp.updated_count,
            reopened_count=scan_resp.reopened_count,
            failed_count=scan_resp.failed_count,
            received_at=now,
        )

    # --- Authorization Helpers ---

    async def _require_tenant_admin(
        self,
        principal: Principal,
        *,
        action: str,
        ip_address: str | None,
    ) -> None:
        if principal.role not in (Role.TENANT_ADMIN, Role.PLATFORM_ADMIN):
            await self._record_denied(
                principal=principal,
                target_type="agentless_policy",
                target_id=str(principal.tenant_id),
                reason=f"tenant_admin_required_for_{action}",
                ip_address=ip_address,
            )
            raise AuthorizationError(
                "Only tenant_admin or platform_admin users may approve scopes or toggle kill switches."
            )

    async def _record_denied(
        self,
        *,
        principal: Principal,
        target_type: str,
        target_id: str,
        reason: str,
        ip_address: str | None,
    ) -> None:
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="permission.denied",
            target_type=target_type,
            target_id=target_id,
            outcome="denied",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={"reason": reason, "caller_role": principal.role.value},
        )
