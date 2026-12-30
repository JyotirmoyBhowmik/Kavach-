from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from app.core.agent_auth import hash_enrollment_token
from app.core.config import Settings
from app.core.errors import AuthorizationError, ConflictError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.pagination import encode_cursor
from app.core.security import Principal, Role, enforce_object_access_with_audit
from app.models.agent import Agent, AgentStatus, EnrollmentToken
from app.repositories.agent_repository import AgentRepository
from app.repositories.audit_repository import AuditRepository
from app.repositories.iam_repository import IamRepository
from app.schemas.agent import (
    AgentCollectorErrorItem,
    AgentHeartbeatUpdateStatus,
    AgentListResponse,
    AgentOfflineAlert,
    AgentOfflineAlertListResponse,
    AgentPolicyConfig,
    AgentSummaryResponse,
    AgentUpdateRequest,
    EnrollmentTokenCreateRequest,
    EnrollmentTokenCreateResponse,
    EnrollmentTokenListResponse,
    EnrollmentTokenResponse,
    EnrollmentTokenUpdateRequest,
)
from app.schemas.agent_operations import BulkOfflineAlertItem
from app.services.agent_identity import blocklist_revoked_fingerprints, is_agent_offline
from app.services.agent_operations import AgentSnapshot, evaluate_bulk_offline_alerts


class AgentAdminService:
    """Tenant-scoped administrative lifecycle management for endpoint agents and enrollment tokens."""

    def __init__(
        self,
        *,
        agent_repo: AgentRepository,
        iam_repo: IamRepository,
        audit_repo: AuditRepository,
        settings: Settings,
    ) -> None:
        self._repo = agent_repo
        self._iam_repo = iam_repo
        self._audit_repo = audit_repo
        self._settings = settings

    async def create_enrollment_token(
        self,
        *,
        payload: EnrollmentTokenCreateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> EnrollmentTokenCreateResponse:
        self._require_admin(principal)
        group = await self._iam_repo.get_group_by_id(
            tenant_id=principal.tenant_id, group_id=payload.owner_group_id
        )
        if group is None:
            raise NotFoundError("Owner group was not found in the active tenant.")

        now = datetime.now(UTC)
        raw_token = f"kva_enroll_{secrets.token_urlsafe(32)}"
        expires_at = now + timedelta(minutes=payload.expires_in_minutes)
        token_row = await self._repo.create_enrollment_token(
            tenant_id=principal.tenant_id,
            owner_group_id=payload.owner_group_id,
            label=payload.label.strip(),
            token_hash=hash_enrollment_token(raw_token),
            max_uses=payload.max_uses,
            expires_at=expires_at,
            allowed_cidr=payload.allowed_cidr,
            scope_config=payload.config.model_dump(mode="json"),
            created_by_user_id=principal.audit_actor_user_id,
        )
        await self._audit(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.audit_actor_user_id,
            actor_email=principal.email,
            action="agent.enrollment_token_created",
            target_type="enrollment_token",
            target_id=str(token_row.id),
            ip_address=ip_address,
            details={
                "owner_group_id": str(payload.owner_group_id),
                "max_uses": payload.max_uses,
                "expires_at": expires_at.isoformat(),
            },
        )
        return EnrollmentTokenCreateResponse(
            token=self._token_to_response(token_row, now=now),
            enrollment_token=raw_token,
        )

    async def list_enrollment_tokens(self, *, principal: Principal) -> EnrollmentTokenListResponse:
        allowed_groups = None if principal.has_tenant_wide_read else set(principal.group_ids)
        rows = await self._repo.list_enrollment_tokens(
            tenant_id=principal.tenant_id, allowed_group_ids=allowed_groups
        )
        now = datetime.now(UTC)
        return EnrollmentTokenListResponse(
            items=[self._token_to_response(r, now=now) for r in rows],
            total=len(rows),
        )

    async def revoke_enrollment_token(
        self,
        *,
        token_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> EnrollmentTokenResponse:
        self._require_admin(principal)
        token_row = await self._repo.get_enrollment_token_by_id(
            tenant_id=principal.tenant_id, token_id=token_id
        )
        if token_row is None:
            raise NotFoundError("Enrollment token was not found.")
        now = datetime.now(UTC)
        await self._repo.revoke_enrollment_token(
            token=token_row, revoked_by_user_id=principal.audit_actor_user_id, now=now
        )
        await self._audit(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.audit_actor_user_id,
            actor_email=principal.email,
            action="agent.enrollment_token_revoked",
            target_type="enrollment_token",
            target_id=str(token_row.id),
            ip_address=ip_address,
            details={"label": token_row.label},
        )
        return self._token_to_response(token_row, now=now)

    async def delete_enrollment_token(
        self,
        *,
        token_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> None:
        self._require_admin(principal)
        token_row = await self._repo.get_enrollment_token_by_id(
            tenant_id=principal.tenant_id, token_id=token_id
        )
        if token_row is None:
            raise NotFoundError("Enrollment token was not found.")
        linked_agents = await self._repo.count_agents_for_token(
            tenant_id=principal.tenant_id, token_id=token_id
        )
        if linked_agents > 0:
            raise ConflictError(
                "Enrollment token cannot be deleted because enrolled agents reference it. Revoke it instead."
            )
        label = token_row.label
        await self._repo.delete_enrollment_token(token=token_row)
        await self._audit(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.audit_actor_user_id,
            actor_email=principal.email,
            action="agent.enrollment_token_deleted",
            target_type="enrollment_token",
            target_id=str(token_id),
            ip_address=ip_address,
            details={"label": label},
        )

    async def update_enrollment_token(
        self,
        *,
        token_id: UUID,
        payload: EnrollmentTokenUpdateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> EnrollmentTokenResponse:
        self._require_admin(principal)
        token_row = await self._repo.get_enrollment_token_by_id(
            tenant_id=principal.tenant_id, token_id=token_id
        )
        if token_row is None:
            raise NotFoundError("Enrollment token was not found.")
        if token_row.revoked_at is not None:
            raise ConflictError("Revoked enrollment tokens cannot be edited.")

        fields_set = payload.model_fields_set
        now = datetime.now(UTC)
        changes: dict[str, Any] = {}

        if "label" in fields_set and payload.label is not None:
            cleaned_label = payload.label.strip()
            if len(cleaned_label) < 2:
                raise ConflictError("Token label must be at least 2 characters.")
            if cleaned_label != token_row.label:
                changes["label"] = {"from": token_row.label, "to": cleaned_label}
                token_row.label = cleaned_label

        if (
            "owner_group_id" in fields_set
            and payload.owner_group_id is not None
            and payload.owner_group_id != token_row.owner_group_id
        ):
            group = await self._iam_repo.get_group_by_id(
                tenant_id=principal.tenant_id, group_id=payload.owner_group_id
            )
            if group is None:
                raise NotFoundError("Owner group was not found in the active tenant.")
            changes["owner_group_id"] = {
                "from": str(token_row.owner_group_id),
                "to": str(payload.owner_group_id),
            }
            token_row.owner_group_id = payload.owner_group_id

        if "allowed_cidr" in fields_set and payload.allowed_cidr != token_row.allowed_cidr:
            changes["allowed_cidr"] = {
                "from": token_row.allowed_cidr,
                "to": payload.allowed_cidr,
            }
            token_row.allowed_cidr = payload.allowed_cidr

        if "max_uses" in fields_set and payload.max_uses is not None:
            used_count = max(0, token_row.max_uses - token_row.uses_remaining)
            if payload.max_uses < used_count:
                raise ConflictError(
                    f"Max uses ({payload.max_uses}) cannot be less than uses already consumed ({used_count})."
                )
            if payload.max_uses != token_row.max_uses:
                new_remaining = payload.max_uses - used_count
                changes["max_uses"] = {"from": token_row.max_uses, "to": payload.max_uses}
                changes["uses_remaining"] = {
                    "from": token_row.uses_remaining,
                    "to": new_remaining,
                }
                token_row.max_uses = payload.max_uses
                token_row.uses_remaining = new_remaining

        if "expires_in_minutes" in fields_set and payload.expires_in_minutes is not None:
            new_expires_at = now + timedelta(minutes=payload.expires_in_minutes)
            changes["expires_at"] = {
                "from": token_row.expires_at.isoformat(),
                "to": new_expires_at.isoformat(),
            }
            token_row.expires_at = new_expires_at

        if changes:
            token_row.updated_at = now
            await self._repo.save_enrollment_token(token_row)
            await self._audit(
                tenant_id=principal.tenant_id,
                actor_user_id=principal.audit_actor_user_id,
                actor_email=principal.email,
                action="agent.enrollment_token_updated",
                target_type="enrollment_token",
                target_id=str(token_row.id),
                ip_address=ip_address,
                details={"changes": changes},
            )
        return self._token_to_response(token_row, now=now)

    async def list_agents(
        self,
        *,
        principal: Principal,
        status_filter: AgentStatus | None = None,
        limit: int = 25,
        cursor: str | None = None,
        now: datetime | None = None,
    ) -> AgentListResponse:
        allowed_groups = None if principal.has_tenant_wide_read else set(principal.group_ids)
        rows, total, has_more = await self._repo.list_agents(
            tenant_id=principal.tenant_id,
            allowed_group_ids=allowed_groups,
            status_filter=status_filter,
            limit=limit,
            cursor=cursor,
        )
        current_time = now or datetime.now(UTC)
        items: list[AgentSummaryResponse] = []
        offline_count = 0
        for row in rows:
            await self._sync_offline_state_if_needed(row, now=current_time)
            resp = self._agent_to_response(row, now=current_time)
            if resp.is_offline:
                offline_count += 1
            items.append(resp)

        next_cursor = (
            encode_cursor(
                sort_by="created_at",
                sort_dir="desc",
                sort_value=rows[-1].created_at,
                item_id=rows[-1].id,
            )
            if has_more and rows
            else None
        )
        return AgentListResponse(
            items=items,
            total=total,
            limit=limit,
            next_cursor=next_cursor,
            has_more=has_more,
            offline_count=offline_count,
        )

    async def get_agent(
        self,
        *,
        agent_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> AgentSummaryResponse:
        agent = await self._load_authorized_agent(
            agent_id=agent_id, principal=principal, ip_address=ip_address
        )
        now = datetime.now(UTC)
        await self._sync_offline_state_if_needed(agent, now=now)
        return self._agent_to_response(agent, now=now)

    async def update_agent(
        self,
        *,
        agent_id: UUID,
        payload: AgentUpdateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> AgentSummaryResponse:
        self._require_admin(principal)
        agent = await self._load_authorized_agent(
            agent_id=agent_id, principal=principal, ip_address=ip_address
        )
        if agent.status in (AgentStatus.REVOKED.value, AgentStatus.SUPERSEDED.value):
            raise ConflictError(f"Agents in status '{agent.status}' cannot be updated.")
        changes: dict[str, Any] = {}
        if payload.hostname is not None:
            cleaned_hostname = payload.hostname.strip()
            if not cleaned_hostname:
                raise ConflictError("Agent hostname cannot be empty.")
            if cleaned_hostname != agent.hostname:
                changes["hostname"] = {"from": agent.hostname, "to": cleaned_hostname}
                agent.hostname = cleaned_hostname
        if payload.owner_group_id is not None and payload.owner_group_id != agent.owner_group_id:
            target_group = await self._iam_repo.get_group_by_id(
                tenant_id=principal.tenant_id,
                group_id=payload.owner_group_id,
            )
            if target_group is None:
                raise NotFoundError("Target owner group was not found in the active tenant.")
            changes["owner_group_id"] = {
                "from": str(agent.owner_group_id),
                "to": str(payload.owner_group_id),
            }
            agent.owner_group_id = payload.owner_group_id
            agent.config_version = int(agent.config_version or 1) + 1
        if payload.config is not None:
            agent.config = payload.config.model_dump(mode="json")
            agent.config_version = int(agent.config_version or 1) + 1
            changes["config_version"] = agent.config_version
        if payload.status is not None and payload.status != agent.status:
            changes["status"] = {"from": agent.status, "to": payload.status}
            agent.status = payload.status
            if payload.status == AgentStatus.DECOMMISSIONED.value:
                agent.offline_alerted_at = None
        await self._repo.save_agent(agent)
        await self._audit(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.audit_actor_user_id,
            actor_email=principal.email,
            action="agent.updated",
            target_type="agent",
            target_id=str(agent.id),
            ip_address=ip_address,
            details={
                "config_version": agent.config_version,
                "status": agent.status,
                "changes": changes,
            },
        )
        return self._agent_to_response(agent, now=datetime.now(UTC))

    async def revoke_agent(
        self,
        *,
        agent_id: UUID,
        principal: Principal,
        reason: str | None = None,
        ip_address: str | None = None,
    ) -> AgentSummaryResponse:
        self._require_admin(principal)
        agent = await self._load_authorized_agent(
            agent_id=agent_id, principal=principal, ip_address=ip_address
        )
        now = datetime.now(UTC)
        old_fp = agent.credential_fingerprint
        prev_fp = agent.previous_credential_fingerprint

        agent.status = AgentStatus.REVOKED.value
        agent.revoked_at = now
        agent.revoked_by_user_id = principal.audit_actor_user_id
        agent.revoked_reason = reason
        agent.credential_fingerprint = None
        agent.previous_credential_fingerprint = None
        agent.credential_grace_until = None
        agent.pop_public_key_jwk = None
        agent.offline_alerted_at = None
        await self._repo.save_agent(agent)

        await blocklist_revoked_fingerprints(
            self._settings, [old_fp, prev_fp], agent.credential_expires_at, now
        )
        await self._audit(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.audit_actor_user_id,
            actor_email=principal.email,
            action="agent.revoked",
            target_type="agent",
            target_id=str(agent.id),
            ip_address=ip_address,
            details={"hostname": agent.hostname, "reason": reason},
        )
        return self._agent_to_response(agent, now=now)

    async def list_offline_alerts(
        self, *, principal: Principal, now: datetime | None = None
    ) -> AgentOfflineAlertListResponse:
        allowed_groups = None if principal.has_tenant_wide_read else set(principal.group_ids)
        rows = await self._repo.list_all_for_alerts(
            tenant_id=principal.tenant_id, allowed_group_ids=allowed_groups
        )
        current_time = now or datetime.now(UTC)
        threshold = self._settings.agent_offline_threshold_seconds
        alerts: list[AgentOfflineAlert] = []
        for row in rows:
            await self._sync_offline_state_if_needed(row, now=current_time)
            if is_agent_offline(row, settings=self._settings, now=current_time):
                last_seen = row.last_seen or row.created_at
                offline_secs = max(0, int((current_time - last_seen).total_seconds()))
                alerts.append(
                    AgentOfflineAlert(
                        agent_id=row.id,
                        tenant_id=row.tenant_id,
                        asset_id=row.asset_id,
                        hostname=row.hostname,
                        version=row.version,
                        last_seen=row.last_seen,
                        offline_seconds=offline_secs,
                        message=(
                            f"Agent '{row.hostname}' has not sent a heartbeat for {offline_secs}s "
                            f"(threshold: {threshold}s)."
                        ),
                    )
                )
        bulk_raw = evaluate_bulk_offline_alerts(
            agents=[
                AgentSnapshot(
                    agent_id=str(r.id),
                    asset_id=str(r.asset_id),
                    owner_group_id=str(r.owner_group_id),
                    hostname=r.hostname,
                    status=r.status,
                    version=r.version,
                    last_seen=r.last_seen,
                    created_at=r.created_at,
                )
                for r in rows
            ],
            now=current_time,
            default_threshold_seconds=threshold,
        )
        bulk_items = [
            BulkOfflineAlertItem(
                scope=b.scope,  # type: ignore[arg-type]
                group_id=UUID(b.group_id) if b.group_id else None,
                group_name=b.group_name,
                offline_count=b.offline_count,
                total_count=b.total_count,
                offline_pct=b.offline_pct,
                threshold_count=b.threshold_count,
                threshold_pct=b.threshold_pct,
                severity=b.severity,  # type: ignore[arg-type]
                message=b.message,
                affected_agent_ids=[UUID(aid) for aid in b.affected_agent_ids],
            )
            for b in bulk_raw
        ]
        return AgentOfflineAlertListResponse(
            items=alerts,
            total=len(alerts),
            threshold_seconds=threshold,
            bulk_offline_alerts=bulk_items,
        )

    async def _load_authorized_agent(
        self, *, agent_id: UUID, principal: Principal, ip_address: str | None
    ) -> Agent:
        agent = await self._repo.get_agent_by_id(tenant_id=principal.tenant_id, agent_id=agent_id)
        if agent is None:
            raise NotFoundError("Agent was not found.")
        await enforce_object_access_with_audit(
            principal=principal,
            resource=agent,
            target_type="agent",
            target_id=str(agent.id),
            record_denial=self._audit_repo.create_event,
            ip_address=ip_address,
        )
        return agent

    async def _sync_offline_state_if_needed(self, agent: Agent, *, now: datetime) -> None:
        if agent.status == AgentStatus.ACTIVE.value and is_agent_offline(
            agent, settings=self._settings, now=now
        ):
            agent.status = AgentStatus.OFFLINE.value
            if agent.offline_alerted_at is None:
                agent.offline_alerted_at = now
            await self._repo.save_agent(agent)

    @staticmethod
    def _require_admin(principal: Principal) -> None:
        if principal.role not in (Role.PLATFORM_ADMIN, Role.TENANT_ADMIN):
            raise AuthorizationError("Administrator privileges are required for agent management.")

    def _token_to_response(self, row: EnrollmentToken, *, now: datetime) -> EnrollmentTokenResponse:
        is_active = row.revoked_at is None and row.expires_at > now and row.uses_remaining > 0
        return EnrollmentTokenResponse(
            id=row.id,
            tenant_id=row.tenant_id,
            owner_group_id=row.owner_group_id,
            label=row.label,
            max_uses=row.max_uses,
            uses_remaining=row.uses_remaining,
            expires_at=row.expires_at,
            used_at=row.used_at,
            revoked_at=row.revoked_at,
            allowed_cidr=row.allowed_cidr,
            is_active=is_active,
            created_at=row.created_at,
        )

    def _agent_to_response(self, row: Agent, *, now: datetime) -> AgentSummaryResponse:
        return AgentSummaryResponse(
            id=row.id,
            tenant_id=row.tenant_id,
            owner_group_id=row.owner_group_id,
            asset_id=row.asset_id,
            hostname=row.hostname,
            status=AgentStatus(row.status),
            is_offline=is_agent_offline(row, settings=self._settings, now=now),
            version=row.version,
            os_family=row.os_family,
            os_name=row.os_name,
            os_version=row.os_version,
            os_arch=row.os_arch,
            kernel_release=row.kernel_release,
            credential_fingerprint=row.credential_fingerprint,
            credential_expires_at=row.credential_expires_at,
            last_seen=row.last_seen,
            uptime_seconds=row.uptime_seconds,
            health_status=row.health_status,
            config_version=row.config_version,
            config=AgentPolicyConfig.model_validate(row.config or {}),
            last_inventory_sequence=row.last_inventory_sequence,
            last_inventory_at=getattr(row, "last_inventory_at", None),
            collector_errors=[
                AgentCollectorErrorItem.model_validate(item)
                for item in (getattr(row, "collector_errors", None) or [])
                if isinstance(item, dict)
            ],
            last_state_digest_sha256=row.last_state_digest_sha256,
            update_status=(
                AgentHeartbeatUpdateStatus.model_validate(row.update_status)
                if getattr(row, "update_status", None)
                else None
            ),
            update_reported_at=getattr(row, "update_reported_at", None),
            offline_alerted_at=row.offline_alerted_at,
            revoked_at=row.revoked_at,
            created_at=row.created_at,
            updated_at=row.updated_at,
        )

    async def _audit(
        self,
        *,
        tenant_id: UUID,
        actor_user_id: UUID | None,
        actor_email: str | None,
        action: str,
        target_type: str,
        target_id: str | None,
        ip_address: str | None,
        details: dict[str, Any],
    ) -> None:
        await self._audit_repo.create_event(
            tenant_id=tenant_id,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action=action,
            target_type=target_type,
            target_id=target_id,
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details=details,
        )
