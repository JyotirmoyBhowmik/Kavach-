from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from app.core.errors import ConflictError, KavachError, NotFoundError
from app.core.security import Principal
from app.models.agent import AgentStatus
from app.schemas.agent import (
    AgentBulkActionRequest,
    AgentBulkActionResponse,
    AgentBulkFailureItem,
    AgentSummaryResponse,
    AgentUpdateRequest,
)


async def execute_decommission_agent(
    *,
    service: Any,
    agent_id: UUID,
    principal: Principal,
    reason: str | None = None,
    ip_address: str | None = None,
) -> AgentSummaryResponse:
    service._require_admin(principal)
    agent = await service._load_authorized_agent(
        agent_id=agent_id,
        principal=principal,
        ip_address=ip_address,
    )
    if agent.status in (AgentStatus.REVOKED.value, AgentStatus.SUPERSEDED.value):
        raise ConflictError(f"Agent in status '{agent.status}' cannot be decommissioned.")

    now = datetime.now(UTC)
    previous_status = agent.status
    agent.status = AgentStatus.DECOMMISSIONED.value
    agent.offline_alerted_at = None
    await service._repo.save_agent(agent)
    await service._audit(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.audit_actor_user_id,
        actor_email=principal.email,
        action="agent.decommissioned",
        target_type="agent",
        target_id=str(agent.id),
        ip_address=ip_address,
        details={
            "hostname": agent.hostname,
            "previous_status": previous_status,
            "reason": reason,
        },
    )
    return service._agent_to_response(agent, now=now)


async def execute_bulk_agent_action(
    *,
    service: Any,
    ops_service: Any,
    payload: AgentBulkActionRequest,
    principal: Principal,
    ip_address: str | None = None,
) -> AgentBulkActionResponse:
    service._require_admin(principal)
    if payload.action == "move_group":
        if payload.owner_group_id is None:
            raise KavachError(
                code="VALIDATION_ERROR",
                message="owner_group_id is required when action is 'move_group'.",
                status_code=422,
            )
        target_group = await service._iam_repo.get_group_by_id(
            tenant_id=principal.tenant_id,
            group_id=payload.owner_group_id,
        )
        if target_group is None:
            raise NotFoundError("Target owner group was not found in the active tenant.")

    deduped_ids = list(dict.fromkeys(payload.agent_ids))
    succeeded_ids: list[UUID] = []
    skipped_ids: list[UUID] = []
    failed: list[AgentBulkFailureItem] = []

    for agent_id in deduped_ids:
        try:
            if payload.action == "move_group":
                await service.update_agent(
                    agent_id=agent_id,
                    payload=AgentUpdateRequest(owner_group_id=payload.owner_group_id),
                    principal=principal,
                    ip_address=ip_address,
                )
                succeeded_ids.append(agent_id)
            elif payload.action == "decommission":
                agent = await service._load_authorized_agent(
                    agent_id=agent_id, principal=principal, ip_address=ip_address
                )
                if agent.status == AgentStatus.DECOMMISSIONED.value:
                    skipped_ids.append(agent_id)
                else:
                    await execute_decommission_agent(
                        service=service,
                        agent_id=agent_id,
                        principal=principal,
                        reason=payload.reason,
                        ip_address=ip_address,
                    )
                    succeeded_ids.append(agent_id)
            elif payload.action == "revoke":
                agent = await service._load_authorized_agent(
                    agent_id=agent_id, principal=principal, ip_address=ip_address
                )
                if agent.status == AgentStatus.REVOKED.value:
                    skipped_ids.append(agent_id)
                else:
                    await service.revoke_agent(
                        agent_id=agent_id,
                        principal=principal,
                        reason=payload.reason,
                        ip_address=ip_address,
                    )
                    succeeded_ids.append(agent_id)
            elif payload.action == "scan_now":
                await ops_service.trigger_scan_now(
                    agent_id=agent_id,
                    ttl_seconds=600,
                    principal=principal,
                    ip_address=ip_address,
                )
                succeeded_ids.append(agent_id)
        except KavachError as exc:
            failed.append(
                AgentBulkFailureItem(
                    agent_id=agent_id,
                    code=exc.code,
                    message=exc.message,
                )
            )

    await service._audit(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.audit_actor_user_id,
        actor_email=principal.email,
        action=f"agent.bulk_{payload.action}",
        target_type="agent",
        target_id=None,
        ip_address=ip_address,
        details={
            "requested_count": len(deduped_ids),
            "succeeded_count": len(succeeded_ids),
            "skipped_count": len(skipped_ids),
            "failed_count": len(failed),
            "owner_group_id": str(payload.owner_group_id) if payload.owner_group_id else None,
        },
    )
    return AgentBulkActionResponse(
        action=payload.action,
        succeeded_ids=succeeded_ids,
        skipped_ids=skipped_ids,
        failed=failed,
        processed_count=len(succeeded_ids) + len(skipped_ids),
    )
