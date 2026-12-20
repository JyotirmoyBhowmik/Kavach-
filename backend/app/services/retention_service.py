"""Service layer enforcing per-tenant retention policy updates, legal holds, and audit trails."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from app.core.errors import ErrorCode, KavachError
from app.core.security import Principal
from app.models.retention import TenantRetentionPolicy
from app.repositories.audit_repository import AuditRepository
from app.repositories.retention_repository import RetentionRepository
from app.schemas.retention import (
    RetentionPolicyResponse,
    RetentionPolicyUpdateRequest,
    RetentionPurgeCategoryResult,
    RetentionPurgeRequest,
    RetentionPurgeResponse,
)
from app.services.retention_policy_logic import (
    CATEGORY_TO_POLICY_FIELD,
    build_purge_summary_payload,
    compute_retention_cutoffs,
    default_policy_values,
    should_skip_purge,
    validate_retention_bounds,
)


def _policy_to_dict(tenant_id: UUID, policy: TenantRetentionPolicy | None) -> dict[str, Any]:
    if policy is None:
        return default_policy_values()
    return {
        "audit_logs_days": policy.audit_logs_days,
        "agent_snapshots_days": policy.agent_snapshots_days,
        "scan_raw_artifacts_days": policy.scan_raw_artifacts_days,
        "report_exports_days": policy.report_exports_days,
        "sync_runs_days": policy.sync_runs_days,
        "revoked_sessions_days": policy.revoked_sessions_days,
        "notifications_days": policy.notifications_days,
        "legal_hold_enabled": policy.legal_hold_enabled,
        "auto_purge_enabled": policy.auto_purge_enabled,
        "pseudonymize_erased_users": policy.pseudonymize_erased_users,
    }


def _policy_to_response(
    tenant_id: UUID,
    policy: TenantRetentionPolicy | None,
) -> RetentionPolicyResponse:
    data = _policy_to_dict(tenant_id, policy)
    return RetentionPolicyResponse(
        tenant_id=tenant_id,
        is_default=policy is None,
        last_purge_at=policy.last_purge_at if policy is not None else None,
        last_purge_summary=policy.last_purge_summary if policy is not None else None,
        updated_at=policy.updated_at if policy is not None else None,
        **data,
    )


class RetentionService:
    """Orchestrates tenant retention configuration, legal hold checks, and purge execution."""

    def __init__(
        self,
        *,
        retention_repo: RetentionRepository,
        audit_repo: AuditRepository,
    ) -> None:
        self._retention_repo = retention_repo
        self._audit_repo = audit_repo

    async def get_policy(self, *, principal: Principal) -> RetentionPolicyResponse:
        policy = await self._retention_repo.get_policy(principal.tenant_id)
        return _policy_to_response(principal.tenant_id, policy)

    async def update_policy(
        self,
        *,
        principal: Principal,
        payload: RetentionPolicyUpdateRequest,
        ip_address: str | None = None,
    ) -> RetentionPolicyResponse:
        raw_updates = payload.model_dump(exclude_none=True)
        try:
            validated = validate_retention_bounds(raw_updates)
        except ValueError as exc:
            raise KavachError(
                status_code=422,
                code=ErrorCode.VALIDATION_ERROR,
                message=str(exc),
            ) from exc

        existing = await self._retention_repo.get_policy(principal.tenant_id)
        merged = _policy_to_dict(principal.tenant_id, existing)
        merged.update(validated)

        updated = await self._retention_repo.upsert_policy(
            tenant_id=principal.tenant_id,
            values=merged,
        )
        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="retention.policy_updated",
            target_type="tenant_retention_policy",
            target_id=str(updated.id),
            ip_address=ip_address,
            details={"updated_fields": sorted(validated.keys()), "values": validated},
        )
        return _policy_to_response(principal.tenant_id, updated)

    async def run_retention_purge(
        self,
        *,
        principal: Principal,
        payload: RetentionPurgeRequest,
        ip_address: str | None = None,
        is_scheduled: bool = False,
    ) -> RetentionPurgeResponse:
        now = datetime.now(UTC)
        policy = await self._retention_repo.get_policy(principal.tenant_id)
        policy_dict = _policy_to_dict(principal.tenant_id, policy)

        skipped, skip_reason = should_skip_purge(policy_dict, is_scheduled=is_scheduled)
        if skipped:
            summary = build_purge_summary_payload(
                dry_run=payload.dry_run,
                skipped=True,
                skip_reason=skip_reason,
                categories=[],
            )
            await self._audit_repo.create_event(
                tenant_id=principal.tenant_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                action="retention.purge_skipped",
                target_type="tenant_retention_policy",
                target_id=str(policy.id) if policy is not None else str(principal.tenant_id),
                ip_address=ip_address,
                details=summary,
            )
            return RetentionPurgeResponse(
                tenant_id=principal.tenant_id,
                dry_run=payload.dry_run,
                skipped=True,
                skip_reason=skip_reason,
                executed_at=now,
                categories=[],
                total_eligible=0,
                total_deleted=0,
            )

        cutoffs = compute_retention_cutoffs(policy_dict, now=now)
        results: list[RetentionPurgeCategoryResult] = []
        raw_results: list[dict[str, Any]] = []

        for category, field in CATEGORY_TO_POLICY_FIELD.items():
            cutoff_at = cutoffs[category]
            retention_days = int(policy_dict[field])
            eligible = await self._retention_repo.count_expired_rows(
                tenant_id=principal.tenant_id,
                category=category,
                cutoff_at=cutoff_at,
                now=now,
            )
            if category == "audit_logs":
                action = "archive_only"
                deleted = 0
            elif payload.dry_run:
                action = "preview"
                deleted = 0
            else:
                action = "purged"
                deleted = await self._retention_repo.purge_expired_rows(
                    tenant_id=principal.tenant_id,
                    category=category,
                    cutoff_at=cutoff_at,
                    now=now,
                    batch_limit=payload.batch_limit,
                )

            entry = RetentionPurgeCategoryResult(
                category=category,
                retention_days=retention_days,
                cutoff_at=cutoff_at,
                eligible_count=eligible,
                deleted_count=deleted,
                action=action,
            )
            results.append(entry)
            raw_results.append(entry.model_dump(mode="json"))

        summary = build_purge_summary_payload(
            dry_run=payload.dry_run,
            skipped=False,
            skip_reason=None,
            categories=raw_results,
        )
        if not payload.dry_run:
            await self._retention_repo.record_purge_metadata(
                tenant_id=principal.tenant_id,
                executed_at=now,
                summary=summary,
            )

        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="retention.purge_executed",
            target_type="tenant_retention_policy",
            target_id=str(policy.id) if policy is not None else str(principal.tenant_id),
            ip_address=ip_address,
            details=summary,
        )

        return RetentionPurgeResponse(
            tenant_id=principal.tenant_id,
            dry_run=payload.dry_run,
            skipped=False,
            skip_reason=None,
            executed_at=now,
            categories=results,
            total_eligible=summary["total_eligible"],
            total_deleted=summary["total_deleted"],
        )
