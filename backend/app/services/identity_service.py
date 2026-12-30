from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from app.core.encryption import redact_sensitive_dict
from app.core.errors import AuthorizationError, ConflictError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import Principal, Role, enforce_object_access_with_audit
from app.models.asset import Asset
from app.models.connector import (
    AssetIdentifier,
    AssetMatchCandidateStatus,
    FindingSource,
    FindingSourceState,
    MatchConfidenceTier,
)
from app.models.scan import Finding, FindingStatus, Severity, Vulnerability
from app.repositories.audit_repository import AuditRepository
from app.repositories.identity_repository import IdentityRepository
from app.schemas.identity import (
    AssetIdentifierItem,
    AssetMatchCandidateListResponse,
    AssetMatchCandidateResponse,
    AssetMergeEventResponse,
    AssetMergeResponse,
    AssetSplitRequest,
    AssetSplitResponse,
    AssetSummaryCompact,
    DeduplicatedFindingListResponse,
    DeduplicatedFindingResponse,
    FindingSourceDetailResponse,
    ManualAssetMergeRequest,
    ResolveMatchCandidateRequest,
    TenantSourcePriorityResponse,
    TenantSourcePriorityUpdateRequest,
)
from app.services.identity_engine import (
    DEFAULT_SOURCE_PRIORITY,
    format_seen_by_label,
    format_source_display_name,
)


def _ident_to_schema(ident: AssetIdentifier) -> AssetIdentifierItem:
    return AssetIdentifierItem(
        id=ident.id,
        asset_id=ident.asset_id,
        kind=ident.kind,
        value=ident.value,
        source=ident.source,
        source_display_name=format_source_display_name(ident.source),
        created_at=ident.created_at,
        updated_at=ident.updated_at,
    )


def _asset_to_compact(
    asset: Asset | None,
    identifiers: list[AssetIdentifier],
) -> AssetSummaryCompact | None:
    if asset is None:
        return None
    return AssetSummaryCompact(
        id=asset.id,
        name=asset.name,
        hostname=asset.hostname,
        ip=asset.ip,
        environment=asset.environment,
        owner_group_id=asset.owner_group_id,
        identifiers=[_ident_to_schema(ident) for ident in identifiers],
    )


def _finding_to_dedup_response(
    finding: Finding,
    asset: Asset,
    vuln: Vulnerability,
    sources: list[FindingSource],
) -> DeduplicatedFindingResponse:
    seen_sources = list(getattr(finding, "seen_sources", None) or [])
    if not seen_sources:
        seen_sources = list(dict.fromkeys([fs.source for fs in sources] or [finding.scanner]))
    winning_source = getattr(finding, "winning_source", None) or seen_sources[0]
    return DeduplicatedFindingResponse(
        id=finding.id,
        tenant_id=finding.tenant_id,
        asset_id=asset.id,
        asset_name=asset.name,
        owner_group_id=asset.owner_group_id,
        vulnerability_id=vuln.id,
        vulnerability_external_id=vuln.external_id,
        title=vuln.title,
        status=FindingStatus(finding.status),
        severity=Severity(finding.severity),
        cvss_score=vuln.cvss_score,
        winning_source=winning_source,
        winning_source_display_name=format_source_display_name(winning_source),
        seen_sources=seen_sources,
        seen_by_label=format_seen_by_label(seen_sources),
        has_source_conflict=bool(getattr(finding, "has_source_conflict", False)),
        conflict_summary=getattr(finding, "conflict_summary", None),
        first_seen_at=finding.first_seen_at,
        last_seen_at=finding.last_seen_at,
        reopened_count=finding.reopened_count,
        sources=[
            FindingSourceDetailResponse(
                id=fs.id,
                finding_id=fs.finding_id,
                source=fs.source,
                source_display_name=format_source_display_name(fs.source),
                source_finding_id=fs.source_finding_id,
                source_severity=fs.source_severity,
                source_score=fs.source_score,
                state=FindingSourceState(fs.state),
                first_seen=fs.first_seen,
                last_seen=fs.last_seen,
                verified_fix_at=getattr(fs, "verified_fix_at", None),
                source_asset_id=getattr(fs, "source_asset_id", None),
            )
            for fs in sources
        ],
    )


class IdentityService:
    """Tenant- and group-scoped service for asset identity resolution, merge/split, and finding dedup."""

    def __init__(
        self,
        *,
        identity_repo: IdentityRepository,
        audit_repo: AuditRepository,
    ) -> None:
        self._repo = identity_repo
        self._audit_repo = audit_repo

    async def list_match_candidates(
        self,
        *,
        principal: Principal,
        status_filter: AssetMatchCandidateStatus | None = None,
        limit: int = 50,
    ) -> AssetMatchCandidateListResponse:
        allowed_groups = None if principal.has_tenant_wide_read else set(principal.group_ids)
        rows, total, pending_count = await self._repo.list_match_candidates(
            tenant_id=principal.tenant_id,
            allowed_group_ids=allowed_groups,
            status_filter=status_filter,
            limit=limit,
        )
        items = [
            AssetMatchCandidateResponse(
                id=cand.id,
                tenant_id=cand.tenant_id,
                source_asset_id=cand.source_asset_id,
                target_asset_id=cand.target_asset_id,
                source_asset=_asset_to_compact(src, src_idents),
                target_asset=_asset_to_compact(tgt, tgt_idents),
                match_kind=cand.match_kind,
                match_value=cand.match_value,
                confidence_tier=MatchConfidenceTier(cand.confidence_tier),
                confidence_score=cand.confidence_score,
                status=AssetMatchCandidateStatus(cand.status),
                reason=cand.reason,
                detected_source=cand.detected_source,
                detected_source_display_name=format_source_display_name(cand.detected_source),
                resolved_by_user_id=cand.resolved_by_user_id,
                resolved_at=cand.resolved_at,
                created_at=cand.created_at,
                updated_at=cand.updated_at,
            )
            for cand, src, src_idents, tgt, tgt_idents in rows
        ]
        return AssetMatchCandidateListResponse(
            items=items,
            total=total,
            pending_count=pending_count,
        )

    async def resolve_match_candidate(
        self,
        *,
        candidate_id: UUID,
        payload: ResolveMatchCandidateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> AssetMatchCandidateResponse:
        if principal.role not in (Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST):
            raise AuthorizationError("Only admins and analysts can resolve asset match candidates.")

        cand = await self._repo.get_match_candidate_by_id(
            tenant_id=principal.tenant_id,
            candidate_id=candidate_id,
        )
        if cand is None:
            raise NotFoundError("Asset match candidate was not found.")
        if cand.status != AssetMatchCandidateStatus.PENDING.value:
            raise ConflictError("Asset match candidate has already been resolved.")

        src_asset = await self._repo.get_active_asset_by_id(
            tenant_id=principal.tenant_id,
            asset_id=cand.source_asset_id,
        )
        tgt_asset = await self._repo.get_active_asset_by_id(
            tenant_id=principal.tenant_id,
            asset_id=cand.target_asset_id,
        )
        for asset in (src_asset, tgt_asset):
            if asset is not None:
                await enforce_object_access_with_audit(
                    principal=principal,
                    resource=asset,
                    target_type="asset",
                    target_id=str(asset.id),
                    record_denial=self._audit_repo.create_event,
                    ip_address=ip_address,
                )

        now = datetime.now(UTC)
        if payload.action == "approve_merge":
            target_id = payload.target_asset_id or cand.target_asset_id
            if target_id not in (cand.source_asset_id, cand.target_asset_id):
                raise ConflictError(
                    "target_asset_id must be one of the two assets in this match candidate."
                )
            source_id = (
                cand.source_asset_id if target_id == cand.target_asset_id else cand.target_asset_id
            )
            await self.merge_assets(
                payload=ManualAssetMergeRequest(
                    source_asset_ids=[source_id],
                    target_asset_id=target_id,
                    reason=payload.reason or f"Approved match candidate {cand.id}",
                ),
                principal=principal,
                ip_address=ip_address,
            )
            cand.status = AssetMatchCandidateStatus.MERGED.value
        else:
            cand.status = AssetMatchCandidateStatus.DISMISSED.value

        cand.resolved_by_user_id = principal.user_id
        cand.resolved_at = now
        await self._repo.save_match_candidate(cand)

        await self._audit(
            principal=principal,
            action="asset.match_candidate_resolved",
            target_type="asset_match_candidate",
            target_id=str(cand.id),
            ip_address=ip_address,
            details={
                "action": payload.action,
                "source_asset_id": str(cand.source_asset_id),
                "target_asset_id": str(cand.target_asset_id),
                "match_kind": cand.match_kind,
                "match_value": cand.match_value,
                "reason": payload.reason,
            },
        )
        return AssetMatchCandidateResponse(
            id=cand.id,
            tenant_id=cand.tenant_id,
            source_asset_id=cand.source_asset_id,
            target_asset_id=cand.target_asset_id,
            match_kind=cand.match_kind,
            match_value=cand.match_value,
            confidence_tier=MatchConfidenceTier(cand.confidence_tier),
            confidence_score=cand.confidence_score,
            status=AssetMatchCandidateStatus(cand.status),
            reason=cand.reason,
            detected_source=cand.detected_source,
            detected_source_display_name=format_source_display_name(cand.detected_source),
            resolved_by_user_id=cand.resolved_by_user_id,
            resolved_at=cand.resolved_at,
            created_at=cand.created_at,
            updated_at=cand.updated_at,
        )

    async def list_asset_identifiers(
        self,
        *,
        asset_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> list[AssetIdentifierItem]:
        asset = await self._repo.get_active_asset_by_id(
            tenant_id=principal.tenant_id,
            asset_id=asset_id,
        )
        if asset is None:
            raise NotFoundError("Asset was not found.")
        await enforce_object_access_with_audit(
            principal=principal,
            resource=asset,
            target_type="asset",
            target_id=str(asset.id),
            record_denial=self._audit_repo.create_event,
            ip_address=ip_address,
        )
        idents = await self._repo.list_asset_identifiers(
            tenant_id=principal.tenant_id,
            asset_id=asset.id,
        )
        return [_ident_to_schema(ident) for ident in idents]

    async def merge_assets(
        self,
        *,
        payload: ManualAssetMergeRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> AssetMergeResponse:
        if principal.role not in (Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST):
            raise AuthorizationError("Only admins and analysts can merge assets.")

        target = await self._repo.get_active_asset_by_id(
            tenant_id=principal.tenant_id,
            asset_id=payload.target_asset_id,
        )
        if target is None:
            raise NotFoundError("Target asset was not found.")
        await enforce_object_access_with_audit(
            principal=principal,
            resource=target,
            target_type="asset",
            target_id=str(target.id),
            record_denial=self._audit_repo.create_event,
            ip_address=ip_address,
        )

        for sid in payload.source_asset_ids:
            if sid == payload.target_asset_id:
                continue
            src = await self._repo.get_active_asset_by_id(
                tenant_id=principal.tenant_id,
                asset_id=sid,
            )
            if src is None:
                raise NotFoundError(f"Source asset '{sid}' was not found.")
            await enforce_object_access_with_audit(
                principal=principal,
                resource=src,
                target_type="asset",
                target_id=str(src.id),
                record_denial=self._audit_repo.create_event,
                ip_address=ip_address,
            )

        source_order, _, _ = await self._repo.get_tenant_source_priority(
            tenant_id=principal.tenant_id
        )
        outcome = await self._repo.merge_assets(
            tenant_id=principal.tenant_id,
            source_asset_ids=payload.source_asset_ids,
            target_asset_id=payload.target_asset_id,
            actor_user_id=principal.user_id,
            reason=payload.reason,
            source_priority=source_order,
        )
        merged_ids = [asset.id for asset in outcome["merged_assets"]]
        await self._audit(
            principal=principal,
            action="asset.merged",
            target_type="asset",
            target_id=str(target.id),
            ip_address=ip_address,
            details={
                "event_id": str(outcome["event"].id),
                "target_asset_id": str(target.id),
                "merged_asset_ids": [str(mid) for mid in merged_ids],
                "identifiers_moved": outcome["identifiers_moved"],
                "finding_sources_relinked": outcome["finding_sources_relinked"],
                "findings_consolidated": outcome["findings_consolidated"],
                "conflicts_detected": outcome["conflicts_detected"],
                "reason": payload.reason,
            },
        )
        return AssetMergeResponse(
            event_id=outcome["event"].id,
            target_asset_id=target.id,
            merged_asset_ids=merged_ids,
            identifiers_moved=outcome["identifiers_moved"],
            finding_sources_relinked=outcome["finding_sources_relinked"],
            findings_consolidated=outcome["findings_consolidated"],
            conflicts_detected=outcome["conflicts_detected"],
            merged_at=outcome["merged_at"],
        )

    async def split_asset(
        self,
        *,
        asset_id: UUID,
        payload: AssetSplitRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> AssetSplitResponse:
        if principal.role not in (Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST):
            raise AuthorizationError("Only admins and analysts can split assets.")

        original = await self._repo.get_active_asset_by_id(
            tenant_id=principal.tenant_id,
            asset_id=asset_id,
        )
        if original is None:
            raise NotFoundError("Asset to split was not found.")
        await enforce_object_access_with_audit(
            principal=principal,
            resource=original,
            target_type="asset",
            target_id=str(original.id),
            record_denial=self._audit_repo.create_event,
            ip_address=ip_address,
        )

        source_order, _, _ = await self._repo.get_tenant_source_priority(
            tenant_id=principal.tenant_id
        )
        outcome = await self._repo.split_asset(
            tenant_id=principal.tenant_id,
            original_asset_id=original.id,
            new_asset_name=payload.new_asset_name,
            identifier_ids=payload.identifier_ids,
            sources_to_move=payload.sources_to_move,
            hostname=payload.hostname,
            ip=payload.ip,
            actor_user_id=principal.user_id,
            reason=payload.reason,
            source_priority=source_order,
        )
        new_asset = outcome["new_asset"]
        await self._audit(
            principal=principal,
            action="asset.split",
            target_type="asset",
            target_id=str(original.id),
            ip_address=ip_address,
            details={
                "event_id": str(outcome["event"].id),
                "original_asset_id": str(original.id),
                "new_asset_id": str(new_asset.id),
                "new_asset_name": new_asset.name,
                "identifiers_moved": outcome["identifiers_moved"],
                "finding_sources_moved": outcome["finding_sources_moved"],
                "findings_recalculated": outcome["findings_recalculated"],
                "reason": payload.reason,
            },
        )
        return AssetSplitResponse(
            event_id=outcome["event"].id,
            original_asset_id=original.id,
            new_asset_id=new_asset.id,
            new_asset_name=new_asset.name,
            identifiers_moved=outcome["identifiers_moved"],
            finding_sources_moved=outcome["finding_sources_moved"],
            findings_recalculated=outcome["findings_recalculated"],
            split_at=outcome["split_at"],
        )

    async def list_merge_events(
        self,
        *,
        principal: Principal,
        limit: int = 50,
    ) -> list[AssetMergeEventResponse]:
        events = await self._repo.list_merge_events(
            tenant_id=principal.tenant_id,
            limit=limit,
        )
        return [
            AssetMergeEventResponse(
                id=ev.id,
                tenant_id=ev.tenant_id,
                action="merge" if ev.action == "merge" else "split",
                primary_asset_id=ev.primary_asset_id,
                secondary_asset_id=ev.secondary_asset_id,
                moved_identifiers=list(ev.moved_identifiers or []),
                moved_finding_sources=list(ev.moved_finding_sources or []),
                actor_user_id=ev.actor_user_id,
                reason=ev.reason,
                created_at=ev.created_at,
            )
            for ev in events
        ]

    async def list_deduplicated_findings(
        self,
        *,
        principal: Principal,
        asset_id: UUID | None = None,
        source_filter: str | None = None,
        only_conflicts: bool = False,
        status_filter: FindingStatus | None = None,
        limit: int = 100,
    ) -> DeduplicatedFindingListResponse:
        allowed_groups = None if principal.has_tenant_wide_read else set(principal.group_ids)
        rows, total, conflict_count, multi_source_count = (
            await self._repo.list_deduplicated_findings(
                tenant_id=principal.tenant_id,
                allowed_group_ids=allowed_groups,
                asset_id=asset_id,
                source_filter=source_filter,
                only_conflicts=only_conflicts,
                status_filter=status_filter,
                limit=limit,
            )
        )
        return DeduplicatedFindingListResponse(
            items=[
                _finding_to_dedup_response(finding, asset, vuln, fs_list)
                for finding, asset, vuln, fs_list in rows
            ],
            total=total,
            conflict_count=conflict_count,
            multi_source_count=multi_source_count,
        )

    async def get_deduplicated_finding(
        self,
        *,
        finding_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> DeduplicatedFindingResponse:
        row = await self._repo.get_deduplicated_finding(
            tenant_id=principal.tenant_id,
            finding_id=finding_id,
        )
        if row is None:
            raise NotFoundError("Deduplicated finding was not found.")
        finding, asset, vuln, fs_list = row
        await enforce_object_access_with_audit(
            principal=principal,
            resource=asset,
            target_type="finding",
            target_id=str(finding.id),
            record_denial=self._audit_repo.create_event,
            ip_address=ip_address,
        )
        return _finding_to_dedup_response(finding, asset, vuln, fs_list)

    async def get_source_priority(
        self,
        *,
        principal: Principal,
    ) -> TenantSourcePriorityResponse:
        order, is_custom, updated_at = await self._repo.get_tenant_source_priority(
            tenant_id=principal.tenant_id
        )
        return TenantSourcePriorityResponse(
            tenant_id=principal.tenant_id,
            source_order=order,
            display_labels={src: format_source_display_name(src) for src in order},
            is_custom=is_custom,
            updated_at=updated_at,
        )

    async def update_source_priority(
        self,
        *,
        payload: TenantSourcePriorityUpdateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> TenantSourcePriorityResponse:
        if principal.role not in (Role.PLATFORM_ADMIN, Role.TENANT_ADMIN):
            raise AuthorizationError("Only tenant administrators can update source priority.")

        # Append any default sources not explicitly listed so priority order stays complete
        full_order = list(payload.source_order)
        for default_src in DEFAULT_SOURCE_PRIORITY:
            if default_src not in full_order:
                full_order.append(default_src)

        saved = await self._repo.upsert_tenant_source_priority(
            tenant_id=principal.tenant_id,
            source_order=full_order,
            updated_by_user_id=principal.user_id,
        )
        reconciled_count = await self._repo.reconcile_all_tenant_findings(
            tenant_id=principal.tenant_id,
            source_priority=full_order,
        )
        await self._audit(
            principal=principal,
            action="identity.source_priority_updated",
            target_type="tenant",
            target_id=str(principal.tenant_id),
            ip_address=ip_address,
            details={
                "source_order": full_order,
                "reconciled_findings": reconciled_count,
            },
        )
        return TenantSourcePriorityResponse(
            tenant_id=principal.tenant_id,
            source_order=full_order,
            display_labels={src: format_source_display_name(src) for src in full_order},
            is_custom=True,
            updated_at=saved.updated_at,
        )

    async def _audit(
        self,
        *,
        principal: Principal,
        action: str,
        target_type: str,
        target_id: str,
        ip_address: str | None,
        details: dict[str, Any],
    ) -> None:
        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action=action,
            target_type=target_type,
            target_id=target_id,
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details=redact_sensitive_dict(details),
        )
