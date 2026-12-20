from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import and_, delete, desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import ConflictError, NotFoundError
from app.models.asset import Asset
from app.models.connector import (
    AssetIdentifier,
    AssetMatchCandidate,
    AssetMatchCandidateStatus,
    AssetMergeEvent,
    FindingSource,
    FindingSourceState,
    MatchConfidenceTier,
    TenantSourcePriority,
)
from app.models.scan import Finding, FindingStatus, Vulnerability
from app.services.identity_engine import (
    DEFAULT_SOURCE_PRIORITY,
    ExistingAssetProfile,
    SourceObservation,
    normalize_source_key,
    reconcile_finding_sources,
)


class IdentityRepository:
    """Tenant-scoped persistence for identity resolution, merge/split, source priority, and dedup findings."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_tenant_source_priority(
        self,
        *,
        tenant_id: UUID,
    ) -> tuple[list[str], bool, datetime | None]:
        row = (
            await self._session.execute(
                select(TenantSourcePriority).where(TenantSourcePriority.tenant_id == tenant_id)
            )
        ).scalar_one_or_none()
        if row is None or not row.source_order:
            return list(DEFAULT_SOURCE_PRIORITY), False, None
        return list(row.source_order), True, row.updated_at

    async def get_tenant_source_priority_order(
        self,
        *,
        tenant_id: UUID,
    ) -> tuple[str, ...]:
        order, _, _ = await self.get_tenant_source_priority(tenant_id=tenant_id)
        return tuple(order) if order else DEFAULT_SOURCE_PRIORITY

    async def upsert_tenant_source_priority(
        self,
        *,
        tenant_id: UUID,
        source_order: list[str],
        updated_by_user_id: UUID | None,
    ) -> TenantSourcePriority:
        row = (
            await self._session.execute(
                select(TenantSourcePriority).where(TenantSourcePriority.tenant_id == tenant_id)
            )
        ).scalar_one_or_none()
        now = datetime.now(UTC)
        if row is None:
            row = TenantSourcePriority(
                tenant_id=tenant_id,
                source_order=list(source_order),
                updated_by_user_id=updated_by_user_id,
            )
        else:
            row.source_order = list(source_order)
            row.updated_by_user_id = updated_by_user_id
            row.updated_at = now
        self._session.add(row)
        await self._session.flush()
        return row

    async def list_active_asset_profiles(
        self,
        *,
        tenant_id: UUID,
        limit: int = 2000,
    ) -> list[ExistingAssetProfile]:
        assets = list(
            (
                await self._session.execute(
                    select(Asset)
                    .where(Asset.tenant_id == tenant_id, Asset.deleted_at.is_(None))
                    .order_by(Asset.created_at.asc())
                    .limit(limit)
                )
            )
            .scalars()
            .all()
        )
        if not assets:
            return []

        asset_ids = [a.id for a in assets]
        identifiers = list(
            (
                await self._session.execute(
                    select(AssetIdentifier).where(
                        AssetIdentifier.tenant_id == tenant_id,
                        AssetIdentifier.asset_id.in_(asset_ids),
                    )
                )
            )
            .scalars()
            .all()
        )
        ids_by_asset: dict[UUID, list[tuple[str, str]]] = {}
        sources_by_asset: dict[UUID, set[str]] = {}
        for ident in identifiers:
            ids_by_asset.setdefault(ident.asset_id, []).append((ident.kind, ident.value))
            sources_by_asset.setdefault(ident.asset_id, set()).add(
                normalize_source_key(ident.source)
            )

        profiles: list[ExistingAssetProfile] = []
        for asset in assets:
            profiles.append(
                ExistingAssetProfile(
                    asset_id=asset.id,
                    name=asset.name,
                    hostname=asset.hostname,
                    ip=asset.ip,
                    identifiers=tuple(ids_by_asset.get(asset.id, [])),
                    sources=frozenset(sources_by_asset.get(asset.id, set())),
                )
            )
        return profiles

    async def get_active_asset_by_id(self, *, tenant_id: UUID, asset_id: UUID) -> Asset | None:
        return (
            await self._session.execute(
                select(Asset).where(
                    Asset.tenant_id == tenant_id,
                    Asset.id == asset_id,
                    Asset.deleted_at.is_(None),
                )
            )
        ).scalar_one_or_none()

    async def list_asset_identifiers(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID,
    ) -> list[AssetIdentifier]:
        return list(
            (
                await self._session.execute(
                    select(AssetIdentifier)
                    .where(
                        AssetIdentifier.tenant_id == tenant_id,
                        AssetIdentifier.asset_id == asset_id,
                    )
                    .order_by(AssetIdentifier.kind.asc(), AssetIdentifier.value.asc())
                )
            )
            .scalars()
            .all()
        )

    async def create_or_update_match_candidate(
        self,
        *,
        tenant_id: UUID,
        source_asset_id: UUID,
        target_asset_id: UUID,
        match_kind: str,
        match_value: str,
        confidence_tier: MatchConfidenceTier,
        confidence_score: int,
        reason: str,
        detected_source: str,
    ) -> AssetMatchCandidate:
        existing = (
            await self._session.execute(
                select(AssetMatchCandidate).where(
                    AssetMatchCandidate.tenant_id == tenant_id,
                    AssetMatchCandidate.status == AssetMatchCandidateStatus.PENDING.value,
                    or_(
                        and_(
                            AssetMatchCandidate.source_asset_id == source_asset_id,
                            AssetMatchCandidate.target_asset_id == target_asset_id,
                        ),
                        and_(
                            AssetMatchCandidate.source_asset_id == target_asset_id,
                            AssetMatchCandidate.target_asset_id == source_asset_id,
                        ),
                    ),
                )
            )
        ).scalar_one_or_none()
        if existing is not None:
            existing.reason = reason[:1000]
            existing.updated_at = datetime.now(UTC)
            self._session.add(existing)
            await self._session.flush()
            return existing

        row = AssetMatchCandidate(
            tenant_id=tenant_id,
            source_asset_id=source_asset_id,
            target_asset_id=target_asset_id,
            match_kind=match_kind[:32],
            match_value=match_value[:512],
            confidence_tier=confidence_tier.value,
            confidence_score=confidence_score,
            status=AssetMatchCandidateStatus.PENDING.value,
            reason=reason[:1000],
            detected_source=detected_source[:64],
        )
        self._session.add(row)
        await self._session.flush()
        return row

    async def list_match_candidates(
        self,
        *,
        tenant_id: UUID,
        allowed_group_ids: set[UUID] | None,
        status_filter: AssetMatchCandidateStatus | None = None,
        limit: int = 50,
    ) -> tuple[
        list[
            tuple[
                AssetMatchCandidate,
                Asset | None,
                list[AssetIdentifier],
                Asset | None,
                list[AssetIdentifier],
            ]
        ],
        int,
        int,
    ]:
        rows = list(
            (
                await self._session.execute(
                    select(AssetMatchCandidate)
                    .where(AssetMatchCandidate.tenant_id == tenant_id)
                    .order_by(desc(AssetMatchCandidate.created_at))
                    .limit(limit * 3)
                )
            )
            .scalars()
            .all()
        )
        if not rows:
            return [], 0, 0

        asset_ids = {r.source_asset_id for r in rows} | {r.target_asset_id for r in rows}
        assets = {
            a.id: a
            for a in (
                await self._session.execute(
                    select(Asset).where(Asset.tenant_id == tenant_id, Asset.id.in_(asset_ids))
                )
            )
            .scalars()
            .all()
        }
        idents_by_asset: dict[UUID, list[AssetIdentifier]] = {}
        for ident in (
            await self._session.execute(
                select(AssetIdentifier).where(
                    AssetIdentifier.tenant_id == tenant_id,
                    AssetIdentifier.asset_id.in_(asset_ids),
                )
            )
        ).scalars().all():
            idents_by_asset.setdefault(ident.asset_id, []).append(ident)

        visible: list[
            tuple[
                AssetMatchCandidate,
                Asset | None,
                list[AssetIdentifier],
                Asset | None,
                list[AssetIdentifier],
            ]
        ] = []
        pending_count = 0
        for row in rows:
            src = assets.get(row.source_asset_id)
            tgt = assets.get(row.target_asset_id)
            if allowed_group_ids is not None:
                if src is not None and src.owner_group_id not in allowed_group_ids:
                    continue
                if tgt is not None and tgt.owner_group_id not in allowed_group_ids:
                    continue
            if row.status == AssetMatchCandidateStatus.PENDING.value:
                pending_count += 1
            if status_filter is not None and row.status != status_filter.value:
                continue
            visible.append(
                (
                    row,
                    src,
                    idents_by_asset.get(row.source_asset_id, []),
                    tgt,
                    idents_by_asset.get(row.target_asset_id, []),
                )
            )

        return visible[:limit], len(visible), pending_count

    async def get_match_candidate_by_id(
        self,
        *,
        tenant_id: UUID,
        candidate_id: UUID,
    ) -> AssetMatchCandidate | None:
        return (
            await self._session.execute(
                select(AssetMatchCandidate).where(
                    AssetMatchCandidate.tenant_id == tenant_id,
                    AssetMatchCandidate.id == candidate_id,
                )
            )
        ).scalar_one_or_none()

    async def save_match_candidate(self, candidate: AssetMatchCandidate) -> AssetMatchCandidate:
        candidate.updated_at = datetime.now(UTC)
        self._session.add(candidate)
        await self._session.flush()
        return candidate

    async def _reconcile_finding_in_place(
        self,
        *,
        tenant_id: UUID,
        finding: Finding,
        source_priority: Sequence[str],
    ) -> bool:
        """Recompute canonical finding state from all its FindingSource records.

        Returns ``True`` if the finding has a source conflict.
        """
        sources = list(
            (
                await self._session.execute(
                    select(FindingSource).where(
                        FindingSource.tenant_id == tenant_id,
                        FindingSource.finding_id == finding.id,
                    )
                )
            )
            .scalars()
            .all()
        )
        if not sources:
            return False

        observations = [
            SourceObservation(
                source=s.source,
                source_finding_id=s.source_finding_id,
                state=s.state,
                severity=s.source_severity,
                first_seen=s.first_seen,
                last_seen=s.last_seen,
                verified_fix_at=getattr(s, "verified_fix_at", None),
                source_score=s.source_score,
            )
            for s in sources
        ]
        reconciled = reconcile_finding_sources(
            observations,
            source_priority=source_priority,
            previous_status=finding.status,
        )
        finding.status = reconciled.status
        finding.severity = reconciled.severity
        finding.winning_source = reconciled.winning_source
        finding.scanner = reconciled.winning_source[:64]
        finding.seen_sources = list(reconciled.seen_sources)
        finding.has_source_conflict = reconciled.has_source_conflict
        finding.conflict_summary = reconciled.conflict_summary
        finding.first_seen_at = reconciled.first_seen_at
        finding.last_seen_at = reconciled.last_seen_at
        finding.reopened_count += reconciled.reopened_increment
        finding.updated_at = datetime.now(UTC)
        self._session.add(finding)
        await self._session.flush()
        return reconciled.has_source_conflict

    async def merge_assets(
        self,
        *,
        tenant_id: UUID,
        source_asset_ids: Sequence[UUID],
        target_asset_id: UUID,
        actor_user_id: UUID | None,
        reason: str | None,
        source_priority: Sequence[str],
    ) -> dict[str, Any]:
        """Atomically merge one or more source assets into a surviving target asset."""
        target = await self.get_active_asset_by_id(tenant_id=tenant_id, asset_id=target_asset_id)
        if target is None:
            raise NotFoundError("Target asset was not found or is already deleted.")

        unique_sources = [sid for sid in dict.fromkeys(source_asset_ids) if sid != target_asset_id]
        if not unique_sources:
            raise ConflictError("At least one distinct source asset is required for merge.")

        sources: list[Asset] = []
        for sid in unique_sources:
            asset = await self.get_active_asset_by_id(tenant_id=tenant_id, asset_id=sid)
            if asset is None:
                raise NotFoundError(f"Source asset '{sid}' was not found or is already merged.")
            sources.append(asset)

        now = datetime.now(UTC)
        moved_identifiers_log: list[dict[str, Any]] = []
        moved_sources_log: list[dict[str, Any]] = []
        identifiers_moved = 0
        finding_sources_relinked = 0
        findings_consolidated = 0
        conflicts_detected = 0

        existing_target_idents = {
            (ident.kind, ident.value, ident.source)
            for ident in await self.list_asset_identifiers(
                tenant_id=tenant_id, asset_id=target.id
            )
        }

        for src_asset in sources:
            # 1. Move asset identifiers
            src_idents = await self.list_asset_identifiers(
                tenant_id=tenant_id, asset_id=src_asset.id
            )
            for ident in src_idents:
                key = (ident.kind, ident.value, ident.source)
                if key in existing_target_idents:
                    await self._session.delete(ident)
                else:
                    ident.asset_id = target.id
                    ident.updated_at = now
                    self._session.add(ident)
                    existing_target_idents.add(key)
                    identifiers_moved += 1
                    moved_identifiers_log.append(
                        {
                            "id": str(ident.id),
                            "kind": ident.kind,
                            "value": ident.value,
                            "source": ident.source,
                            "from_asset_id": str(src_asset.id),
                        }
                    )

            # 2. Merge asset metadata onto surviving target
            if not target.hostname and src_asset.hostname:
                target.hostname = src_asset.hostname
            if not target.ip and src_asset.ip:
                target.ip = src_asset.ip
            target.criticality = max(target.criticality, src_asset.criticality)
            target.internet_exposed = target.internet_exposed or src_asset.internet_exposed
            merged_tags = dict(src_asset.tags or {})
            merged_tags.update(dict(target.tags or {}))
            target.tags = merged_tags
            target.updated_at = now
            self._session.add(target)

            # 3. Consolidate findings per (tenant_id, target.id, vulnerability_id)
            src_findings = list(
                (
                    await self._session.execute(
                        select(Finding).where(
                            Finding.tenant_id == tenant_id,
                            Finding.asset_id == src_asset.id,
                        )
                    )
                )
                .scalars()
                .all()
            )
            for src_finding in src_findings:
                tgt_finding = (
                    await self._session.execute(
                        select(Finding).where(
                            Finding.tenant_id == tenant_id,
                            Finding.asset_id == target.id,
                            Finding.vulnerability_id == src_finding.vulnerability_id,
                        )
                    )
                ).scalar_one_or_none()

                src_f_sources = list(
                    (
                        await self._session.execute(
                            select(FindingSource).where(
                                FindingSource.tenant_id == tenant_id,
                                FindingSource.finding_id == src_finding.id,
                            )
                        )
                    )
                    .scalars()
                    .all()
                )

                if tgt_finding is not None:
                    for fs in src_f_sources:
                        fs.finding_id = tgt_finding.id
                        if fs.source_asset_id is None:
                            fs.source_asset_id = src_asset.id
                        fs.updated_at = now
                        self._session.add(fs)
                        finding_sources_relinked += 1
                        moved_sources_log.append(
                            {
                                "finding_source_id": str(fs.id),
                                "source": fs.source,
                                "source_finding_id": fs.source_finding_id,
                                "from_asset_id": str(src_asset.id),
                                "to_finding_id": str(tgt_finding.id),
                            }
                        )
                    await self._session.flush()
                    await self._session.delete(src_finding)
                    await self._session.flush()
                    findings_consolidated += 1
                    if await self._reconcile_finding_in_place(
                        tenant_id=tenant_id,
                        finding=tgt_finding,
                        source_priority=source_priority,
                    ):
                        conflicts_detected += 1
                else:
                    src_finding.asset_id = target.id
                    src_finding.updated_at = now
                    self._session.add(src_finding)
                    for fs in src_f_sources:
                        if fs.source_asset_id is None:
                            fs.source_asset_id = src_asset.id
                            self._session.add(fs)
                        finding_sources_relinked += 1
                        moved_sources_log.append(
                            {
                                "finding_source_id": str(fs.id),
                                "source": fs.source,
                                "source_finding_id": fs.source_finding_id,
                                "from_asset_id": str(src_asset.id),
                                "to_finding_id": str(src_finding.id),
                            }
                        )
                    await self._session.flush()
                    if await self._reconcile_finding_in_place(
                        tenant_id=tenant_id,
                        finding=src_finding,
                        source_priority=source_priority,
                    ):
                        conflicts_detected += 1

            # 4. Soft-delete merged source asset with lineage pointer
            src_asset.merged_into_asset_id = target.id
            src_asset.deleted_at = now
            src_asset.updated_at = now
            self._session.add(src_asset)

            # 5. Mark pending match candidates involving this pair as merged
            pending_candidates = list(
                (
                    await self._session.execute(
                        select(AssetMatchCandidate).where(
                            AssetMatchCandidate.tenant_id == tenant_id,
                            AssetMatchCandidate.status == AssetMatchCandidateStatus.PENDING.value,
                            or_(
                                AssetMatchCandidate.source_asset_id == src_asset.id,
                                AssetMatchCandidate.target_asset_id == src_asset.id,
                            ),
                        )
                    )
                )
                .scalars()
                .all()
            )
            for cand in pending_candidates:
                cand.status = AssetMatchCandidateStatus.MERGED.value
                cand.resolved_by_user_id = actor_user_id
                cand.resolved_at = now
                cand.updated_at = now
                self._session.add(cand)

        event = AssetMergeEvent(
            tenant_id=tenant_id,
            action="merge",
            primary_asset_id=target.id,
            secondary_asset_id=sources[0].id,
            moved_identifiers=moved_identifiers_log,
            moved_finding_sources=moved_sources_log,
            actor_user_id=actor_user_id,
            reason=reason,
        )
        self._session.add(event)
        await self._session.flush()

        return {
            "event": event,
            "target_asset": target,
            "merged_assets": sources,
            "identifiers_moved": identifiers_moved,
            "finding_sources_relinked": finding_sources_relinked,
            "findings_consolidated": findings_consolidated,
            "conflicts_detected": conflicts_detected,
            "merged_at": now,
        }

    async def split_asset(
        self,
        *,
        tenant_id: UUID,
        original_asset_id: UUID,
        new_asset_name: str,
        identifier_ids: Sequence[UUID],
        sources_to_move: Sequence[str],
        hostname: str | None,
        ip: str | None,
        actor_user_id: UUID | None,
        reason: str | None,
        source_priority: Sequence[str],
    ) -> dict[str, Any]:
        """Split selected identifiers and/or sources off an asset into a new distinct asset."""
        original = await self.get_active_asset_by_id(
            tenant_id=tenant_id, asset_id=original_asset_id
        )
        if original is None:
            raise NotFoundError("Original asset was not found.")

        cleaned_name = new_asset_name.strip()[:160]
        dup_name = (
            await self._session.execute(
                select(Asset).where(
                    Asset.tenant_id == tenant_id,
                    func.lower(Asset.name) == cleaned_name.lower(),
                    Asset.deleted_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        if dup_name is not None:
            raise ConflictError(f"An active asset named '{cleaned_name}' already exists.")

        orig_idents = await self.list_asset_identifiers(
            tenant_id=tenant_id, asset_id=original.id
        )
        requested_id_set = set(identifier_ids)
        requested_source_set = {s.strip().lower() for s in sources_to_move if s.strip()}

        idents_to_move = [
            ident
            for ident in orig_idents
            if ident.id in requested_id_set
            or ident.source.lower() in requested_source_set
            or normalize_source_key(ident.source) in requested_source_set
        ]
        if not idents_to_move and not requested_source_set:
            raise ConflictError(
                "Select at least one asset identifier or source to split into the new asset."
            )

        derived_hostname = hostname
        derived_ip = ip
        for ident in idents_to_move:
            if not derived_hostname and ident.kind in ("fqdn", "hostname"):
                derived_hostname = ident.value[:255]
            if not derived_ip and ident.kind == "ip":
                derived_ip = ident.value[:45]

        now = datetime.now(UTC)
        new_asset = Asset(
            tenant_id=tenant_id,
            owner_group_id=original.owner_group_id,
            name=cleaned_name,
            type=original.type,
            hostname=derived_hostname,
            ip=derived_ip,
            environment=original.environment,
            criticality=original.criticality,
            internet_exposed=original.internet_exposed,
            tags={**dict(original.tags or {}), "split_from": str(original.id)},
        )
        self._session.add(new_asset)
        await self._session.flush()

        # Infer source families from moved identifiers if sources_to_move was not explicitly provided
        inferred_sources = set(requested_source_set)
        if not inferred_sources:
            for ident in idents_to_move:
                inferred_sources.add(ident.source.lower())

        moved_identifiers_log: list[dict[str, Any]] = []
        for ident in idents_to_move:
            ident.asset_id = new_asset.id
            ident.updated_at = now
            self._session.add(ident)
            moved_identifiers_log.append(
                {
                    "id": str(ident.id),
                    "kind": ident.kind,
                    "value": ident.value,
                    "source": ident.source,
                }
            )

        # Move matching finding_sources onto canonical findings for new_asset & recalculate both sides
        orig_findings = list(
            (
                await self._session.execute(
                    select(Finding).where(
                        Finding.tenant_id == tenant_id,
                        Finding.asset_id == original.id,
                    )
                )
            )
            .scalars()
            .all()
        )
        moved_sources_log: list[dict[str, Any]] = []
        finding_sources_moved = 0
        findings_recalculated = 0

        for orig_finding in orig_findings:
            all_fs = list(
                (
                    await self._session.execute(
                        select(FindingSource).where(
                            FindingSource.tenant_id == tenant_id,
                            FindingSource.finding_id == orig_finding.id,
                        )
                    )
                )
                .scalars()
                .all()
            )
            fs_to_move = [
                fs
                for fs in all_fs
                if fs.source.lower() in inferred_sources
                or normalize_source_key(fs.source) in inferred_sources
            ]
            if not fs_to_move:
                continue

            new_finding = Finding(
                tenant_id=tenant_id,
                asset_id=new_asset.id,
                vulnerability_id=orig_finding.vulnerability_id,
                scanner=fs_to_move[0].source[:64],
                status=FindingStatus.OPEN.value,
                severity=orig_finding.severity,
                port=orig_finding.port,
                protocol=orig_finding.protocol,
                location=orig_finding.location,
                evidence=orig_finding.evidence,
                first_seen_at=min(fs.first_seen for fs in fs_to_move),
                last_seen_at=max(fs.last_seen for fs in fs_to_move),
                last_scan_id=orig_finding.last_scan_id,
                reopened_count=0,
                winning_source=fs_to_move[0].source,
                seen_sources=[fs.source for fs in fs_to_move],
            )
            self._session.add(new_finding)
            await self._session.flush()

            for fs in fs_to_move:
                fs.finding_id = new_finding.id
                fs.source_asset_id = new_asset.id
                fs.updated_at = now
                self._session.add(fs)
                finding_sources_moved += 1
                moved_sources_log.append(
                    {
                        "finding_source_id": str(fs.id),
                        "source": fs.source,
                        "source_finding_id": fs.source_finding_id,
                        "new_finding_id": str(new_finding.id),
                    }
                )
            await self._session.flush()

            await self._reconcile_finding_in_place(
                tenant_id=tenant_id,
                finding=new_finding,
                source_priority=source_priority,
            )
            findings_recalculated += 1

            remaining_fs = [fs for fs in all_fs if fs not in fs_to_move]
            if not remaining_fs:
                await self._session.delete(orig_finding)
            else:
                await self._reconcile_finding_in_place(
                    tenant_id=tenant_id,
                    finding=orig_finding,
                    source_priority=source_priority,
                )
                findings_recalculated += 1
            await self._session.flush()

        event = AssetMergeEvent(
            tenant_id=tenant_id,
            action="split",
            primary_asset_id=original.id,
            secondary_asset_id=new_asset.id,
            moved_identifiers=moved_identifiers_log,
            moved_finding_sources=moved_sources_log,
            actor_user_id=actor_user_id,
            reason=reason,
        )
        self._session.add(event)
        await self._session.flush()

        return {
            "event": event,
            "original_asset": original,
            "new_asset": new_asset,
            "identifiers_moved": len(idents_to_move),
            "finding_sources_moved": finding_sources_moved,
            "findings_recalculated": findings_recalculated,
            "split_at": now,
        }

    async def reconcile_all_tenant_findings(
        self,
        *,
        tenant_id: UUID,
        source_priority: Sequence[str],
    ) -> int:
        findings = list(
            (
                await self._session.execute(
                    select(Finding).where(Finding.tenant_id == tenant_id)
                )
            )
            .scalars()
            .all()
        )
        updated = 0
        for finding in findings:
            await self._reconcile_finding_in_place(
                tenant_id=tenant_id,
                finding=finding,
                source_priority=source_priority,
            )
            updated += 1
        return updated

    async def list_deduplicated_findings(
        self,
        *,
        tenant_id: UUID,
        allowed_group_ids: set[UUID] | None,
        asset_id: UUID | None = None,
        source_filter: str | None = None,
        only_conflicts: bool = False,
        status_filter: FindingStatus | None = None,
        limit: int = 100,
    ) -> tuple[
        list[tuple[Finding, Asset, Vulnerability, list[FindingSource]]],
        int,
        int,
        int,
    ]:
        stmt = (
            select(Finding, Asset, Vulnerability)
            .join(
                Asset,
                (Asset.id == Finding.asset_id) & (Asset.tenant_id == Finding.tenant_id),
            )
            .join(
                Vulnerability,
                (Vulnerability.id == Finding.vulnerability_id)
                & (Vulnerability.tenant_id == Finding.tenant_id),
            )
            .where(Finding.tenant_id == tenant_id, Asset.deleted_at.is_(None))
            .order_by(desc(Finding.has_source_conflict), desc(Finding.last_seen_at))
        )
        if allowed_group_ids is not None:
            if not allowed_group_ids:
                return [], 0, 0, 0
            stmt = stmt.where(Asset.owner_group_id.in_(allowed_group_ids))
        if asset_id is not None:
            stmt = stmt.where(Finding.asset_id == asset_id)
        if only_conflicts:
            stmt = stmt.where(Finding.has_source_conflict.is_(True))
        if status_filter is not None:
            stmt = stmt.where(Finding.status == status_filter.value)

        triples = list((await self._session.execute(stmt.limit(limit * 2))).all())
        if not triples:
            return [], 0, 0, 0

        finding_ids = [row[0].id for row in triples]
        all_sources = list(
            (
                await self._session.execute(
                    select(FindingSource)
                    .where(
                        FindingSource.tenant_id == tenant_id,
                        FindingSource.finding_id.in_(finding_ids),
                    )
                    .order_by(desc(FindingSource.last_seen))
                )
            )
            .scalars()
            .all()
        )
        sources_by_finding: dict[UUID, list[FindingSource]] = {}
        for fs in all_sources:
            sources_by_finding.setdefault(fs.finding_id, []).append(fs)

        results: list[tuple[Finding, Asset, Vulnerability, list[FindingSource]]] = []
        conflict_count = 0
        multi_source_count = 0
        norm_filter = normalize_source_key(source_filter) if source_filter else None

        for finding, asset, vuln in triples:
            fs_list = sources_by_finding.get(finding.id, [])
            if norm_filter is not None:
                source_keys = {normalize_source_key(s.source) for s in fs_list} | {
                    normalize_source_key(finding.scanner)
                }
                if norm_filter not in source_keys:
                    continue
            if finding.has_source_conflict:
                conflict_count += 1
            unique_sources = {s.source for s in fs_list} or {finding.scanner}
            if len(unique_sources) > 1:
                multi_source_count += 1
            results.append((finding, asset, vuln, fs_list))

        return results[:limit], len(results), conflict_count, multi_source_count

    async def get_deduplicated_finding(
        self,
        *,
        tenant_id: UUID,
        finding_id: UUID,
    ) -> tuple[Finding, Asset, Vulnerability, list[FindingSource]] | None:
        row = (
            await self._session.execute(
                select(Finding, Asset, Vulnerability)
                .join(
                    Asset,
                    (Asset.id == Finding.asset_id) & (Asset.tenant_id == Finding.tenant_id),
                )
                .join(
                    Vulnerability,
                    (Vulnerability.id == Finding.vulnerability_id)
                    & (Vulnerability.tenant_id == Finding.tenant_id),
                )
                .where(
                    Finding.tenant_id == tenant_id,
                    Finding.id == finding_id,
                    Asset.deleted_at.is_(None),
                )
            )
        ).first()
        if row is None:
            return None
        finding, asset, vuln = row[0], row[1], row[2]
        fs_list = list(
            (
                await self._session.execute(
                    select(FindingSource)
                    .where(
                        FindingSource.tenant_id == tenant_id,
                        FindingSource.finding_id == finding.id,
                    )
                    .order_by(desc(FindingSource.last_seen))
                )
            )
            .scalars()
            .all()
        )
        return finding, asset, vuln, fs_list

    async def list_merge_events(
        self,
        *,
        tenant_id: UUID,
        limit: int = 50,
    ) -> list[AssetMergeEvent]:
        return list(
            (
                await self._session.execute(
                    select(AssetMergeEvent)
                    .where(AssetMergeEvent.tenant_id == tenant_id)
                    .order_by(desc(AssetMergeEvent.created_at))
                    .limit(limit)
                )
            )
            .scalars()
            .all()
        )
