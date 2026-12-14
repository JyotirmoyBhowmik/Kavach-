from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import and_, desc, func, or_, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.base import NormalizedAsset, NormalizedAssetIdentifier, NormalizedFinding
from app.core.pagination import decode_cursor
from app.models.asset import Asset
from app.models.connector import (
    AssetIdentifier,
    Connector,
    ConnectorStatus,
    FindingSource,
    FindingSourceState,
    SyncRun,
    SyncRunStatus,
)
from app.models.scan import Finding, FindingStatus, Vulnerability
from app.repositories.base import TenantScopedRepository


class ConnectorRepository(TenantScopedRepository):
    """Tenant-scoped SQLAlchemy 2.0 repository for connectors, sync runs, and canonical normalization."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    # --- Connectors ---

    async def create_connector(
        self,
        *,
        tenant_id: UUID,
        owner_group_id: UUID,
        connector_type: str,
        name: str,
        config: dict[str, Any],
        credentials_encrypted: str,
        credentials_key_id: str,
        schedule: str,
        created_by_user_id: UUID | None,
    ) -> Connector:
        tid = self._require_tenant_id(tenant_id)
        connector = Connector(
            tenant_id=tid,
            owner_group_id=owner_group_id,
            type=connector_type,
            name=name,
            config=dict(config),
            credentials_encrypted=credentials_encrypted,
            credentials_key_id=credentials_key_id,
            status=ConnectorStatus.ACTIVE.value,
            schedule=schedule,
            created_by_user_id=created_by_user_id,
        )
        self._session.add(connector)
        await self._session.flush()
        return connector

    async def get_connector_by_id(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
    ) -> Connector | None:
        stmt = self._scoped_select(Connector, tenant_id).where(Connector.id == connector_id)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_connector_by_name(
        self,
        *,
        tenant_id: UUID,
        name: str,
    ) -> Connector | None:
        stmt = self._scoped_select(Connector, tenant_id).where(
            func.lower(Connector.name) == name.strip().lower()
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def list_connectors(
        self,
        *,
        tenant_id: UUID,
        allowed_group_ids: set[UUID] | None = None,
        connector_type: str | None = None,
        status_filter: ConnectorStatus | None = None,
        limit: int = 25,
        cursor: str | None = None,
    ) -> tuple[list[Connector], int, bool]:
        tid = self._require_tenant_id(tenant_id)
        filters: list[Any] = [Connector.tenant_id == tid]
        if allowed_group_ids is not None:
            if not allowed_group_ids:
                return [], 0, False
            filters.append(Connector.owner_group_id.in_(allowed_group_ids))
        if connector_type is not None:
            filters.append(Connector.type == connector_type.strip().lower())
        if status_filter is not None:
            filters.append(Connector.status == status_filter.value)

        total_stmt = select(func.count()).select_from(Connector).where(*filters)
        total = int((await self._session.execute(total_stmt)).scalar_one())

        stmt = select(Connector).where(*filters)
        if cursor:
            decoded = decode_cursor(
                cursor,
                expected_sort_by="created_at",
                expected_sort_dir="desc",
                value_type=datetime,
            )
            stmt = stmt.where(
                tuple_(Connector.created_at, Connector.id)
                < (decoded.sort_value, decoded.item_id)
            )

        stmt = stmt.order_by(desc(Connector.created_at), desc(Connector.id)).limit(limit + 1)
        rows = list((await self._session.execute(stmt)).scalars().all())
        has_more = len(rows) > limit
        return rows[:limit], total, has_more

    async def list_all_connectors_for_tenant(self, *, tenant_id: UUID) -> list[Connector]:
        stmt = (
            self._scoped_select(Connector, tenant_id)
            .order_by(desc(Connector.created_at), desc(Connector.id))
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def save_connector(self, connector: Connector) -> Connector:
        connector.updated_at = datetime.now(UTC)
        self._session.add(connector)
        await self._session.flush()
        return connector

    # --- Sync Runs ---

    async def create_sync_run(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        triggered_by_user_id: UUID | None,
        initial_cursor: dict[str, Any] | None = None,
    ) -> SyncRun:
        tid = self._require_tenant_id(tenant_id)
        now = datetime.now(UTC)
        run = SyncRun(
            tenant_id=tid,
            connector_id=connector_id,
            triggered_by_user_id=triggered_by_user_id,
            status=SyncRunStatus.RUNNING.value,
            started_at=now,
            cursor=dict(initial_cursor) if initial_cursor else None,
            new_count=0,
            updated_count=0,
            closed_count=0,
            failed_count=0,
        )
        self._session.add(run)
        await self._session.flush()
        return run

    async def get_sync_run_by_id(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        run_id: UUID,
    ) -> SyncRun | None:
        stmt = self._scoped_select(SyncRun, tenant_id).where(
            SyncRun.connector_id == connector_id,
            SyncRun.id == run_id,
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_latest_partial_sync_run(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
    ) -> SyncRun | None:
        stmt = (
            self._scoped_select(SyncRun, tenant_id)
            .where(
                SyncRun.connector_id == connector_id,
                SyncRun.status == SyncRunStatus.PARTIAL.value,
                SyncRun.cursor.is_not(None),
            )
            .order_by(desc(SyncRun.created_at), desc(SyncRun.id))
            .limit(1)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_active_running_sync_run(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
    ) -> SyncRun | None:
        stmt = (
            self._scoped_select(SyncRun, tenant_id)
            .where(
                SyncRun.connector_id == connector_id,
                SyncRun.status == SyncRunStatus.RUNNING.value,
            )
            .order_by(desc(SyncRun.created_at), desc(SyncRun.id))
            .limit(1)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def list_sync_runs(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        status_filter: SyncRunStatus | None = None,
        limit: int = 25,
        cursor: str | None = None,
    ) -> tuple[list[SyncRun], int, bool]:
        tid = self._require_tenant_id(tenant_id)
        filters: list[Any] = [
            SyncRun.tenant_id == tid,
            SyncRun.connector_id == connector_id,
        ]
        if status_filter is not None:
            filters.append(SyncRun.status == status_filter.value)

        total_stmt = select(func.count()).select_from(SyncRun).where(*filters)
        total = int((await self._session.execute(total_stmt)).scalar_one())

        stmt = select(SyncRun).where(*filters)
        if cursor:
            decoded = decode_cursor(
                cursor,
                expected_sort_by="created_at",
                expected_sort_dir="desc",
                value_type=datetime,
            )
            stmt = stmt.where(
                tuple_(SyncRun.created_at, SyncRun.id) < (decoded.sort_value, decoded.item_id)
            )

        stmt = stmt.order_by(desc(SyncRun.created_at), desc(SyncRun.id)).limit(limit + 1)
        rows = list((await self._session.execute(stmt)).scalars().all())
        has_more = len(rows) > limit
        return rows[:limit], total, has_more

    async def save_sync_run(self, run: SyncRun) -> SyncRun:
        run.updated_at = datetime.now(UTC)
        self._session.add(run)
        await self._session.flush()
        return run

    # --- Canonical Asset Correlation & Identifiers ---

    async def resolve_or_create_asset(
        self,
        *,
        tenant_id: UUID,
        owner_group_id: UUID,
        source: str,
        normalized_asset: NormalizedAsset,
    ) -> Asset:
        """Correlate an incoming asset by asset_identifiers first, then name/hostname/IP, else create."""
        tid = self._require_tenant_id(tenant_id)
        matched: Asset | None = None

        if normalized_asset.identifiers:
            id_pairs = [
                (ident.kind.value, ident.value.strip())
                for ident in normalized_asset.identifiers
                if ident.value.strip()
            ]
            if id_pairs:
                ident_stmt = (
                    self._scoped_select(AssetIdentifier, tid)
                    .where(
                        or_(
                            *[
                                and_(AssetIdentifier.kind == k, AssetIdentifier.value == v)
                                for k, v in id_pairs
                            ]
                        )
                    )
                    .limit(1)
                )
                matched_ident = (await self._session.execute(ident_stmt)).scalar_one_or_none()
                if matched_ident is not None:
                    asset_stmt = self._scoped_select(Asset, tid).where(
                        Asset.id == matched_ident.asset_id,
                        Asset.deleted_at.is_(None),
                    )
                    matched = (await self._session.execute(asset_stmt)).scalar_one_or_none()

        if matched is None:
            predicates: list[Any] = [
                func.lower(Asset.name) == normalized_asset.name.strip().lower()
            ]
            if normalized_asset.hostname:
                predicates.append(
                    func.lower(Asset.hostname) == normalized_asset.hostname.strip().lower()
                )
            if normalized_asset.ip_address:
                predicates.append(Asset.ip == normalized_asset.ip_address.strip())

            asset_stmt = (
                self._scoped_select(Asset, tid)
                .where(Asset.deleted_at.is_(None), or_(*predicates))
                .limit(1)
            )
            matched = (await self._session.execute(asset_stmt)).scalar_one_or_none()

        resolved_criticality = (
            max(1, min(5, int(normalized_asset.criticality)))
            if normalized_asset.criticality is not None
            else 3
        )
        incoming_tags: dict[str, Any] = {"source": f"connector:{source}"}
        for tag_key, tag_val in normalized_asset.tags:
            cleaned_key = str(tag_key).strip()[:64]
            cleaned_val = str(tag_val).strip()[:160]
            if cleaned_key and cleaned_val:
                incoming_tags[cleaned_key] = cleaned_val

        if matched is None:
            matched = Asset(
                tenant_id=tid,
                owner_group_id=owner_group_id,
                name=normalized_asset.name.strip()[:160],
                type=normalized_asset.asset_type.value,
                environment=normalized_asset.environment.value,
                ip=normalized_asset.ip_address.strip() if normalized_asset.ip_address else None,
                hostname=normalized_asset.hostname.strip() if normalized_asset.hostname else None,
                criticality=resolved_criticality,
                tags=incoming_tags,
            )
            self._session.add(matched)
            await self._session.flush()
        else:
            changed = False
            if normalized_asset.hostname and not matched.hostname:
                matched.hostname = normalized_asset.hostname.strip()[:255]
                changed = True
            if normalized_asset.ip_address and not matched.ip:
                matched.ip = normalized_asset.ip_address.strip()[:45]
                changed = True
            if normalized_asset.criticality is not None and matched.criticality != resolved_criticality:
                matched.criticality = resolved_criticality
                changed = True
            merged_tags = dict(matched.tags or {})
            merged_tags.update(incoming_tags)
            if merged_tags != (matched.tags or {}):
                matched.tags = merged_tags
                changed = True
            if changed:
                matched.updated_at = datetime.now(UTC)
                self._session.add(matched)
                await self._session.flush()

        await self.upsert_asset_identifiers(
            tenant_id=tid,
            asset_id=matched.id,
            source=source,
            identifiers=normalized_asset.identifiers,
        )
        return matched

    async def upsert_asset_identifiers(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID,
        source: str,
        identifiers: Sequence[NormalizedAssetIdentifier],
    ) -> list[AssetIdentifier]:
        tid = self._require_tenant_id(tenant_id)
        saved: list[AssetIdentifier] = []
        for ident in identifiers:
            cleaned_value = ident.value.strip()
            if not cleaned_value:
                continue
            stmt = self._scoped_select(AssetIdentifier, tid).where(
                AssetIdentifier.kind == ident.kind.value,
                AssetIdentifier.value == cleaned_value,
                AssetIdentifier.source == source,
            )
            existing = (await self._session.execute(stmt)).scalar_one_or_none()
            if existing is not None:
                existing.asset_id = asset_id
                existing.updated_at = datetime.now(UTC)
                self._session.add(existing)
                saved.append(existing)
            else:
                row = AssetIdentifier(
                    tenant_id=tid,
                    asset_id=asset_id,
                    kind=ident.kind.value,
                    value=cleaned_value[:512],
                    source=source[:64],
                )
                self._session.add(row)
                saved.append(row)
        await self._session.flush()
        return saved

    # --- Canonical Findings & Finding Sources ---

    async def upsert_normalized_finding(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        source: str,
        asset: Asset,
        normalized: NormalizedFinding,
    ) -> str:
        """Idempotently upsert Vulnerability, Finding, and FindingSource.

        Returns one of: ``"new"``, ``"updated"``, ``"closed"``.
        """
        tid = self._require_tenant_id(tenant_id)
        if normalized.plugin_id and normalized.plugin_id.strip():
            external_vuln_id = f"{source}:plugin:{normalized.plugin_id.strip()}"[:160]
        elif normalized.cve_id and normalized.cve_id.strip():
            external_vuln_id = normalized.cve_id.strip().upper()[:160]
        else:
            external_vuln_id = f"{source}:{normalized.source_finding_id}"[:160]

        references: list[str] = []
        for raw_cve in (*normalized.cve_list, *( (normalized.cve_id,) if normalized.cve_id else () )):
            cleaned_cve = raw_cve.strip().upper()
            if cleaned_cve and cleaned_cve not in references:
                references.append(cleaned_cve)
        if normalized.plugin_id and normalized.plugin_id.strip():
            plugin_ref = f"{source}:plugin:{normalized.plugin_id.strip()}"
            if plugin_ref not in references:
                references.append(plugin_ref)
        if normalized.vpr_score is not None:
            vpr_ref = f"vpr:{normalized.vpr_score:.1f}"
            if vpr_ref not in references:
                references.append(vpr_ref)
        for extra_ref in normalized.extra_references:
            cleaned_extra = str(extra_ref).strip()[:160]
            if cleaned_extra and cleaned_extra not in references:
                references.append(cleaned_extra)

        vuln_stmt = self._scoped_select(Vulnerability, tid).where(
            Vulnerability.external_id == external_vuln_id
        )
        vuln = (await self._session.execute(vuln_stmt)).scalar_one_or_none()
        if vuln is None:
            vuln = Vulnerability(
                tenant_id=tid,
                external_id=external_vuln_id,
                title=normalized.title[:300],
                severity=normalized.severity.value,
                description=normalized.description,
                cvss_score=normalized.cvss_score,
                remediation=normalized.remediation,
                references=references,
            )
            self._session.add(vuln)
            await self._session.flush()
        else:
            vuln.title = normalized.title[:300]
            vuln.severity = normalized.severity.value
            if normalized.description:
                vuln.description = normalized.description
            if normalized.cvss_score is not None:
                vuln.cvss_score = normalized.cvss_score
            if normalized.remediation:
                vuln.remediation = normalized.remediation
            if references:
                merged_refs = list(dict.fromkeys([*(vuln.references or []), *references]))
                vuln.references = merged_refs
            vuln.updated_at = datetime.now(UTC)
            self._session.add(vuln)
            await self._session.flush()

        finding_source_stmt = self._scoped_select(FindingSource, tid).where(
            FindingSource.source == source,
            FindingSource.source_finding_id == normalized.source_finding_id,
        )
        existing_source = (await self._session.execute(finding_source_stmt)).scalar_one_or_none()

        finding_stmt = self._scoped_select(Finding, tid).where(
            Finding.asset_id == asset.id,
            Finding.vulnerability_id == vuln.id,
            Finding.scanner == source[:32],
        )
        finding = (await self._session.execute(finding_stmt)).scalar_one_or_none()

        if normalized.state in (FindingSourceState.FIXED, FindingSourceState.CLOSED):
            target_status = FindingStatus.FIXED.value
        elif normalized.state == FindingSourceState.SUPPRESSED:
            target_status = FindingStatus.ACCEPTED_RISK.value
        elif normalized.state == FindingSourceState.REOPENED:
            target_status = FindingStatus.REOPENED.value
        else:
            target_status = FindingStatus.OPEN.value

        outcome: str
        if finding is None:
            finding = Finding(
                tenant_id=tid,
                asset_id=asset.id,
                vulnerability_id=vuln.id,
                scanner=source[:32],
                status=target_status,
                severity=normalized.severity.value,
                port=normalized.port,
                protocol=normalized.protocol,
                location=normalized.location,
                evidence=normalized.evidence,
                first_seen_at=normalized.first_seen,
                last_seen_at=normalized.last_seen,
                last_scan_id=None,
                reopened_count=1 if target_status == FindingStatus.REOPENED.value else 0,
            )
            self._session.add(finding)
            await self._session.flush()
            outcome = "closed" if target_status == FindingStatus.FIXED.value else "new"
        else:
            if target_status == FindingStatus.FIXED.value:
                finding.status = FindingStatus.FIXED.value
                outcome = "closed"
            elif target_status == FindingStatus.ACCEPTED_RISK.value:
                finding.status = FindingStatus.ACCEPTED_RISK.value
                outcome = "updated"
            elif target_status == FindingStatus.REOPENED.value:
                if finding.status != FindingStatus.REOPENED.value:
                    finding.reopened_count += 1
                finding.status = FindingStatus.REOPENED.value
                outcome = "updated"
            elif finding.status == FindingStatus.FIXED.value:
                finding.status = FindingStatus.REOPENED.value
                finding.reopened_count += 1
                outcome = "updated"
            else:
                outcome = "updated"
            finding.severity = normalized.severity.value
            finding.last_seen_at = max(finding.last_seen_at, normalized.last_seen)
            finding.port = normalized.port if normalized.port is not None else finding.port
            finding.protocol = normalized.protocol or finding.protocol
            finding.location = normalized.location or finding.location
            if normalized.evidence:
                finding.evidence = normalized.evidence
            finding.updated_at = datetime.now(UTC)
            self._session.add(finding)
            await self._session.flush()

        if existing_source is None:
            source_row = FindingSource(
                tenant_id=tid,
                finding_id=finding.id,
                connector_id=connector_id,
                source=source[:64],
                source_finding_id=normalized.source_finding_id[:255],
                source_severity=normalized.source_severity[:32],
                source_score=normalized.source_score,
                first_seen=normalized.first_seen,
                last_seen=normalized.last_seen,
                state=normalized.state.value,
                payload_sha256=normalized.payload_sha256,
            )
            self._session.add(source_row)
        else:
            existing_source.finding_id = finding.id
            existing_source.connector_id = connector_id
            existing_source.source_severity = normalized.source_severity[:32]
            existing_source.source_score = normalized.source_score
            existing_source.last_seen = max(existing_source.last_seen, normalized.last_seen)
            existing_source.state = normalized.state.value
            existing_source.payload_sha256 = normalized.payload_sha256
            existing_source.updated_at = datetime.now(UTC)
            self._session.add(existing_source)

        await self._session.flush()
        return outcome

    async def close_finding_sources(
        self,
        *,
        tenant_id: UUID,
        source: str,
        source_finding_ids: Iterable[str],
    ) -> int:
        tid = self._require_tenant_id(tenant_id)
        ids = [item.strip() for item in source_finding_ids if item and item.strip()]
        if not ids:
            return 0

        stmt = self._scoped_select(FindingSource, tid).where(
            FindingSource.source == source,
            FindingSource.source_finding_id.in_(ids),
            FindingSource.state != FindingSourceState.CLOSED.value,
        )
        rows = list((await self._session.execute(stmt)).scalars().all())
        now = datetime.now(UTC)
        closed = 0
        for row in rows:
            row.state = FindingSourceState.CLOSED.value
            row.last_seen = now
            row.updated_at = now
            self._session.add(row)

            finding_stmt = self._scoped_select(Finding, tid).where(Finding.id == row.finding_id)
            finding = (await self._session.execute(finding_stmt)).scalar_one_or_none()
            if finding is not None and finding.status != FindingStatus.FIXED.value:
                finding.status = FindingStatus.FIXED.value
                finding.updated_at = now
                self._session.add(finding)
            closed += 1

        await self._session.flush()
        return closed
