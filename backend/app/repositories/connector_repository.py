from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import desc, func, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.base import NormalizedAsset, NormalizedAssetIdentifier, NormalizedFinding
from app.core.pagination import decode_cursor
from app.models.asset import Asset
from app.models.connector import (
    AssetIdentifier,
    AssetIdentifierKind,
    Connector,
    ConnectorMappingTemplate,
    ConnectorStatus,
    FindingSource,
    FindingSourceState,
    SyncRun,
    SyncRunStatus,
)
from app.models.scan import Finding, FindingStatus, Vulnerability
from app.repositories.base import TenantScopedRepository
from app.repositories.enrichment_repository import EnrichmentRepository
from app.repositories.identity_repository import IdentityRepository
from app.services.identity_engine import (
    IncomingAssetProfile,
    SourceObservation,
    canonical_vulnerability_external_id,
    evaluate_asset_match,
    extract_canonical_cve,
    reconcile_finding_sources,
)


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
                tuple_(Connector.created_at, Connector.id) < (decoded.sort_value, decoded.item_id)
            )

        stmt = stmt.order_by(desc(Connector.created_at), desc(Connector.id)).limit(limit + 1)
        rows = list((await self._session.execute(stmt)).scalars().all())
        has_more = len(rows) > limit
        return rows[:limit], total, has_more

    async def list_all_connectors_for_tenant(self, *, tenant_id: UUID) -> list[Connector]:
        stmt = self._scoped_select(Connector, tenant_id).order_by(
            desc(Connector.created_at), desc(Connector.id)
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
        identity_repo = IdentityRepository(self._session)

        # Build full identifier list including explicit hostname/ip/fqdn fields
        enriched_identifiers: list[NormalizedAssetIdentifier] = list(normalized_asset.identifiers)
        seen_id_pairs = {
            (ident.kind.value, ident.value.strip().lower())
            for ident in enriched_identifiers
            if ident.value and ident.value.strip()
        }
        if normalized_asset.hostname and normalized_asset.hostname.strip():
            hval = normalized_asset.hostname.strip()
            if ("hostname", hval.lower()) not in seen_id_pairs:
                enriched_identifiers.append(
                    NormalizedAssetIdentifier(kind=AssetIdentifierKind.HOSTNAME, value=hval)
                )
                seen_id_pairs.add(("hostname", hval.lower()))
            if "." in hval and ("fqdn", hval.lower()) not in seen_id_pairs:
                enriched_identifiers.append(
                    NormalizedAssetIdentifier(kind=AssetIdentifierKind.FQDN, value=hval)
                )
                seen_id_pairs.add(("fqdn", hval.lower()))
        if normalized_asset.ip_address and normalized_asset.ip_address.strip():
            ipval = normalized_asset.ip_address.strip()
            if ("ip", ipval.lower()) not in seen_id_pairs:
                enriched_identifiers.append(
                    NormalizedAssetIdentifier(kind=AssetIdentifierKind.IP, value=ipval)
                )
                seen_id_pairs.add(("ip", ipval.lower()))

        incoming_profile = IncomingAssetProfile(
            name=normalized_asset.name.strip()[:160],
            source=source,
            hostname=normalized_asset.hostname.strip() if normalized_asset.hostname else None,
            ip=normalized_asset.ip_address.strip() if normalized_asset.ip_address else None,
            identifiers=tuple(
                (ident.kind.value, ident.value.strip())
                for ident in enriched_identifiers
                if ident.value and ident.value.strip()
            ),
        )
        existing_profiles = await identity_repo.list_active_asset_profiles(tenant_id=tid)
        decision = evaluate_asset_match(incoming_profile, existing_profiles)

        matched: Asset | None = None
        if decision.auto_merge and decision.matched_asset_id is not None:
            asset_stmt = self._scoped_select(Asset, tid).where(
                Asset.id == decision.matched_asset_id,
                Asset.deleted_at.is_(None),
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
            candidate_name = normalized_asset.name.strip()[:160] or "unnamed-asset"
            name_clash_stmt = self._scoped_select(Asset, tid).where(
                Asset.deleted_at.is_(None),
                func.lower(Asset.name) == candidate_name.lower(),
            )
            name_clash = (await self._session.execute(name_clash_stmt)).scalar_one_or_none()
            if name_clash is not None:
                disambiguator = None
                for ident in enriched_identifiers:
                    if (
                        ident.kind
                        in (
                            AssetIdentifierKind.CLOUD_INSTANCE_ID,
                            AssetIdentifierKind.AZURE_RESOURCE_ID,
                            AssetIdentifierKind.TENABLE_ASSET_UUID,
                            AssetIdentifierKind.CROWDSTRIKE_AID,
                            AssetIdentifierKind.MDE_DEVICE_ID,
                        )
                        and ident.value.strip()
                    ):
                        disambiguator = ident.value.strip().rsplit("/", 1)[-1][:24]
                        break
                if not disambiguator:
                    disambiguator = f"{source}-{datetime.now(UTC).strftime('%H%M%S%f')[-6:]}"
                suffix = f" ({disambiguator})"
                candidate_name = f"{candidate_name[: 160 - len(suffix)]}{suffix}"

            matched = Asset(
                tenant_id=tid,
                owner_group_id=owner_group_id,
                name=candidate_name,
                type=normalized_asset.asset_type.value,
                environment=normalized_asset.environment.value,
                ip=normalized_asset.ip_address.strip() if normalized_asset.ip_address else None,
                hostname=normalized_asset.hostname.strip() if normalized_asset.hostname else None,
                criticality=resolved_criticality,
                tags=incoming_tags,
            )
            self._session.add(matched)
            await self._session.flush()

            if (
                decision.flagged_candidate_asset_id is not None
                and decision.confidence_tier is not None
            ):
                await identity_repo.create_or_update_match_candidate(
                    tenant_id=tid,
                    source_asset_id=matched.id,
                    target_asset_id=decision.flagged_candidate_asset_id,
                    match_kind=decision.match_kind or "ip",
                    match_value=decision.match_value or "",
                    confidence_tier=decision.confidence_tier,
                    confidence_score=decision.confidence_score,
                    reason=decision.flagged_reason
                    or f"Low-confidence {decision.confidence_tier.value} match requires manual review.",
                    detected_source=source,
                )
        else:
            changed = False
            if normalized_asset.hostname and not matched.hostname:
                matched.hostname = normalized_asset.hostname.strip()[:255]
                changed = True
            if normalized_asset.ip_address and not matched.ip:
                matched.ip = normalized_asset.ip_address.strip()[:45]
                changed = True
            if (
                normalized_asset.criticality is not None
                and matched.criticality != resolved_criticality
            ):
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
            identifiers=enriched_identifiers,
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
        connector_id: UUID | None,
        source: str,
        asset: Asset,
        normalized: NormalizedFinding,
    ) -> str:
        """Idempotently upsert Vulnerability, Finding, and FindingSource.

        Returns one of: ``"new"``, ``"updated"``, ``"closed"``.
        """
        tid = self._require_tenant_id(tenant_id)
        external_vuln_id = canonical_vulnerability_external_id(
            source=source,
            source_finding_id=normalized.source_finding_id,
            cve_id=normalized.cve_id,
            cve_list=normalized.cve_list,
            plugin_id=normalized.plugin_id,
        )

        references: list[str] = []
        for raw_cve in (*normalized.cve_list, *((normalized.cve_id,) if normalized.cve_id else ())):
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
        canonical_cve = extract_canonical_cve(
            cve_id=normalized.cve_id,
            cve_list=normalized.cve_list,
            external_id_hint=external_vuln_id,
        )
        vuln = (await self._session.execute(vuln_stmt)).scalar_one_or_none()
        if vuln is None:
            vuln = Vulnerability(
                tenant_id=tid,
                external_id=external_vuln_id,
                cve_id=canonical_cve,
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
            if canonical_cve and not vuln.cve_id:
                vuln.cve_id = canonical_cve
            if not vuln.title:
                vuln.title = normalized.title[:300]
            if normalized.description and not vuln.description:
                vuln.description = normalized.description
            if normalized.cvss_score is not None and (
                vuln.cvss_score is None or normalized.cvss_score > vuln.cvss_score
            ):
                vuln.cvss_score = normalized.cvss_score
            if normalized.remediation and not vuln.remediation:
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

        # Canonical deduplication: strictly ONE Finding per (tenant_id, asset_id, vulnerability_id)
        finding_stmt = self._scoped_select(Finding, tid).where(
            Finding.asset_id == asset.id,
            Finding.vulnerability_id == vuln.id,
        )
        finding = (await self._session.execute(finding_stmt)).scalar_one_or_none()

        finding_was_created = finding is None
        prev_status = finding.status if finding is not None else None
        prev_reopened = finding.reopened_count if finding is not None else 0

        if finding is None:
            finding = Finding(
                tenant_id=tid,
                asset_id=asset.id,
                vulnerability_id=vuln.id,
                scanner=source[:64],
                winning_source=source[:64],
                seen_sources=[source[:64]],
                has_source_conflict=False,
                conflict_summary=None,
                status=FindingStatus.OPEN.value,
                severity=normalized.severity.value,
                port=normalized.port,
                protocol=normalized.protocol,
                location=normalized.location,
                evidence=normalized.evidence,
                first_seen_at=normalized.first_seen,
                last_seen_at=normalized.last_seen,
                last_scan_id=None,
                reopened_count=0,
            )
            self._session.add(finding)
            await self._session.flush()
        else:
            finding.port = normalized.port if normalized.port is not None else finding.port
            finding.protocol = normalized.protocol or finding.protocol
            finding.location = normalized.location or finding.location
            if normalized.evidence:
                finding.evidence = normalized.evidence
            finding.updated_at = datetime.now(UTC)
            self._session.add(finding)
            await self._session.flush()

        verified_fix_at = (
            normalized.last_seen
            if normalized.state in (FindingSourceState.FIXED, FindingSourceState.CLOSED)
            else None
        )
        if existing_source is None:
            source_row = FindingSource(
                tenant_id=tid,
                finding_id=finding.id,
                connector_id=connector_id,
                source_asset_id=asset.id,
                source=source[:64],
                source_finding_id=normalized.source_finding_id[:255],
                source_severity=normalized.source_severity[:32],
                source_score=normalized.source_score,
                first_seen=normalized.first_seen,
                last_seen=normalized.last_seen,
                verified_fix_at=verified_fix_at,
                state=normalized.state.value,
                payload_sha256=normalized.payload_sha256,
            )
            self._session.add(source_row)
        else:
            existing_source.finding_id = finding.id
            existing_source.connector_id = connector_id
            existing_source.source_asset_id = asset.id
            existing_source.source_severity = normalized.source_severity[:32]
            existing_source.source_score = normalized.source_score
            existing_source.last_seen = max(existing_source.last_seen, normalized.last_seen)
            existing_source.verified_fix_at = verified_fix_at
            existing_source.state = normalized.state.value
            existing_source.payload_sha256 = normalized.payload_sha256
            existing_source.updated_at = datetime.now(UTC)
            self._session.add(existing_source)

        await self._session.flush()

        # Reconcile canonical Finding across ALL its FindingSource rows using tenant source priority
        identity_repo = IdentityRepository(self._session)
        source_priority = await identity_repo.get_tenant_source_priority_order(tenant_id=tid)
        all_sources_stmt = self._scoped_select(FindingSource, tid).where(
            FindingSource.finding_id == finding.id
        )
        all_sources = list((await self._session.execute(all_sources_stmt)).scalars().all())
        snapshots = [
            SourceObservation(
                source=row.source,
                source_finding_id=row.source_finding_id,
                state=row.state,
                severity=row.source_severity,
                first_seen=row.first_seen,
                last_seen=row.last_seen,
                verified_fix_at=row.verified_fix_at,
                source_score=row.source_score,
            )
            for row in all_sources
        ]
        reconciled = reconcile_finding_sources(
            snapshots,
            source_priority=source_priority,
            previous_status=prev_status,
        )
        finding.status = reconciled.status
        finding.severity = reconciled.severity
        finding.winning_source = reconciled.winning_source[:64]
        finding.scanner = reconciled.winning_source[:64]
        finding.seen_sources = list(reconciled.seen_sources)
        finding.has_source_conflict = reconciled.has_source_conflict
        finding.conflict_summary = reconciled.conflict_summary
        finding.first_seen_at = reconciled.first_seen_at
        finding.last_seen_at = reconciled.last_seen_at
        finding.reopened_count = prev_reopened + reconciled.reopened_increment
        finding.updated_at = datetime.now(UTC)
        self._session.add(finding)
        await self._session.flush()

        await EnrichmentRepository(self._session).recompute_findings_risk(
            tenant_id=tid,
            finding_ids={finding.id},
        )

        if reconciled.status == FindingStatus.FIXED.value and (
            finding_was_created or prev_status != FindingStatus.FIXED.value
        ):
            return "closed"
        if finding_was_created:
            return "new"
        return "updated"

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
        affected_finding_ids: set[UUID] = set()
        closed = 0
        for row in rows:
            row.state = FindingSourceState.CLOSED.value
            row.last_seen = now
            row.verified_fix_at = now
            row.updated_at = now
            self._session.add(row)
            affected_finding_ids.add(row.finding_id)
            closed += 1

        await self._session.flush()

        if affected_finding_ids:
            identity_repo = IdentityRepository(self._session)
            source_priority = await identity_repo.get_tenant_source_priority_order(tenant_id=tid)
            for finding_id in affected_finding_ids:
                finding_stmt = self._scoped_select(Finding, tid).where(Finding.id == finding_id)
                finding = (await self._session.execute(finding_stmt)).scalar_one_or_none()
                if finding is None:
                    continue
                all_sources_stmt = self._scoped_select(FindingSource, tid).where(
                    FindingSource.finding_id == finding.id
                )
                all_sources = list((await self._session.execute(all_sources_stmt)).scalars().all())
                snapshots = [
                    SourceObservation(
                        source=srow.source,
                        source_finding_id=srow.source_finding_id,
                        state=srow.state,
                        severity=srow.source_severity,
                        first_seen=srow.first_seen,
                        last_seen=srow.last_seen,
                        verified_fix_at=srow.verified_fix_at,
                        source_score=srow.source_score,
                    )
                    for srow in all_sources
                ]
                reconciled = reconcile_finding_sources(
                    snapshots,
                    source_priority=source_priority,
                    previous_status=finding.status,
                )
                finding.status = reconciled.status
                finding.severity = reconciled.severity
                finding.winning_source = reconciled.winning_source[:64]
                finding.scanner = reconciled.winning_source[:64]
                finding.seen_sources = list(reconciled.seen_sources)
                finding.has_source_conflict = reconciled.has_source_conflict
                finding.conflict_summary = reconciled.conflict_summary
                finding.first_seen_at = reconciled.first_seen_at
                finding.last_seen_at = reconciled.last_seen_at
                finding.reopened_count += reconciled.reopened_increment
                finding.updated_at = now
                self._session.add(finding)
            await self._session.flush()

        return closed

    # --- Tenant-Scoped Generic Connector Mapping Templates ---

    async def create_mapping_template(
        self,
        *,
        tenant_id: UUID,
        name: str,
        description: str | None,
        mode: str,
        vendor_hint: str | None,
        schema_version: str,
        definition: dict[str, Any],
        created_by_user_id: UUID | None,
    ) -> ConnectorMappingTemplate:
        tid = self._require_tenant_id(tenant_id)
        row = ConnectorMappingTemplate(
            tenant_id=tid,
            name=name.strip(),
            description=description.strip() if description else None,
            mode=mode.strip().lower(),
            vendor_hint=vendor_hint.strip() if vendor_hint else None,
            schema_version=schema_version.strip() or "1.0",
            definition=dict(definition),
            created_by_user_id=created_by_user_id,
        )
        self._session.add(row)
        await self._session.flush()
        return row

    async def get_mapping_template_by_id(
        self,
        *,
        tenant_id: UUID,
        template_id: UUID,
    ) -> ConnectorMappingTemplate | None:
        stmt = self._scoped_select(ConnectorMappingTemplate, tenant_id).where(
            ConnectorMappingTemplate.id == template_id
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_mapping_template_by_name(
        self,
        *,
        tenant_id: UUID,
        name: str,
    ) -> ConnectorMappingTemplate | None:
        stmt = self._scoped_select(ConnectorMappingTemplate, tenant_id).where(
            func.lower(ConnectorMappingTemplate.name) == name.strip().lower()
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def list_mapping_templates(
        self,
        *,
        tenant_id: UUID,
        mode_filter: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> tuple[list[ConnectorMappingTemplate], int, bool]:
        tid = self._require_tenant_id(tenant_id)
        filters: list[Any] = [ConnectorMappingTemplate.tenant_id == tid]
        if mode_filter:
            filters.append(ConnectorMappingTemplate.mode == mode_filter.strip().lower())

        total_stmt = select(func.count()).select_from(ConnectorMappingTemplate).where(*filters)
        total = int((await self._session.execute(total_stmt)).scalar_one())

        stmt = select(ConnectorMappingTemplate).where(*filters)
        if cursor:
            decoded = decode_cursor(
                cursor,
                expected_sort_by="created_at",
                expected_sort_dir="desc",
                value_type=datetime,
            )
            stmt = stmt.where(
                tuple_(ConnectorMappingTemplate.created_at, ConnectorMappingTemplate.id)
                < (decoded.sort_value, decoded.item_id)
            )

        stmt = stmt.order_by(
            desc(ConnectorMappingTemplate.created_at),
            desc(ConnectorMappingTemplate.id),
        ).limit(limit + 1)
        rows = list((await self._session.execute(stmt)).scalars().all())
        has_more = len(rows) > limit
        return rows[:limit], total, has_more

    async def delete_mapping_template(
        self,
        *,
        tenant_id: UUID,
        template_id: UUID,
    ) -> bool:
        row = await self.get_mapping_template_by_id(
            tenant_id=tenant_id,
            template_id=template_id,
        )
        if row is None:
            return False
        await self._session.delete(row)
        await self._session.flush()
        return True
