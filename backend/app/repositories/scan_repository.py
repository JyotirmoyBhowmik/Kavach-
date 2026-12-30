from __future__ import annotations

import hashlib
import ipaddress
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import and_, desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.pagination import decode_cursor
from app.models.asset import Asset
from app.models.connector import (
    AssetIdentifier,
    AssetIdentifierKind,
    FindingSource,
    FindingSourceState,
)
from app.models.remediation import FindingActivity, FindingVerification, TenantSlaPolicy
from app.models.scan import Finding, FindingStatus, Scan, Vulnerability
from app.repositories.base import TenantScopedRepository
from app.repositories.enrichment_repository import EnrichmentRepository
from app.repositories.identity_repository import IdentityRepository
from app.services.finding_workflow import (
    DEFAULT_SEVERITY_SLA_POLICY,
    SeveritySlaPolicy,
    compute_severity_sla_due,
)
from app.services.identity_engine import (
    IncomingAssetProfile,
    SourceObservation,
    evaluate_asset_match,
    extract_canonical_cve,
    reconcile_finding_sources,
)
from app.services.remediation_loop import (
    VerificationMethod,
    VerificationStatus,
    evaluate_verification_outcome,
)


class ScanRepository(TenantScopedRepository):
    """Tenant-scoped SQLAlchemy 2.0 repository for scans, vulnerabilities, and deduplicated findings."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    async def create_scan(
        self,
        *,
        scan_id: UUID,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        owner_group_id: UUID | None = None,
        owner_team_id: UUID | None = None,
        uploaded_by_user_id: UUID | None,
        scanner: str,
        scan_type: str,
        default_environment: str,
        original_filename: str,
        stored_path: str | None = None,
        file_sha256: str,
        file_size_bytes: int,
    ) -> Scan:
        tid = self._require_tenant_id(tenant_id or organization_id)
        gid = owner_group_id or owner_team_id
        if gid is None:
            raise ValueError("owner_group_id is required when creating a scan.")

        scan = Scan(
            id=scan_id,
            tenant_id=tid,
            owner_group_id=gid,
            uploaded_by_user_id=uploaded_by_user_id,
            scanner=scanner,
            scan_type=scan_type,
            default_environment=default_environment,
            status="queued",
            original_filename=original_filename,
            stored_path=stored_path,
            file_sha256=file_sha256,
            file_size_bytes=file_size_bytes,
            error_log=[],
        )
        self._session.add(scan)
        await self._session.flush()
        return scan

    async def get_scan_by_id(self, *, tenant_id: UUID, scan_id: UUID) -> Scan | None:
        stmt = self._scoped_select(Scan, tenant_id).where(Scan.id == scan_id)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def list_scans(
        self,
        *,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        group_scope: tuple[UUID, ...] | None = None,
        team_scope: tuple[UUID, ...] | None = None,
        scanner: str | None = None,
        status: str | None = None,
        owner_group_id: UUID | None = None,
        owner_team_id: UUID | None = None,
        page: int = 1,
        page_size: int = 20,
        cursor: str | None = None,
    ) -> tuple[list[Scan], int]:
        tid = self._require_tenant_id(tenant_id or organization_id)
        effective_scope = group_scope if group_scope is not None else team_scope
        if effective_scope is not None and len(effective_scope) == 0:
            return [], 0

        resolved_owner_group = owner_group_id or owner_team_id

        base_filters: list[Any] = [Scan.tenant_id == tid]
        if effective_scope is not None:
            base_filters.append(Scan.owner_group_id.in_(effective_scope))
        if scanner is not None:
            base_filters.append(Scan.scanner == scanner)
        if status is not None:
            base_filters.append(Scan.status == status)
        if resolved_owner_group is not None:
            base_filters.append(Scan.owner_group_id == resolved_owner_group)

        query_filters = list(base_filters)
        if cursor is not None:
            decoded = decode_cursor(
                cursor,
                expected_sort_by="created_at",
                expected_sort_dir="desc",
                value_type=datetime,
            )
            query_filters.append(
                or_(
                    Scan.created_at < decoded.sort_value,
                    and_(Scan.created_at == decoded.sort_value, Scan.id < decoded.item_id),
                )
            )
            stmt = (
                select(Scan)
                .where(*query_filters)
                .order_by(desc(Scan.created_at), desc(Scan.id))
                .limit(page_size + 1)
            )
        else:
            offset = (page - 1) * page_size
            stmt = (
                select(Scan)
                .where(*query_filters)
                .order_by(desc(Scan.created_at), desc(Scan.id))
                .limit(page_size + 1)
                .offset(offset)
            )
        count_stmt = select(func.count()).select_from(Scan).where(*base_filters)

        rows_res = await self._session.execute(stmt)
        total_res = await self._session.execute(count_stmt)
        return list(rows_res.scalars().all()), int(total_res.scalar_one())

    async def save_scan(self, scan: Scan) -> Scan:
        scan.updated_at = datetime.now(UTC)
        self._session.add(scan)
        await self._session.flush()
        return scan

    async def find_matching_asset(
        self,
        *,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        name: str,
        hostname: str | None,
        ip: str | None,
    ) -> Asset | None:
        """Match an active tenant asset using confidence-ordered identity resolution."""
        tid = self._require_tenant_id(tenant_id or organization_id)
        identity_repo = IdentityRepository(self._session)
        identifiers: list[tuple[str, str]] = []
        if hostname and hostname.strip():
            identifiers.append((AssetIdentifierKind.HOSTNAME.value, hostname.strip()))
            if "." in hostname.strip():
                identifiers.append((AssetIdentifierKind.FQDN.value, hostname.strip()))
        if ip and ip.strip():
            identifiers.append((AssetIdentifierKind.IP.value, ip.strip()))

        profiles = await identity_repo.list_active_asset_profiles(tenant_id=tid)
        decision = evaluate_asset_match(
            IncomingAssetProfile(
                name=name.strip(),
                source="upload",
                hostname=hostname.strip() if hostname else None,
                ip=ip.strip() if ip else None,
                identifiers=tuple(identifiers),
            ),
            profiles,
        )
        if decision.auto_merge and decision.matched_asset_id is not None:
            stmt = self._scoped_select(Asset, tid).where(
                Asset.id == decision.matched_asset_id,
                Asset.deleted_at.is_(None),
            )
            return (await self._session.execute(stmt)).scalar_one_or_none()
        return None

    async def resolve_or_create_upload_asset(
        self,
        *,
        tenant_id: UUID,
        owner_group_id: UUID,
        source: str,
        name: str,
        asset_type: str,
        hostname: str | None,
        ip: str | None,
        environment: str,
        tags: dict[str, Any],
    ) -> tuple[Asset, bool]:
        """Resolve an uploaded scan asset via confidence-ordered matching, flagging low-confidence IP-only matches."""
        tid = self._require_tenant_id(tenant_id)
        identity_repo = IdentityRepository(self._session)

        ident_pairs: list[tuple[str, str]] = []
        if hostname and hostname.strip():
            hval = hostname.strip()
            ident_pairs.append((AssetIdentifierKind.HOSTNAME.value, hval))
            if "." in hval:
                ident_pairs.append((AssetIdentifierKind.FQDN.value, hval))
        if ip and ip.strip():
            ident_pairs.append((AssetIdentifierKind.IP.value, ip.strip()))

        profiles = await identity_repo.list_active_asset_profiles(tenant_id=tid)
        decision = evaluate_asset_match(
            IncomingAssetProfile(
                name=name.strip()[:160],
                source=source,
                hostname=hostname.strip() if hostname else None,
                ip=ip.strip() if ip else None,
                identifiers=tuple(ident_pairs),
            ),
            profiles,
        )

        created = False
        asset: Asset | None = None
        if decision.auto_merge and decision.matched_asset_id is not None:
            stmt = self._scoped_select(Asset, tid).where(
                Asset.id == decision.matched_asset_id,
                Asset.deleted_at.is_(None),
            )
            asset = (await self._session.execute(stmt)).scalar_one_or_none()

        if asset is None:
            candidate_name = name.strip()[:160] or "unnamed-asset"
            clash_stmt = self._scoped_select(Asset, tid).where(
                Asset.deleted_at.is_(None),
                func.lower(Asset.name) == candidate_name.lower(),
            )
            if (await self._session.execute(clash_stmt)).scalar_one_or_none() is not None:
                suffix = f" ({source}-{datetime.now(UTC).strftime('%H%M%S%f')[-6:]})"
                candidate_name = f"{candidate_name[: 160 - len(suffix)]}{suffix}"

            asset = Asset(
                tenant_id=tid,
                owner_group_id=owner_group_id,
                name=candidate_name,
                type=asset_type,
                hostname=hostname.strip()[:255] if hostname else None,
                ip=ip.strip()[:45] if ip else None,
                environment=environment,
                criticality=3,
                internet_exposed=False,
                tags=dict(tags),
            )
            self._session.add(asset)
            await self._session.flush()
            created = True

            if (
                decision.flagged_candidate_asset_id is not None
                and decision.confidence_tier is not None
            ):
                await identity_repo.create_or_update_match_candidate(
                    tenant_id=tid,
                    source_asset_id=asset.id,
                    target_asset_id=decision.flagged_candidate_asset_id,
                    match_kind=decision.match_kind or "ip",
                    match_value=decision.match_value or "",
                    confidence_tier=decision.confidence_tier,
                    confidence_score=decision.confidence_score,
                    reason=decision.flagged_reason
                    or f"Low-confidence {decision.confidence_tier.value} match requires manual review.",
                    detected_source=source,
                )

        # Upsert asset_identifiers for the resolved or newly created asset
        for kind, val in ident_pairs:
            cleaned = val.strip()
            if not cleaned:
                continue
            existing_ident_stmt = self._scoped_select(AssetIdentifier, tid).where(
                AssetIdentifier.kind == kind,
                AssetIdentifier.value == cleaned,
                AssetIdentifier.source == source[:64],
            )
            existing_ident = (await self._session.execute(existing_ident_stmt)).scalar_one_or_none()
            if existing_ident is None:
                self._session.add(
                    AssetIdentifier(
                        tenant_id=tid,
                        asset_id=asset.id,
                        kind=kind,
                        value=cleaned[:512],
                        source=source[:64],
                    )
                )
            else:
                existing_ident.asset_id = asset.id
                existing_ident.updated_at = datetime.now(UTC)
                self._session.add(existing_ident)
        await self._session.flush()
        return asset, created

    async def upsert_vulnerability(
        self,
        *,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        external_id: str,
        title: str,
        severity: str,
        description: str | None,
        cvss_score: float | None,
        cwe_id: str | None,
        remediation: str | None,
        references: list[str],
    ) -> Vulnerability:
        tid = self._require_tenant_id(tenant_id or organization_id)
        stmt = self._scoped_select(Vulnerability, tid).where(
            Vulnerability.external_id == external_id,
        )
        result = await self._session.execute(stmt)
        existing = result.scalar_one_or_none()
        canonical_cve = extract_canonical_cve(external_id_hint=external_id)
        if existing is not None:
            if canonical_cve and not existing.cve_id:
                existing.cve_id = canonical_cve
            if not existing.description and description:
                existing.description = description
            if existing.cvss_score is None and cvss_score is not None:
                existing.cvss_score = cvss_score
            if not existing.cwe_id and cwe_id:
                existing.cwe_id = cwe_id
            if not existing.cwe and cwe_id:
                existing.cwe = cwe_id
            if not existing.remediation and remediation:
                existing.remediation = remediation
            if references and not existing.references:
                existing.references = references
            existing.updated_at = datetime.now(UTC)
            self._session.add(existing)
            await self._session.flush()
            return existing

        vuln = Vulnerability(
            tenant_id=tid,
            external_id=external_id,
            cve_id=canonical_cve,
            title=title[:300],
            severity=severity,
            description=description,
            cvss_score=cvss_score,
            cwe_id=cwe_id,
            cwe=cwe_id,
            remediation=remediation,
            references=references,
        )
        self._session.add(vuln)
        await self._session.flush()
        return vuln

    async def get_finding_by_dedup_key(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID,
        vulnerability_id: UUID,
        scanner: str | None = None,
    ) -> Finding | None:
        # Strictly one canonical Finding per (tenant_id, asset_id, vulnerability_id) across all sources
        _ = scanner
        stmt = self._scoped_select(Finding, tenant_id).where(
            Finding.asset_id == asset_id,
            Finding.vulnerability_id == vulnerability_id,
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def create_finding(
        self,
        *,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        asset_id: UUID,
        vulnerability_id: UUID,
        scanner: str,
        severity: str,
        port: int | None,
        protocol: str | None,
        location: str | None,
        evidence: str | None,
        seen_at: datetime,
        scan_id: UUID,
    ) -> Finding:
        tid = self._require_tenant_id(tenant_id or organization_id)
        finding = Finding(
            tenant_id=tid,
            asset_id=asset_id,
            vulnerability_id=vulnerability_id,
            scanner=scanner[:64],
            winning_source=scanner[:64],
            seen_sources=[scanner[:64]],
            has_source_conflict=False,
            conflict_summary=None,
            status=FindingStatus.OPEN.value,
            severity=severity,
            port=port,
            protocol=protocol,
            location=location,
            evidence=evidence,
            first_seen_at=seen_at,
            last_seen_at=seen_at,
            last_scan_id=scan_id,
            reopened_count=0,
        )
        self._session.add(finding)
        await self._session.flush()
        return finding

    async def upsert_upload_finding_source_and_reconcile(
        self,
        *,
        tenant_id: UUID,
        finding: Finding,
        source: str,
        source_finding_id: str,
        severity: str,
        seen_at: datetime,
        state: str = FindingSourceState.OPEN.value,
    ) -> Finding:
        """Record scan upload provenance in finding_sources and reconcile canonical finding state."""
        tid = self._require_tenant_id(tenant_id)
        payload_hash = hashlib.sha256(
            f"{source}|{source_finding_id}|{severity}|{state}".encode()
        ).hexdigest()

        stmt = self._scoped_select(FindingSource, tid).where(
            FindingSource.source == source[:64],
            FindingSource.source_finding_id == source_finding_id[:255],
        )
        existing_source = (await self._session.execute(stmt)).scalar_one_or_none()
        if existing_source is None:
            self._session.add(
                FindingSource(
                    tenant_id=tid,
                    finding_id=finding.id,
                    connector_id=None,
                    source_asset_id=finding.asset_id,
                    source=source[:64],
                    source_finding_id=source_finding_id[:255],
                    source_severity=severity[:32],
                    source_score=None,
                    first_seen=seen_at,
                    last_seen=seen_at,
                    verified_fix_at=(
                        seen_at
                        if state
                        in (FindingSourceState.FIXED.value, FindingSourceState.CLOSED.value)
                        else None
                    ),
                    state=state,
                    payload_sha256=payload_hash,
                )
            )
        else:
            existing_source.finding_id = finding.id
            existing_source.source_asset_id = finding.asset_id
            existing_source.source_severity = severity[:32]
            existing_source.last_seen = max(existing_source.last_seen, seen_at)
            existing_source.state = state
            existing_source.verified_fix_at = (
                seen_at
                if state in (FindingSourceState.FIXED.value, FindingSourceState.CLOSED.value)
                else None
            )
            existing_source.payload_sha256 = payload_hash
            existing_source.updated_at = datetime.now(UTC)
            self._session.add(existing_source)
        await self._session.flush()

        identity_repo = IdentityRepository(self._session)
        source_priority = await identity_repo.get_tenant_source_priority_order(tenant_id=tid)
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
        prev_status = finding.status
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
        finding.reopened_count += reconciled.reopened_increment
        finding.updated_at = datetime.now(UTC)

        is_regression = (
            prev_status in (FindingStatus.FIXED.value, FindingStatus.VERIFIED.value)
            and finding.status == FindingStatus.REOPENED.value
        )
        if is_regression:
            vuln = (
                await self._session.execute(
                    self._scoped_select(Vulnerability, tid).where(
                        Vulnerability.id == finding.vulnerability_id
                    )
                )
            ).scalar_one_or_none()
            asset = (
                await self._session.execute(
                    self._scoped_select(Asset, tid).where(Asset.id == finding.asset_id)
                )
            ).scalar_one_or_none()
            sla_row = (
                await self._session.execute(self._scoped_select(TenantSlaPolicy, tid))
            ).scalar_one_or_none()
            sla_policy = (
                SeveritySlaPolicy(
                    critical_days=int(sla_row.critical_days),
                    high_days=int(sla_row.high_days),
                    medium_days=int(sla_row.medium_days),
                    low_days=int(sla_row.low_days),
                    info_days=int(sla_row.info_days),
                    approaching_threshold_hours=int(sla_row.approaching_threshold_hours),
                    kev_sla_override=bool(sla_row.kev_sla_override),
                )
                if sla_row is not None
                else DEFAULT_SEVERITY_SLA_POLICY
            )
            eval_res = evaluate_verification_outcome(
                current_finding_status=prev_status,
                detected_in_observation=True,
                method=(
                    VerificationMethod.AGENTLESS_RESCAN.value
                    if source in ("nmap", "nuclei", "trivy")
                    else VerificationMethod.NEXT_SCAN.value
                ),
                cve_or_id=(
                    (vuln.cve_id or vuln.external_id) if vuln else str(finding.vulnerability_id)
                ),
                asset_name=asset.name if asset else str(finding.asset_id),
                evidence_details={
                    "scanner": source,
                    "source_finding_id": source_finding_id,
                    "scan_id": str(finding.last_scan_id) if finding.last_scan_id else None,
                },
                observed_at=seen_at,
            )
            finding.verified_at = None
            finding.verified_by_user_id = None
            finding.sla_approaching_notified_at = None
            finding.sla_breached_notified_at = None
            finding.verification_status = VerificationStatus.REGRESSED.value
            finding.verification_completed_at = seen_at
            finding.verification_evidence = dict(eval_res.evidence)
            finding.sla_due = compute_severity_sla_due(
                severity=finding.severity,
                first_seen_at=seen_at,
                status=finding.status,
                is_kev=bool(vuln.is_kev) if vuln else False,
                kev_due_date=vuln.kev_due_date if vuln else None,
                policy=sla_policy,
            )
            open_verifs = (
                (
                    await self._session.execute(
                        select(FindingVerification).where(
                            FindingVerification.tenant_id == tid,
                            FindingVerification.finding_id == finding.id,
                            FindingVerification.status.in_(["scheduled", "verifying"]),
                        )
                    )
                )
                .scalars()
                .all()
            )
            for v in open_verifs:
                v.status = VerificationStatus.REGRESSED.value
                v.completed_at = seen_at
                v.evidence = dict(eval_res.evidence)
                v.updated_at = seen_at
                self._session.add(v)
            self._session.add(
                FindingActivity(
                    tenant_id=tid,
                    finding_id=finding.id,
                    actor_email=f"scanner+{source}@system.kavach",
                    event_type="regression_reopened",
                    from_status=prev_status,
                    to_status=FindingStatus.REOPENED.value,
                    summary=eval_res.summary,
                    details=eval_res.evidence,
                )
            )

        self._session.add(finding)
        await self._session.flush()

        await EnrichmentRepository(self._session).recompute_findings_risk(
            tenant_id=tid,
            finding_ids={finding.id},
        )
        return finding

    async def save_finding(self, finding: Finding) -> Finding:
        finding.updated_at = datetime.now(UTC)
        self._session.add(finding)
        await self._session.flush()
        return finding

    async def mark_unseen_findings_possibly_fixed(
        self,
        *,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        asset_ids: set[UUID],
        scanner: str,
        seen_finding_ids: set[UUID],
        scan_id: UUID,
    ) -> int:
        tid = self._require_tenant_id(tenant_id or organization_id)
        if not asset_ids:
            return 0

        now = datetime.now(UTC)
        active_statuses = (
            FindingStatus.OPEN.value,
            FindingStatus.REOPENED.value,
            FindingStatus.IN_PROGRESS.value,
        )
        # Find active findings on these assets that were reported by this scanner and unseen in the full scan
        fs_stmt = self._scoped_select(FindingSource, tid).where(
            FindingSource.source == scanner[:64],
            FindingSource.state.in_(
                (FindingSourceState.OPEN.value, FindingSourceState.REOPENED.value)
            ),
        )
        scanner_sources = list((await self._session.execute(fs_stmt)).scalars().all())
        candidate_finding_ids_from_sources = {fs.finding_id for fs in scanner_sources}

        filters: list[Any] = [
            Finding.tenant_id == tid,
            Finding.asset_id.in_(asset_ids),
            Finding.status.in_(active_statuses),
        ]
        if candidate_finding_ids_from_sources:
            filters.append(
                or_(
                    Finding.scanner == scanner,
                    Finding.id.in_(candidate_finding_ids_from_sources),
                )
            )
        else:
            filters.append(Finding.scanner == scanner)
        if seen_finding_ids:
            filters.append(Finding.id.notin_(seen_finding_ids))

        findings_stmt = select(Finding).where(*filters)
        candidate_findings = list((await self._session.execute(findings_stmt)).scalars().all())
        marked_count = 0
        for finding in candidate_findings:
            other_open_stmt = self._scoped_select(FindingSource, tid).where(
                FindingSource.finding_id == finding.id,
                FindingSource.source != scanner[:64],
                FindingSource.state.in_(
                    (FindingSourceState.OPEN.value, FindingSourceState.REOPENED.value)
                ),
            )
            other_open = (await self._session.execute(other_open_stmt)).scalars().first()
            if other_open is not None:
                # Another source still reports this finding open -> do NOT mark possibly_fixed
                continue
            finding.status = FindingStatus.POSSIBLY_FIXED.value
            finding.last_scan_id = scan_id
            finding.updated_at = now
            self._session.add(finding)
            marked_count += 1
        await self._session.flush()
        return marked_count

    async def resolve_targeted_asset_ids(
        self,
        *,
        tenant_id: UUID,
        cidrs: list[str] | tuple[str, ...] = (),
        hostnames: list[str] | tuple[str, ...] = (),
    ) -> set[UUID]:
        tid = self._require_tenant_id(tenant_id)
        networks = []
        for raw in cidrs:
            text = (raw or "").strip()
            if not text:
                continue
            try:
                networks.append(ipaddress.ip_network(text, strict=False))
            except ValueError:
                continue
        norm_hosts = {h.strip().lower().rstrip(".") for h in hostnames if h and h.strip()}
        if not networks and not norm_hosts:
            return set()

        stmt = self._scoped_select(Asset, tid).where(
            Asset.deleted_at.is_(None),
            Asset.merged_into_asset_id.is_(None),
        )
        assets = list((await self._session.execute(stmt)).scalars().all())
        matched: set[UUID] = set()
        for asset in assets:
            if asset.ip and networks:
                try:
                    ip_obj = ipaddress.ip_address(asset.ip.strip())
                    if any(ip_obj in net for net in networks):
                        matched.add(asset.id)
                        continue
                except ValueError:
                    pass
            if norm_hosts:
                candidates = {
                    (asset.hostname or "").strip().lower().rstrip("."),
                    (asset.name or "").strip().lower().rstrip("."),
                }
                if candidates & norm_hosts:
                    matched.add(asset.id)
        return matched

    async def reconcile_fixed_findings_after_scan(
        self,
        *,
        tenant_id: UUID,
        asset_ids: set[UUID],
        scanner: str,
        seen_finding_ids: set[UUID],
        scan_id: UUID,
        verification_job_id: UUID | None = None,
        now: datetime | None = None,
    ) -> int:
        """Auto-verify fixed findings on covered assets when they are absent from a fresh scan."""
        tid = self._require_tenant_id(tenant_id)
        if not asset_ids:
            return 0
        ts = now or datetime.now(UTC)

        filters: list[Any] = [
            Finding.tenant_id == tid,
            Finding.asset_id.in_(asset_ids),
            Finding.status == FindingStatus.FIXED.value,
        ]
        if seen_finding_ids:
            filters.append(Finding.id.notin_(seen_finding_ids))

        candidates = list(
            (await self._session.execute(select(Finding).where(*filters))).scalars().all()
        )
        verified_count = 0
        for finding in candidates:
            sources = list(
                (
                    await self._session.execute(
                        self._scoped_select(FindingSource, tid).where(
                            FindingSource.finding_id == finding.id
                        )
                    )
                )
                .scalars()
                .all()
            )
            scanner_matches = (
                finding.scanner == scanner
                or any(fs.source == scanner for fs in sources)
                or (
                    verification_job_id is not None
                    and finding.verification_scan_job_id == verification_job_id
                )
            )
            if not scanner_matches:
                continue

            for fs in sources:
                if fs.source == scanner and fs.state in (
                    FindingSourceState.OPEN.value,
                    FindingSourceState.REOPENED.value,
                ):
                    fs.state = FindingSourceState.FIXED.value
                    fs.verified_fix_at = ts
                    fs.last_seen = ts
                    fs.updated_at = ts
                    self._session.add(fs)

            other_active = [
                fs.source
                for fs in sources
                if fs.source != scanner
                and fs.state in (FindingSourceState.OPEN.value, FindingSourceState.REOPENED.value)
            ]
            vuln = (
                await self._session.execute(
                    self._scoped_select(Vulnerability, tid).where(
                        Vulnerability.id == finding.vulnerability_id
                    )
                )
            ).scalar_one_or_none()
            asset = (
                await self._session.execute(
                    self._scoped_select(Asset, tid).where(Asset.id == finding.asset_id)
                )
            ).scalar_one_or_none()

            method_used = (
                VerificationMethod.AGENTLESS_RESCAN.value
                if verification_job_id is not None
                else (finding.verification_method or VerificationMethod.NEXT_SCAN.value)
            )
            eval_res = evaluate_verification_outcome(
                current_finding_status=finding.status,
                detected_in_observation=False,
                other_active_sources=other_active,
                method=method_used,
                cve_or_id=(
                    (vuln.cve_id or vuln.external_id) if vuln else str(finding.vulnerability_id)
                ),
                asset_name=asset.name if asset else str(finding.asset_id),
                evidence_details={
                    "scanner": scanner,
                    "scan_id": str(scan_id),
                    "scan_job_id": str(verification_job_id) if verification_job_id else None,
                    "asset_id": str(finding.asset_id),
                },
                observed_at=ts,
            )
            if eval_res.outcome != "verified":
                continue

            prev_status = finding.status
            finding.status = FindingStatus.VERIFIED.value
            finding.verified_at = ts
            finding.sla_due = None
            finding.last_scan_id = scan_id
            finding.verification_status = VerificationStatus.VERIFIED.value
            finding.verification_method = method_used
            finding.verification_completed_at = ts
            finding.verification_evidence = dict(eval_res.evidence)
            finding.updated_at = ts
            self._session.add(finding)

            open_verifs = (
                (
                    await self._session.execute(
                        select(FindingVerification).where(
                            FindingVerification.tenant_id == tid,
                            FindingVerification.finding_id == finding.id,
                            FindingVerification.status.in_(["scheduled", "verifying"]),
                        )
                    )
                )
                .scalars()
                .all()
            )
            for v in open_verifs:
                v.status = VerificationStatus.VERIFIED.value
                v.completed_at = ts
                v.evidence = dict(eval_res.evidence)
                v.updated_at = ts
                self._session.add(v)

            self._session.add(
                FindingActivity(
                    tenant_id=tid,
                    finding_id=finding.id,
                    actor_email=f"scanner+{scanner}@system.kavach",
                    event_type="verification_passed",
                    from_status=prev_status,
                    to_status=FindingStatus.VERIFIED.value,
                    summary=eval_res.summary,
                    details=eval_res.evidence,
                )
            )
            verified_count += 1

        await self._session.flush()
        return verified_count

    async def list_findings_for_scan(
        self,
        *,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        scan_id: UUID,
    ) -> list[tuple[Finding, Asset, Vulnerability]]:
        tid = self._require_tenant_id(tenant_id or organization_id)
        stmt = (
            select(Finding, Asset, Vulnerability)
            .join(Asset, (Finding.tenant_id == Asset.tenant_id) & (Finding.asset_id == Asset.id))
            .join(
                Vulnerability,
                (Finding.tenant_id == Vulnerability.tenant_id)
                & (Finding.vulnerability_id == Vulnerability.id),
            )
            .where(
                Finding.tenant_id == tid,
                Finding.last_scan_id == scan_id,
            )
            .order_by(desc(Finding.last_seen_at), desc(Finding.id))
        )
        result = await self._session.execute(stmt)
        return [(row[0], row[1], row[2]) for row in result.all()]
