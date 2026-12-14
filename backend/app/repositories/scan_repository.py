from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import and_, desc, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.pagination import decode_cursor
from app.models.asset import Asset
from app.models.scan import Finding, FindingStatus, Scan, Vulnerability
from app.repositories.base import TenantScopedRepository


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
        """Match an active tenant asset by name, hostname, or IP address."""
        tid = self._require_tenant_id(tenant_id or organization_id)
        predicates: list[Any] = [func.lower(Asset.name) == name.strip().lower()]
        if hostname:
            predicates.append(func.lower(Asset.hostname) == hostname.strip().lower())
        if ip:
            predicates.append(Asset.ip == ip.strip())

        stmt = (
            self._scoped_select(Asset, tid)
            .where(
                Asset.deleted_at.is_(None),
                or_(*predicates),
            )
            .limit(1)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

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
        if existing is not None:
            if not existing.description and description:
                existing.description = description
            if existing.cvss_score is None and cvss_score is not None:
                existing.cvss_score = cvss_score
            if not existing.cwe_id and cwe_id:
                existing.cwe_id = cwe_id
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
            title=title,
            severity=severity,
            description=description,
            cvss_score=cvss_score,
            cwe_id=cwe_id,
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
        scanner: str,
    ) -> Finding | None:
        stmt = self._scoped_select(Finding, tenant_id).where(
            Finding.asset_id == asset_id,
            Finding.vulnerability_id == vulnerability_id,
            Finding.scanner == scanner,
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
            scanner=scanner,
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
        filters: list[Any] = [
            Finding.tenant_id == tid,
            Finding.asset_id.in_(asset_ids),
            Finding.scanner == scanner,
            Finding.status.in_(active_statuses),
        ]
        if seen_finding_ids:
            filters.append(Finding.id.notin_(seen_finding_ids))

        stmt = (
            update(Finding)
            .where(*filters)
            .values(
                status=FindingStatus.POSSIBLY_FIXED.value,
                last_scan_id=scan_id,
                updated_at=now,
            )
            .returning(Finding.id)
        )
        result = await self._session.execute(stmt)
        return len(result.scalars().all())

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
