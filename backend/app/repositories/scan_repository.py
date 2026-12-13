from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import desc, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset import Asset
from app.models.scan import Finding, FindingStatus, Scan, Vulnerability


class ScanRepository:
    """Parameterized SQLAlchemy 2.0 repository for scans, vulnerabilities, and deduplicated findings."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create_scan(
        self,
        *,
        scan_id: UUID,
        organization_id: UUID,
        owner_team_id: UUID,
        uploaded_by_user_id: UUID | None,
        scanner: str,
        scan_type: str,
        default_environment: str,
        original_filename: str,
        stored_path: str,
        file_sha256: str,
        file_size_bytes: int,
    ) -> Scan:
        scan = Scan(
            id=scan_id,
            organization_id=organization_id,
            owner_team_id=owner_team_id,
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

    async def get_scan_by_id(self, scan_id: UUID) -> Scan | None:
        stmt = select(Scan).where(Scan.id == scan_id)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def list_scans(
        self,
        *,
        organization_id: UUID,
        team_scope: tuple[UUID, ...] | None = None,
        scanner: str | None = None,
        status: str | None = None,
        owner_team_id: UUID | None = None,
        page: int = 1,
        page_size: int = 20,
    ) -> tuple[list[Scan], int]:
        if team_scope is not None and len(team_scope) == 0:
            return [], 0

        filters: list[Any] = [Scan.organization_id == organization_id]
        if team_scope is not None:
            filters.append(Scan.owner_team_id.in_(team_scope))
        if scanner is not None:
            filters.append(Scan.scanner == scanner)
        if status is not None:
            filters.append(Scan.status == status)
        if owner_team_id is not None:
            filters.append(Scan.owner_team_id == owner_team_id)

        offset = (page - 1) * page_size
        stmt = (
            select(Scan)
            .where(*filters)
            .order_by(desc(Scan.created_at), desc(Scan.id))
            .limit(page_size)
            .offset(offset)
        )
        count_stmt = select(func.count()).select_from(Scan).where(*filters)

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
        organization_id: UUID,
        name: str,
        hostname: str | None,
        ip: str | None,
    ) -> Asset | None:
        """Match an active organization asset by name, hostname, or IP address."""
        predicates: list[Any] = [func.lower(Asset.name) == name.strip().lower()]
        if hostname:
            predicates.append(func.lower(Asset.hostname) == hostname.strip().lower())
        if ip:
            predicates.append(Asset.ip == ip.strip())

        stmt = (
            select(Asset)
            .where(
                Asset.organization_id == organization_id,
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
        organization_id: UUID,
        external_id: str,
        title: str,
        severity: str,
        description: str | None,
        cvss_score: float | None,
        cwe_id: str | None,
        remediation: str | None,
        references: list[str],
    ) -> Vulnerability:
        stmt = select(Vulnerability).where(
            Vulnerability.organization_id == organization_id,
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
            organization_id=organization_id,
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
        asset_id: UUID,
        vulnerability_id: UUID,
        scanner: str,
    ) -> Finding | None:
        stmt = select(Finding).where(
            Finding.asset_id == asset_id,
            Finding.vulnerability_id == vulnerability_id,
            Finding.scanner == scanner,
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def create_finding(
        self,
        *,
        organization_id: UUID,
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
        finding = Finding(
            organization_id=organization_id,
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
        organization_id: UUID,
        asset_ids: set[UUID],
        scanner: str,
        seen_finding_ids: set[UUID],
        scan_id: UUID,
    ) -> int:
        if not asset_ids:
            return 0

        now = datetime.now(UTC)
        active_statuses = (
            FindingStatus.OPEN.value,
            FindingStatus.REOPENED.value,
            FindingStatus.IN_PROGRESS.value,
        )
        filters: list[Any] = [
            Finding.organization_id == organization_id,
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
        organization_id: UUID,
        scan_id: UUID,
    ) -> list[tuple[Finding, Asset, Vulnerability]]:
        stmt = (
            select(Finding, Asset, Vulnerability)
            .join(Asset, Finding.asset_id == Asset.id)
            .join(Vulnerability, Finding.vulnerability_id == Vulnerability.id)
            .where(
                Finding.organization_id == organization_id,
                Finding.last_scan_id == scan_id,
            )
            .order_by(desc(Finding.last_seen_at), desc(Finding.id))
        )
        result = await self._session.execute(stmt)
        return [(row[0], row[1], row[2]) for row in result.all()]
