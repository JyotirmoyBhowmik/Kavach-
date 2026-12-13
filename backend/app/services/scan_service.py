from __future__ import annotations

import math
from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID, uuid4

from app.core.errors import AuthorizationError, KavachError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import Principal, Role, enforce_object_access_with_audit
from app.models.asset import Environment
from app.models.scan import FindingStatus, Scan, ScannerType, ScanStatus, ScanType, Severity
from app.repositories.asset_repository import AssetRepository
from app.repositories.audit_repository import AuditRepository
from app.repositories.iam_repository import IamRepository
from app.repositories.scan_repository import ScanRepository
from app.schemas.scan import (
    IngestedFindingSummary,
    ScanErrorEntryResponse,
    ScanFindingsResponse,
    ScanListResponse,
    ScanResponse,
)
from app.services.parsers import ParserRegistry, build_default_parser_registry
from app.services.scan_storage import ScanFileStorage, validate_scan_upload


class ScanTaskDispatcher(Protocol):
    """Abstraction over Celery .delay() so tests and workers remain decoupled."""

    def dispatch_scan_ingestion(self, scan_id: UUID) -> str: ...


class CeleryScanTaskDispatcher:
    """Production dispatcher sending scan IDs to the Celery worker queue."""

    def dispatch_scan_ingestion(self, scan_id: UUID) -> str:
        from app.workers.tasks import ingest_scan_task

        async_result = ingest_scan_task.delay(str(scan_id))
        return str(async_result.id)


def _scan_to_response(scan: Scan) -> ScanResponse:
    error_entries = [
        ScanErrorEntryResponse(
            record_index=int(entry.get("record_index", 0)),
            message=str(entry.get("message", "")),
            context=entry.get("context"),
        )
        for entry in (scan.error_log or [])
        if isinstance(entry, dict)
    ]
    return ScanResponse(
        id=scan.id,
        organization_id=scan.organization_id,
        owner_team_id=scan.owner_team_id,
        uploaded_by_user_id=scan.uploaded_by_user_id,
        scanner=ScannerType(scan.scanner),
        scan_type=ScanType(scan.scan_type),
        default_environment=Environment(scan.default_environment),
        status=ScanStatus(scan.status),
        original_filename=scan.original_filename,
        file_sha256=scan.file_sha256,
        file_size_bytes=scan.file_size_bytes,
        total_records=scan.total_records,
        new_count=scan.new_count,
        updated_count=scan.updated_count,
        reopened_count=scan.reopened_count,
        possibly_fixed_count=scan.possibly_fixed_count,
        failed_count=scan.failed_count,
        assets_created_count=scan.assets_created_count,
        error_log=error_entries,
        celery_task_id=scan.celery_task_id,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        created_at=scan.created_at,
        updated_at=scan.updated_at,
    )


class ScanService:
    """Coordinates safe scan upload, parser plugins, asset matching, and finding deduplication."""

    def __init__(
        self,
        *,
        scan_repo: ScanRepository,
        asset_repo: AssetRepository,
        iam_repo: IamRepository,
        audit_repo: AuditRepository,
        storage: ScanFileStorage,
        max_upload_bytes: int,
        parser_registry: ParserRegistry | None = None,
        task_dispatcher: ScanTaskDispatcher | None = None,
    ) -> None:
        self._scan_repo = scan_repo
        self._asset_repo = asset_repo
        self._iam_repo = iam_repo
        self._audit_repo = audit_repo
        self._storage = storage
        self._max_upload_bytes = max_upload_bytes
        self._parsers = parser_registry or build_default_parser_registry()
        self._dispatcher = task_dispatcher or CeleryScanTaskDispatcher()

    async def upload_scan(
        self,
        *,
        filename: str | None,
        raw_bytes: bytes,
        scanner: ScannerType,
        owner_team_id: UUID,
        scan_type: ScanType,
        default_environment: Environment,
        principal: Principal,
        ip_address: str | None = None,
    ) -> ScanResponse:
        await self._verify_team_write_access(
            owner_team_id=owner_team_id,
            principal=principal,
            ip_address=ip_address,
        )

        safe_name, ext = validate_scan_upload(
            filename=filename,
            raw_bytes=raw_bytes,
            scanner=scanner,
            max_bytes=self._max_upload_bytes,
        )

        scan_id = uuid4()
        stored = self._storage.save(
            organization_id=principal.organization_id,
            scan_id=scan_id,
            original_filename=safe_name,
            extension=ext,
            raw_bytes=raw_bytes,
        )

        scan = await self._scan_repo.create_scan(
            scan_id=scan_id,
            organization_id=principal.organization_id,
            owner_team_id=owner_team_id,
            uploaded_by_user_id=principal.user_id,
            scanner=scanner.value,
            scan_type=scan_type.value,
            default_environment=default_environment.value,
            original_filename=stored.original_filename,
            stored_path=stored.stored_path,
            file_sha256=stored.sha256,
            file_size_bytes=stored.size_bytes,
        )

        task_id = self._dispatcher.dispatch_scan_ingestion(scan.id)
        scan.celery_task_id = task_id
        await self._scan_repo.save_scan(scan)

        await self._audit_repo.create_event(
            organization_id=principal.organization_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="scan.uploaded",
            target_type="scan",
            target_id=str(scan.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "scanner": scanner.value,
                "scan_type": scan_type.value,
                "owner_team_id": str(owner_team_id),
                "filename": stored.original_filename,
                "sha256": stored.sha256,
                "size_bytes": stored.size_bytes,
                "celery_task_id": task_id,
            },
        )
        return _scan_to_response(scan)

    async def process_scan(self, scan_id: UUID) -> ScanResponse:
        """Execute parsing, asset matching/creation, finding deduplication, and reconciliation."""
        scan = await self._scan_repo.get_scan_by_id(scan_id)
        if scan is None:
            raise NotFoundError("Scan record not found.")

        now = datetime.now(UTC)
        scan.status = ScanStatus.PROCESSING.value
        scan.started_at = now
        await self._scan_repo.save_scan(scan)

        try:
            raw_bytes = self._storage.read(scan.stored_path)
            plugin = self._parsers.get(ScannerType(scan.scanner))
            parsed = plugin.parse(raw_bytes)
        except KavachError as exc:
            scan.status = ScanStatus.FAILED.value
            scan.failed_count = 1
            scan.error_log = [{"record_index": 0, "message": exc.message, "context": exc.code}]
            scan.completed_at = datetime.now(UTC)
            await self._scan_repo.save_scan(scan)
            await self._record_scan_processed_audit(scan, outcome="failure")
            return _scan_to_response(scan)
        except Exception as exc:
            scan.status = ScanStatus.FAILED.value
            scan.failed_count = 1
            scan.error_log = [
                {"record_index": 0, "message": f"Unexpected ingestion error: {exc}", "context": None}
            ]
            scan.completed_at = datetime.now(UTC)
            await self._scan_repo.save_scan(scan)
            await self._record_scan_processed_audit(scan, outcome="failure")
            return _scan_to_response(scan)

        error_log = [entry.to_dict() for entry in parsed.errors]
        assets_created_count = 0
        scanned_asset_ids: set[UUID] = set()
        asset_cache: dict[str, UUID] = {}

        async def resolve_or_create_asset(asset_ref: Any) -> UUID:
            nonlocal assets_created_count
            cache_key = f"{asset_ref.name.lower()}|{asset_ref.hostname or ''}|{asset_ref.ip or ''}"
            if cache_key in asset_cache:
                return asset_cache[cache_key]

            existing_asset = await self._scan_repo.find_matching_asset(
                organization_id=scan.organization_id,
                name=asset_ref.name,
                hostname=asset_ref.hostname,
                ip=asset_ref.ip,
            )
            if existing_asset is not None:
                asset_cache[cache_key] = existing_asset.id
                scanned_asset_ids.add(existing_asset.id)
                return existing_asset.id

            created_asset = await self._asset_repo.create_asset(
                organization_id=scan.organization_id,
                owner_team_id=scan.owner_team_id,
                name=asset_ref.name,
                asset_type=asset_ref.asset_type.value,
                hostname=asset_ref.hostname,
                ip=asset_ref.ip,
                environment=(
                    asset_ref.environment.value
                    if asset_ref.environment is not None
                    else scan.default_environment
                ),
                criticality=3,
                internet_exposed=False,
                tags=dict(asset_ref.tags),
            )
            assets_created_count += 1
            asset_cache[cache_key] = created_asset.id
            scanned_asset_ids.add(created_asset.id)
            return created_asset.id

        # Ensure even scanned hosts with zero vulnerabilities are tracked for full-scan reconciliation
        for scanned_ref in parsed.scanned_assets:
            await resolve_or_create_asset(scanned_ref)

        new_count = 0
        updated_count = 0
        reopened_count = 0
        seen_finding_ids: set[UUID] = set()
        seen_dedup_keys: set[tuple[UUID, UUID, str]] = set()
        ingest_timestamp = datetime.now(UTC)

        for record in parsed.findings:
            try:
                asset_id = await resolve_or_create_asset(record.asset)
                vuln = await self._scan_repo.upsert_vulnerability(
                    organization_id=scan.organization_id,
                    external_id=record.vulnerability_external_id,
                    title=record.title,
                    severity=record.severity.value,
                    description=record.description,
                    cvss_score=record.cvss_score,
                    cwe_id=record.cwe_id,
                    remediation=record.remediation,
                    references=list(record.references),
                )

                dedup_key = (asset_id, vuln.id, scan.scanner)
                if dedup_key in seen_dedup_keys:
                    # Deduplicate duplicate occurrences within the same scan artifact
                    continue
                seen_dedup_keys.add(dedup_key)

                existing_finding = await self._scan_repo.get_finding_by_dedup_key(
                    asset_id=asset_id,
                    vulnerability_id=vuln.id,
                    scanner=scan.scanner,
                )
                if existing_finding is None:
                    created_finding = await self._scan_repo.create_finding(
                        organization_id=scan.organization_id,
                        asset_id=asset_id,
                        vulnerability_id=vuln.id,
                        scanner=scan.scanner,
                        severity=record.severity.value,
                        port=record.port,
                        protocol=record.protocol,
                        location=record.location,
                        evidence=record.evidence,
                        seen_at=ingest_timestamp,
                        scan_id=scan.id,
                    )
                    seen_finding_ids.add(created_finding.id)
                    new_count += 1
                else:
                    existing_finding.last_seen_at = ingest_timestamp
                    existing_finding.last_scan_id = scan.id
                    existing_finding.severity = record.severity.value
                    if record.port is not None:
                        existing_finding.port = record.port
                    if record.protocol is not None:
                        existing_finding.protocol = record.protocol
                    if record.location is not None:
                        existing_finding.location = record.location
                    if record.evidence is not None:
                        existing_finding.evidence = record.evidence

                    if existing_finding.status == FindingStatus.FIXED.value:
                        existing_finding.status = FindingStatus.REOPENED.value
                        existing_finding.reopened_count += 1
                        reopened_count += 1
                    else:
                        if existing_finding.status == FindingStatus.POSSIBLY_FIXED.value:
                            existing_finding.status = FindingStatus.OPEN.value
                        updated_count += 1

                    await self._scan_repo.save_finding(existing_finding)
                    seen_finding_ids.add(existing_finding.id)
            except Exception as exc:
                error_log.append(
                    {
                        "record_index": record.record_index,
                        "message": f"Failed to persist finding: {exc}",
                        "context": record.vulnerability_external_id,
                    }
                )

        possibly_fixed_count = 0
        if scan.scan_type == ScanType.FULL.value and scanned_asset_ids:
            possibly_fixed_count = await self._scan_repo.mark_unseen_findings_possibly_fixed(
                organization_id=scan.organization_id,
                asset_ids=scanned_asset_ids,
                scanner=scan.scanner,
                seen_finding_ids=seen_finding_ids,
                scan_id=scan.id,
            )

        failed_count = len(error_log)
        total_records = len(parsed.findings) + len(parsed.errors)

        if failed_count == 0:
            final_status = ScanStatus.COMPLETED
        elif new_count + updated_count + reopened_count > 0:
            final_status = ScanStatus.COMPLETED_WITH_ERRORS
        else:
            final_status = ScanStatus.FAILED

        scan.status = final_status.value
        scan.total_records = total_records
        scan.new_count = new_count
        scan.updated_count = updated_count
        scan.reopened_count = reopened_count
        scan.possibly_fixed_count = possibly_fixed_count
        scan.failed_count = failed_count
        scan.assets_created_count = assets_created_count
        scan.error_log = error_log
        scan.completed_at = datetime.now(UTC)
        await self._scan_repo.save_scan(scan)

        await self._record_scan_processed_audit(
            scan,
            outcome="failure" if final_status == ScanStatus.FAILED else "success",
        )
        return _scan_to_response(scan)

    async def list_scans(
        self,
        *,
        principal: Principal,
        scanner: ScannerType | None = None,
        status: ScanStatus | None = None,
        owner_team_id: UUID | None = None,
        page: int = 1,
        page_size: int = 20,
    ) -> ScanListResponse:
        team_scope = None if principal.role in (Role.ADMIN, Role.AUDITOR) else principal.team_ids
        rows, total = await self._scan_repo.list_scans(
            organization_id=principal.organization_id,
            team_scope=team_scope,
            scanner=scanner.value if scanner else None,
            status=status.value if status else None,
            owner_team_id=owner_team_id,
            page=page,
            page_size=page_size,
        )
        total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1
        return ScanListResponse(
            items=[_scan_to_response(row) for row in rows],
            total=total,
            page=page,
            page_size=page_size,
            total_pages=total_pages,
        )

    async def get_scan(
        self,
        *,
        scan_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> ScanResponse:
        scan = await self._scan_repo.get_scan_by_id(scan_id)
        if scan is None:
            raise NotFoundError("Scan record not found.")

        await enforce_object_access_with_audit(
            principal,
            scan,
            target_type="scan",
            target_id=str(scan_id),
            record_denial=self._audit_repo.create_event,
            ip_address=ip_address,
        )
        return _scan_to_response(scan)

    async def list_scan_findings(
        self,
        *,
        scan_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> ScanFindingsResponse:
        scan = await self._scan_repo.get_scan_by_id(scan_id)
        if scan is None:
            raise NotFoundError("Scan record not found.")

        await enforce_object_access_with_audit(
            principal,
            scan,
            target_type="scan",
            target_id=str(scan_id),
            record_denial=self._audit_repo.create_event,
            ip_address=ip_address,
        )

        rows = await self._scan_repo.list_findings_for_scan(
            organization_id=scan.organization_id,
            scan_id=scan.id,
        )
        items = [
            IngestedFindingSummary(
                id=finding.id,
                asset_id=asset.id,
                asset_name=asset.name,
                vulnerability_id=vuln.id,
                vulnerability_external_id=vuln.external_id,
                title=vuln.title,
                scanner=ScannerType(finding.scanner),
                status=FindingStatus(finding.status),
                severity=Severity(finding.severity),
                port=finding.port,
                protocol=finding.protocol,
                location=finding.location,
                first_seen_at=finding.first_seen_at,
                last_seen_at=finding.last_seen_at,
                reopened_count=finding.reopened_count,
            )
            for finding, asset, vuln in rows
        ]
        return ScanFindingsResponse(scan_id=scan.id, items=items, total=len(items))

    async def _record_scan_processed_audit(self, scan: Scan, *, outcome: str) -> None:
        await self._audit_repo.create_event(
            organization_id=scan.organization_id,
            actor_user_id=scan.uploaded_by_user_id,
            actor_email=None,
            action="scan.processed",
            target_type="scan",
            target_id=str(scan.id),
            request_id=request_id_ctx.get(),
            ip_address=None,
            outcome=outcome,
            details={
                "scanner": scan.scanner,
                "status": scan.status,
                "new_count": scan.new_count,
                "updated_count": scan.updated_count,
                "reopened_count": scan.reopened_count,
                "possibly_fixed_count": scan.possibly_fixed_count,
                "failed_count": scan.failed_count,
                "assets_created_count": scan.assets_created_count,
            },
        )

    async def _verify_team_write_access(
        self,
        *,
        owner_team_id: UUID,
        principal: Principal,
        ip_address: str | None,
    ) -> None:
        team = await self._iam_repo.get_team_by_id(owner_team_id)
        if team is None or team.organization_id != principal.organization_id:
            if team is not None and team.organization_id != principal.organization_id:
                await self._audit_repo.create_event(
                    organization_id=principal.organization_id,
                    actor_user_id=principal.user_id,
                    actor_email=principal.email,
                    action="permission.denied",
                    target_type="team",
                    target_id=str(owner_team_id),
                    request_id=request_id_ctx.get(),
                    ip_address=ip_address,
                    outcome="denied",
                    details={"reason": "cross_organization_idor", "caller_role": principal.role.value},
                )
                raise AuthorizationError("Cannot upload scans for a team outside your organization.")
            raise NotFoundError("Owner team was not found in your organization.")

        if principal.role != Role.ADMIN and owner_team_id not in principal.team_ids:
            await self._audit_repo.create_event(
                organization_id=principal.organization_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                action="permission.denied",
                target_type="team",
                target_id=str(owner_team_id),
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="denied",
                details={"reason": "cross_team_idor", "caller_role": principal.role.value},
            )
            raise AuthorizationError("You can only upload scans for your assigned teams.")
