from __future__ import annotations

import math
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from app.core.errors import AuthorizationError, KavachError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.pagination import encode_cursor
from app.core.security import Principal, enforce_object_access_with_audit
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
from app.services.identity_engine import (
    canonical_vulnerability_external_id,
    format_seen_by_label,
)
from app.services.jobs import (
    InlineScanTaskDispatcher,
    ScanTaskDispatcher,
)
from app.services.parsers import ParserRegistry, build_default_parser_registry
from app.services.scan_storage import validate_scan_upload


def _scan_to_response(scan: Scan) -> ScanResponse:
    tenant_id = getattr(scan, "tenant_id", None) or scan.organization_id
    owner_group_id = getattr(scan, "owner_group_id", None) or scan.owner_team_id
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
        tenant_id=tenant_id,
        organization_id=tenant_id,
        owner_group_id=owner_group_id,
        owner_team_id=owner_group_id,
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
    """Tenant-scoped in-memory scan validation, parser plugins, asset matching, and finding deduplication."""

    def __init__(
        self,
        *,
        scan_repo: ScanRepository,
        asset_repo: AssetRepository,
        iam_repo: IamRepository,
        audit_repo: AuditRepository,
        max_upload_bytes: int,
        parser_registry: ParserRegistry | None = None,
        task_dispatcher: ScanTaskDispatcher | None = None,
    ) -> None:
        self._scan_repo = scan_repo
        self._asset_repo = asset_repo
        self._iam_repo = iam_repo
        self._audit_repo = audit_repo
        self._max_upload_bytes = max_upload_bytes
        self._parsers = parser_registry or build_default_parser_registry()
        self._dispatcher = task_dispatcher or InlineScanTaskDispatcher()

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
        targeted_asset_ids: set[UUID] | None = None,
        verification_job_id: UUID | None = None,
    ) -> ScanResponse:
        await self._verify_group_write_access(
            owner_group_id=owner_team_id,
            principal=principal,
            ip_address=ip_address,
        )

        validated = validate_scan_upload(
            filename=filename,
            raw_bytes=raw_bytes,
            scanner=scanner,
            max_bytes=self._max_upload_bytes,
        )

        scan_id = uuid4()
        scan = await self._scan_repo.create_scan(
            scan_id=scan_id,
            tenant_id=principal.tenant_id,
            owner_group_id=owner_team_id,
            uploaded_by_user_id=principal.user_id,
            scanner=scanner.value,
            scan_type=scan_type.value,
            default_environment=default_environment.value,
            original_filename=validated.original_filename,
            stored_path=None,
            file_sha256=validated.sha256,
            file_size_bytes=validated.size_bytes,
        )

        async def _tenant_bound_runner(sid: UUID, payload_bytes: bytes) -> Any:
            return await self.process_scan(
                sid,
                payload_bytes,
                tenant_id=principal.tenant_id,
                targeted_asset_ids=targeted_asset_ids,
                verification_job_id=verification_job_id,
            )

        dispatch = await self._dispatcher.dispatch_scan_ingestion(
            scan.id,
            raw_bytes=raw_bytes,
            runner=_tenant_bound_runner,
        )
        scan.celery_task_id = dispatch.job_id
        await self._scan_repo.save_scan(scan)

        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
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
                "owner_group_id": str(owner_team_id),
                "filename": validated.original_filename,
                "sha256": validated.sha256,
                "size_bytes": validated.size_bytes,
                "jobs_mode": dispatch.mode,
                "celery_task_id": dispatch.job_id,
            },
        )
        return _scan_to_response(scan)

    async def process_scan(
        self,
        scan_id: UUID,
        raw_bytes: bytes | None = None,
        *,
        tenant_id: UUID,
        targeted_asset_ids: set[UUID] | None = None,
        verification_job_id: UUID | None = None,
    ) -> ScanResponse:
        """Parse validated scan bytes in memory and persist normalized assets and findings inside tenant_id."""
        scan = await self._scan_repo.get_scan_by_id(tenant_id=tenant_id, scan_id=scan_id)
        if scan is None:
            raise NotFoundError("Scan record not found.")

        now = datetime.now(UTC)
        scan.status = ScanStatus.PROCESSING.value
        scan.started_at = now
        await self._scan_repo.save_scan(scan)

        try:
            if raw_bytes is None:
                raise KavachError(
                    code="SCAN_PAYLOAD_UNAVAILABLE",
                    message=(
                        "Raw scan bytes are not stored on local disk. "
                        "Use JOBS_MODE=inline or configure external object storage for async workers."
                    ),
                    status_code=422,
                )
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
                {
                    "record_index": 0,
                    "message": f"Unexpected ingestion error: {exc}",
                    "context": None,
                }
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

            env_val = (
                asset_ref.environment.value
                if asset_ref.environment is not None
                else scan.default_environment
            )
            if hasattr(self._scan_repo, "resolve_or_create_upload_asset"):
                resolved_asset, was_created = await self._scan_repo.resolve_or_create_upload_asset(
                    tenant_id=scan.tenant_id,
                    owner_group_id=scan.owner_group_id,
                    source=scan.scanner,
                    name=asset_ref.name,
                    asset_type=asset_ref.asset_type.value,
                    hostname=asset_ref.hostname,
                    ip=asset_ref.ip,
                    environment=env_val,
                    tags=dict(asset_ref.tags),
                )
                if was_created:
                    assets_created_count += 1
                asset_cache[cache_key] = resolved_asset.id
                scanned_asset_ids.add(resolved_asset.id)
                return resolved_asset.id

            existing_asset = await self._scan_repo.find_matching_asset(
                tenant_id=scan.tenant_id,
                name=asset_ref.name,
                hostname=asset_ref.hostname,
                ip=asset_ref.ip,
            )
            if existing_asset is not None:
                asset_cache[cache_key] = existing_asset.id
                scanned_asset_ids.add(existing_asset.id)
                return existing_asset.id

            created_asset = await self._asset_repo.create_asset(
                tenant_id=scan.tenant_id,
                owner_group_id=scan.owner_group_id,
                name=asset_ref.name,
                asset_type=asset_ref.asset_type.value,
                hostname=asset_ref.hostname,
                ip=asset_ref.ip,
                environment=env_val,
                criticality=3,
                internet_exposed=False,
                tags=dict(asset_ref.tags),
            )
            assets_created_count += 1
            asset_cache[cache_key] = created_asset.id
            scanned_asset_ids.add(created_asset.id)
            return created_asset.id

        for scanned_ref in parsed.scanned_assets:
            await resolve_or_create_asset(scanned_ref)

        new_count = 0
        updated_count = 0
        reopened_count = 0
        seen_finding_ids: set[UUID] = set()
        seen_dedup_keys: set[tuple[UUID, UUID]] = set()
        ingest_timestamp = datetime.now(UTC)

        for record in parsed.findings:
            try:
                asset_id = await resolve_or_create_asset(record.asset)
                canonical_ext_id = canonical_vulnerability_external_id(
                    source=scan.scanner,
                    source_finding_id=record.vulnerability_external_id,
                    cve_list=list(record.references),
                    external_id_hint=record.vulnerability_external_id,
                )
                refs = list(record.references)
                if (
                    record.vulnerability_external_id
                    and record.vulnerability_external_id != canonical_ext_id
                    and record.vulnerability_external_id not in refs
                ):
                    refs.append(record.vulnerability_external_id)

                vuln = await self._scan_repo.upsert_vulnerability(
                    tenant_id=scan.tenant_id,
                    external_id=canonical_ext_id,
                    title=record.title,
                    severity=record.severity.value,
                    description=record.description,
                    cvss_score=record.cvss_score,
                    cwe_id=record.cwe_id,
                    remediation=record.remediation,
                    references=refs,
                )

                dedup_key = (asset_id, vuln.id)
                if dedup_key in seen_dedup_keys:
                    continue
                seen_dedup_keys.add(dedup_key)

                existing_finding = await self._scan_repo.get_finding_by_dedup_key(
                    tenant_id=scan.tenant_id,
                    asset_id=asset_id,
                    vulnerability_id=vuln.id,
                    scanner=scan.scanner,
                )
                source_finding_id = f"{asset_id}:{record.vulnerability_external_id}"
                if existing_finding is None:
                    created_finding = await self._scan_repo.create_finding(
                        tenant_id=scan.tenant_id,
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
                    if hasattr(self._scan_repo, "upsert_upload_finding_source_and_reconcile"):
                        await self._scan_repo.upsert_upload_finding_source_and_reconcile(
                            tenant_id=scan.tenant_id,
                            finding=created_finding,
                            source=scan.scanner,
                            source_finding_id=source_finding_id,
                            severity=record.severity.value,
                            seen_at=ingest_timestamp,
                        )
                    seen_finding_ids.add(created_finding.id)
                    new_count += 1
                else:
                    prev_status = existing_finding.status
                    existing_finding.last_seen_at = ingest_timestamp
                    existing_finding.last_scan_id = scan.id
                    if record.port is not None:
                        existing_finding.port = record.port
                    if record.protocol is not None:
                        existing_finding.protocol = record.protocol
                    if record.location is not None:
                        existing_finding.location = record.location
                    if record.evidence is not None:
                        existing_finding.evidence = record.evidence

                    if hasattr(self._scan_repo, "upsert_upload_finding_source_and_reconcile"):
                        await self._scan_repo.upsert_upload_finding_source_and_reconcile(
                            tenant_id=scan.tenant_id,
                            finding=existing_finding,
                            source=scan.scanner,
                            source_finding_id=source_finding_id,
                            severity=record.severity.value,
                            seen_at=ingest_timestamp,
                        )
                        if (
                            prev_status in (FindingStatus.FIXED.value, FindingStatus.VERIFIED.value)
                            and existing_finding.status == FindingStatus.REOPENED.value
                        ):
                            reopened_count += 1
                        else:
                            updated_count += 1
                    else:
                        existing_finding.severity = record.severity.value
                        if existing_finding.status in (
                            FindingStatus.FIXED.value,
                            FindingStatus.VERIFIED.value,
                        ):
                            existing_finding.status = FindingStatus.REOPENED.value
                            existing_finding.reopened_count += 1
                            existing_finding.verified_at = None
                            existing_finding.verified_by_user_id = None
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
                tenant_id=scan.tenant_id,
                asset_ids=scanned_asset_ids,
                scanner=scan.scanner,
                seen_finding_ids=seen_finding_ids,
                scan_id=scan.id,
            )

        effective_targeted_ids = set(scanned_asset_ids) | set(targeted_asset_ids or ())
        if (scan.scan_type == ScanType.FULL.value or targeted_asset_ids) and effective_targeted_ids:
            if hasattr(self._scan_repo, "reconcile_fixed_findings_after_scan"):
                await self._scan_repo.reconcile_fixed_findings_after_scan(
                    tenant_id=scan.tenant_id,
                    asset_ids=effective_targeted_ids,
                    scanner=scan.scanner,
                    seen_finding_ids=seen_finding_ids,
                    scan_id=scan.id,
                    verification_job_id=verification_job_id,
                    now=ingest_timestamp,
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
        cursor: str | None = None,
    ) -> ScanListResponse:
        group_scope = None if principal.has_tenant_wide_read else principal.group_ids
        fetched, total = await self._scan_repo.list_scans(
            tenant_id=principal.tenant_id,
            group_scope=group_scope,
            scanner=scanner.value if scanner else None,
            status=status.value if status else None,
            owner_group_id=owner_team_id,
            page=page,
            page_size=page_size,
            cursor=cursor,
        )
        has_more = len(fetched) > page_size
        rows = fetched[:page_size]
        next_cursor = (
            encode_cursor(
                sort_by="created_at",
                sort_dir="desc",
                sort_value=rows[-1].created_at,
                item_id=rows[-1].id,
            )
            if has_more and rows
            else None
        )
        total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1
        return ScanListResponse(
            items=[_scan_to_response(row) for row in rows],
            total=total,
            page=page,
            page_size=page_size,
            total_pages=total_pages,
            next_cursor=next_cursor,
            has_more=has_more,
        )

    async def get_scan(
        self,
        *,
        scan_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> ScanResponse:
        scan = await self._scan_repo.get_scan_by_id(
            tenant_id=principal.tenant_id,
            scan_id=scan_id,
        )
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
        scan = await self._scan_repo.get_scan_by_id(
            tenant_id=principal.tenant_id,
            scan_id=scan_id,
        )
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
            tenant_id=principal.tenant_id,
            scan_id=scan.id,
        )
        items = []
        for finding, asset, vuln in rows:
            seen_sources = list(getattr(finding, "seen_sources", None) or [finding.scanner])
            items.append(
                IngestedFindingSummary(
                    id=finding.id,
                    asset_id=asset.id,
                    asset_name=asset.name,
                    vulnerability_id=vuln.id,
                    vulnerability_external_id=vuln.external_id,
                    title=vuln.title,
                    scanner=finding.scanner,
                    winning_source=getattr(finding, "winning_source", None) or finding.scanner,
                    seen_sources=seen_sources,
                    seen_by_label=format_seen_by_label(seen_sources),
                    has_source_conflict=bool(getattr(finding, "has_source_conflict", False)),
                    conflict_summary=getattr(finding, "conflict_summary", None),
                    status=FindingStatus(finding.status),
                    severity=Severity(finding.severity),
                    port=finding.port,
                    protocol=finding.protocol,
                    location=finding.location,
                    first_seen_at=finding.first_seen_at,
                    last_seen_at=finding.last_seen_at,
                    reopened_count=finding.reopened_count,
                )
            )
        return ScanFindingsResponse(scan_id=scan.id, items=items, total=len(items))

    async def _record_scan_processed_audit(self, scan: Scan, *, outcome: str) -> None:
        await self._audit_repo.create_event(
            tenant_id=scan.tenant_id,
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

    async def _verify_group_write_access(
        self,
        *,
        owner_group_id: UUID,
        principal: Principal,
        ip_address: str | None,
    ) -> None:
        group = await self._iam_repo.get_group_by_id(
            tenant_id=principal.tenant_id,
            group_id=owner_group_id,
        )
        if group is None:
            raise NotFoundError("Owner group was not found in your tenant.")

        if not principal.has_group_write_role(
            owner_group_id,
            domain_id=getattr(group, "domain_id", None),
        ):
            await self._audit_repo.create_event(
                tenant_id=principal.tenant_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                action="permission.denied",
                target_type="group",
                target_id=str(owner_group_id),
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="denied",
                details={"reason": "cross_group_idor", "caller_role": principal.role.value},
            )
            raise AuthorizationError("You can only upload scans for your assigned groups.")
