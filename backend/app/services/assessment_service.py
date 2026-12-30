"""Tenant- and scope-enforced service orchestrating vulnerability assessments, diffs, and reports."""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from app.core.config import Settings
from app.core.errors import AuthorizationError, ErrorCode, KavachError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import Principal, Role
from app.models.assessment import (
    AssessmentReportExport,
    AssessmentReportFormat,
    AssessmentReportType,
    AssessmentScopeType,
    AssessmentStatus,
    VulnerabilityAssessment,
)
from app.repositories.assessment_repository import AssessmentRepository
from app.repositories.audit_repository import AuditRepository
from app.schemas.assessments import (
    AssessmentCreateRequest,
    AssessmentDetailResponse,
    AssessmentDiffResponse,
    AssessmentListResponse,
    AssessmentReportCreateRequest,
    AssessmentReportListResponse,
    AssessmentReportSummaryResponse,
    AssessmentSummaryResponse,
)
from app.services.assessments.engine import (
    build_assessment_snapshot,
    compute_assessment_diff,
)
from app.services.assessments.exporters import (
    build_assessment_export_bundle,
    iter_assessment_csv_chunks,
)

MAX_STORED_REPORT_BYTES = 512 * 1024
REPORT_RETENTION_DAYS = 7


class AssessmentService:
    """Orchestrates immutable point-in-time assessments and role-enforced audited exports."""

    def __init__(
        self,
        *,
        assessment_repo: AssessmentRepository,
        audit_repo: AuditRepository,
        settings: Settings,
    ) -> None:
        self._repo = assessment_repo
        self._audit = audit_repo
        self._settings = settings

    async def _effective_allowed_groups(self, principal: Principal) -> set[UUID] | None:
        """Return ``None`` when caller has tenant-wide scope; otherwise exact allowed group IDs."""
        if principal.has_tenant_wide_read or principal.role == Role.EXECUTIVE:
            return None
        allowed = set(principal.group_ids)
        if principal.domain_ids:
            domain_groups = await self._repo.resolve_domain_group_ids(
                tenant_id=principal.tenant_id,
                domain_ids=principal.domain_ids,
            )
            allowed.update(domain_groups)
        return allowed

    async def _record_denial(
        self,
        *,
        principal: Principal,
        target_type: str,
        target_id: str,
        reason: str,
        ip_address: str | None,
    ) -> None:
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="permission.denied",
            target_type=target_type,
            target_id=target_id,
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="denied",
            details={"reason": reason, "role": principal.role.value},
        )

    async def _assert_assessment_readable(
        self,
        *,
        principal: Principal,
        assessment: VulnerabilityAssessment,
        ip_address: str | None = None,
    ) -> None:
        allowed_groups = await self._effective_allowed_groups(principal)
        if allowed_groups is not None:
            raw_groups = [str(g) for g in (assessment.scope_group_ids or [])]
            if assessment.scope_type == AssessmentScopeType.TENANT.value:
                all_tenant_groups = {
                    str(gid)
                    for gid in await self._repo.list_tenant_group_ids(tenant_id=principal.tenant_id)
                }
                if not all_tenant_groups.issubset({str(g) for g in allowed_groups}):
                    await self._record_denial(
                        principal=principal,
                        target_type="vulnerability_assessment",
                        target_id=str(assessment.id),
                        reason="tenant_scope_exceeds_group_membership",
                        ip_address=ip_address,
                    )
                    raise AuthorizationError(
                        "You do not have permission to access tenant-wide assessments."
                    )
            allowed_str = {str(g) for g in allowed_groups}
            if not raw_groups or not set(raw_groups).issubset(allowed_str):
                await self._record_denial(
                    principal=principal,
                    target_type="vulnerability_assessment",
                    target_id=str(assessment.id),
                    reason="assessment_outside_group_scope",
                    ip_address=ip_address,
                )
                raise AuthorizationError(
                    "Assessment includes assets outside your assigned domains/groups."
                )

    def _assert_report_type_allowed(
        self,
        *,
        principal: Principal,
        report_type: AssessmentReportType,
    ) -> None:
        if (
            principal.role == Role.EXECUTIVE
            and report_type != AssessmentReportType.EXECUTIVE_SUMMARY
        ):
            raise AuthorizationError(
                "Executive role may only generate or download executive_summary reports."
            )

    @staticmethod
    def _assessment_to_dict(record: VulnerabilityAssessment) -> dict[str, object]:
        return {
            "id": str(record.id),
            "tenant_id": str(record.tenant_id),
            "title": record.title,
            "scope_type": record.scope_type,
            "scope_id": str(record.scope_id) if record.scope_id else None,
            "asset_ids": list(record.asset_ids or []),
            "scope_group_ids": list(record.scope_group_ids or []),
            "previous_assessment_id": (
                str(record.previous_assessment_id) if record.previous_assessment_id else None
            ),
            "inputs_snapshot": dict(record.inputs_snapshot or {}),
            "risk_summary": dict(record.risk_summary or {}),
            "config_summary": dict(record.config_summary or {}),
            "findings_snapshot": list(record.findings_snapshot or []),
            "config_results_snapshot": list(record.config_results_snapshot or []),
            "diff_summary": dict(record.diff_summary or {}),
            "snapshot_sha256": record.snapshot_sha256,
            "captured_at": record.captured_at.astimezone(UTC).isoformat(),
        }

    async def create_assessment(
        self,
        *,
        principal: Principal,
        payload: AssessmentCreateRequest,
        ip_address: str | None = None,
    ) -> AssessmentDetailResponse:
        allowed_groups = await self._effective_allowed_groups(principal)
        scope_group_ids: list[UUID] | None = None
        target_asset_ids: list[UUID] | None = None

        if payload.scope_type == AssessmentScopeType.TENANT:
            if not principal.has_tenant_wide_read:
                await self._record_denial(
                    principal=principal,
                    target_type="vulnerability_assessment",
                    target_id="tenant",
                    reason="tenant_wide_assessment_requires_admin",
                    ip_address=ip_address,
                )
                raise AuthorizationError(
                    "Creating a tenant-wide assessment requires tenant_admin or platform_admin privileges."
                )
        elif payload.scope_type == AssessmentScopeType.DOMAIN:
            assert payload.scope_id is not None
            exists = await self._repo.resolve_domain_exists(
                tenant_id=principal.tenant_id,
                domain_id=payload.scope_id,
            )
            if not exists:
                raise NotFoundError("Target domain was not found in this tenant.")
            domain_groups = await self._repo.resolve_domain_group_ids(
                tenant_id=principal.tenant_id,
                domain_ids=[payload.scope_id],
            )
            if allowed_groups is not None:
                if payload.scope_id not in principal.domain_ids and not (
                    domain_groups and set(domain_groups).issubset(allowed_groups)
                ):
                    await self._record_denial(
                        principal=principal,
                        target_type="domain",
                        target_id=str(payload.scope_id),
                        reason="domain_outside_scope",
                        ip_address=ip_address,
                    )
                    raise AuthorizationError("Target domain is outside your assigned scope.")
            scope_group_ids = domain_groups
        elif payload.scope_type == AssessmentScopeType.GROUP:
            assert payload.scope_id is not None
            domain_id = await self._repo.resolve_group_domain(
                tenant_id=principal.tenant_id,
                group_id=payload.scope_id,
            )
            if domain_id is None:
                raise NotFoundError("Target group was not found in this tenant.")
            if (
                allowed_groups is not None
                and payload.scope_id not in allowed_groups
                and domain_id not in principal.domain_ids
            ):
                await self._record_denial(
                    principal=principal,
                    target_type="group",
                    target_id=str(payload.scope_id),
                    reason="group_outside_scope",
                    ip_address=ip_address,
                )
                raise AuthorizationError("Target group is outside your assigned scope.")
            scope_group_ids = [payload.scope_id]
        else:  # ASSETS
            target_asset_ids = list(dict.fromkeys(payload.asset_ids))

        assets, inventory_inputs, kb_feeds, findings, config_results = (
            await self._repo.load_scoped_inputs(
                tenant_id=principal.tenant_id,
                group_ids=scope_group_ids,
                asset_ids=target_asset_ids,
            )
        )

        if payload.scope_type == AssessmentScopeType.ASSETS:
            found_ids = {a.id for a in assets}
            missing = [str(aid) for aid in (target_asset_ids or []) if aid not in found_ids]
            if missing:
                raise NotFoundError("One or more requested assets were not found in this tenant.")
            if allowed_groups is not None:
                unauthorized = [a.id for a in assets if a.owner_group_id not in allowed_groups]
                if unauthorized:
                    await self._record_denial(
                        principal=principal,
                        target_type="asset",
                        target_id=str(unauthorized[0]),
                        reason="asset_outside_scope",
                        ip_address=ip_address,
                    )
                    raise AuthorizationError(
                        "One or more selected assets are outside your assigned domains/groups."
                    )

        resolved_group_ids = sorted(
            {str(a.owner_group_id) for a in assets} | {str(g) for g in (scope_group_ids or [])}
        )
        normalized_asset_ids = sorted(str(a.id) for a in assets)

        baseline: VulnerabilityAssessment | None = None
        if payload.previous_assessment_id is not None:
            baseline = await self._repo.get_assessment(
                tenant_id=principal.tenant_id,
                assessment_id=payload.previous_assessment_id,
            )
            if baseline is None:
                raise NotFoundError("Referenced previous assessment was not found.")
            await self._assert_assessment_readable(
                principal=principal,
                assessment=baseline,
                ip_address=ip_address,
            )
        else:
            baseline = await self._repo.find_latest_comparable_assessment(
                tenant_id=principal.tenant_id,
                scope_type=payload.scope_type.value,
                scope_id=payload.scope_id,
                normalized_asset_ids=normalized_asset_ids,
            )
            if baseline is not None:
                try:
                    await self._assert_assessment_readable(
                        principal=principal,
                        assessment=baseline,
                        ip_address=ip_address,
                    )
                except AuthorizationError:
                    baseline = None

        captured_at = datetime.now(UTC)
        snapshot = build_assessment_snapshot(
            scope_type=payload.scope_type.value,
            scope_id=payload.scope_id,
            assets=assets,
            inventory_snapshots=inventory_inputs,
            kb_feeds=kb_feeds,
            findings=findings,
            config_results=config_results,
            captured_at=captured_at,
        )

        diff = compute_assessment_diff(
            current_findings=snapshot.findings_snapshot,
            previous_findings=baseline.findings_snapshot if baseline else [],
            previous_assessment_id=baseline.id if baseline else None,
        )

        record = VulnerabilityAssessment(
            id=uuid4(),
            tenant_id=principal.tenant_id,
            title=payload.title.strip(),
            scope_type=payload.scope_type.value,
            scope_id=payload.scope_id,
            asset_ids=normalized_asset_ids,
            scope_group_ids=resolved_group_ids,
            status=AssessmentStatus.COMPLETED.value,
            created_by_user_id=principal.user_id,
            created_by_email=principal.email,
            previous_assessment_id=baseline.id if baseline else None,
            inputs_snapshot=snapshot.inputs_snapshot,
            risk_summary=snapshot.risk_summary,
            config_summary=snapshot.config_summary,
            findings_snapshot=snapshot.findings_snapshot,
            config_results_snapshot=snapshot.config_results_snapshot,
            diff_summary={k: v for k, v in diff.items() if k != "items"},
            snapshot_sha256=snapshot.snapshot_sha256,
            captured_at=captured_at,
        )
        created = await self._repo.create_assessment(record)

        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="assessment.created",
            target_type="vulnerability_assessment",
            target_id=str(created.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "scope_type": created.scope_type,
                "scope_id": str(created.scope_id) if created.scope_id else None,
                "asset_count": len(normalized_asset_ids),
                "open_findings": snapshot.risk_summary.get("open_findings", 0),
                "snapshot_sha256": created.snapshot_sha256,
                "inputs_sha256": snapshot.inputs_snapshot.get("inputs_sha256"),
                "previous_assessment_id": str(baseline.id) if baseline else None,
            },
        )
        return AssessmentDetailResponse.model_validate(created)

    async def list_assessments(
        self,
        *,
        principal: Principal,
        limit: int = 50,
    ) -> AssessmentListResponse:
        records = await self._repo.list_assessments(
            tenant_id=principal.tenant_id,
            limit=limit,
        )
        allowed_groups = await self._effective_allowed_groups(principal)
        visible: list[AssessmentSummaryResponse] = []
        if allowed_groups is None:
            visible = [AssessmentSummaryResponse.model_validate(r) for r in records]
        else:
            all_tenant_groups = {
                str(gid)
                for gid in await self._repo.list_tenant_group_ids(tenant_id=principal.tenant_id)
            }
            allowed_str = {str(g) for g in allowed_groups}
            for r in records:
                if (
                    r.scope_type == AssessmentScopeType.TENANT.value
                    and not all_tenant_groups.issubset(allowed_str)
                ):
                    continue
                groups = {str(g) for g in (r.scope_group_ids or [])}
                if groups and groups.issubset(allowed_str):
                    visible.append(AssessmentSummaryResponse.model_validate(r))
        return AssessmentListResponse(items=visible, total=len(visible))

    async def get_assessment_detail(
        self,
        *,
        principal: Principal,
        assessment_id: UUID,
        ip_address: str | None = None,
    ) -> AssessmentDetailResponse:
        record = await self._repo.get_assessment(
            tenant_id=principal.tenant_id,
            assessment_id=assessment_id,
        )
        if record is None:
            raise NotFoundError("Vulnerability assessment not found.")
        await self._assert_assessment_readable(
            principal=principal,
            assessment=record,
            ip_address=ip_address,
        )
        return AssessmentDetailResponse.model_validate(record)

    async def get_assessment_diff(
        self,
        *,
        principal: Principal,
        assessment_id: UUID,
        against_assessment_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> AssessmentDiffResponse:
        current = await self._repo.get_assessment(
            tenant_id=principal.tenant_id,
            assessment_id=assessment_id,
        )
        if current is None:
            raise NotFoundError("Vulnerability assessment not found.")
        await self._assert_assessment_readable(
            principal=principal,
            assessment=current,
            ip_address=ip_address,
        )

        baseline_id = against_assessment_id or current.previous_assessment_id
        baseline: VulnerabilityAssessment | None = None
        if baseline_id is not None:
            baseline = await self._repo.get_assessment(
                tenant_id=principal.tenant_id,
                assessment_id=baseline_id,
            )
            if baseline is None:
                raise NotFoundError("Comparison baseline assessment not found.")
            await self._assert_assessment_readable(
                principal=principal,
                assessment=baseline,
                ip_address=ip_address,
            )

        diff = compute_assessment_diff(
            current_findings=current.findings_snapshot,
            previous_findings=baseline.findings_snapshot if baseline else [],
            previous_assessment_id=baseline.id if baseline else None,
        )
        return AssessmentDiffResponse(
            assessment_id=current.id,
            against_assessment_id=baseline.id if baseline else None,
            has_baseline=diff["has_baseline"],
            previous_open_count=diff["previous_open_count"],
            current_open_count=diff["current_open_count"],
            net_open_delta=diff["net_open_delta"],
            new_count=diff["new_count"],
            fixed_count=diff["fixed_count"],
            unchanged_count=diff["unchanged_count"],
            items=diff["items"],
        )

    async def create_report(
        self,
        *,
        principal: Principal,
        assessment_id: UUID,
        payload: AssessmentReportCreateRequest,
        ip_address: str | None = None,
    ) -> AssessmentReportSummaryResponse:
        try:
            self._assert_report_type_allowed(
                principal=principal,
                report_type=payload.report_type,
            )
        except AuthorizationError:
            await self._record_denial(
                principal=principal,
                target_type="assessment_report",
                target_id=str(assessment_id),
                reason=f"role_cannot_generate_{payload.report_type.value}",
                ip_address=ip_address,
            )
            raise

        assessment = await self._repo.get_assessment(
            tenant_id=principal.tenant_id,
            assessment_id=assessment_id,
        )
        if assessment is None:
            raise NotFoundError("Vulnerability assessment not found.")
        await self._assert_assessment_readable(
            principal=principal,
            assessment=assessment,
            ip_address=ip_address,
        )

        now = datetime.now(UTC)
        bundle = build_assessment_export_bundle(
            self._assessment_to_dict(assessment),
            report_type=payload.report_type.value,
            export_format=payload.format.value,
            actor_email=principal.email,
            generated_at=now,
        )
        title = (
            payload.title.strip()
            if payload.title and payload.title.strip()
            else f"{assessment.title} — {payload.report_type.value.replace('_', ' ').title()}"
        )
        stored_bytes = (
            bundle.payload_bytes if bundle.size_bytes <= MAX_STORED_REPORT_BYTES else None
        )
        record = AssessmentReportExport(
            id=uuid4(),
            tenant_id=principal.tenant_id,
            assessment_id=assessment.id,
            requested_by_user_id=principal.user_id,
            requested_by_email=principal.email,
            report_type=payload.report_type.value,
            format=payload.format.value,
            title=title[:200],
            filename=bundle.filename,
            content_type=bundle.content_type,
            size_bytes=bundle.size_bytes,
            content_sha256=bundle.content_sha256,
            generation_metadata=bundle.generation_metadata,
            payload_bytes=stored_bytes,
            expires_at=now + timedelta(days=REPORT_RETENTION_DAYS),
        )
        created = await self._repo.create_report(record)
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="assessment_report.generated",
            target_type="assessment_report",
            target_id=str(created.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "assessment_id": str(assessment.id),
                "report_type": created.report_type,
                "format": created.format,
                "content_sha256": created.content_sha256,
                "size_bytes": created.size_bytes,
                "inputs_sha256": assessment.inputs_snapshot.get("inputs_sha256"),
            },
        )
        return AssessmentReportSummaryResponse.model_validate(created)

    async def list_reports(
        self,
        *,
        principal: Principal,
        assessment_id: UUID,
        ip_address: str | None = None,
    ) -> AssessmentReportListResponse:
        assessment = await self._repo.get_assessment(
            tenant_id=principal.tenant_id,
            assessment_id=assessment_id,
        )
        if assessment is None:
            raise NotFoundError("Vulnerability assessment not found.")
        await self._assert_assessment_readable(
            principal=principal,
            assessment=assessment,
            ip_address=ip_address,
        )
        records = await self._repo.list_reports_for_assessment(
            tenant_id=principal.tenant_id,
            assessment_id=assessment_id,
            now=datetime.now(UTC),
        )
        filtered = [
            AssessmentReportSummaryResponse.model_validate(r)
            for r in records
            if principal.role != Role.EXECUTIVE
            or r.report_type == AssessmentReportType.EXECUTIVE_SUMMARY.value
        ]
        return AssessmentReportListResponse(items=filtered, total=len(filtered))

    async def download_report(
        self,
        *,
        principal: Principal,
        report_id: UUID,
        ip_address: str | None = None,
    ) -> tuple[AssessmentReportExport, bytes]:
        record = await self._repo.get_report(
            tenant_id=principal.tenant_id,
            report_id=report_id,
        )
        if record is None:
            raise NotFoundError("Assessment report not found.")

        try:
            self._assert_report_type_allowed(
                principal=principal,
                report_type=AssessmentReportType(record.report_type),
            )
        except AuthorizationError:
            await self._record_denial(
                principal=principal,
                target_type="assessment_report",
                target_id=str(record.id),
                reason=f"role_cannot_download_{record.report_type}",
                ip_address=ip_address,
            )
            raise

        assessment = await self._repo.get_assessment(
            tenant_id=principal.tenant_id,
            assessment_id=record.assessment_id,
        )
        if assessment is None:
            raise NotFoundError("Parent assessment for report was not found.")
        await self._assert_assessment_readable(
            principal=principal,
            assessment=assessment,
            ip_address=ip_address,
        )

        now = datetime.now(UTC)
        exp = (
            record.expires_at if record.expires_at.tzinfo else record.expires_at.replace(tzinfo=UTC)
        )
        if exp <= now:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR.value,
                message="Report export has expired; generate a fresh report from the assessment snapshot.",
                status_code=410,
            )

        payload = record.payload_bytes
        if payload is None:
            # Deterministically regenerate from immutable snapshot using original generation timestamp & actor
            raw_gen_at = (record.generation_metadata or {}).get("generated_at")
            gen_dt = datetime.fromisoformat(str(raw_gen_at)) if raw_gen_at else record.created_at
            bundle = build_assessment_export_bundle(
                self._assessment_to_dict(assessment),
                report_type=record.report_type,
                export_format=record.format,
                actor_email=record.requested_by_email,
                generated_at=gen_dt,
            )
            payload = bundle.payload_bytes

        computed_hash = hashlib.sha256(payload).hexdigest()
        if computed_hash != record.content_sha256:
            raise KavachError(
                code=ErrorCode.INTERNAL_SERVER_ERROR.value,
                message="Report content integrity check failed.",
                status_code=500,
            )

        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="assessment_report.downloaded",
            target_type="assessment_report",
            target_id=str(record.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "assessment_id": str(record.assessment_id),
                "report_type": record.report_type,
                "format": record.format,
                "filename": record.filename,
                "content_sha256": record.content_sha256,
            },
        )
        return record, payload

    async def stream_csv_report(
        self,
        *,
        principal: Principal,
        assessment_id: UUID,
        report_type: AssessmentReportType,
        ip_address: str | None = None,
    ) -> tuple[str, str, Iterator[bytes]]:
        try:
            self._assert_report_type_allowed(principal=principal, report_type=report_type)
        except AuthorizationError:
            await self._record_denial(
                principal=principal,
                target_type="assessment_report",
                target_id=str(assessment_id),
                reason=f"role_cannot_stream_{report_type.value}",
                ip_address=ip_address,
            )
            raise

        assessment = await self._repo.get_assessment(
            tenant_id=principal.tenant_id,
            assessment_id=assessment_id,
        )
        if assessment is None:
            raise NotFoundError("Vulnerability assessment not found.")
        await self._assert_assessment_readable(
            principal=principal,
            assessment=assessment,
            ip_address=ip_address,
        )

        assessment_dict = self._assessment_to_dict(assessment)
        filename = f"kavach-assessment-{str(assessment.id)[:8]}-{report_type.value}.csv"

        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="assessment_report.streamed",
            target_type="vulnerability_assessment",
            target_id=str(assessment.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "report_type": report_type.value,
                "format": AssessmentReportFormat.CSV.value,
                "snapshot_sha256": assessment.snapshot_sha256,
            },
        )
        return (
            filename,
            assessment.snapshot_sha256,
            iter_assessment_csv_chunks(assessment_dict, report_type=report_type.value),
        )

    async def create_share_link(
        self,
        *,
        principal: Principal,
        report_id: UUID,
        ttl_hours: int | None = None,
        recipient_email: str | None = None,
        ip_address: str | None = None,
    ) -> tuple[str, datetime]:
        from app.services.report_delivery import (
            ReportDeliveryError,
            create_signed_download_token,
        )

        record = await self._repo.get_report(
            tenant_id=principal.tenant_id,
            report_id=report_id,
        )
        if record is None:
            raise NotFoundError("Assessment report not found.")
        self._assert_report_type_allowed(
            principal=principal,
            report_type=AssessmentReportType(record.report_type),
        )
        assessment = await self._repo.get_assessment(
            tenant_id=principal.tenant_id,
            assessment_id=record.assessment_id,
        )
        if assessment is None:
            raise NotFoundError("Parent assessment for report was not found.")
        await self._assert_assessment_readable(
            principal=principal,
            assessment=assessment,
            ip_address=ip_address,
        )

        try:
            token, exp_dt = create_signed_download_token(
                secret_key=self._settings.secret_key.get_secret_value(),
                report_kind="assessment",
                report_id=str(record.id),
                tenant_id=str(principal.tenant_id),
                recipient_email=recipient_email,
                ttl_hours=ttl_hours or self._settings.report_download_link_ttl_hours,
            )
        except ReportDeliveryError as exc:
            raise KavachError(
                status_code=422,
                code=ErrorCode.VALIDATION_ERROR.value,
                message=str(exc),
            ) from exc

        prefix = self._settings.api_v1_prefix.rstrip("/")
        url = f"{self._settings.frontend_url.rstrip('/')}{prefix}/assessments/reports/download-signed?token={token}"
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="assessment_report.share_link_created",
            target_type="assessment_report",
            target_id=str(record.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "assessment_id": str(record.assessment_id),
                "recipient_email": recipient_email,
                "expires_at": exp_dt.isoformat(),
            },
        )
        return url, exp_dt

    async def download_report_signed(
        self,
        *,
        principal: Principal,
        token: str,
        ip_address: str | None = None,
    ) -> tuple[AssessmentReportExport, bytes]:
        from app.services.report_delivery import (
            ReportDeliveryError,
            verify_signed_download_token,
        )

        try:
            claims = verify_signed_download_token(
                token=token,
                secret_key=self._settings.secret_key.get_secret_value(),
                expected_report_kind="assessment",
                expected_tenant_id=str(principal.tenant_id),
            )
        except ReportDeliveryError as exc:
            await self._record_denial(
                principal=principal,
                target_type="assessment_report",
                target_id="signed_link",
                reason=str(exc),
                ip_address=ip_address,
            )
            status_code = 410 if "expired" in str(exc).lower() else 403
            raise KavachError(
                status_code=status_code,
                code=ErrorCode.VALIDATION_ERROR.value,
                message=str(exc),
            ) from exc

        record, payload = await self.download_report(
            principal=principal,
            report_id=UUID(claims.report_id),
            ip_address=ip_address,
        )
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="assessment_report.downloaded_signed",
            target_type="assessment_report",
            target_id=str(record.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "assessment_id": str(record.assessment_id),
                "recipient_email": claims.recipient_email,
                "content_sha256": record.content_sha256,
            },
        )
        return record, payload

    async def email_report(
        self,
        *,
        principal: Principal,
        report_id: UUID,
        recipients: list[str],
        ttl_hours: int | None = None,
        ip_address: str | None = None,
    ) -> list[dict[str, object]]:
        from app.services.report_delivery import (
            ReportDeliveryError,
            build_report_email_message,
            send_report_email_async,
            validate_report_recipients,
        )

        record = await self._repo.get_report(
            tenant_id=principal.tenant_id,
            report_id=report_id,
        )
        if record is None:
            raise NotFoundError("Assessment report not found.")
        try:
            safe_recipients = validate_report_recipients(recipients)
        except ReportDeliveryError as exc:
            raise KavachError(
                status_code=422,
                code=ErrorCode.VALIDATION_ERROR.value,
                message=str(exc),
            ) from exc

        smtp_pwd = (
            self._settings.smtp_password.get_secret_value()
            if self._settings.smtp_password is not None
            else None
        )
        deliveries: list[dict[str, object]] = []
        for email in safe_recipients:
            url, exp_dt = await self.create_share_link(
                principal=principal,
                report_id=report_id,
                ttl_hours=ttl_hours,
                recipient_email=email,
                ip_address=ip_address,
            )
            msg = build_report_email_message(
                from_email=self._settings.smtp_from_email,
                to_email=email,
                report_title=record.title,
                report_type=record.report_type,
                export_format=record.format,
                download_url=url,
                expires_at=exp_dt,
                content_sha256=record.content_sha256,
            )
            status_str, err = await send_report_email_async(
                message=msg,
                smtp_host=self._settings.smtp_host,
                smtp_port=self._settings.smtp_port,
                smtp_username=self._settings.smtp_username,
                smtp_password=smtp_pwd,
                smtp_use_tls=self._settings.smtp_use_tls,
            )
            await self._audit.create_event(
                tenant_id=principal.tenant_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                action="assessment_report.email_delivered",
                target_type="assessment_report",
                target_id=str(record.id),
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="success" if status_str == "sent" else status_str,
                details={
                    "assessment_id": str(record.assessment_id),
                    "recipient": email,
                    "status": status_str,
                    "error": err,
                    "expires_at": exp_dt.isoformat(),
                },
            )
            deliveries.append(
                {
                    "recipient": email,
                    "status": status_str,
                    "error_message": err,
                    "expires_at": exp_dt,
                }
            )
        return deliveries
