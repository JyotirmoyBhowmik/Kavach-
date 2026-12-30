from __future__ import annotations

import hashlib
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

from app.core.config import Settings
from app.core.errors import AuthorizationError, ConflictError, ErrorCode, KavachError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import Principal, Role
from app.models.remediation import (
    ExceptionStatus,
    ExceptionType,
    FindingActivity,
    FindingAttachment,
    FindingComment,
    FindingException,
    FindingSavedFilter,
    FindingVerification,
    NotificationEventType,
    TenantSlaPolicy,
)
from app.models.scan import Finding, FindingStatus, Severity
from app.repositories.audit_repository import AuditRepository
from app.repositories.finding_repository import FindingRepository
from app.schemas.enrichment import (
    RiskFactorBreakdownResponse,
    RiskScoreBreakdownResponse,
    VendorScoreBadge,
)
from app.schemas.finding import (
    FindingActivityResponse,
    FindingAssignRequest,
    FindingAttachmentResponse,
    FindingBulkActionItemResult,
    FindingBulkActionRequest,
    FindingBulkActionResponse,
    FindingCommentCreateRequest,
    FindingCommentResponse,
    FindingDetailResponse,
    FindingExceptionDecisionRequest,
    FindingExceptionRequest,
    FindingExceptionResponse,
    FindingListItemResponse,
    FindingListResponse,
    FindingSavedFilterCreateRequest,
    FindingSavedFilterListResponse,
    FindingSavedFilterResponse,
    FindingSourceSummaryResponse,
    FindingTransitionRequest,
    FindingVerificationResponse,
    RemediationSweepSummaryResponse,
    TenantSlaPolicyResponse,
    TenantSlaPolicyUpdateRequest,
)
from app.services.cvss import build_cvss_breakdown
from app.services.finding_workflow import (
    ANALYST_AND_ADMIN_ROLES,
    DEFAULT_SEVERITY_SLA_POLICY,
    SeveritySlaPolicy,
    allowed_transitions_for_principal,
    compute_severity_sla_due,
    evaluate_sla_state,
    normalize_finding_status,
    validate_assignment_permission,
    validate_comment_or_attachment_permission,
    validate_exception_decision_permission,
    validate_exception_request_permission,
    validate_transition_or_raise,
)
from app.services.identity_engine import format_seen_by_label
from app.services.patch_plan import build_mitigation_guidance, classify_fix_status
from app.services.remediation_loop import (
    VerificationMethod,
    VerificationStatus,
    select_verification_plan,
)
from app.services.remediation_notifications import NotificationDispatcher
from app.services.risk_scoring import CLOSED_SLA_STATUSES, risk_tier_for_score

ALLOWED_ATTACHMENT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".pdf",
        ".txt",
        ".log",
        ".csv",
        ".json",
        ".xml",
        ".sarif",
        ".zip",
    }
)

ALLOWED_ATTACHMENT_MIME_TYPES: frozenset[str] = frozenset(
    {
        "image/png",
        "image/jpeg",
        "image/gif",
        "image/webp",
        "application/pdf",
        "text/plain",
        "text/csv",
        "application/json",
        "application/xml",
        "text/xml",
        "application/sarif+json",
        "application/zip",
        "application/x-zip-compressed",
        "application/octet-stream",
    }
)

REOPEN_FROM_STATUSES: frozenset[str] = frozenset(
    {
        FindingStatus.FIXED.value,
        FindingStatus.VERIFIED.value,
        FindingStatus.RISK_ACCEPTED.value,
        FindingStatus.ACCEPTED_RISK.value,
        FindingStatus.FALSE_POSITIVE.value,
    }
)


def _policy_from_row(row: TenantSlaPolicy | None) -> SeveritySlaPolicy:
    if row is None:
        return DEFAULT_SEVERITY_SLA_POLICY
    return SeveritySlaPolicy(
        critical_days=int(row.critical_days),
        high_days=int(row.high_days),
        medium_days=int(row.medium_days),
        low_days=int(row.low_days),
        info_days=int(row.info_days),
        approaching_threshold_hours=int(row.approaching_threshold_hours),
        kev_sla_override=bool(row.kev_sla_override),
    )


def _breakdown_dict_to_schema(raw: dict[str, Any] | None) -> RiskScoreBreakdownResponse | None:
    if not raw or not isinstance(raw, dict):
        return None
    factors_raw = raw.get("factors")
    if not isinstance(factors_raw, list):
        return None
    factors = [RiskFactorBreakdownResponse(**f) for f in factors_raw if isinstance(f, dict)]
    vendors_raw = raw.get("vendor_scores") or []
    vendors = [VendorScoreBadge(**v) for v in vendors_raw if isinstance(v, dict)]
    return RiskScoreBreakdownResponse(
        score=float(raw.get("score", 0.0)),
        tier=str(raw.get("tier", "low")),
        factors=factors,
        vendor_scores=vendors,
    )


def _sanitize_attachment_filename(raw_name: str | None) -> str:
    candidate = Path((raw_name or "").strip()).name
    if not candidate:
        return "evidence.bin"
    cleaned = "".join(ch if ch.isalnum() or ch in ("-", "_", ".") else "_" for ch in candidate)
    return cleaned[:200] or "evidence.bin"


class FindingService:
    """Tenant- and group-scoped service implementing the Kavach finding remediation workflow."""

    def __init__(
        self,
        *,
        finding_repo: FindingRepository,
        audit_repo: AuditRepository,
        settings: Settings,
        dispatcher: NotificationDispatcher | None = None,
        ticketing_service: Any = None,
        outbound_webhook_service: Any = None,
    ) -> None:
        self._repo = finding_repo
        self._audit = audit_repo
        self._settings = settings
        self._dispatcher = dispatcher or NotificationDispatcher(settings=settings)
        self._ticketing = ticketing_service
        self._webhooks = outbound_webhook_service

    def _has_finding_scope(
        self,
        *,
        principal: Principal,
        finding: Finding,
        asset: Any,
    ) -> bool:
        if principal.has_tenant_wide_read:
            return True
        if principal.has_group_scope(
            asset.owner_group_id, domain_id=getattr(asset, "domain_id", None)
        ):
            return True
        if finding.assigned_to_group_id is not None and principal.has_group_scope(
            finding.assigned_to_group_id
        ):
            return True
        return bool(
            finding.assigned_to_user_id is not None
            and finding.assigned_to_user_id == principal.user_id
        )

    async def _require_finding_access(
        self,
        *,
        principal: Principal,
        finding_id: UUID,
        ip_address: str | None = None,
    ) -> dict[str, Any]:
        bundle = await self._repo.get_finding_bundle(
            tenant_id=principal.tenant_id,
            finding_id=finding_id,
        )
        if bundle is None:
            raise NotFoundError("Finding was not found in the active tenant.")

        finding: Finding = bundle["finding"]
        asset = bundle["asset"]
        if not self._has_finding_scope(principal=principal, finding=finding, asset=asset):
            await self._audit.create_event(
                tenant_id=principal.tenant_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                action="permission.denied",
                target_type="finding",
                target_id=str(finding.id),
                outcome="denied",
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                details={
                    "reason": "group_scope_mismatch",
                    "owner_group_id": str(asset.owner_group_id),
                },
            )
            raise AuthorizationError("You do not have access to this finding.")
        return bundle

    async def _record_denial(
        self,
        *,
        principal: Principal,
        finding_id: UUID,
        reason: str,
        ip_address: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        details = {"reason": reason, **(extra or {})}
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="permission.denied",
            target_type="finding",
            target_id=str(finding_id),
            outcome="denied",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details=details,
        )

    def _to_list_item(
        self,
        *,
        entry: dict[str, Any],
        principal: Principal,
        policy: SeveritySlaPolicy,
        now: datetime,
    ) -> FindingListItemResponse:
        finding: Finding = entry["finding"]
        asset = entry["asset"]
        vuln = entry["vulnerability"]
        seen_sources = list(finding.seen_sources or [finding.scanner])
        sla_status, is_overdue, hours_remaining = evaluate_sla_state(
            sla_due=finding.sla_due,
            status=finding.status,
            approaching_threshold_hours=policy.approaching_threshold_hours,
            now=now,
        )
        return FindingListItemResponse(
            id=finding.id,
            tenant_id=finding.tenant_id,
            asset_id=finding.asset_id,
            asset_name=asset.name,
            asset_environment=asset.environment,
            asset_criticality=int(asset.criticality),
            internet_exposed=bool(asset.internet_exposed),
            owner_group_id=asset.owner_group_id,
            vulnerability_id=vuln.id,
            external_id=vuln.external_id,
            cve_id=vuln.cve_id,
            title=vuln.title,
            severity=Severity(finding.severity),
            status=FindingStatus(finding.status),
            scanner=finding.scanner,
            seen_sources=seen_sources,
            seen_by_label=format_seen_by_label(seen_sources),
            has_source_conflict=bool(finding.has_source_conflict),
            conflict_summary=finding.conflict_summary,
            risk_score=round(float(finding.risk_score or 0.0), 1),
            risk_tier=risk_tier_for_score(float(finding.risk_score or 0.0)),
            sla_due=finding.sla_due,
            sla_status=sla_status,
            is_overdue=is_overdue,
            hours_remaining=hours_remaining,
            assigned_to_user_id=finding.assigned_to_user_id,
            assigned_to_email=entry.get("assigned_to_email"),
            assigned_to_group_id=finding.assigned_to_group_id,
            assigned_to_group_name=entry.get("assigned_to_group_name"),
            assigned_at=finding.assigned_at,
            fixed_at=finding.fixed_at,
            verified_at=finding.verified_at,
            first_seen_at=finding.first_seen_at,
            last_seen_at=finding.last_seen_at,
            last_inventory_at=getattr(asset, "last_inventory_at", None),
            reopened_count=int(finding.reopened_count or 0),
            port=finding.port,
            protocol=finding.protocol,
            location=finding.location,
            is_kev=bool(vuln.is_kev),
            epss_score=vuln.epss_score,
            cvss_score=vuln.cvss_score,
            cvss_source=getattr(vuln, "cvss_source", None),
            cvss_status=str(
                getattr(vuln, "cvss_status", "scored" if vuln.cvss_score is not None else "pending")
            ),
            cvss_display=(
                "Rejected"
                if str(getattr(vuln, "cvss_status", "")).lower() == "rejected"
                else (
                    "CVSS pending" if vuln.cvss_score is None else f"{float(vuln.cvss_score):.1f}"
                )
            ),
            distro_severity=getattr(vuln, "distro_severity", None),
            distro_severity_source=getattr(vuln, "distro_severity_source", None),
            comments_count=int(entry.get("comments_count", 0)),
            attachments_count=int(entry.get("attachments_count", 0)),
            pending_exceptions_count=int(entry.get("pending_exceptions_count", 0)),
            allowed_transitions=allowed_transitions_for_principal(
                principal=principal,
                current_status=finding.status,
            ),
            match_confidence=getattr(finding, "match_confidence", None),
            fix_status=(
                _fix_status := classify_fix_status(getattr(finding, "match_evidence", None))
            ),
            mitigation_guidance=(
                build_mitigation_guidance(
                    fix_status=_fix_status,
                    package_name=str(
                        (getattr(finding, "match_evidence", None) or {}).get("package_name") or ""
                    )
                    or None,
                    ecosystem=str(
                        (getattr(finding, "match_evidence", None) or {}).get("ecosystem") or ""
                    )
                    or None,
                    cve_or_id=vuln.cve_id or vuln.external_id,
                    is_kev=bool(vuln.is_kev),
                    internet_exposed=bool(asset.internet_exposed),
                )
                or None
            ),
            match_evidence=(
                dict(finding.match_evidence or {})
                if getattr(finding, "match_evidence", None)
                else None
            ),
            vex_suppression_id=getattr(finding, "vex_suppression_id", None),
            verification_status=str(getattr(finding, "verification_status", "none") or "none"),
            verification_method=getattr(finding, "verification_method", None),
            verification_scheduled_at=getattr(finding, "verification_scheduled_at", None),
            verification_completed_at=getattr(finding, "verification_completed_at", None),
            verification_scan_job_id=getattr(finding, "verification_scan_job_id", None),
            verification_evidence=(
                dict(finding.verification_evidence or {})
                if getattr(finding, "verification_evidence", None)
                else None
            ),
            created_at=finding.created_at,
            updated_at=finding.updated_at,
        )

    def _to_detail_response(
        self,
        *,
        bundle: dict[str, Any],
        principal: Principal,
        policy: SeveritySlaPolicy,
        now: datetime,
    ) -> FindingDetailResponse:
        comments = bundle.get("comments", [])
        attachments = bundle.get("attachments", [])
        exceptions = bundle.get("exceptions", [])
        activities = bundle.get("activities", [])
        sources = bundle.get("sources", [])

        base_entry = {
            **bundle,
            "comments_count": len(comments),
            "attachments_count": len(attachments),
            "pending_exceptions_count": sum(
                1 for e in exceptions if e.status == ExceptionStatus.PENDING.value
            ),
        }
        base_item = self._to_list_item(
            entry=base_entry,
            principal=principal,
            policy=policy,
            now=now,
        )
        finding: Finding = bundle["finding"]
        vuln = bundle["vulnerability"]

        can_comment, _ = validate_comment_or_attachment_permission(principal)
        can_assign, _ = validate_assignment_permission(principal)
        can_req_exc, _ = validate_exception_request_permission(principal)
        can_decide_exc = principal.role in ANALYST_AND_ADMIN_ROLES

        verifications = bundle.get("verifications", [])
        return FindingDetailResponse(
            **base_item.model_dump(exclude={"match_evidence"}),
            vulnerability_description=vuln.description,
            cvss_vector=vuln.cvss_vector,
            cvss_version=getattr(vuln, "cvss_version", None),
            cvss_retrieved_at=getattr(vuln, "cvss_retrieved_at", None),
            cvss_mismatch=bool(getattr(vuln, "cvss_mismatch", False)),
            cvss_calculated_score=getattr(vuln, "cvss_calculated_score", None),
            cvss_v4_score=getattr(vuln, "cvss_v4_score", None),
            cvss_v4_vector=getattr(vuln, "cvss_v4_vector", None),
            cvss_breakdown=build_cvss_breakdown(vuln.cvss_vector),
            cwe=vuln.cwe or vuln.cwe_id,
            references=list(vuln.references or []),
            kev_due_date=vuln.kev_due_date,
            evidence=finding.evidence,
            match_explanation=getattr(finding, "match_explanation", None),
            match_evidence=(
                dict(finding.match_evidence or {})
                if getattr(finding, "match_evidence", None)
                else None
            ),
            risk_breakdown=_breakdown_dict_to_schema(finding.risk_breakdown),
            sources=[
                FindingSourceSummaryResponse(
                    id=s.id,
                    source=s.source,
                    source_finding_id=s.source_finding_id,
                    state=s.state,
                    severity=getattr(s, "source_severity", None)
                    or getattr(s, "severity", finding.severity),
                    scanner_status=getattr(s, "scanner_status", None),
                    source_score=s.source_score,
                    first_seen_at=getattr(s, "first_seen", None)
                    or getattr(s, "first_seen_at", finding.first_seen_at),
                    last_seen_at=getattr(s, "last_seen", None)
                    or getattr(s, "last_seen_at", finding.last_seen_at),
                    verified_fix_at=s.verified_fix_at,
                )
                for s in sources
            ],
            comments=[
                FindingCommentResponse(
                    id=c.id,
                    tenant_id=c.tenant_id,
                    finding_id=c.finding_id,
                    author_user_id=c.author_user_id,
                    author_email=c.author_email,
                    body=c.body,
                    created_at=c.created_at,
                    updated_at=c.updated_at,
                )
                for c in comments
            ],
            attachments=[
                FindingAttachmentResponse(
                    id=att.id,
                    tenant_id=att.tenant_id,
                    finding_id=att.finding_id,
                    uploaded_by_user_id=att.uploaded_by_user_id,
                    uploaded_by_email=att.uploaded_by_email,
                    filename=att.filename,
                    content_type=att.content_type,
                    size_bytes=att.size_bytes,
                    sha256=att.sha256,
                    download_url=(
                        f"{self._settings.api_v1_prefix.rstrip('/')}/findings/{att.finding_id}"
                        f"/attachments/{att.id}/download"
                    ),
                    created_at=att.created_at,
                )
                for att in attachments
            ],
            exceptions=[
                FindingExceptionResponse(
                    id=exc.id,
                    tenant_id=exc.tenant_id,
                    finding_id=exc.finding_id,
                    exception_type=ExceptionType(exc.exception_type),
                    status=ExceptionStatus(exc.status),
                    reason=exc.reason,
                    requested_by_user_id=exc.requested_by_user_id,
                    requested_by_email=exc.requested_by_email,
                    approved_by_user_id=exc.approved_by_user_id,
                    approved_by_email=exc.approved_by_email,
                    decision_note=exc.decision_note,
                    decided_at=exc.decided_at,
                    expires_at=exc.expires_at,
                    expired_reopened_at=exc.expired_reopened_at,
                    created_at=exc.created_at,
                    updated_at=exc.updated_at,
                )
                for exc in exceptions
            ],
            activities=[
                FindingActivityResponse(
                    id=act.id,
                    tenant_id=act.tenant_id,
                    finding_id=act.finding_id,
                    actor_user_id=act.actor_user_id,
                    actor_email=act.actor_email,
                    event_type=act.event_type,
                    from_status=act.from_status,
                    to_status=act.to_status,
                    summary=act.summary,
                    details=dict(act.details or {}),
                    created_at=act.created_at,
                )
                for act in activities
            ],
            verifications=[
                FindingVerificationResponse(
                    id=v.id,
                    tenant_id=v.tenant_id,
                    finding_id=v.finding_id,
                    asset_id=v.asset_id,
                    method=v.method,
                    status=v.status,
                    target_summary=v.target_summary,
                    scan_job_id=v.scan_job_id,
                    agent_id=v.agent_id,
                    triggered_by_user_id=v.triggered_by_user_id,
                    triggered_by_email=v.triggered_by_email,
                    scheduled_at=v.scheduled_at,
                    completed_at=v.completed_at,
                    evidence=dict(v.evidence or {}),
                    created_at=v.created_at,
                    updated_at=v.updated_at,
                )
                for v in verifications
            ],
            can_comment=can_comment,
            can_assign=can_assign,
            can_request_exception=can_req_exc,
            can_decide_exception=can_decide_exc,
        )

    async def list_findings(
        self,
        *,
        principal: Principal,
        statuses: Sequence[str] | None = None,
        severities: Sequence[str] | None = None,
        asset_id: UUID | None = None,
        assigned_to_user_id: UUID | None = None,
        assigned_to_group_id: UUID | None = None,
        unassigned_only: bool = False,
        scanner: str | None = None,
        is_kev: bool | None = None,
        overdue_only: bool = False,
        search: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> FindingListResponse:
        now = datetime.now(UTC)
        policy_row = await self._repo.get_sla_policy(tenant_id=principal.tenant_id)
        policy = _policy_from_row(policy_row)
        allowed_groups = None if principal.has_tenant_wide_read else set(principal.group_ids)

        entries, total, by_status = await self._repo.list_findings(
            tenant_id=principal.tenant_id,
            allowed_group_ids=allowed_groups,
            statuses=statuses,
            severities=severities,
            asset_id=asset_id,
            assigned_to_user_id=assigned_to_user_id,
            assigned_to_group_id=assigned_to_group_id,
            unassigned_only=unassigned_only,
            scanner=scanner,
            is_kev=is_kev,
            overdue_only=overdue_only,
            search=search,
            limit=limit,
            offset=offset,
            now=now,
        )
        items = [
            self._to_list_item(entry=entry, principal=principal, policy=policy, now=now)
            for entry in entries
        ]
        overdue_count = sum(1 for item in items if item.is_overdue)
        approaching_count = sum(1 for item in items if item.sla_status == "approaching")
        return FindingListResponse(
            items=items,
            total=total,
            overdue_count=overdue_count,
            approaching_count=approaching_count,
            by_status=by_status,
        )

    async def get_finding_detail(
        self,
        *,
        finding_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> FindingDetailResponse:
        bundle = await self._require_finding_access(
            principal=principal,
            finding_id=finding_id,
            ip_address=ip_address,
        )
        policy = _policy_from_row(await self._repo.get_sla_policy(tenant_id=principal.tenant_id))
        return self._to_detail_response(
            bundle=bundle,
            principal=principal,
            policy=policy,
            now=datetime.now(UTC),
        )

    async def transition_finding(
        self,
        *,
        finding_id: UUID,
        payload: FindingTransitionRequest,
        principal: Principal,
        ip_address: str | None = None,
        skip_ticket_push: bool = False,
    ) -> FindingDetailResponse:
        bundle = await self._require_finding_access(
            principal=principal,
            finding_id=finding_id,
            ip_address=ip_address,
        )
        finding: Finding = bundle["finding"]
        vuln = bundle["vulnerability"]
        from_status = normalize_finding_status(finding.status)
        to_status = normalize_finding_status(payload.status)

        try:
            validate_transition_or_raise(
                role=principal.role,
                from_status=from_status,
                to_status=to_status,
            )
        except AuthorizationError:
            await self._record_denial(
                principal=principal,
                finding_id=finding.id,
                reason="transition_role_denied",
                ip_address=ip_address,
                extra={"from_status": from_status, "to_status": to_status},
            )
            raise

        now = datetime.now(UTC)
        policy = _policy_from_row(await self._repo.get_sla_policy(tenant_id=principal.tenant_id))
        finding.status = to_status
        asset = bundle["asset"]

        if to_status == FindingStatus.FIXED.value:
            finding.fixed_at = now
            finding.verified_at = None
            finding.verified_by_user_id = None
        elif to_status == FindingStatus.VERIFIED.value:
            if finding.fixed_at is None:
                finding.fixed_at = now
            finding.verified_at = now
            finding.verified_by_user_id = principal.user_id
            finding.verification_status = VerificationStatus.VERIFIED.value
            if getattr(finding, "verification_method", None) is None:
                finding.verification_method = VerificationMethod.MANUAL.value
            finding.verification_completed_at = now
            finding.verification_evidence = {
                "verification_method": finding.verification_method,
                "verified_by": principal.email,
                "verified_at": now.isoformat(),
            }
            if hasattr(self._repo, "complete_open_verifications_for_finding"):
                await self._repo.complete_open_verifications_for_finding(
                    tenant_id=principal.tenant_id,
                    finding_id=finding.id,
                    status="verified",
                    completed_at=now,
                    evidence=finding.verification_evidence,
                )

        if (
            to_status
            in (
                FindingStatus.OPEN.value,
                FindingStatus.REOPENED.value,
                FindingStatus.ASSIGNED.value,
            )
            and from_status in REOPEN_FROM_STATUSES
        ):
            finding.reopened_count = int(finding.reopened_count or 0) + 1
            finding.verified_at = None
            finding.verified_by_user_id = None
            finding.sla_approaching_notified_at = None
            finding.sla_breached_notified_at = None
            if to_status == FindingStatus.REOPENED.value:
                finding.verification_status = VerificationStatus.REGRESSED.value
                finding.verification_completed_at = now
                finding.verification_evidence = {
                    "previous_status": from_status,
                    "reopened_by": principal.email,
                    "observed_at": now.isoformat(),
                }
                if hasattr(self._repo, "complete_open_verifications_for_finding"):
                    await self._repo.complete_open_verifications_for_finding(
                        tenant_id=principal.tenant_id,
                        finding_id=finding.id,
                        status="regressed",
                        completed_at=now,
                        evidence=finding.verification_evidence,
                    )
            else:
                finding.verification_status = VerificationStatus.NONE.value
                if hasattr(self._repo, "complete_open_verifications_for_finding"):
                    await self._repo.complete_open_verifications_for_finding(
                        tenant_id=principal.tenant_id,
                        finding_id=finding.id,
                        status="cancelled",
                        completed_at=now,
                        evidence={"cancelled_reason": f"transitioned_to_{to_status}"},
                    )

        finding.sla_due = compute_severity_sla_due(
            severity=finding.severity,
            first_seen_at=finding.first_seen_at,
            status=to_status,
            policy=policy,
            is_kev=bool(vuln.is_kev),
            kev_due_date=vuln.kev_due_date,
        )

        verification_info: dict[str, Any] = {}
        if to_status == FindingStatus.FIXED.value:
            verification_info = await self._schedule_targeted_verification(
                principal=principal,
                finding=finding,
                asset=asset,
                vuln=vuln,
                now=now,
                ip_address=ip_address,
            )

        await self._repo.save_finding(finding)
        if to_status in (
            FindingStatus.FIXED.value,
            FindingStatus.VERIFIED.value,
            FindingStatus.FALSE_POSITIVE.value,
            FindingStatus.RISK_ACCEPTED.value,
            FindingStatus.ACCEPTED_RISK.value,
        ):
            repo_session = getattr(self._repo, "_session", None)
            if repo_session is not None:
                from app.services.onboarding_service import record_onboarding_milestone

                await record_onboarding_milestone(
                    session=repo_session,
                    tenant_id=finding.tenant_id,
                    milestone="first_closed_finding_at",
                    at=now,
                )

        note_text = (payload.note or "").strip()
        summary = f"Status changed from {from_status} to {to_status} by {principal.email}"
        if note_text:
            summary = f"{summary}: {note_text[:200]}"
        transition_evidence: dict[str, Any] = {
            "from_status": from_status,
            "to_status": to_status,
            "actor_email": principal.email,
            "transitioned_at": now.isoformat(),
            **verification_info,
        }
        if note_text:
            transition_evidence["note"] = note_text
        await self._repo.create_activity(
            FindingActivity(
                tenant_id=principal.tenant_id,
                finding_id=finding.id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                event_type="status_changed",
                from_status=from_status,
                to_status=to_status,
                summary=summary[:500],
                details=transition_evidence,
            )
        )
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="finding.status_transitioned",
            target_type="finding",
            target_id=str(finding.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details=transition_evidence,
        )
        if not skip_ticket_push and self._ticketing is not None:
            await self._ticketing.sync_finding_status_to_tickets(
                tenant_id=principal.tenant_id,
                finding_id=finding.id,
                new_kavach_status=to_status,
            )
        if self._webhooks is not None:
            await self._webhooks.enqueue_and_dispatch_event(
                tenant_id=principal.tenant_id,
                event_type="finding.status_changed",
                payload={
                    "finding_id": str(finding.id),
                    "from_status": from_status,
                    "to_status": to_status,
                    "severity": finding.severity,
                    "risk_score": round(float(finding.risk_score or 0.0), 1),
                    "asset_id": str(asset.id),
                    "asset_name": asset.name,
                    "cve_id": vuln.cve_id,
                    "actor_email": principal.email,
                    **verification_info,
                },
                now=now,
            )
        repo_session = getattr(self._repo, "_session", None)
        if repo_session is not None:
            from sqlalchemy.ext.asyncio import AsyncSession

            if isinstance(repo_session, AsyncSession):
                from app.repositories.rating_repository import RatingRepository

                await RatingRepository(repo_session).recompute_tenant_ratings(
                    tenant_id=principal.tenant_id,
                    now=now,
                    record_snapshots=True,
                )
        refreshed = await self._repo.get_finding_bundle(
            tenant_id=principal.tenant_id,
            finding_id=finding.id,
        )
        return self._to_detail_response(
            bundle=refreshed or bundle,
            principal=principal,
            policy=policy,
            now=now,
        )

    async def _schedule_targeted_verification(
        self,
        *,
        principal: Principal,
        finding: Finding,
        asset: Any,
        vuln: Any,
        now: datetime,
        ip_address: str | None = None,
    ) -> dict[str, Any]:
        agents = (
            await self._repo.list_agent_candidates_for_asset(
                tenant_id=principal.tenant_id,
                asset_id=finding.asset_id,
            )
            if hasattr(self._repo, "list_agent_candidates_for_asset")
            else []
        )
        scopes = (
            await self._repo.list_approved_scope_candidates(tenant_id=principal.tenant_id)
            if hasattr(self._repo, "list_approved_scope_candidates")
            else []
        )
        plan = select_verification_plan(
            asset_id=str(asset.id),
            asset_name=asset.name,
            asset_ip=getattr(asset, "ip", None),
            asset_hostname=getattr(asset, "hostname", None),
            finding_scanner=finding.scanner,
            agents=agents,
            scopes=scopes,
        )

        scan_job_id: UUID | None = None
        effective_method = plan.method
        effective_target = plan.target_summary
        effective_reason = plan.reason

        if plan.method == VerificationMethod.AGENT_INVENTORY:
            if hasattr(self._repo, "mark_asset_pending_rematch"):
                await self._repo.mark_asset_pending_rematch(
                    tenant_id=principal.tenant_id,
                    asset_id=finding.asset_id,
                )
        elif (
            plan.method == VerificationMethod.AGENTLESS_RESCAN
            and plan.scope_id
            and plan.collector_id
            and plan.engine
        ):
            if hasattr(self._repo, "schedule_targeted_scan_job"):
                try:
                    raw_key: Any = (
                        self._settings.collector_config_signing_key
                        if getattr(self._settings, "collector_config_signing_key", None) is not None
                        else self._settings.secret_key
                    )
                    master_key = (
                        raw_key.get_secret_value()
                        if hasattr(raw_key, "get_secret_value")
                        else str(raw_key)
                    )
                    scan_job_id = await self._repo.schedule_targeted_scan_job(
                        tenant_id=principal.tenant_id,
                        scope_id=UUID(plan.scope_id),
                        collector_id=UUID(plan.collector_id),
                        engine=plan.engine,
                        targets=plan.targets,
                        rate_limit_rps=plan.rate_limit_rps,
                        concurrency=plan.concurrency,
                        requested_by_user_id=principal.user_id,
                        requested_by_email=principal.email,
                        finding_id=finding.id,
                        signing_master_key=master_key,
                        now=now,
                    )
                except Exception:
                    scan_job_id = None
            if scan_job_id is None:
                effective_method = VerificationMethod.NEXT_SCAN
                effective_target = (
                    getattr(asset, "hostname", None) or getattr(asset, "ip", None) or asset.name
                )
                effective_reason = (
                    "Targeted rescan deferred (kill switch/window/collector policy); "
                    "awaiting verification on next scheduled scan or inventory."
                )

        if hasattr(self._repo, "complete_open_verifications_for_finding"):
            await self._repo.complete_open_verifications_for_finding(
                tenant_id=principal.tenant_id,
                finding_id=finding.id,
                status="cancelled",
                completed_at=now,
                evidence={"superseded_at": now.isoformat()},
            )

        evidence_payload: dict[str, Any] = {
            "verification_method": effective_method.value,
            "target_summary": effective_target,
            "scheduled_at": now.isoformat(),
            "cve_or_id": getattr(vuln, "cve_id", None) or getattr(vuln, "external_id", None),
        }
        if plan.agent_id:
            evidence_payload["agent_id"] = plan.agent_id
        if plan.scope_id and scan_job_id is not None:
            evidence_payload["scope_id"] = plan.scope_id
            evidence_payload["scan_job_id"] = str(scan_job_id)
            if plan.engine:
                evidence_payload["engine"] = plan.engine

        finding.verification_status = VerificationStatus.SCHEDULED.value
        finding.verification_method = effective_method.value
        finding.verification_scheduled_at = now
        finding.verification_completed_at = None
        finding.verification_scan_job_id = scan_job_id
        finding.verification_evidence = evidence_payload

        if hasattr(self._repo, "create_verification"):
            verification_row = FindingVerification(
                tenant_id=principal.tenant_id,
                finding_id=finding.id,
                asset_id=finding.asset_id,
                method=effective_method.value,
                status=VerificationStatus.SCHEDULED.value,
                target_summary=effective_target[:255],
                scan_job_id=scan_job_id,
                agent_id=UUID(plan.agent_id) if plan.agent_id else None,
                triggered_by_user_id=principal.user_id,
                triggered_by_email=principal.email,
                scheduled_at=now,
                evidence=evidence_payload,
            )
            await self._repo.create_verification(verification_row)

        await self._repo.create_activity(
            FindingActivity(
                tenant_id=principal.tenant_id,
                finding_id=finding.id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                event_type="verification_scheduled",
                from_status=None,
                to_status=None,
                summary=effective_reason[:500],
                details=evidence_payload,
            )
        )
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="finding.verification_scheduled",
            target_type="finding",
            target_id=str(finding.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details=evidence_payload,
        )
        return evidence_payload

    async def trigger_verification_check(
        self,
        *,
        finding_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> FindingDetailResponse:
        bundle = await self._require_finding_access(
            principal=principal,
            finding_id=finding_id,
            ip_address=ip_address,
        )
        if principal.role not in (*ANALYST_AND_ADMIN_ROLES, Role.REMEDIATOR):
            await self._record_denial(
                principal=principal,
                finding_id=finding_id,
                reason="verification_check_role_denied",
                ip_address=ip_address,
            )
            raise AuthorizationError("Not permitted to schedule finding verification checks.")

        finding: Finding = bundle["finding"]
        if normalize_finding_status(finding.status) != FindingStatus.FIXED.value:
            raise ConflictError(
                "Verification checks can only be triggered while a finding is in 'fixed' status."
            )

        now = datetime.now(UTC)
        policy = _policy_from_row(await self._repo.get_sla_policy(tenant_id=principal.tenant_id))
        await self._schedule_targeted_verification(
            principal=principal,
            finding=finding,
            asset=bundle["asset"],
            vuln=bundle["vulnerability"],
            now=now,
            ip_address=ip_address,
        )
        await self._repo.save_finding(finding)
        refreshed = await self._repo.get_finding_bundle(
            tenant_id=principal.tenant_id,
            finding_id=finding.id,
        )
        return self._to_detail_response(
            bundle=refreshed or bundle,
            principal=principal,
            policy=policy,
            now=now,
        )

    async def assign_finding(
        self,
        *,
        finding_id: UUID,
        payload: FindingAssignRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> FindingDetailResponse:
        bundle = await self._require_finding_access(
            principal=principal,
            finding_id=finding_id,
            ip_address=ip_address,
        )
        allowed, denial_reason = validate_assignment_permission(principal)
        if not allowed:
            await self._record_denial(
                principal=principal,
                finding_id=finding_id,
                reason="assignment_role_denied",
                ip_address=ip_address,
            )
            raise AuthorizationError(denial_reason or "Not permitted to assign findings.")

        assignee_user = None
        if payload.assigned_to_user_id is not None:
            assignee_user = await self._repo.get_tenant_user(
                tenant_id=principal.tenant_id,
                user_id=payload.assigned_to_user_id,
            )
            if assignee_user is None:
                raise NotFoundError("Assignee user was not found in the active tenant.")

        assignee_group = None
        if payload.assigned_to_group_id is not None:
            assignee_group = await self._repo.get_tenant_group(
                tenant_id=principal.tenant_id,
                group_id=payload.assigned_to_group_id,
            )
            if assignee_group is None:
                raise NotFoundError("Assignee group was not found in the active tenant.")

        finding: Finding = bundle["finding"]
        vuln = bundle["vulnerability"]
        asset = bundle["asset"]
        prev_status = normalize_finding_status(finding.status)
        now = datetime.now(UTC)

        finding.assigned_to_user_id = payload.assigned_to_user_id
        finding.assigned_to_group_id = payload.assigned_to_group_id
        finding.assigned_by_user_id = (
            principal.user_id if (assignee_user or assignee_group) else None
        )
        finding.assigned_at = now if (assignee_user or assignee_group) else None

        next_status = prev_status
        if assignee_user or assignee_group:
            if prev_status in (
                FindingStatus.OPEN.value,
                FindingStatus.REOPENED.value,
                FindingStatus.STALE.value,
                FindingStatus.POSSIBLY_FIXED.value,
            ):
                next_status = FindingStatus.ASSIGNED.value
                finding.status = next_status
        else:
            if prev_status == FindingStatus.ASSIGNED.value:
                next_status = FindingStatus.OPEN.value
                finding.status = next_status

        await self._repo.save_finding(finding)

        target_desc_parts: list[str] = []
        if assignee_user is not None:
            target_desc_parts.append(assignee_user.email)
        if assignee_group is not None:
            target_desc_parts.append(f"group '{assignee_group.name}'")
        summary = (
            f"Assigned to {' and '.join(target_desc_parts)} by {principal.email}"
            if target_desc_parts
            else f"Assignment cleared by {principal.email}"
        )
        note_text = (payload.note or "").strip()
        if note_text:
            summary = f"{summary}: {note_text[:180]}"

        await self._repo.create_activity(
            FindingActivity(
                tenant_id=principal.tenant_id,
                finding_id=finding.id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                event_type="finding_assigned",
                from_status=prev_status if next_status != prev_status else None,
                to_status=next_status if next_status != prev_status else None,
                summary=summary[:500],
                details={
                    "assigned_to_user_id": (
                        str(payload.assigned_to_user_id) if payload.assigned_to_user_id else None
                    ),
                    "assigned_to_group_id": (
                        str(payload.assigned_to_group_id) if payload.assigned_to_group_id else None
                    ),
                },
            )
        )
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="finding.assigned",
            target_type="finding",
            target_id=str(finding.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "assigned_to_user_id": (
                    str(payload.assigned_to_user_id) if payload.assigned_to_user_id else None
                ),
                "assigned_to_group_id": (
                    str(payload.assigned_to_group_id) if payload.assigned_to_group_id else None
                ),
                "status_after": next_status,
            },
        )

        # Notify assigned user and/or group members via in-app, email, and Slack
        if assignee_user is not None or assignee_group is not None:
            target_uids: list[UUID] = []
            target_emails: list[str] = []
            if assignee_user is not None:
                target_uids.append(assignee_user.id)
                target_emails.append(assignee_user.email)
            if assignee_group is not None:
                members = await self._repo.list_group_member_users(
                    tenant_id=principal.tenant_id,
                    group_id=assignee_group.id,
                )
                for member in members:
                    target_uids.append(member.id)
                    target_emails.append(member.email)

            vuln_label = vuln.cve_id or vuln.external_id or vuln.title
            await self._dispatcher.dispatch_event(
                repo=self._repo,
                tenant_id=principal.tenant_id,
                event_type=NotificationEventType.FINDING_ASSIGNED,
                title=f"Finding assigned: {vuln_label} on {asset.name}",
                body=(
                    f"{principal.email} assigned {vuln_label} ({finding.severity.upper()}) on "
                    f"asset '{asset.name}' to {' / '.join(target_desc_parts)}."
                    + (f" Note: {note_text}" if note_text else "")
                ),
                severity=finding.severity,
                finding_id=finding.id,
                target_user_ids=target_uids,
                target_emails=target_emails,
                details={
                    "asset_id": str(asset.id),
                    "asset_name": asset.name,
                    "cve_id": vuln.cve_id,
                    "assigned_by": principal.email,
                },
            )
        if self._webhooks is not None:
            await self._webhooks.enqueue_and_dispatch_event(
                tenant_id=principal.tenant_id,
                event_type="finding.assigned",
                payload={
                    "finding_id": str(finding.id),
                    "assigned_to_user_id": (
                        str(payload.assigned_to_user_id) if payload.assigned_to_user_id else None
                    ),
                    "assigned_to_group_id": (
                        str(payload.assigned_to_group_id) if payload.assigned_to_group_id else None
                    ),
                    "status": next_status,
                    "asset_name": asset.name,
                    "cve_id": vuln.cve_id,
                },
                now=now,
            )

        policy = _policy_from_row(await self._repo.get_sla_policy(tenant_id=principal.tenant_id))
        refreshed = await self._repo.get_finding_bundle(
            tenant_id=principal.tenant_id,
            finding_id=finding.id,
        )
        return self._to_detail_response(
            bundle=refreshed or bundle,
            principal=principal,
            policy=policy,
            now=now,
        )

    async def add_comment(
        self,
        *,
        finding_id: UUID,
        payload: FindingCommentCreateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> FindingCommentResponse:
        await self._require_finding_access(
            principal=principal,
            finding_id=finding_id,
            ip_address=ip_address,
        )
        allowed, reason = validate_comment_or_attachment_permission(principal)
        if not allowed:
            await self._record_denial(
                principal=principal,
                finding_id=finding_id,
                reason="comment_role_denied",
                ip_address=ip_address,
            )
            raise AuthorizationError(reason or "Not permitted to comment on findings.")

        comment = FindingComment(
            tenant_id=principal.tenant_id,
            finding_id=finding_id,
            author_user_id=principal.user_id,
            author_email=principal.email,
            body=payload.body,
        )
        created = await self._repo.create_comment(comment)
        await self._repo.create_activity(
            FindingActivity(
                tenant_id=principal.tenant_id,
                finding_id=finding_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                event_type="comment_added",
                summary=f"Comment added by {principal.email}: {payload.body[:140]}",
                details={"comment_id": str(created.id)},
            )
        )
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="finding.comment_added",
            target_type="finding",
            target_id=str(finding_id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={"comment_id": str(created.id)},
        )
        return FindingCommentResponse(
            id=created.id,
            tenant_id=created.tenant_id,
            finding_id=created.finding_id,
            author_user_id=created.author_user_id,
            author_email=created.author_email,
            body=created.body,
            created_at=created.created_at,
            updated_at=created.updated_at,
        )

    async def upload_attachment(
        self,
        *,
        finding_id: UUID,
        filename: str | None,
        content_type: str | None,
        content_bytes: bytes,
        principal: Principal,
        ip_address: str | None = None,
    ) -> FindingAttachmentResponse:
        await self._require_finding_access(
            principal=principal,
            finding_id=finding_id,
            ip_address=ip_address,
        )
        allowed, reason = validate_comment_or_attachment_permission(principal)
        if not allowed:
            await self._record_denial(
                principal=principal,
                finding_id=finding_id,
                reason="attachment_role_denied",
                ip_address=ip_address,
            )
            raise AuthorizationError(reason or "Not permitted to upload attachments.")

        if not content_bytes:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message="Attachment file cannot be empty.",
                status_code=422,
            )

        max_bytes = int(self._settings.remediation_attachment_max_bytes)
        if len(content_bytes) > max_bytes:
            raise KavachError(
                code=ErrorCode.SCAN_FILE_TOO_LARGE,
                message=f"Attachment exceeds the {max_bytes} byte maximum limit.",
                status_code=413,
            )

        safe_name = _sanitize_attachment_filename(filename)
        ext = Path(safe_name).suffix.lower()
        if ext not in ALLOWED_ATTACHMENT_EXTENSIONS:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message=(
                    f"Attachment extension '{ext or 'none'}' is not allowed. "
                    f"Allowed: {', '.join(sorted(ALLOWED_ATTACHMENT_EXTENSIONS))}."
                ),
                status_code=422,
            )

        normalized_ct = (
            (content_type or "application/octet-stream").split(";", 1)[0].strip().lower()
        )
        if normalized_ct not in ALLOWED_ATTACHMENT_MIME_TYPES:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message=f"Attachment content type '{normalized_ct}' is not permitted.",
                status_code=422,
            )

        digest = hashlib.sha256(content_bytes).hexdigest()
        attachment = FindingAttachment(
            tenant_id=principal.tenant_id,
            finding_id=finding_id,
            uploaded_by_user_id=principal.user_id,
            uploaded_by_email=principal.email,
            filename=safe_name,
            content_type=normalized_ct,
            size_bytes=len(content_bytes),
            sha256=digest,
            content_bytes=content_bytes,
        )
        created = await self._repo.create_attachment(attachment)
        await self._repo.create_activity(
            FindingActivity(
                tenant_id=principal.tenant_id,
                finding_id=finding_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                event_type="attachment_uploaded",
                summary=f"Attachment '{safe_name}' ({len(content_bytes)} bytes) uploaded by {principal.email}",
                details={"attachment_id": str(created.id), "sha256": digest},
            )
        )
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="finding.attachment_uploaded",
            target_type="finding",
            target_id=str(finding_id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "attachment_id": str(created.id),
                "filename": safe_name,
                "size_bytes": len(content_bytes),
            },
        )
        return FindingAttachmentResponse(
            id=created.id,
            tenant_id=created.tenant_id,
            finding_id=created.finding_id,
            uploaded_by_user_id=created.uploaded_by_user_id,
            uploaded_by_email=created.uploaded_by_email,
            filename=created.filename,
            content_type=created.content_type,
            size_bytes=created.size_bytes,
            sha256=created.sha256,
            download_url=(
                f"{self._settings.api_v1_prefix.rstrip('/')}/findings/{created.finding_id}"
                f"/attachments/{created.id}/download"
            ),
            created_at=created.created_at,
        )

    async def download_attachment(
        self,
        *,
        finding_id: UUID,
        attachment_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> FindingAttachment:
        await self._require_finding_access(
            principal=principal,
            finding_id=finding_id,
            ip_address=ip_address,
        )
        attachment = await self._repo.get_attachment(
            tenant_id=principal.tenant_id,
            finding_id=finding_id,
            attachment_id=attachment_id,
        )
        if attachment is None:
            raise NotFoundError("Attachment was not found on this finding.")
        return attachment

    async def request_exception(
        self,
        *,
        finding_id: UUID,
        payload: FindingExceptionRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> FindingExceptionResponse:
        bundle = await self._require_finding_access(
            principal=principal,
            finding_id=finding_id,
            ip_address=ip_address,
        )
        allowed, reason = validate_exception_request_permission(principal)
        if not allowed:
            await self._record_denial(
                principal=principal,
                finding_id=finding_id,
                reason="exception_request_role_denied",
                ip_address=ip_address,
            )
            raise AuthorizationError(reason or "Not permitted to request finding exceptions.")

        now = datetime.now(UTC)
        exp = payload.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=UTC)
        if exp <= now:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message="Exception expiry date must be in the future.",
                status_code=422,
            )

        exc_row = FindingException(
            tenant_id=principal.tenant_id,
            finding_id=finding_id,
            exception_type=payload.exception_type.value,
            status=ExceptionStatus.PENDING.value,
            reason=payload.reason,
            requested_by_user_id=principal.user_id,
            requested_by_email=principal.email,
            expires_at=exp,
        )
        created = await self._repo.create_exception(exc_row)
        await self._repo.create_activity(
            FindingActivity(
                tenant_id=principal.tenant_id,
                finding_id=finding_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                event_type="exception_requested",
                summary=(
                    f"Exception ({payload.exception_type.value}) requested by {principal.email} "
                    f"until {exp.date().isoformat()}: {payload.reason[:140]}"
                ),
                details={"exception_id": str(created.id), "expires_at": exp.isoformat()},
            )
        )
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="finding.exception_requested",
            target_type="finding_exception",
            target_id=str(created.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "finding_id": str(finding_id),
                "exception_type": payload.exception_type.value,
                "expires_at": exp.isoformat(),
            },
        )

        # Notify tenant admins (excluding requester) so another reviewer can approve/reject
        admins = await self._repo.list_tenant_admin_users(tenant_id=principal.tenant_id)
        reviewers = [u for u in admins if u.id != principal.user_id]
        if reviewers:
            vuln = bundle["vulnerability"]
            asset = bundle["asset"]
            await self._dispatcher.dispatch_event(
                repo=self._repo,
                tenant_id=principal.tenant_id,
                event_type=NotificationEventType.EXCEPTION_REQUESTED,
                title=f"Exception requested: {vuln.cve_id or vuln.external_id} on {asset.name}",
                body=(
                    f"{principal.email} requested a '{payload.exception_type.value}' exception "
                    f"until {exp.date().isoformat()}. Reason: {payload.reason}"
                ),
                severity=bundle["finding"].severity,
                finding_id=finding_id,
                target_user_ids=[u.id for u in reviewers],
                target_emails=[u.email for u in reviewers],
            )

        return FindingExceptionResponse(
            id=created.id,
            tenant_id=created.tenant_id,
            finding_id=created.finding_id,
            exception_type=ExceptionType(created.exception_type),
            status=ExceptionStatus(created.status),
            reason=created.reason,
            requested_by_user_id=created.requested_by_user_id,
            requested_by_email=created.requested_by_email,
            approved_by_user_id=created.approved_by_user_id,
            approved_by_email=created.approved_by_email,
            decision_note=created.decision_note,
            decided_at=created.decided_at,
            expires_at=created.expires_at,
            expired_reopened_at=created.expired_reopened_at,
            created_at=created.created_at,
            updated_at=created.updated_at,
        )

    async def decide_exception(
        self,
        *,
        finding_id: UUID,
        exception_id: UUID,
        payload: FindingExceptionDecisionRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> FindingExceptionResponse:
        bundle = await self._require_finding_access(
            principal=principal,
            finding_id=finding_id,
            ip_address=ip_address,
        )
        exc_row = await self._repo.get_exception_by_id(
            tenant_id=principal.tenant_id,
            finding_id=finding_id,
            exception_id=exception_id,
        )
        if exc_row is None:
            raise NotFoundError("Finding exception request was not found.")

        allowed, reason = validate_exception_decision_permission(
            approver_principal=principal,
            requester_user_id=exc_row.requested_by_user_id,
        )
        if not allowed:
            await self._record_denial(
                principal=principal,
                finding_id=finding_id,
                reason="exception_decision_denied",
                ip_address=ip_address,
                extra={
                    "exception_id": str(exception_id),
                    "requester_user_id": str(exc_row.requested_by_user_id),
                },
            )
            raise AuthorizationError(reason or "Not permitted to decide this exception.")

        if exc_row.status != ExceptionStatus.PENDING.value:
            raise ConflictError(
                f"Exception is already '{exc_row.status}' and cannot be decided again."
            )

        now = datetime.now(UTC)
        finding: Finding = bundle["finding"]
        prev_status = normalize_finding_status(finding.status)
        note_text = (payload.note or "").strip() or None

        exc_row.approved_by_user_id = principal.user_id
        exc_row.approved_by_email = principal.email
        exc_row.decision_note = note_text
        exc_row.decided_at = now

        if payload.decision == "approve":
            target_status = exc_row.exception_type
            validate_transition_or_raise(
                role=principal.role,
                from_status=prev_status,
                to_status=target_status,
                via_exception_approval=True,
            )
            exc_row.status = ExceptionStatus.APPROVED.value
            finding.status = target_status
            finding.sla_due = None
            await self._repo.save_finding(finding)
            await self._repo.create_activity(
                FindingActivity(
                    tenant_id=principal.tenant_id,
                    finding_id=finding_id,
                    actor_user_id=principal.user_id,
                    actor_email=principal.email,
                    event_type="exception_approved",
                    from_status=prev_status,
                    to_status=target_status,
                    summary=(
                        f"Exception ({target_status}) approved by {principal.email} "
                        f"(expires {exc_row.expires_at.date().isoformat()})"
                    ),
                    details={"exception_id": str(exc_row.id)},
                )
            )
        else:
            exc_row.status = ExceptionStatus.REJECTED.value
            await self._repo.create_activity(
                FindingActivity(
                    tenant_id=principal.tenant_id,
                    finding_id=finding_id,
                    actor_user_id=principal.user_id,
                    actor_email=principal.email,
                    event_type="exception_rejected",
                    summary=f"Exception ({exc_row.exception_type}) rejected by {principal.email}",
                    details={"exception_id": str(exc_row.id), "note": note_text},
                )
            )

        updated = await self._repo.save_exception(exc_row)
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action=f"finding.exception_{payload.decision}d",
            target_type="finding_exception",
            target_id=str(updated.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={"finding_id": str(finding_id), "status": updated.status},
        )

        vuln = bundle["vulnerability"]
        asset = bundle["asset"]
        await self._dispatcher.dispatch_event(
            repo=self._repo,
            tenant_id=principal.tenant_id,
            event_type=NotificationEventType.EXCEPTION_DECIDED,
            title=f"Exception {updated.status}: {vuln.cve_id or vuln.external_id}",
            body=(
                f"{principal.email} {updated.status} the '{updated.exception_type}' exception "
                f"request on '{asset.name}'." + (f" Note: {note_text}" if note_text else "")
            ),
            severity=finding.severity,
            finding_id=finding_id,
            target_user_ids=[updated.requested_by_user_id],
            target_emails=[updated.requested_by_email],
        )

        return FindingExceptionResponse(
            id=updated.id,
            tenant_id=updated.tenant_id,
            finding_id=updated.finding_id,
            exception_type=ExceptionType(updated.exception_type),
            status=ExceptionStatus(updated.status),
            reason=updated.reason,
            requested_by_user_id=updated.requested_by_user_id,
            requested_by_email=updated.requested_by_email,
            approved_by_user_id=updated.approved_by_user_id,
            approved_by_email=updated.approved_by_email,
            decision_note=updated.decision_note,
            decided_at=updated.decided_at,
            expires_at=updated.expires_at,
            expired_reopened_at=updated.expired_reopened_at,
            created_at=updated.created_at,
            updated_at=updated.updated_at,
        )

    async def bulk_action(
        self,
        *,
        payload: FindingBulkActionRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> FindingBulkActionResponse:
        if payload.action == "transition" and payload.status is None:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message="Target 'status' is required for bulk transition.",
                status_code=422,
            )

        results: list[FindingBulkActionItemResult] = []
        succeeded = 0
        failed = 0
        dedup_ids = list(dict.fromkeys(payload.finding_ids))
        for fid in dedup_ids:
            try:
                if payload.action == "transition":
                    assert payload.status is not None
                    detail = await self.transition_finding(
                        finding_id=fid,
                        payload=FindingTransitionRequest(status=payload.status, note=payload.note),
                        principal=principal,
                        ip_address=ip_address,
                    )
                    results.append(
                        FindingBulkActionItemResult(
                            finding_id=fid,
                            success=True,
                            status=detail.status.value,
                        )
                    )
                else:
                    detail = await self.assign_finding(
                        finding_id=fid,
                        payload=FindingAssignRequest(
                            assigned_to_user_id=payload.assigned_to_user_id,
                            assigned_to_group_id=payload.assigned_to_group_id,
                            note=payload.note,
                        ),
                        principal=principal,
                        ip_address=ip_address,
                    )
                    results.append(
                        FindingBulkActionItemResult(
                            finding_id=fid,
                            success=True,
                            status=detail.status.value,
                        )
                    )
                succeeded += 1
            except KavachError as exc:
                failed += 1
                results.append(
                    FindingBulkActionItemResult(
                        finding_id=fid,
                        success=False,
                        error=exc.message,
                    )
                )

        return FindingBulkActionResponse(
            action=payload.action,
            requested_count=len(dedup_ids),
            succeeded_count=succeeded,
            failed_count=failed,
            results=results,
        )

    async def get_sla_policy(self, *, principal: Principal) -> TenantSlaPolicyResponse:
        row = await self._repo.get_sla_policy(tenant_id=principal.tenant_id)
        policy = _policy_from_row(row)
        return TenantSlaPolicyResponse(
            tenant_id=principal.tenant_id,
            critical_days=policy.critical_days,
            high_days=policy.high_days,
            medium_days=policy.medium_days,
            low_days=policy.low_days,
            info_days=policy.info_days,
            approaching_threshold_hours=policy.approaching_threshold_hours,
            kev_sla_override=policy.kev_sla_override,
            is_custom=row is not None,
            updated_at=row.updated_at if row is not None else None,
        )

    async def update_sla_policy(
        self,
        *,
        payload: TenantSlaPolicyUpdateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> TenantSlaPolicyResponse:
        if not principal.is_tenant_admin:
            await self._audit.create_event(
                tenant_id=principal.tenant_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                action="permission.denied",
                target_type="tenant_sla_policy",
                target_id=str(principal.tenant_id),
                outcome="denied",
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                details={"reason": "tenant_admin_required"},
            )
            raise AuthorizationError("Only tenant_admin users can modify SLA policies.")

        saved = await self._repo.upsert_sla_policy(
            tenant_id=principal.tenant_id,
            critical_days=payload.critical_days,
            high_days=payload.high_days,
            medium_days=payload.medium_days,
            low_days=payload.low_days,
            info_days=payload.info_days,
            approaching_threshold_hours=payload.approaching_threshold_hours,
            kev_sla_override=payload.kev_sla_override,
            updated_by_user_id=principal.user_id,
        )
        policy = _policy_from_row(saved)

        # Recompute sla_due across all tenant findings
        rows = await self._repo.list_all_findings_for_sla_recompute(tenant_id=principal.tenant_id)
        for finding, vuln in rows:
            finding.sla_due = compute_severity_sla_due(
                severity=finding.severity,
                first_seen_at=finding.first_seen_at,
                status=finding.status,
                policy=policy,
                is_kev=bool(vuln.is_kev),
                kev_due_date=vuln.kev_due_date,
            )
            await self._repo.save_finding(finding)

        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="tenant.sla_policy_updated",
            target_type="tenant_sla_policy",
            target_id=str(saved.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "critical_days": saved.critical_days,
                "high_days": saved.high_days,
                "medium_days": saved.medium_days,
                "low_days": saved.low_days,
                "info_days": saved.info_days,
                "recomputed_findings": len(rows),
            },
        )
        return TenantSlaPolicyResponse(
            tenant_id=principal.tenant_id,
            critical_days=saved.critical_days,
            high_days=saved.high_days,
            medium_days=saved.medium_days,
            low_days=saved.low_days,
            info_days=saved.info_days,
            approaching_threshold_hours=saved.approaching_threshold_hours,
            kev_sla_override=bool(saved.kev_sla_override),
            is_custom=True,
            updated_at=saved.updated_at,
        )

    async def list_saved_filters(self, *, principal: Principal) -> FindingSavedFilterListResponse:
        rows = await self._repo.list_saved_filters(
            tenant_id=principal.tenant_id,
            user_id=principal.user_id,
        )
        items = [
            FindingSavedFilterResponse(
                id=r.id,
                tenant_id=r.tenant_id,
                owner_user_id=r.owner_user_id,
                name=r.name,
                is_shared=bool(r.is_shared),
                filters=dict(r.filters or {}),
                created_at=r.created_at,
                updated_at=r.updated_at,
            )
            for r in rows
        ]
        return FindingSavedFilterListResponse(items=items, total=len(items))

    async def create_saved_filter(
        self,
        *,
        payload: FindingSavedFilterCreateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> FindingSavedFilterResponse:
        if payload.is_shared and principal.role not in ANALYST_AND_ADMIN_ROLES:
            raise AuthorizationError(
                "Only analysts and tenant admins can create shared saved filters."
            )
        created = await self._repo.create_saved_filter(
            FindingSavedFilter(
                tenant_id=principal.tenant_id,
                owner_user_id=principal.user_id,
                name=payload.name,
                is_shared=payload.is_shared,
                filters=dict(payload.filters or {}),
            )
        )
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="finding.saved_filter_created",
            target_type="finding_saved_filter",
            target_id=str(created.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={"name": created.name, "is_shared": created.is_shared},
        )
        return FindingSavedFilterResponse(
            id=created.id,
            tenant_id=created.tenant_id,
            owner_user_id=created.owner_user_id,
            name=created.name,
            is_shared=bool(created.is_shared),
            filters=dict(created.filters or {}),
            created_at=created.created_at,
            updated_at=created.updated_at,
        )

    async def delete_saved_filter(
        self,
        *,
        filter_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> None:
        item = await self._repo.get_saved_filter(
            tenant_id=principal.tenant_id,
            filter_id=filter_id,
        )
        if item is None:
            raise NotFoundError("Saved filter was not found.")
        if item.owner_user_id != principal.user_id and not principal.is_tenant_admin:
            raise AuthorizationError("You can only delete your own saved filters.")
        await self._repo.delete_saved_filter(item)
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="finding.saved_filter_deleted",
            target_type="finding_saved_filter",
            target_id=str(filter_id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
        )

    async def sweep_tenant_remediation(
        self,
        *,
        tenant_id: UUID,
        now: datetime | None = None,
    ) -> RemediationSweepSummaryResponse:
        """Auto-reopen expired exceptions and dispatch SLA approaching/breached alerts for a tenant."""
        current = now or datetime.now(UTC)
        policy = _policy_from_row(await self._repo.get_sla_policy(tenant_id=tenant_id))
        admins = await self._repo.list_tenant_admin_users(tenant_id=tenant_id)
        admin_uids = [a.id for a in admins]
        admin_emails = [a.email for a in admins]

        expired_reopened = 0
        sla_approaching = 0
        sla_breached = 0

        # 1. Auto-reopen expired approved exceptions
        due_exceptions = await self._repo.find_due_expired_exceptions(
            tenant_id=tenant_id,
            now=current,
        )
        for exc_row, finding, asset, vuln in due_exceptions:
            prev_status = normalize_finding_status(finding.status)
            exc_row.status = ExceptionStatus.EXPIRED.value
            exc_row.expired_reopened_at = current
            await self._repo.save_exception(exc_row)

            finding.status = FindingStatus.REOPENED.value
            finding.reopened_count = int(finding.reopened_count or 0) + 1
            finding.sla_approaching_notified_at = None
            finding.sla_breached_notified_at = None
            finding.sla_due = compute_severity_sla_due(
                severity=finding.severity,
                first_seen_at=finding.first_seen_at,
                status=finding.status,
                policy=policy,
                is_kev=bool(vuln.is_kev),
                kev_due_date=vuln.kev_due_date,
            )
            await self._repo.save_finding(finding)

            expiry_evidence = {
                "exception_id": str(exc_row.id),
                "exception_type": exc_row.exception_type,
                "requested_by_email": exc_row.requested_by_email,
                "approved_by_email": exc_row.approved_by_email,
                "expires_at": exc_row.expires_at.isoformat(),
                "from_status": prev_status,
                "sla_due": finding.sla_due.isoformat() if finding.sla_due else None,
            }
            await self._repo.create_activity(
                FindingActivity(
                    tenant_id=tenant_id,
                    finding_id=finding.id,
                    actor_user_id=None,
                    actor_email="scheduler@system.kavach",
                    event_type="exception_expired",
                    from_status=prev_status,
                    to_status=FindingStatus.REOPENED.value,
                    summary=(
                        f"Exception ({exc_row.exception_type}) expired at "
                        f"{exc_row.expires_at.date().isoformat()}; finding automatically reopened."
                    ),
                    details=expiry_evidence,
                )
            )
            await self._audit.create_event(
                tenant_id=tenant_id,
                actor_user_id=None,
                actor_email="scheduler@system.kavach",
                action="finding.exception_expired_reopened",
                target_type="finding",
                target_id=str(finding.id),
                outcome="success",
                request_id=request_id_ctx.get(),
                details=expiry_evidence,
            )

            target_uids = [*admin_uids, exc_row.requested_by_user_id]
            target_emails = [*admin_emails, exc_row.requested_by_email]
            if finding.assigned_to_user_id:
                assignee = await self._repo.get_tenant_user(
                    tenant_id=tenant_id,
                    user_id=finding.assigned_to_user_id,
                )
                if assignee:
                    target_uids.append(assignee.id)
                    target_emails.append(assignee.email)

            vuln_label = vuln.cve_id or vuln.external_id or vuln.title
            await self._dispatcher.dispatch_event(
                repo=self._repo,
                tenant_id=tenant_id,
                event_type=NotificationEventType.EXCEPTION_EXPIRED,
                title=f"Exception expired — Finding reopened: {vuln_label}",
                body=(
                    f"The '{exc_row.exception_type}' exception for {vuln_label} on '{asset.name}' "
                    f"expired on {exc_row.expires_at.date().isoformat()}. Status automatically moved to reopened."
                ),
                severity=finding.severity,
                finding_id=finding.id,
                target_user_ids=target_uids,
                target_emails=target_emails,
                details={"exception_id": str(exc_row.id), "asset_name": asset.name},
            )
            if self._webhooks is not None:
                await self._webhooks.enqueue_and_dispatch_event(
                    tenant_id=tenant_id,
                    event_type="finding.exception_expired",
                    payload={
                        "finding_id": str(finding.id),
                        "exception_id": str(exc_row.id),
                        "asset_name": asset.name,
                        "cve_id": vuln.cve_id,
                    },
                    now=current,
                )
            expired_reopened += 1

        # 2. Check SLA approaching & breached for active findings
        active_rows = await self._repo.list_active_findings_with_sla(tenant_id=tenant_id)
        for finding, asset, vuln in active_rows:
            if normalize_finding_status(finding.status) in CLOSED_SLA_STATUSES:
                continue
            sla_state, is_overdue, hours_remaining = evaluate_sla_state(
                sla_due=finding.sla_due,
                status=finding.status,
                approaching_threshold_hours=policy.approaching_threshold_hours,
                now=current,
            )
            if is_overdue and finding.sla_breached_notified_at is None:
                finding.sla_breached_notified_at = current
                await self._repo.save_finding(finding)
                vuln_label = vuln.cve_id or vuln.external_id or vuln.title
                await self._repo.create_activity(
                    FindingActivity(
                        tenant_id=tenant_id,
                        finding_id=finding.id,
                        actor_user_id=None,
                        actor_email="scheduler@system.kavach",
                        event_type="sla_breached",
                        summary=f"Remediation SLA breached for {vuln_label} on {asset.name}",
                        details={
                            "sla_due": finding.sla_due.isoformat() if finding.sla_due else None,
                            "severity": finding.severity,
                            "asset_name": asset.name,
                            "cve_or_id": vuln_label,
                        },
                    )
                )
                target_uids, target_emails = await self._collect_finding_recipients(
                    tenant_id=tenant_id,
                    finding=finding,
                    admin_uids=admin_uids,
                    admin_emails=admin_emails,
                )
                await self._dispatcher.dispatch_event(
                    repo=self._repo,
                    tenant_id=tenant_id,
                    event_type=NotificationEventType.SLA_BREACHED,
                    title=f"SLA breached: {vuln_label} on {asset.name}",
                    body=(
                        f"Finding {vuln_label} ({finding.severity.upper()}) on '{asset.name}' "
                        f"exceeded its remediation SLA due {finding.sla_due.isoformat() if finding.sla_due else 'N/A'}."
                    ),
                    severity=finding.severity,
                    finding_id=finding.id,
                    target_user_ids=target_uids,
                    target_emails=target_emails,
                )
                if self._webhooks is not None:
                    await self._webhooks.enqueue_and_dispatch_event(
                        tenant_id=tenant_id,
                        event_type="finding.sla_breached",
                        payload={
                            "finding_id": str(finding.id),
                            "asset_name": asset.name,
                            "cve_id": vuln.cve_id,
                            "severity": finding.severity,
                            "sla_due": finding.sla_due.isoformat() if finding.sla_due else None,
                        },
                        now=current,
                    )
                sla_breached += 1
            elif (
                sla_state == "approaching"
                and finding.sla_approaching_notified_at is None
                and finding.sla_breached_notified_at is None
            ):
                finding.sla_approaching_notified_at = current
                await self._repo.save_finding(finding)
                vuln_label = vuln.cve_id or vuln.external_id or vuln.title
                await self._repo.create_activity(
                    FindingActivity(
                        tenant_id=tenant_id,
                        finding_id=finding.id,
                        actor_user_id=None,
                        actor_email="scheduler@system.kavach",
                        event_type="sla_approaching",
                        summary=(
                            f"Remediation SLA approaching (~{max(0.0, hours_remaining or 0.0):.1f}h left) "
                            f"for {vuln_label} on {asset.name}"
                        ),
                        details={
                            "sla_due": finding.sla_due.isoformat() if finding.sla_due else None,
                            "hours_remaining": hours_remaining,
                        },
                    )
                )
                target_uids, target_emails = await self._collect_finding_recipients(
                    tenant_id=tenant_id,
                    finding=finding,
                    admin_uids=admin_uids,
                    admin_emails=admin_emails,
                )
                await self._dispatcher.dispatch_event(
                    repo=self._repo,
                    tenant_id=tenant_id,
                    event_type=NotificationEventType.SLA_APPROACHING,
                    title=f"SLA approaching: {vuln_label} on {asset.name}",
                    body=(
                        f"Finding {vuln_label} ({finding.severity.upper()}) on '{asset.name}' "
                        f"has {max(0.0, hours_remaining or 0.0):.1f}h remaining before SLA breach."
                    ),
                    severity=finding.severity,
                    finding_id=finding.id,
                    target_user_ids=target_uids,
                    target_emails=target_emails,
                )
                if self._webhooks is not None:
                    await self._webhooks.enqueue_and_dispatch_event(
                        tenant_id=tenant_id,
                        event_type="finding.sla_approaching",
                        payload={
                            "finding_id": str(finding.id),
                            "asset_name": asset.name,
                            "cve_id": vuln.cve_id,
                            "severity": finding.severity,
                            "hours_remaining": hours_remaining,
                        },
                        now=current,
                    )
                sla_approaching += 1

        return RemediationSweepSummaryResponse(
            tenants_swept=1,
            expired_exceptions_reopened=expired_reopened,
            sla_approaching_notified=sla_approaching,
            sla_breached_notified=sla_breached,
        )

    async def _collect_finding_recipients(
        self,
        *,
        tenant_id: UUID,
        finding: Finding,
        admin_uids: Sequence[UUID],
        admin_emails: Sequence[str],
    ) -> tuple[list[UUID], list[str]]:
        uids = list(admin_uids)
        emails = list(admin_emails)
        if finding.assigned_to_user_id is not None:
            assignee = await self._repo.get_tenant_user(
                tenant_id=tenant_id,
                user_id=finding.assigned_to_user_id,
            )
            if assignee:
                uids.append(assignee.id)
                emails.append(assignee.email)
        if finding.assigned_to_group_id is not None:
            members = await self._repo.list_group_member_users(
                tenant_id=tenant_id,
                group_id=finding.assigned_to_group_id,
            )
            for m in members:
                uids.append(m.id)
                emails.append(m.email)
        return uids, emails
