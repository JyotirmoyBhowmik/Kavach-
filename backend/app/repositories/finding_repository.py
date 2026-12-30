from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import desc, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent import Agent, AgentStatus
from app.models.agentless import (
    PlatformScanControl,
    ScanJob,
    ScanJobStatus,
    ScanScope,
    ScanScopeStatus,
    TenantScanControl,
)
from app.models.asset import Asset
from app.models.collector import Collector, CollectorStatus
from app.models.connector import FindingSource
from app.models.iam import Group, GroupMembership, RoleModel, User
from app.models.matching import MatchJobStatus, MatchTriggerType, VulnerabilityMatchJob
from app.models.remediation import (
    ExceptionStatus,
    FindingActivity,
    FindingAttachment,
    FindingComment,
    FindingException,
    FindingSavedFilter,
    FindingVerification,
    InAppNotification,
    NotificationDeliveryLog,
    TenantNotificationChannel,
    TenantSlaPolicy,
)
from app.models.scan import Finding, Vulnerability
from app.repositories.base import TenantScopedRepository
from app.services.agentless.authorization import (
    ScopePolicySpec,
    TargetsSpec,
    authorize_scan_request,
)
from app.services.agentless.signer import build_signed_scan_job_envelope
from app.services.remediation_loop import AgentCandidate, ScanScopeCandidate
from app.services.risk_scoring import CLOSED_SLA_STATUSES


class FindingRepository(TenantScopedRepository):
    """Tenant-scoped SQLAlchemy 2.0 repository for findings remediation workflow."""

    def __init__(self, session: AsyncSession) -> None:
        super().__init__(session)

    async def get_tenant_user(self, *, tenant_id: UUID, user_id: UUID) -> User | None:
        stmt = self._scoped_select(User, tenant_id).where(
            User.id == user_id,
            User.is_active.is_(True),
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_tenant_group(self, *, tenant_id: UUID, group_id: UUID) -> Group | None:
        stmt = self._scoped_select(Group, tenant_id).where(Group.id == group_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def list_group_member_users(
        self,
        *,
        tenant_id: UUID,
        group_id: UUID,
    ) -> list[User]:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            select(User)
            .join(
                GroupMembership,
                (GroupMembership.user_id == User.id)
                & (GroupMembership.tenant_id == User.tenant_id),
            )
            .where(
                User.tenant_id == tid,
                User.is_active.is_(True),
                GroupMembership.tenant_id == tid,
                GroupMembership.group_id == group_id,
            )
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def list_tenant_admin_users(self, *, tenant_id: UUID) -> list[User]:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            select(User)
            .join(RoleModel, RoleModel.id == User.role_id)
            .where(
                User.tenant_id == tid,
                User.is_active.is_(True),
                RoleModel.name.in_(["tenant_admin", "platform_admin", "admin"]),
            )
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def _resolve_user_emails(
        self, *, tenant_id: UUID, user_ids: Sequence[UUID]
    ) -> dict[UUID, str]:
        ids = [uid for uid in set(user_ids) if uid is not None]
        if not ids:
            return {}
        stmt = select(User.id, User.email).where(
            User.tenant_id == self._require_tenant_id(tenant_id),
            User.id.in_(ids),
        )
        return {  # noqa: C416
            uid: email for uid, email in (await self._session.execute(stmt)).all()
        }

    async def _resolve_group_names(
        self, *, tenant_id: UUID, group_ids: Sequence[UUID]
    ) -> dict[UUID, str]:
        ids = [gid for gid in set(group_ids) if gid is not None]
        if not ids:
            return {}
        stmt = select(Group.id, Group.name).where(
            Group.tenant_id == self._require_tenant_id(tenant_id),
            Group.id.in_(ids),
        )
        return {  # noqa: C416
            gid: gname for gid, gname in (await self._session.execute(stmt)).all()
        }

    async def list_user_notification_preferences(
        self,
        *,
        tenant_id: UUID,
        user_ids: Sequence[UUID] = (),
        emails: Sequence[str] = (),
    ) -> dict[str, Any]:
        """Resolve per-user NotificationPreference records keyed by lowercase email."""
        from app.models.mobile import NotificationPreference

        tid = self._require_tenant_id(tenant_id)
        cleaned_emails = [e.strip().lower() for e in emails if e and e.strip()]
        stmt = select(User.id, User.email).where(User.tenant_id == tid, User.is_active.is_(True))
        if user_ids and cleaned_emails:
            stmt = stmt.where(
                or_(User.id.in_(list(set(user_ids))), func.lower(User.email).in_(cleaned_emails))
            )
        elif user_ids:
            stmt = stmt.where(User.id.in_(list(set(user_ids))))
        elif cleaned_emails:
            stmt = stmt.where(func.lower(User.email).in_(cleaned_emails))
        else:
            return {}

        users = (await self._session.execute(stmt)).all()
        if not users:
            return {}

        uid_to_email = {uid: email.strip().lower() for uid, email in users}
        prefs_stmt = select(NotificationPreference).where(
            NotificationPreference.tenant_id == tid,
            NotificationPreference.user_id.in_(list(uid_to_email.keys())),
        )
        prefs = (await self._session.execute(prefs_stmt)).scalars().all()
        by_uid = {p.user_id: p for p in prefs}
        return {email: by_uid[uid] for uid, email in uid_to_email.items() if uid in by_uid}

    async def list_findings(
        self,
        *,
        tenant_id: UUID,
        allowed_group_ids: set[UUID] | None,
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
        now: datetime | None = None,
    ) -> tuple[
        list[dict[str, Any]],
        int,
        dict[str, int],
    ]:
        tid = self._require_tenant_id(tenant_id)
        ts = now or datetime.now(UTC)

        filters: list[Any] = [Finding.tenant_id == tid, Asset.deleted_at.is_(None)]
        needs_vuln_filter = False

        if allowed_group_ids is not None:
            if not allowed_group_ids:
                return [], 0, {}
            filters.append(Asset.owner_group_id.in_(allowed_group_ids))

        if statuses:
            cleaned_statuses = [s.strip().lower() for s in statuses if s and s.strip()]
            if cleaned_statuses:
                filters.append(Finding.status.in_(cleaned_statuses))
        if severities:
            cleaned_sevs = [s.strip().lower() for s in severities if s and s.strip()]
            if cleaned_sevs:
                filters.append(Finding.severity.in_(cleaned_sevs))
        if asset_id is not None:
            filters.append(Finding.asset_id == asset_id)
        if assigned_to_user_id is not None:
            filters.append(Finding.assigned_to_user_id == assigned_to_user_id)
        if assigned_to_group_id is not None:
            filters.append(Finding.assigned_to_group_id == assigned_to_group_id)
        if unassigned_only:
            filters.append(Finding.assigned_to_user_id.is_(None))
            filters.append(Finding.assigned_to_group_id.is_(None))
        if scanner and scanner.strip():
            filters.append(Finding.scanner.ilike(f"%{scanner.strip()}%"))
        if is_kev is not None:
            needs_vuln_filter = True
            filters.append(Vulnerability.is_kev.is_(is_kev))
        if overdue_only:
            filters.append(Finding.sla_due.is_not(None))
            filters.append(Finding.sla_due <= ts)
            filters.append(~Finding.status.in_(list(CLOSED_SLA_STATUSES)))
        if search and search.strip():
            needs_vuln_filter = True
            term = f"%{search.strip()}%"
            filters.append(
                or_(
                    Vulnerability.title.ilike(term),
                    Vulnerability.external_id.ilike(term),
                    Vulnerability.cve_id.ilike(term),
                    Asset.name.ilike(term),
                    Finding.location.ilike(term),
                )
            )

        # Compute exact status counts in SQL without hydrating full ORM triples
        count_stmt = select(Finding.status, func.count(Finding.id)).join(
            Asset,
            (Asset.id == Finding.asset_id) & (Asset.tenant_id == Finding.tenant_id),
        )
        if needs_vuln_filter:
            count_stmt = count_stmt.join(
                Vulnerability,
                (Vulnerability.id == Finding.vulnerability_id)
                & (Vulnerability.tenant_id == Finding.tenant_id),
            )
        count_rows = (
            await self._session.execute(count_stmt.where(*filters).group_by(Finding.status))
        ).all()

        by_status: dict[str, int] = {str(st): int(cnt) for st, cnt in count_rows}
        total = sum(by_status.values())
        if total == 0 or offset >= total:
            return [], total, by_status

        page_stmt = (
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
            .where(*filters)
            .order_by(Finding.risk_score.desc(), Finding.last_seen_at.desc(), Finding.id.asc())
            .limit(limit)
            .offset(offset)
        )
        sliced = (await self._session.execute(page_stmt)).all()
        if not sliced:
            return [], total, by_status

        fids = [f.id for f, _a, _v in sliced]
        uids = [f.assigned_to_user_id for f, _a, _v in sliced if f.assigned_to_user_id is not None]
        gids = [
            f.assigned_to_group_id for f, _a, _v in sliced if f.assigned_to_group_id is not None
        ]

        user_emails = await self._resolve_user_emails(tenant_id=tid, user_ids=uids)
        group_names = await self._resolve_group_names(tenant_id=tid, group_ids=gids)

        comment_counts: dict[UUID, int] = {
            fid: int(cnt)
            for fid, cnt in (
                await self._session.execute(
                    select(FindingComment.finding_id, func.count(FindingComment.id))
                    .where(
                        FindingComment.tenant_id == tid,
                        FindingComment.finding_id.in_(fids),
                    )
                    .group_by(FindingComment.finding_id)
                )
            ).all()
        }
        attachment_counts: dict[UUID, int] = {
            fid: int(cnt)
            for fid, cnt in (
                await self._session.execute(
                    select(FindingAttachment.finding_id, func.count(FindingAttachment.id))
                    .where(
                        FindingAttachment.tenant_id == tid,
                        FindingAttachment.finding_id.in_(fids),
                    )
                    .group_by(FindingAttachment.finding_id)
                )
            ).all()
        }
        pending_exc_counts: dict[UUID, int] = {
            fid: int(cnt)
            for fid, cnt in (
                await self._session.execute(
                    select(FindingException.finding_id, func.count(FindingException.id))
                    .where(
                        FindingException.tenant_id == tid,
                        FindingException.finding_id.in_(fids),
                        FindingException.status == ExceptionStatus.PENDING.value,
                    )
                    .group_by(FindingException.finding_id)
                )
            ).all()
        }

        items: list[dict[str, Any]] = []
        for finding, asset, vuln in sliced:
            items.append(
                {
                    "finding": finding,
                    "asset": asset,
                    "vulnerability": vuln,
                    "assigned_to_email": (
                        user_emails.get(finding.assigned_to_user_id)
                        if finding.assigned_to_user_id
                        else None
                    ),
                    "assigned_to_group_name": (
                        group_names.get(finding.assigned_to_group_id)
                        if finding.assigned_to_group_id
                        else None
                    ),
                    "comments_count": int(comment_counts.get(finding.id, 0)),
                    "attachments_count": int(attachment_counts.get(finding.id, 0)),
                    "pending_exceptions_count": int(pending_exc_counts.get(finding.id, 0)),
                }
            )
        return items, total, by_status

    async def get_finding_bundle(
        self,
        *,
        tenant_id: UUID,
        finding_id: UUID,
    ) -> dict[str, Any] | None:
        tid = self._require_tenant_id(tenant_id)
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
            .where(
                Finding.tenant_id == tid,
                Finding.id == finding_id,
                Asset.deleted_at.is_(None),
            )
        )
        row = (await self._session.execute(stmt)).first()
        if row is None:
            return None
        finding, asset, vuln = row

        user_emails = await self._resolve_user_emails(
            tenant_id=tid,
            user_ids=[finding.assigned_to_user_id] if finding.assigned_to_user_id else [],
        )
        group_names = await self._resolve_group_names(
            tenant_id=tid,
            group_ids=[finding.assigned_to_group_id] if finding.assigned_to_group_id else [],
        )

        sources = list(
            (
                await self._session.execute(
                    select(FindingSource)
                    .where(FindingSource.tenant_id == tid, FindingSource.finding_id == finding.id)
                    .order_by(FindingSource.last_seen.desc())
                )
            )
            .scalars()
            .all()
        )
        comments = await self.list_comments(tenant_id=tid, finding_id=finding.id)
        attachments = await self.list_attachments(tenant_id=tid, finding_id=finding.id)
        exceptions = await self.list_exceptions(tenant_id=tid, finding_id=finding.id)
        activities = await self.list_activities(tenant_id=tid, finding_id=finding.id)
        verifications = await self.list_verifications_for_finding(
            tenant_id=tid, finding_id=finding.id
        )

        return {
            "finding": finding,
            "asset": asset,
            "vulnerability": vuln,
            "assigned_to_email": (
                user_emails.get(finding.assigned_to_user_id)
                if finding.assigned_to_user_id
                else None
            ),
            "assigned_to_group_name": (
                group_names.get(finding.assigned_to_group_id)
                if finding.assigned_to_group_id
                else None
            ),
            "sources": sources,
            "comments": comments,
            "attachments": attachments,
            "exceptions": exceptions,
            "activities": activities,
            "verifications": verifications,
        }

    async def save_finding(self, finding: Finding) -> Finding:
        finding.updated_at = datetime.now(UTC)
        self._session.add(finding)
        await self._session.flush()
        return finding

    async def list_comments(self, *, tenant_id: UUID, finding_id: UUID) -> list[FindingComment]:
        stmt = (
            self._scoped_select(FindingComment, tenant_id)
            .where(FindingComment.finding_id == finding_id)
            .order_by(FindingComment.created_at.asc())
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def create_comment(self, comment: FindingComment) -> FindingComment:
        self._session.add(comment)
        await self._session.flush()
        return comment

    async def list_attachments(
        self, *, tenant_id: UUID, finding_id: UUID
    ) -> list[FindingAttachment]:
        stmt = (
            self._scoped_select(FindingAttachment, tenant_id)
            .where(FindingAttachment.finding_id == finding_id)
            .order_by(FindingAttachment.created_at.asc())
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def get_attachment(
        self, *, tenant_id: UUID, finding_id: UUID, attachment_id: UUID
    ) -> FindingAttachment | None:
        stmt = self._scoped_select(FindingAttachment, tenant_id).where(
            FindingAttachment.finding_id == finding_id,
            FindingAttachment.id == attachment_id,
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def create_attachment(self, attachment: FindingAttachment) -> FindingAttachment:
        self._session.add(attachment)
        await self._session.flush()
        return attachment

    async def list_activities(self, *, tenant_id: UUID, finding_id: UUID) -> list[FindingActivity]:
        stmt = (
            self._scoped_select(FindingActivity, tenant_id)
            .where(FindingActivity.finding_id == finding_id)
            .order_by(desc(FindingActivity.created_at))
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def create_activity(self, activity: FindingActivity) -> FindingActivity:
        self._session.add(activity)
        await self._session.flush()
        return activity

    async def list_verifications_for_finding(
        self, *, tenant_id: UUID, finding_id: UUID
    ) -> list[FindingVerification]:
        stmt = (
            self._scoped_select(FindingVerification, tenant_id)
            .where(FindingVerification.finding_id == finding_id)
            .order_by(desc(FindingVerification.scheduled_at), desc(FindingVerification.created_at))
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def create_verification(self, row: FindingVerification) -> FindingVerification:
        self._session.add(row)
        await self._session.flush()
        return row

    async def complete_open_verifications_for_finding(
        self,
        *,
        tenant_id: UUID,
        finding_id: UUID,
        status: str,
        completed_at: datetime,
        evidence: dict[str, Any] | None = None,
    ) -> int:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(FindingVerification, tid).where(
            FindingVerification.finding_id == finding_id,
            FindingVerification.status.in_(["scheduled", "verifying"]),
        )
        rows = list((await self._session.execute(stmt)).scalars().all())
        for row in rows:
            row.status = status
            row.completed_at = completed_at
            if evidence:
                merged = dict(row.evidence or {})
                merged.update(evidence)
                row.evidence = merged
            row.updated_at = completed_at
            self._session.add(row)
        if rows:
            await self._session.flush()
        return len(rows)

    async def list_agent_candidates_for_asset(
        self, *, tenant_id: UUID, asset_id: UUID
    ) -> list[AgentCandidate]:
        tid = self._require_tenant_id(tenant_id)
        stmt = self._scoped_select(Agent, tid).where(
            Agent.asset_id == asset_id,
            Agent.status.in_([AgentStatus.ACTIVE.value, AgentStatus.OFFLINE.value]),
        )
        rows = list((await self._session.execute(stmt)).scalars().all())
        return [
            AgentCandidate(
                agent_id=str(a.id),
                asset_id=str(a.asset_id),
                status=str(a.status),
                hostname=a.hostname,
                version=a.version,
            )
            for a in rows
            if a.asset_id is not None
        ]

    async def list_approved_scope_candidates(self, *, tenant_id: UUID) -> list[ScanScopeCandidate]:
        tid = self._require_tenant_id(tenant_id)
        scopes = list(
            (
                await self._session.execute(
                    self._scoped_select(ScanScope, tid).where(
                        ScanScope.status == ScanScopeStatus.APPROVED.value
                    )
                )
            )
            .scalars()
            .all()
        )
        if not scopes:
            return []
        collectors = list(
            (
                await self._session.execute(
                    self._scoped_select(Collector, tid).where(
                        Collector.status == CollectorStatus.ACTIVE.value
                    )
                )
            )
            .scalars()
            .all()
        )
        if not collectors:
            return []
        candidates: list[ScanScopeCandidate] = []
        for scope in scopes:
            matching_collector = next(
                (c for c in collectors if c.owner_group_id == scope.owner_group_id),
                collectors[0],
            )
            candidates.append(
                ScanScopeCandidate(
                    scope_id=str(scope.id),
                    collector_id=str(matching_collector.id),
                    collector_status=str(matching_collector.status),
                    owner_group_id=str(scope.owner_group_id),
                    name=scope.name,
                    status=str(scope.status),
                    cidrs=tuple(scope.cidrs or ()),
                    allowlist_cidrs=tuple(scope.allowlist_cidrs or ()),
                    denylist_cidrs=tuple(scope.denylist_cidrs or ()),
                    hostnames=tuple(scope.hostnames or ()),
                    allowlist_hostnames=tuple(scope.allowlist_hostnames or ()),
                    denylist_hostnames=tuple(scope.denylist_hostnames or ()),
                    allowed_engines=tuple(scope.allowed_engines or ()),
                    max_rate_limit_rps=int(scope.max_rate_limit_rps or 20),
                    max_concurrency=int(scope.max_concurrency or 5),
                )
            )
        return candidates

    async def mark_asset_pending_rematch(self, *, tenant_id: UUID, asset_id: UUID) -> None:
        tid = self._require_tenant_id(tenant_id)
        now = datetime.now(UTC)
        job = (
            await self._session.execute(self._scoped_select(VulnerabilityMatchJob, tid))
        ).scalar_one_or_none()
        aid_str = str(asset_id)
        if job is None:
            job = VulnerabilityMatchJob(
                tenant_id=tid,
                status=MatchJobStatus.PENDING.value,
                trigger_type=MatchTriggerType.MANUAL.value,
                pending_rematch=False,
                pending_asset_ids=[aid_str],
                summary={},
            )
        else:
            pending = list(job.pending_asset_ids or [])
            if aid_str not in pending:
                pending.append(aid_str)
                job.pending_asset_ids = pending
            if job.status in (
                MatchJobStatus.IDLE.value,
                MatchJobStatus.COMPLETED.value,
                MatchJobStatus.FAILED.value,
            ):
                job.status = MatchJobStatus.PENDING.value
            job.updated_at = now
        self._session.add(job)
        await self._session.flush()

    async def schedule_targeted_scan_job(
        self,
        *,
        tenant_id: UUID,
        scope_id: UUID,
        collector_id: UUID,
        engine: str,
        targets: dict[str, list[str]],
        rate_limit_rps: int,
        concurrency: int,
        requested_by_user_id: UUID | None,
        requested_by_email: str | None,
        finding_id: UUID,
        signing_master_key: str,
        now: datetime,
    ) -> UUID | None:
        import hashlib
        import hmac
        import secrets
        from datetime import timedelta
        from uuid import uuid4

        tid = self._require_tenant_id(tenant_id)
        platform_ctrl = (
            await self._session.execute(
                select(PlatformScanControl).where(PlatformScanControl.control_key == "global")
            )
        ).scalar_one_or_none()
        if platform_ctrl and platform_ctrl.global_kill_switch:
            return None

        tenant_ctrl = (
            await self._session.execute(self._scoped_select(TenantScanControl, tid))
        ).scalar_one_or_none()
        if tenant_ctrl and tenant_ctrl.kill_switch_active:
            return None

        scope = (
            await self._session.execute(
                self._scoped_select(ScanScope, tid).where(ScanScope.id == scope_id)
            )
        ).scalar_one_or_none()
        collector = (
            await self._session.execute(
                self._scoped_select(Collector, tid).where(Collector.id == collector_id)
            )
        ).scalar_one_or_none()
        if (
            scope is None
            or scope.status != ScanScopeStatus.APPROVED.value
            or collector is None
            or collector.status != CollectorStatus.ACTIVE.value
        ):
            return None

        spec = ScopePolicySpec(
            scope_id=str(scope.id),
            status=scope.status,
            cidrs=tuple(scope.cidrs or ()),
            hostnames=tuple(scope.hostnames or ()),
            container_images=tuple(scope.container_images or ()),
            filesystem_paths=tuple(scope.filesystem_paths or ()),
            allowlist_cidrs=tuple(scope.allowlist_cidrs or ()),
            denylist_cidrs=tuple(scope.denylist_cidrs or ()),
            allowlist_hostnames=tuple(scope.allowlist_hostnames or ()),
            denylist_hostnames=tuple(scope.denylist_hostnames or ()),
            allow_public_targets=bool(scope.allow_public_targets),
            public_ownership_attestation=scope.public_ownership_attestation,
            allowed_engines=tuple(scope.allowed_engines or ()),
            allow_intrusive_nuclei=bool(scope.allow_intrusive_nuclei),
            max_rate_limit_rps=int(scope.max_rate_limit_rps),
            max_concurrency=int(scope.max_concurrency),
            scan_window=dict(scope.scan_window or {}),
            authorization_statement=scope.authorization_statement,
        )
        decision = authorize_scan_request(
            scope=spec,
            engine=engine,
            targets=TargetsSpec(
                cidrs=tuple(targets.get("cidrs", ())),
                hostnames=tuple(targets.get("hostnames", ())),
            ),
            requested_rate_limit_rps=rate_limit_rps,
            requested_concurrency=concurrency,
            allow_intrusive=False,
            global_kill_switch=False,
            tenant_kill_switch=bool(tenant_ctrl.kill_switch_active) if tenant_ctrl else False,
            tenant_denylist_cidrs=(
                tuple(tenant_ctrl.default_denylist_cidrs or ()) if tenant_ctrl else ()
            ),
            tenant_denylist_hostnames=(
                tuple(tenant_ctrl.default_denylist_hostnames or ()) if tenant_ctrl else ()
            ),
            now_utc=now,
            enforce_window=True,
        )
        if not decision.allowed:
            return None

        job_id = uuid4()
        job_nonce = f"verify_{secrets.token_urlsafe(24)}"
        expires_at = now + timedelta(hours=2)
        norm_targets = {
            "cidrs": list(decision.normalized_targets.cidrs),
            "hostnames": list(decision.normalized_targets.hostnames),
            "container_images": list(decision.normalized_targets.container_images),
            "filesystem_paths": list(decision.normalized_targets.filesystem_paths),
        }
        options = {"verification_finding_id": str(finding_id), "mode": "targeted_verification"}
        config_key = hmac.new(
            signing_master_key.encode("utf-8"),
            f"kavach-collector-config-v1:{tid}:{collector.id}".encode(),
            hashlib.sha256,
        ).hexdigest()
        scope_snapshot = {
            "scope_id": str(scope.id),
            "status": scope.status,
            "cidrs": list(scope.cidrs or ()),
            "hostnames": list(scope.hostnames or ()),
            "allowlist_cidrs": list(scope.allowlist_cidrs or ()),
            "denylist_cidrs": list(
                set(scope.denylist_cidrs or [])
                | set(tenant_ctrl.default_denylist_cidrs or [] if tenant_ctrl else [])
            ),
            "allowlist_hostnames": list(scope.allowlist_hostnames or ()),
            "denylist_hostnames": list(
                set(scope.denylist_hostnames or [])
                | set(tenant_ctrl.default_denylist_hostnames or [] if tenant_ctrl else [])
            ),
            "allow_public_targets": bool(scope.allow_public_targets),
            "allowed_engines": list(scope.allowed_engines or ()),
            "allow_intrusive_nuclei": False,
            "max_rate_limit_rps": int(scope.max_rate_limit_rps),
            "max_concurrency": int(scope.max_concurrency),
            "scan_window": dict(scope.scan_window or {}),
        }
        signed_envelope = build_signed_scan_job_envelope(
            config_verification_key=config_key,
            job_id=str(job_id),
            tenant_id=str(tid),
            collector_id=str(collector.id),
            scope_id=str(scope.id),
            engine=engine,
            targets=norm_targets,
            options=options,
            allow_intrusive=False,
            rate_limit_rps=decision.effective_rate_limit_rps,
            concurrency=decision.effective_concurrency,
            scope_policy=scope_snapshot,
            job_nonce=job_nonce,
            issued_at=now,
            expires_at=expires_at,
        )
        job = ScanJob(
            id=job_id,
            tenant_id=tid,
            scope_id=scope.id,
            collector_id=collector.id,
            schedule_id=None,
            engine=engine,
            targets=norm_targets,
            options=options,
            allow_intrusive=False,
            rate_limit_rps=decision.effective_rate_limit_rps,
            concurrency=decision.effective_concurrency,
            status=ScanJobStatus.QUEUED.value,
            job_nonce=job_nonce,
            issued_at=now,
            expires_at=expires_at,
            signed_envelope=signed_envelope,
            requested_by_user_id=requested_by_user_id,
            requested_by_email=requested_by_email,
        )
        self._session.add(job)
        await self._session.flush()
        return job.id

    async def list_exceptions(self, *, tenant_id: UUID, finding_id: UUID) -> list[FindingException]:
        stmt = (
            self._scoped_select(FindingException, tenant_id)
            .where(FindingException.finding_id == finding_id)
            .order_by(desc(FindingException.created_at))
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def get_exception_by_id(
        self, *, tenant_id: UUID, finding_id: UUID, exception_id: UUID
    ) -> FindingException | None:
        stmt = self._scoped_select(FindingException, tenant_id).where(
            FindingException.finding_id == finding_id,
            FindingException.id == exception_id,
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def create_exception(self, exc_row: FindingException) -> FindingException:
        self._session.add(exc_row)
        await self._session.flush()
        return exc_row

    async def save_exception(self, exc_row: FindingException) -> FindingException:
        exc_row.updated_at = datetime.now(UTC)
        self._session.add(exc_row)
        await self._session.flush()
        return exc_row

    async def find_due_expired_exceptions(
        self, *, tenant_id: UUID, now: datetime
    ) -> list[tuple[FindingException, Finding, Asset, Vulnerability]]:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            select(FindingException, Finding, Asset, Vulnerability)
            .join(
                Finding,
                (Finding.id == FindingException.finding_id)
                & (Finding.tenant_id == FindingException.tenant_id),
            )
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
                FindingException.tenant_id == tid,
                FindingException.status == ExceptionStatus.APPROVED.value,
                FindingException.expires_at <= now,
                Asset.deleted_at.is_(None),
            )
        )
        return [  # noqa: C416
            (exc, f, a, v) for exc, f, a, v in (await self._session.execute(stmt)).all()
        ]

    async def list_active_findings_with_sla(
        self, *, tenant_id: UUID
    ) -> list[tuple[Finding, Asset, Vulnerability]]:
        tid = self._require_tenant_id(tenant_id)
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
            .where(
                Finding.tenant_id == tid,
                Finding.sla_due.is_not(None),
                ~Finding.status.in_(list(CLOSED_SLA_STATUSES)),
                Asset.deleted_at.is_(None),
            )
        )
        return [  # noqa: C416
            (f, a, v) for f, a, v in (await self._session.execute(stmt)).all()
        ]

    async def list_all_findings_for_sla_recompute(
        self, *, tenant_id: UUID
    ) -> list[tuple[Finding, Vulnerability]]:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            select(Finding, Vulnerability)
            .join(
                Vulnerability,
                (Vulnerability.id == Finding.vulnerability_id)
                & (Vulnerability.tenant_id == Finding.tenant_id),
            )
            .where(Finding.tenant_id == tid)
        )
        return [  # noqa: C416
            (f, v) for f, v in (await self._session.execute(stmt)).all()
        ]

    async def get_sla_policy(self, *, tenant_id: UUID) -> TenantSlaPolicy | None:
        stmt = self._scoped_select(TenantSlaPolicy, tenant_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def upsert_sla_policy(
        self,
        *,
        tenant_id: UUID,
        critical_days: int,
        high_days: int,
        medium_days: int,
        low_days: int,
        info_days: int,
        approaching_threshold_hours: int,
        kev_sla_override: bool,
        updated_by_user_id: UUID | None,
    ) -> TenantSlaPolicy:
        existing = await self.get_sla_policy(tenant_id=tenant_id)
        now = datetime.now(UTC)
        if existing is None:
            existing = TenantSlaPolicy(
                tenant_id=self._require_tenant_id(tenant_id),
                critical_days=critical_days,
                high_days=high_days,
                medium_days=medium_days,
                low_days=low_days,
                info_days=info_days,
                approaching_threshold_hours=approaching_threshold_hours,
                kev_sla_override=kev_sla_override,
                updated_by_user_id=updated_by_user_id,
            )
        else:
            existing.critical_days = critical_days
            existing.high_days = high_days
            existing.medium_days = medium_days
            existing.low_days = low_days
            existing.info_days = info_days
            existing.approaching_threshold_hours = approaching_threshold_hours
            existing.kev_sla_override = kev_sla_override
            existing.updated_by_user_id = updated_by_user_id
            existing.updated_at = now
        self._session.add(existing)
        await self._session.flush()
        return existing

    async def list_saved_filters(
        self, *, tenant_id: UUID, user_id: UUID
    ) -> list[FindingSavedFilter]:
        stmt = (
            self._scoped_select(FindingSavedFilter, tenant_id)
            .where(
                or_(
                    FindingSavedFilter.owner_user_id == user_id,
                    FindingSavedFilter.is_shared.is_(True),
                )
            )
            .order_by(FindingSavedFilter.name.asc())
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def get_saved_filter(
        self, *, tenant_id: UUID, filter_id: UUID
    ) -> FindingSavedFilter | None:
        stmt = self._scoped_select(FindingSavedFilter, tenant_id).where(
            FindingSavedFilter.id == filter_id
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def create_saved_filter(self, item: FindingSavedFilter) -> FindingSavedFilter:
        self._session.add(item)
        await self._session.flush()
        return item

    async def delete_saved_filter(self, item: FindingSavedFilter) -> None:
        await self._session.delete(item)
        await self._session.flush()

    async def list_in_app_notifications(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
        unread_only: bool = False,
        limit: int = 50,
    ) -> tuple[list[InAppNotification], int]:
        tid = self._require_tenant_id(tenant_id)
        stmt = (
            select(InAppNotification)
            .where(
                InAppNotification.tenant_id == tid,
                or_(
                    InAppNotification.user_id == user_id,
                    InAppNotification.user_id.is_(None),
                ),
            )
            .order_by(desc(InAppNotification.created_at))
        )
        if unread_only:
            stmt = stmt.where(InAppNotification.read_at.is_(None))
        rows = list((await self._session.execute(stmt.limit(limit))).scalars().all())

        unread_stmt = select(func.count(InAppNotification.id)).where(
            InAppNotification.tenant_id == tid,
            or_(
                InAppNotification.user_id == user_id,
                InAppNotification.user_id.is_(None),
            ),
            InAppNotification.read_at.is_(None),
        )
        unread_count = int((await self._session.execute(unread_stmt)).scalar() or 0)
        return rows, unread_count

    async def mark_notification_read(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
        notification_id: UUID,
    ) -> int:
        tid = self._require_tenant_id(tenant_id)
        now = datetime.now(UTC)
        stmt = (
            update(InAppNotification)
            .where(
                InAppNotification.tenant_id == tid,
                InAppNotification.id == notification_id,
                or_(
                    InAppNotification.user_id == user_id,
                    InAppNotification.user_id.is_(None),
                ),
                InAppNotification.read_at.is_(None),
            )
            .values(read_at=now)
            .returning(InAppNotification.id)
        )
        return len((await self._session.execute(stmt)).scalars().all())

    async def mark_all_notifications_read(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
    ) -> int:
        tid = self._require_tenant_id(tenant_id)
        now = datetime.now(UTC)
        stmt = (
            update(InAppNotification)
            .where(
                InAppNotification.tenant_id == tid,
                or_(
                    InAppNotification.user_id == user_id,
                    InAppNotification.user_id.is_(None),
                ),
                InAppNotification.read_at.is_(None),
            )
            .values(read_at=now)
            .returning(InAppNotification.id)
        )
        return len((await self._session.execute(stmt)).scalars().all())

    async def create_in_app_notification(
        self, notification: InAppNotification
    ) -> InAppNotification:
        self._session.add(notification)
        await self._session.flush()
        return notification

    async def get_notification_channel(
        self, *, tenant_id: UUID
    ) -> TenantNotificationChannel | None:
        stmt = self._scoped_select(TenantNotificationChannel, tenant_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def upsert_notification_channel(
        self, channel: TenantNotificationChannel
    ) -> TenantNotificationChannel:
        channel.updated_at = datetime.now(UTC)
        self._session.add(channel)
        await self._session.flush()
        return channel

    async def create_delivery_log(
        self, log_entry: NotificationDeliveryLog
    ) -> NotificationDeliveryLog:
        self._session.add(log_entry)
        await self._session.flush()
        return log_entry

    async def list_tenant_ids_needing_sweep(self, *, now: datetime) -> list[UUID]:
        """Cross-tenant discovery used exclusively by the internal scheduler sweep."""
        exc_tenants = (
            (
                await self._session.execute(
                    select(FindingException.tenant_id)
                    .where(
                        FindingException.status == ExceptionStatus.APPROVED.value,
                        FindingException.expires_at <= now,
                    )
                    .distinct()
                )
            )
            .scalars()
            .all()
        )
        sla_tenants = (
            (
                await self._session.execute(
                    select(Finding.tenant_id)
                    .where(
                        Finding.sla_due.is_not(None),
                        ~Finding.status.in_(list(CLOSED_SLA_STATUSES)),
                    )
                    .distinct()
                )
            )
            .scalars()
            .all()
        )
        seen: list[UUID] = []
        seen_set: set[UUID] = set()
        for tid in [*exc_tenants, *sla_tenants]:
            if tid not in seen_set:
                seen_set.add(tid)
                seen.append(tid)
        return seen
