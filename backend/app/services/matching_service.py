"""Orchestration & incremental job service for Kavach's vulnerability matching engine."""

from __future__ import annotations

import hashlib
import json
import logging
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

from app.core.config import Settings
from app.core.errors import NotFoundError
from app.core.logging import request_id_ctx
from app.models.connector import FindingSource, FindingSourceState
from app.models.matching import (
    AccuracyFeedbackStatus,
    FindingAccuracyFeedback,
    MatchJobStatus,
    MatchTriggerType,
    VexState,
    VexSuppression,
    VulnerabilityMatchJob,
)
from app.models.remediation import FindingActivity
from app.models.scan import Finding, FindingStatus, TenantRiskScoringConfig
from app.repositories.audit_repository import AuditRepository
from app.repositories.matching_repository import MatchingRepository
from app.schemas.matching import (
    AccuracyFeedbackListResponse,
    AccuracyFeedbackResponse,
    AccuracyFeedbackReviewRequest,
    AccuracyScorecardResponse,
    FalsePositiveReportRequest,
    MatchJobStatusResponse,
    MatchRunRequest,
    MatchRunSummaryResponse,
    VexSuppressionCreateRequest,
    VexSuppressionListResponse,
    VexSuppressionResponse,
)
from app.services.finding_workflow import (
    DEFAULT_SEVERITY_SLA_POLICY,
    SeveritySlaPolicy,
    compute_severity_sla_due,
)
from app.services.identity_engine import (
    SourceObservation,
    reconcile_finding_sources,
)
from app.services.matching.comparators import (
    compare_ecosystem_version,
    compose_package_version,
)
from app.services.matching.matcher import (
    AffectedRangeInput,
    EndpointContext,
    InstalledPackageInput,
    MatchDecision,
    VexSuppressionInput,
    match_endpoint_inventory,
)
from app.services.remediation_loop import (
    VerificationMethod,
    VerificationStatus,
    evaluate_verification_outcome,
)
from app.services.risk_scoring import (
    DEFAULT_RISK_WEIGHTS,
    RiskScoreInputs,
    RiskScoringWeights,
    compute_finding_risk_score,
    extract_vendor_scores,
)

logger = logging.getLogger("kavach.services.matching")


def _weights_from_cfg(cfg: TenantRiskScoringConfig | None) -> RiskScoringWeights:
    if cfg is None:
        return DEFAULT_RISK_WEIGHTS
    return RiskScoringWeights(
        cvss=float(cfg.cvss_weight),
        epss=float(cfg.epss_weight),
        kev=float(cfg.kev_weight),
        vendor_score=float(cfg.vendor_score_weight),
        asset_criticality=float(cfg.asset_criticality_weight),
        internet_exposure=float(cfg.internet_exposure_weight),
    )


def _sla_policy_from_row(row: Any) -> SeveritySlaPolicy:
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


def _job_to_status_response(job: VulnerabilityMatchJob) -> MatchJobStatusResponse:
    return MatchJobStatusResponse(
        tenant_id=job.tenant_id,
        status=MatchJobStatus(job.status),
        trigger_type=MatchTriggerType(job.trigger_type),
        pending_rematch=bool(job.pending_rematch),
        pending_assets_count=len(job.pending_asset_ids or []),
        cursor_asset_id=job.cursor_asset_id,
        last_kb_watermark_at=job.last_kb_watermark_at,
        last_started_at=job.last_started_at,
        last_completed_at=job.last_completed_at,
        last_duration_seconds=job.last_duration_seconds,
        assets_evaluated=int(job.assets_evaluated or 0),
        findings_created=int(job.findings_created or 0),
        findings_updated=int(job.findings_updated or 0),
        findings_closed=int(job.findings_closed or 0),
        findings_suppressed=int(job.findings_suppressed or 0),
        last_error=job.last_error,
        summary=dict(job.summary or {}),
    )


def _vex_to_response(row: VexSuppression) -> VexSuppressionResponse:
    return VexSuppressionResponse(
        id=row.id,
        tenant_id=row.tenant_id,
        cve_or_advisory_id=row.cve_or_advisory_id,
        state=VexState(row.state),
        justification=row.justification,
        impact_statement=row.impact_statement,
        asset_id=row.asset_id,
        package_name=row.package_name,
        ecosystem=row.ecosystem,
        active=bool(row.active),
        expires_at=row.expires_at,
        created_by_user_id=row.created_by_user_id,
        created_by_email=row.created_by_email,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


class MatchingService:
    """Executes resumable, time-budgeted vulnerability matching and reconciles canonical Findings."""

    def __init__(
        self,
        *,
        matching_repo: MatchingRepository,
        audit_repo: AuditRepository,
        settings: Settings,
    ) -> None:
        self._repo = matching_repo
        self._audit = audit_repo
        self._settings = settings

    async def get_status(self, *, tenant_id: UUID) -> MatchJobStatusResponse:
        job = await self._repo.get_or_create_match_job(tenant_id=tenant_id)
        return _job_to_status_response(job)

    async def run_incremental_matching(
        self,
        *,
        tenant_id: UUID,
        trigger_type: str = MatchTriggerType.MANUAL.value,
        request: MatchRunRequest | None = None,
        actor_user_id: UUID | None = None,
        actor_email: str | None = None,
        ip_address: str | None = None,
        now: datetime | None = None,
    ) -> MatchRunSummaryResponse:
        """Execute a bounded-time incremental matching pass for one tenant.

        Acquires a transaction-scoped advisory lock (PgBouncer-safe) and resumes cleanly
        across invocations when asset count exceeds the per-invocation budget.
        """
        ts = now or datetime.now(UTC)
        started_mono = time.monotonic()
        budget = float(
            request.time_budget_seconds
            if request and request.time_budget_seconds is not None
            else self._settings.matching_invocation_budget_seconds
        )
        batch_size = int(
            request.max_assets
            if request and request.max_assets is not None
            else self._settings.matching_asset_batch_size
        )
        deadline = started_mono + max(0.25, budget)

        acquired = await self._repo.try_acquire_matching_lock(tenant_id=tenant_id)
        if not acquired:
            return MatchRunSummaryResponse(
                tenant_id=tenant_id,
                status=MatchJobStatus.RUNNING,
                trigger_type=MatchTriggerType(trigger_type),
                has_more_work=True,
                elapsed_seconds=0.0,
            )

        job = await self._repo.get_or_create_match_job(tenant_id=tenant_id)
        if request and request.full_rescan:
            job.pending_rematch = True
            job.cursor_asset_id = None
        if request and request.asset_ids:
            pending_list = list(job.pending_asset_ids or [])
            for aid in request.asset_ids:
                s = str(aid)
                if s not in pending_list:
                    pending_list.append(s)
            job.pending_asset_ids = pending_list

        job.status = MatchJobStatus.RUNNING.value
        job.trigger_type = trigger_type
        job.last_started_at = ts
        job.last_error = None
        await self._repo.save_match_job(job)

        risk_cfg, sla_cfg, source_priority = await self._repo.get_tenant_risk_and_sla(
            tenant_id=tenant_id
        )
        weights = _weights_from_cfg(risk_cfg)
        sla_policy = _sla_policy_from_row(sla_cfg)

        assets_eval = 0
        created_total = 0
        updated_total = 0
        closed_total = 0
        suppressed_total = 0
        hit_budget = False

        try:
            # 1. Drain targeted changed assets first (delta / single-host ingest / VEX targeted)
            remaining_pending = list(job.pending_asset_ids or [])
            while remaining_pending and assets_eval < batch_size:
                if time.monotonic() >= deadline:
                    hit_budget = True
                    break
                next_id_str = remaining_pending.pop(0)
                try:
                    target_asset_id = UUID(str(next_id_str))
                except ValueError:
                    continue
                res = await self._match_single_asset(
                    tenant_id=tenant_id,
                    asset_id=target_asset_id,
                    weights=weights,
                    sla_policy=sla_policy,
                    source_priority=source_priority,
                    now=ts,
                )
                assets_eval += 1
                created_total += res["created"]
                updated_total += res["updated"]
                closed_total += res["closed"]
                suppressed_total += res["suppressed"]
            job.pending_asset_ids = remaining_pending

            # 2. If global rematch pending (or explicit full_rescan), stream assets from cursor
            if job.pending_rematch and not hit_budget and assets_eval < batch_size:
                remaining_slots = max(1, batch_size - assets_eval)
                batch_ids = await self._repo.list_asset_ids_for_batch(
                    tenant_id=tenant_id,
                    after_asset_id=job.cursor_asset_id,
                    limit=remaining_slots + 1,
                )
                has_more_after_page = len(batch_ids) > remaining_slots
                visit_ids = batch_ids[:remaining_slots]
                for aid in visit_ids:
                    if time.monotonic() >= deadline:
                        hit_budget = True
                        break
                    res = await self._match_single_asset(
                        tenant_id=tenant_id,
                        asset_id=aid,
                        weights=weights,
                        sla_policy=sla_policy,
                        source_priority=source_priority,
                        now=ts,
                    )
                    assets_eval += 1
                    created_total += res["created"]
                    updated_total += res["updated"]
                    closed_total += res["closed"]
                    suppressed_total += res["suppressed"]
                    job.cursor_asset_id = aid

                if not hit_budget and not has_more_after_page:
                    job.pending_rematch = False
                    job.cursor_asset_id = None

            has_more = bool(job.pending_asset_ids) or bool(job.pending_rematch)
            elapsed = round(max(0.0, time.monotonic() - started_mono), 4)
            job.status = (
                MatchJobStatus.PARTIAL.value if has_more else MatchJobStatus.COMPLETED.value
            )
            job.last_duration_seconds = elapsed
            if not has_more:
                job.last_completed_at = ts
            job.assets_evaluated = int(job.assets_evaluated or 0) + assets_eval
            job.findings_created = int(job.findings_created or 0) + created_total
            job.findings_updated = int(job.findings_updated or 0) + updated_total
            job.findings_closed = int(job.findings_closed or 0) + closed_total
            job.findings_suppressed = int(job.findings_suppressed or 0) + suppressed_total
            job.summary = {
                "last_run_assets": assets_eval,
                "created": created_total,
                "updated": updated_total,
                "closed": closed_total,
                "suppressed": suppressed_total,
                "has_more_work": has_more,
            }
            await self._repo.save_match_job(job)
            if created_total > 0:
                repo_session = getattr(self._repo, "_session", None)
                if repo_session is not None:
                    from app.services.onboarding_service import record_onboarding_milestone

                    await record_onboarding_milestone(
                        session=repo_session,
                        tenant_id=tenant_id,
                        milestone="first_finding_at",
                        at=ts,
                    )

            await self._audit.create_event(
                tenant_id=tenant_id,
                actor_user_id=actor_user_id,
                actor_email=actor_email or "matcher@system.kavach",
                action="matching.run_completed",
                target_type="tenant",
                target_id=str(tenant_id),
                outcome="success",
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                details={
                    "trigger_type": trigger_type,
                    "assets_evaluated": assets_eval,
                    "findings_created": created_total,
                    "findings_updated": updated_total,
                    "findings_closed": closed_total,
                    "findings_suppressed": suppressed_total,
                    "has_more_work": has_more,
                    "elapsed_seconds": elapsed,
                },
            )

            return MatchRunSummaryResponse(
                tenant_id=tenant_id,
                status=MatchJobStatus(job.status),
                trigger_type=MatchTriggerType(trigger_type),
                assets_evaluated=assets_eval,
                findings_created=created_total,
                findings_updated=updated_total,
                findings_closed=closed_total,
                findings_suppressed=suppressed_total,
                has_more_work=has_more,
                elapsed_seconds=elapsed,
            )
        except Exception as exc:
            err = str(exc).strip()[:500] or type(exc).__name__
            job.status = MatchJobStatus.FAILED.value
            job.last_error = err
            await self._repo.save_match_job(job)
            logger.exception(
                "Vulnerability matching pass failed", extra={"tenant_id": str(tenant_id)}
            )
            raise

    async def match_asset_inline(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID,
        trigger_type: str = MatchTriggerType.INVENTORY_CHANGE.value,
        now: datetime | None = None,
    ) -> MatchRunSummaryResponse:
        """Fast inline matching pass triggered when a single agent reports changed inventory."""
        req = MatchRunRequest(
            asset_ids=[asset_id],
            time_budget_seconds=min(3.0, self._settings.matching_invocation_budget_seconds),
            max_assets=1,
        )
        return await self.run_incremental_matching(
            tenant_id=tenant_id,
            trigger_type=trigger_type,
            request=req,
            actor_email="agent-matcher@system.kavach",
            now=now,
        )

    async def _match_single_asset(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID,
        weights: RiskScoringWeights,
        sla_policy: SeveritySlaPolicy,
        source_priority: tuple[str, ...],
        now: datetime,
    ) -> dict[str, int]:
        counts = {"created": 0, "updated": 0, "closed": 0, "suppressed": 0}
        asset, agent, snapshot, pkg_rows = await self._repo.load_asset_inventory_context(
            tenant_id=tenant_id,
            asset_id=asset_id,
        )
        if asset is None:
            return counts

        kernel_info = (snapshot.kernel_info if snapshot else None) or {}
        os_info = (snapshot.os_info if snapshot else None) or {}
        tags = asset.tags if isinstance(asset.tags, dict) else {}
        asset_os_raw = tags.get("os") or tags.get("os_name")
        asset_os = str(asset_os_raw) if asset_os_raw is not None else None
        asset_os_ver_raw = tags.get("os_version")
        asset_os_ver = str(asset_os_ver_raw) if asset_os_ver_raw is not None else None
        os_family = (
            (agent.os_family if agent else None)
            or os_info.get("family")
            or ("windows" if asset_os and "windows" in asset_os.lower() else None)
        )
        os_name = (agent.os_name if agent else None) or os_info.get("name") or asset_os
        os_version = (agent.os_version if agent else None) or os_info.get("version") or asset_os_ver
        os_arch = (agent.os_arch if agent else None) or os_info.get("arch")
        kernel_rel = (agent.kernel_release if agent else None) or kernel_info.get("release")

        endpoint = EndpointContext(
            asset_id=str(asset.id),
            hostname=asset.hostname or asset.name,
            os_family=os_family,
            os_name=os_name,
            os_version=os_version,
            os_arch=os_arch,
            kernel_release=kernel_rel,
            kernel_build_number=kernel_info.get("build_number"),
            kernel_patch_level=kernel_info.get("patch_level"),
        )

        pkg_inputs: list[InstalledPackageInput] = []
        lookup_names: set[str] = set()
        for row in pkg_rows:
            pkg_inputs.append(
                InstalledPackageInput(
                    ecosystem=row.ecosystem,
                    name=row.name,
                    version=row.version,
                    release=row.release,
                    epoch=row.epoch,
                    arch=row.arch,
                    source=row.source,
                    purl=row.purl,
                )
            )
            if row.name:
                lookup_names.add(row.name.strip().lower())
            if row.source and row.source.strip().lower() != "wua_missing":
                lookup_names.add(row.source.strip().lower())

        is_windows = (os_family or "").lower() == "windows" or (
            os_name is not None and "windows" in os_name.lower()
        )
        kb_rows = await self._repo.fetch_candidate_kb_ranges(
            package_names=sorted(lookup_names),
            include_windows_updates=is_windows,
        )

        range_inputs: list[AffectedRangeInput] = []
        for adv, rng in kb_rows:
            range_inputs.append(
                AffectedRangeInput(
                    advisory_row_id=str(adv.id),
                    advisory_id=adv.advisory_id,
                    advisory_source=adv.source,
                    title=adv.title,
                    summary=adv.summary,
                    severity=adv.severity,
                    cvss_score=adv.cvss_score,
                    cvss_vector=adv.cvss_vector,
                    cvss_version=getattr(adv, "cvss_version", None),
                    cvss_source=getattr(adv, "cvss_source", None),
                    cvss_retrieved_at=getattr(adv, "cvss_retrieved_at", None),
                    cvss_status=str(getattr(adv, "cvss_status", "pending") or "pending"),
                    cvss_mismatch=bool(getattr(adv, "cvss_mismatch", False)),
                    cvss_calculated_score=getattr(adv, "cvss_calculated_score", None),
                    cvss_v4_score=getattr(adv, "cvss_v4_score", None),
                    cvss_v4_vector=getattr(adv, "cvss_v4_vector", None),
                    distro_severity=getattr(adv, "distro_severity", None),
                    distro_severity_source=getattr(adv, "distro_severity_source", None),
                    cwe=adv.cwe,
                    epss_score=adv.epss_score,
                    epss_percentile=adv.epss_percentile,
                    is_kev=bool(adv.is_kev),
                    kev_due_date=adv.kev_due_date,
                    kev_date_added=adv.kev_date_added,
                    cve_ids=tuple(adv.cve_ids or ()),
                    aliases=tuple(adv.aliases or ()),
                    references=tuple(adv.references or ()),
                    ecosystem=rng.ecosystem,
                    distro=rng.distro,
                    package_name=rng.package_name,
                    package_arch=rng.package_arch,
                    range_type=rng.range_type,
                    introduced_version=rng.introduced_version,
                    fixed_version=rng.fixed_version,
                    last_affected_version=rng.last_affected_version,
                    status=rng.status,
                    kb_article_ids=tuple(rng.kb_article_ids or ()),
                    target_products=tuple(rng.target_products or ()),
                )
            )

        vex_rows = await self._repo.list_active_vex_suppressions(
            tenant_id=tenant_id,
            asset_id=asset.id,
        )
        vex_inputs = [
            VexSuppressionInput(
                id=str(v.id),
                cve_or_advisory_id=v.cve_or_advisory_id,
                state=v.state,
                justification=v.justification,
                impact_statement=v.impact_statement,
                asset_id=str(v.asset_id) if v.asset_id else None,
                package_name=v.package_name,
                ecosystem=v.ecosystem,
                active=bool(v.active),
                expires_at=v.expires_at,
            )
            for v in vex_rows
        ]

        decisions = match_endpoint_inventory(
            endpoint=endpoint,
            packages=pkg_inputs,
            affected_ranges=range_inputs,
            vex_suppressions=vex_inputs,
            now=now,
        )

        active_matched_vuln_ids: set[UUID] = set()

        for decision in decisions:
            vuln = await self._repo.get_or_upsert_vulnerability(
                tenant_id=tenant_id,
                external_id=decision.canonical_id,
                cve_id=decision.cve_id,
                title=decision.title,
                description=decision.summary,
                severity=decision.severity,
                cvss_score=decision.cvss_score,
                cvss_vector=decision.cvss_vector,
                cvss_version=decision.cvss_version,
                cvss_source=decision.cvss_source,
                cvss_retrieved_at=decision.cvss_retrieved_at,
                cvss_status=decision.cvss_status,
                cvss_mismatch=decision.cvss_mismatch,
                cvss_calculated_score=decision.cvss_calculated_score,
                cvss_v4_score=decision.cvss_v4_score,
                cvss_v4_vector=decision.cvss_v4_vector,
                distro_severity=decision.distro_severity,
                distro_severity_source=decision.distro_severity_source,
                cwe=decision.cwe,
                epss_score=decision.epss_score,
                epss_percentile=decision.epss_percentile,
                is_kev=decision.is_kev,
                kev_due_date=decision.kev_due_date,
                kev_date_added=decision.kev_date_added,
                references=list(decision.references),
                now=now,
            )
            active_matched_vuln_ids.add(vuln.id)

            res_flag = await self._reconcile_decision_to_finding(
                tenant_id=tenant_id,
                asset=asset,
                vuln=vuln,
                decision=decision,
                weights=weights,
                sla_policy=sla_policy,
                source_priority=source_priority,
                now=now,
            )
            if res_flag == "created":
                counts["created"] += 1
            elif res_flag == "suppressed":
                counts["suppressed"] += 1
            else:
                counts["updated"] += 1

        # Auto-close or auto-verify previously open/fixed findings whose evidence disappeared
        prior_pairs = await self._repo.list_matcher_reconcile_candidates_for_asset(
            tenant_id=tenant_id,
            asset_id=asset.id,
        )
        for finding, src_row in prior_pairs:
            if finding.vulnerability_id in active_matched_vuln_ids:
                continue
            prev_status = finding.status
            if src_row is not None:
                src_row.state = FindingSourceState.FIXED.value
                src_row.verified_fix_at = now
                if hasattr(src_row, "last_seen"):
                    src_row.last_seen = now
                else:
                    src_row.last_seen_at = now  # type: ignore[attr-defined]
                await self._repo.save_finding_source(src_row)

            all_sources = await self._repo.list_finding_sources(
                tenant_id=tenant_id,
                finding_id=finding.id,
            )
            obs = [
                SourceObservation(
                    source=s.source,
                    source_finding_id=s.source_finding_id,
                    state=s.state,
                    severity=str(
                        getattr(s, "source_severity", None)
                        or getattr(s, "severity", finding.severity)
                    ),
                    first_seen=(
                        getattr(s, "first_seen", None) or getattr(s, "first_seen_at", now) or now
                    ),
                    last_seen=(
                        getattr(s, "last_seen", None) or getattr(s, "last_seen_at", now) or now
                    ),
                    verified_fix_at=s.verified_fix_at,
                    source_score=s.source_score,
                )
                for s in all_sources
            ]
            other_active = [
                s.source
                for s in all_sources
                if s.source != "kavach_matcher"
                and s.state in (FindingSourceState.OPEN.value, FindingSourceState.REOPENED.value)
            ]

            if obs:
                rec = reconcile_finding_sources(
                    obs,
                    source_priority=source_priority,
                    previous_status=finding.status,
                )
                finding.winning_source = rec.winning_source
                finding.seen_sources = list(rec.seen_sources)
                finding.has_source_conflict = rec.has_source_conflict
                finding.conflict_summary = rec.conflict_summary
                reconciled_status = rec.status
            else:
                reconciled_status = FindingStatus.FIXED.value

            pkg_ver_map = {
                (r.name or "")
                .strip()
                .lower(): compose_package_version(
                    r.version,
                    epoch=getattr(r, "epoch", None),
                    release=getattr(r, "release", None),
                )
                for r in pkg_rows
                if getattr(r, "name", None) and getattr(r, "version", None)
            }
            ev = dict(getattr(finding, "match_evidence", None) or {})
            ev_pkg = str(ev.get("package_name") or "").strip()
            ev_eco = str(ev.get("ecosystem") or "").strip().lower()
            ev_installed_before = str(ev.get("installed_version") or "").strip() or None
            ev_fixed_ver = str(ev.get("fixed_version") or "").strip() or None
            observed_after_ver = pkg_ver_map.get(ev_pkg.lower()) if ev_pkg else None
            ev_range_type = (
                "DPKG"
                if ev_eco.startswith("deb")
                else (
                    "RPM"
                    if ev_eco.startswith("rpm")
                    else (
                        "APK"
                        if ev_eco.startswith("apk")
                        else "MSRC_KB" if ev_eco.startswith("windows") else "SEMVER"
                    )
                )
            )
            confirmed_upgrade = bool(
                observed_after_ver
                and ev_fixed_ver
                and compare_ecosystem_version(
                    ev_range_type,
                    ev_eco,
                    observed_after_ver,
                    ev_fixed_ver,
                )
                >= 0
            )

            if prev_status == FindingStatus.FIXED.value or (
                confirmed_upgrade
                and prev_status
                not in (
                    FindingStatus.VERIFIED.value,
                    FindingStatus.RISK_ACCEPTED.value,
                    FindingStatus.ACCEPTED_RISK.value,
                    FindingStatus.FALSE_POSITIVE.value,
                )
            ):
                found_vuln = await self._repo.get_vulnerability_by_id(
                    tenant_id=tenant_id,
                    vulnerability_id=finding.vulnerability_id,
                )
                eval_res = evaluate_verification_outcome(
                    current_finding_status=prev_status,
                    detected_in_observation=False,
                    other_active_sources=other_active,
                    method=finding.verification_method or VerificationMethod.AGENT_INVENTORY.value,
                    cve_or_id=(
                        (found_vuln.cve_id or found_vuln.external_id)
                        if found_vuln
                        else str(finding.vulnerability_id)
                    ),
                    asset_name=asset.name,
                    before_version=ev_installed_before,
                    after_version=observed_after_ver,
                    fixed_version=ev_fixed_ver,
                    package_name=ev_pkg or None,
                    auto_verify_on_fixed_version=confirmed_upgrade,
                    evidence_details={
                        "asset_id": str(asset.id),
                        "snapshot_id": str(snapshot.id) if snapshot else None,
                        "snapshot_sequence": snapshot.sequence if snapshot else None,
                    },
                    observed_at=now,
                )
                if eval_res.outcome == "verified":
                    finding.status = FindingStatus.VERIFIED.value
                    finding.verified_at = now
                    finding.fixed_at = finding.fixed_at or now
                    finding.sla_due = None
                    finding.verification_status = VerificationStatus.VERIFIED.value
                    finding.verification_method = (
                        finding.verification_method or VerificationMethod.AGENT_INVENTORY.value
                    )
                    finding.verification_completed_at = now
                    finding.verification_evidence = dict(eval_res.evidence)
                    await self._repo.complete_open_verifications_for_finding(
                        tenant_id=tenant_id,
                        finding_id=finding.id,
                        status=VerificationStatus.VERIFIED.value,
                        evidence=eval_res.evidence,
                        now=now,
                    )
                    await self._repo.create_activity(
                        FindingActivity(
                            tenant_id=tenant_id,
                            finding_id=finding.id,
                            actor_email="agent-matcher@system.kavach",
                            event_type="verification_passed",
                            from_status=prev_status,
                            to_status=FindingStatus.VERIFIED.value,
                            summary=eval_res.summary,
                            details=eval_res.evidence,
                        )
                    )
                    await self._audit.create_event(
                        tenant_id=tenant_id,
                        actor_user_id=None,
                        actor_email="agent-matcher@system.kavach",
                        action="finding.verification_passed",
                        target_type="finding",
                        target_id=str(finding.id),
                        outcome="success",
                        request_id=request_id_ctx.get(),
                        details={
                            "from_status": prev_status,
                            "to_status": FindingStatus.VERIFIED.value,
                            **eval_res.evidence,
                        },
                    )
                    counts["closed"] += 1
            elif finding.status not in (
                FindingStatus.RISK_ACCEPTED.value,
                FindingStatus.ACCEPTED_RISK.value,
                FindingStatus.FALSE_POSITIVE.value,
            ):
                finding.status = reconciled_status
                if reconciled_status == FindingStatus.FIXED.value:
                    finding.fixed_at = now
                    finding.sla_due = None
                    counts["closed"] += 1
            finding.updated_at = now
            await self._repo.save_finding(finding)

        return counts

    async def _reconcile_decision_to_finding(
        self,
        *,
        tenant_id: UUID,
        asset: Any,
        vuln: Any,
        decision: MatchDecision,
        weights: RiskScoringWeights,
        sla_policy: SeveritySlaPolicy,
        source_priority: tuple[str, ...],
        now: datetime,
    ) -> str:
        existing = await self._repo.get_finding_by_asset_vuln(
            tenant_id=tenant_id,
            asset_id=asset.id,
            vulnerability_id=vuln.id,
        )

        desired_source_state = (
            FindingSourceState.SUPPRESSED.value
            if decision.suppressed_by_vex and decision.vex_state == VexState.NOT_AFFECTED.value
            else (
                FindingSourceState.FIXED.value
                if decision.suppressed_by_vex and decision.vex_state == VexState.FIXED.value
                else FindingSourceState.OPEN.value
            )
        )

        if existing is None:
            init_status = (
                FindingStatus.FALSE_POSITIVE.value
                if decision.suppressed_by_vex and decision.vex_state == VexState.NOT_AFFECTED.value
                else (
                    FindingStatus.FIXED.value
                    if decision.suppressed_by_vex and decision.vex_state == VexState.FIXED.value
                    else FindingStatus.OPEN.value
                )
            )
            risk_res = compute_finding_risk_score(
                RiskScoreInputs(
                    cvss_score=vuln.cvss_score,
                    cvss_status=getattr(vuln, "cvss_status", None),
                    epss_score=vuln.epss_score,
                    epss_percentile=vuln.epss_percentile,
                    is_kev=bool(vuln.is_kev),
                    kev_due_date=vuln.kev_due_date,
                    asset_criticality=int(asset.criticality),
                    internet_exposed=bool(asset.internet_exposed),
                ),
                weights=weights,
            )
            sla_due = compute_severity_sla_due(
                severity=decision.severity,
                first_seen_at=now,
                status=init_status,
                is_kev=bool(vuln.is_kev),
                kev_due_date=vuln.kev_due_date,
                policy=sla_policy,
            )
            finding = Finding(
                tenant_id=tenant_id,
                asset_id=asset.id,
                vulnerability_id=vuln.id,
                scanner="kavach_matcher",
                status=init_status,
                severity=decision.severity,
                location=decision.location,
                evidence=decision.formatted_evidence,
                first_seen_at=now,
                last_seen_at=now,
                winning_source="kavach_matcher",
                seen_sources=["kavach_matcher"],
                risk_score=risk_res.score,
                risk_breakdown=risk_res.to_dict(),
                sla_due=sla_due,
                risk_scored_at=now,
                match_confidence=decision.match_confidence,
                match_explanation=decision.match_explanation,
                match_evidence=decision.match_evidence,
                vex_suppression_id=(
                    UUID(decision.vex_suppression_id) if decision.vex_suppression_id else None
                ),
            )
            await self._repo.save_finding(finding)
            src = FindingSource(
                tenant_id=tenant_id,
                finding_id=finding.id,
                source="kavach_matcher",
                source_finding_id=f"{decision.advisory_id}:{asset.id}",
                state=desired_source_state,
                source_severity=decision.severity,
                source_score=decision.cvss_score,
                first_seen=now,
                last_seen=now,
                verified_fix_at=(
                    now if desired_source_state == FindingSourceState.FIXED.value else None
                ),
                payload_sha256=hashlib.sha256(
                    f"{decision.advisory_id}:{asset.id}:{decision.location}:{decision.formatted_evidence}".encode()
                ).hexdigest(),
            )
            await self._repo.save_finding_source(src)
            return "suppressed" if decision.suppressed_by_vex else "created"

        # Existing Finding: update/upsert kavach_matcher FindingSource and reconcile across all sources
        prev_status = existing.status
        sources = await self._repo.list_finding_sources(tenant_id=tenant_id, finding_id=existing.id)
        matcher_src = next((s for s in sources if s.source == "kavach_matcher"), None)
        if matcher_src is None:
            matcher_src = FindingSource(
                tenant_id=tenant_id,
                finding_id=existing.id,
                source="kavach_matcher",
                source_finding_id=f"{decision.advisory_id}:{asset.id}",
                state=desired_source_state,
                source_severity=decision.severity,
                source_score=decision.cvss_score,
                first_seen=now,
                last_seen=now,
                verified_fix_at=(
                    now if desired_source_state == FindingSourceState.FIXED.value else None
                ),
                payload_sha256="0" * 64,
            )
            sources.append(matcher_src)
        else:
            if not decision.suppressed_by_vex and matcher_src.state in (
                FindingSourceState.FIXED.value,
                FindingSourceState.CLOSED.value,
            ):
                matcher_src.state = FindingSourceState.REOPENED.value
            else:
                matcher_src.state = desired_source_state
            if hasattr(matcher_src, "source_severity"):
                matcher_src.source_severity = decision.severity
            if hasattr(matcher_src, "last_seen"):
                matcher_src.last_seen = now
            matcher_src.source_score = decision.cvss_score
            if desired_source_state == FindingSourceState.FIXED.value:
                matcher_src.verified_fix_at = now
        await self._repo.save_finding_source(matcher_src)

        obs = [
            SourceObservation(
                source=s.source,
                source_finding_id=s.source_finding_id,
                state=s.state,
                severity=str(
                    getattr(s, "source_severity", None) or getattr(s, "severity", existing.severity)
                ),
                first_seen=(
                    getattr(s, "first_seen", None) or getattr(s, "first_seen_at", now) or now
                ),
                last_seen=getattr(s, "last_seen", None) or getattr(s, "last_seen_at", now) or now,
                verified_fix_at=s.verified_fix_at,
                source_score=s.source_score,
            )
            for s in sources
        ]
        rec = reconcile_finding_sources(
            obs,
            source_priority=source_priority,
            previous_status=existing.status,
        )

        existing.winning_source = rec.winning_source
        existing.seen_sources = list(rec.seen_sources)
        existing.has_source_conflict = rec.has_source_conflict
        existing.conflict_summary = rec.conflict_summary
        existing.last_seen_at = now
        existing.location = decision.location
        existing.evidence = decision.formatted_evidence
        existing.match_confidence = decision.match_confidence
        existing.match_explanation = decision.match_explanation
        existing.match_evidence = decision.match_evidence

        is_regression = False
        if decision.suppressed_by_vex and decision.vex_suppression_id:
            existing.vex_suppression_id = UUID(decision.vex_suppression_id)
            existing.status = (
                FindingStatus.FALSE_POSITIVE.value
                if decision.vex_state == VexState.NOT_AFFECTED.value
                else FindingStatus.FIXED.value
            )
            existing.sla_due = None
        else:
            existing.vex_suppression_id = None
            if existing.status not in (
                FindingStatus.RISK_ACCEPTED.value,
                FindingStatus.ACCEPTED_RISK.value,
            ):
                if rec.reopened_increment:
                    existing.reopened_count = (
                        int(existing.reopened_count or 0) + rec.reopened_increment
                    )
                existing.status = rec.status
                is_regression = (
                    prev_status in (FindingStatus.FIXED.value, FindingStatus.VERIFIED.value)
                    and existing.status == FindingStatus.REOPENED.value
                )
            existing.severity = rec.severity

        vendor_scores = extract_vendor_scores(
            references=list(vuln.references or ()),
            finding_sources=sources,
        )
        risk_res = compute_finding_risk_score(
            RiskScoreInputs(
                cvss_score=vuln.cvss_score,
                epss_score=vuln.epss_score,
                epss_percentile=vuln.epss_percentile,
                is_kev=bool(vuln.is_kev),
                kev_due_date=vuln.kev_due_date,
                vendor_scores=vendor_scores,
                asset_criticality=int(asset.criticality),
                internet_exposed=bool(asset.internet_exposed),
            ),
            weights=weights,
        )
        existing.risk_score = risk_res.score
        existing.risk_breakdown = risk_res.to_dict()
        existing.risk_scored_at = now
        sla_anchor = now if is_regression else existing.first_seen_at
        existing.sla_due = compute_severity_sla_due(
            severity=existing.severity,
            first_seen_at=sla_anchor,
            status=existing.status,
            is_kev=bool(vuln.is_kev),
            kev_due_date=vuln.kev_due_date,
            policy=sla_policy,
        )

        if is_regression:
            eval_res = evaluate_verification_outcome(
                current_finding_status=prev_status,
                detected_in_observation=True,
                method=VerificationMethod.AGENT_INVENTORY.value,
                cve_or_id=vuln.cve_id or vuln.external_id,
                asset_name=asset.name,
                evidence_details={
                    "advisory_id": decision.advisory_id,
                    "package_evidence": decision.match_evidence,
                },
                observed_at=now,
            )
            existing.verified_at = None
            existing.verified_by_user_id = None
            existing.sla_approaching_notified_at = None
            existing.sla_breached_notified_at = None
            existing.verification_status = VerificationStatus.REGRESSED.value
            existing.verification_method = VerificationMethod.AGENT_INVENTORY.value
            existing.verification_completed_at = now
            existing.verification_evidence = dict(eval_res.evidence)
            await self._repo.complete_open_verifications_for_finding(
                tenant_id=tenant_id,
                finding_id=existing.id,
                status=VerificationStatus.REGRESSED.value,
                evidence=eval_res.evidence,
                now=now,
            )
            await self._repo.create_activity(
                FindingActivity(
                    tenant_id=tenant_id,
                    finding_id=existing.id,
                    actor_email="agent-matcher@system.kavach",
                    event_type="regression_reopened",
                    from_status=prev_status,
                    to_status=FindingStatus.REOPENED.value,
                    summary=eval_res.summary,
                    details=eval_res.evidence,
                )
            )
            await self._audit.create_event(
                tenant_id=tenant_id,
                actor_user_id=None,
                actor_email="agent-matcher@system.kavach",
                action="finding.regression_reopened",
                target_type="finding",
                target_id=str(existing.id),
                outcome="success",
                request_id=request_id_ctx.get(),
                details={
                    "from_status": prev_status,
                    "to_status": FindingStatus.REOPENED.value,
                    "reopened_count": existing.reopened_count,
                    **eval_res.evidence,
                },
            )

        existing.updated_at = now
        await self._repo.save_finding(existing)
        return "suppressed" if decision.suppressed_by_vex else "updated"

    # --- VEX Suppression Management ---

    async def list_vex_suppressions(
        self,
        *,
        tenant_id: UUID,
        cve_or_advisory_id: str | None = None,
        asset_id: UUID | None = None,
        active_only: bool = False,
        limit: int = 100,
    ) -> VexSuppressionListResponse:
        rows = await self._repo.list_vex_suppressions(
            tenant_id=tenant_id,
            cve_or_advisory_id=cve_or_advisory_id,
            asset_id=asset_id,
            active_only=active_only,
            limit=limit,
        )
        return VexSuppressionListResponse(
            items=[_vex_to_response(r) for r in rows],
            total=len(rows),
        )

    async def create_vex_suppression(
        self,
        *,
        tenant_id: UUID,
        request: VexSuppressionCreateRequest,
        actor_user_id: UUID,
        actor_email: str,
        ip_address: str | None = None,
    ) -> VexSuppressionResponse:
        row = VexSuppression(
            tenant_id=tenant_id,
            cve_or_advisory_id=request.cve_or_advisory_id.strip().upper()[:96],
            state=request.state.value,
            justification=request.justification.value if request.justification else None,
            impact_statement=request.impact_statement,
            asset_id=request.asset_id,
            package_name=(
                request.package_name.strip().lower()[:255] if request.package_name else None
            ),
            ecosystem=request.ecosystem.strip().lower()[:64] if request.ecosystem else None,
            active=True,
            expires_at=request.expires_at,
            created_by_user_id=actor_user_id,
            created_by_email=actor_email,
        )
        saved = await self._repo.save_vex_suppression(row)
        await self._repo.enqueue_tenant_rematch(
            tenant_id=tenant_id,
            trigger_type=MatchTriggerType.VEX_CHANGE.value,
            asset_id=request.asset_id,
        )
        await self._audit.create_event(
            tenant_id=tenant_id,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action="vex.suppression_created",
            target_type="vex_suppression",
            target_id=str(saved.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "cve_or_advisory_id": saved.cve_or_advisory_id,
                "state": saved.state,
                "justification": saved.justification,
                "asset_id": str(saved.asset_id) if saved.asset_id else None,
                "package_name": saved.package_name,
            },
        )
        return _vex_to_response(saved)

    async def revoke_vex_suppression(
        self,
        *,
        tenant_id: UUID,
        vex_id: UUID,
        actor_user_id: UUID,
        actor_email: str,
        ip_address: str | None = None,
    ) -> VexSuppressionResponse:
        row = await self._repo.get_vex_suppression(tenant_id=tenant_id, vex_id=vex_id)
        if row is None:
            raise NotFoundError("VEX suppression statement was not found in the active tenant.")
        row.active = False
        row.updated_at = datetime.now(UTC)
        saved = await self._repo.save_vex_suppression(row)
        await self._repo.enqueue_tenant_rematch(
            tenant_id=tenant_id,
            trigger_type=MatchTriggerType.VEX_CHANGE.value,
            asset_id=row.asset_id,
        )
        await self._audit.create_event(
            tenant_id=tenant_id,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action="vex.suppression_revoked",
            target_type="vex_suppression",
            target_id=str(saved.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={"cve_or_advisory_id": saved.cve_or_advisory_id},
        )
        return _vex_to_response(saved)

    async def report_false_positive(
        self,
        *,
        tenant_id: UUID,
        finding_id: UUID,
        request: FalsePositiveReportRequest,
        actor_user_id: UUID,
        actor_email: str,
        ip_address: str | None = None,
    ) -> AccuracyFeedbackResponse:
        pair = await self._repo.get_finding_with_vuln(tenant_id=tenant_id, finding_id=finding_id)
        if pair is None:
            raise NotFoundError("Finding was not found in the active tenant.")
        finding, vuln = pair
        evidence = finding.match_evidence if isinstance(finding.match_evidence, dict) else {}
        cve_or_adv = (
            str(
                evidence.get("cve_id")
                or vuln.cve_id
                or evidence.get("advisory_id")
                or vuln.external_id
            )
            .strip()
            .upper()[:96]
        )
        pkg_name = str(evidence.get("package_name") or "").strip().lower()[:255] or None
        installed_ver = str(evidence.get("installed_version") or "").strip()[:128] or None
        fixed_ver = str(evidence.get("fixed_version") or "").strip()[:128] or None
        distro = str(evidence.get("distro") or "").strip()[:96] or None
        ecosystem = str(evidence.get("ecosystem") or "").strip().lower()[:64] or None

        vex_row = VexSuppression(
            tenant_id=tenant_id,
            cve_or_advisory_id=cve_or_adv,
            state=VexState.NOT_AFFECTED.value,
            justification=request.justification.value,
            impact_statement=request.reason,
            asset_id=finding.asset_id if request.scope_asset_only else None,
            package_name=pkg_name,
            ecosystem=ecosystem,
            active=True,
            expires_at=request.expires_at,
            created_by_user_id=actor_user_id,
            created_by_email=actor_email,
        )
        saved_vex = await self._repo.save_vex_suppression(vex_row)

        feedback_row = FindingAccuracyFeedback(
            tenant_id=tenant_id,
            finding_id=finding.id,
            asset_id=finding.asset_id,
            vex_suppression_id=saved_vex.id,
            cve_or_advisory_id=cve_or_adv,
            package_name=pkg_name,
            installed_version=installed_ver,
            fixed_version=fixed_ver,
            distro=distro,
            ecosystem=ecosystem,
            reason=request.reason,
            status=AccuracyFeedbackStatus.PENDING_REVIEW.value,
            reported_by_user_id=actor_user_id,
            reported_by_email=actor_email,
        )
        saved_fb = await self._repo.save_accuracy_feedback(feedback_row)
        await self._repo.enqueue_tenant_rematch(
            tenant_id=tenant_id,
            trigger_type=MatchTriggerType.VEX_CHANGE.value,
            asset_id=finding.asset_id if request.scope_asset_only else None,
        )
        await self._audit.create_event(
            tenant_id=tenant_id,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action="accuracy.false_positive_reported",
            target_type="finding_accuracy_feedback",
            target_id=str(saved_fb.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "finding_id": str(finding.id),
                "cve_or_advisory_id": cve_or_adv,
                "vex_suppression_id": str(saved_vex.id),
                "justification": request.justification.value,
                "scope_asset_only": request.scope_asset_only,
            },
        )
        return _feedback_to_response(saved_fb)

    async def list_accuracy_feedback(
        self,
        *,
        tenant_id: UUID,
        status: AccuracyFeedbackStatus | None = None,
        limit: int = 100,
    ) -> AccuracyFeedbackListResponse:
        rows = await self._repo.list_accuracy_feedback(
            tenant_id=tenant_id,
            status=status.value if status is not None else None,
            limit=limit,
        )
        return AccuracyFeedbackListResponse(
            items=[_feedback_to_response(r) for r in rows],
            total=len(rows),
        )

    async def review_accuracy_feedback(
        self,
        *,
        tenant_id: UUID,
        feedback_id: UUID,
        request: AccuracyFeedbackReviewRequest,
        actor_user_id: UUID,
        actor_email: str,
        ip_address: str | None = None,
    ) -> AccuracyFeedbackResponse:
        row = await self._repo.get_accuracy_feedback(
            tenant_id=tenant_id,
            feedback_id=feedback_id,
        )
        if row is None:
            raise NotFoundError("Accuracy feedback item was not found in the active tenant.")
        now = datetime.now(UTC)
        row.status = request.decision.value
        row.review_note = request.review_note
        row.reviewed_by_user_id = actor_user_id
        row.reviewed_by_email = actor_email
        row.reviewed_at = now
        row.updated_at = now
        if request.decision == AccuracyFeedbackStatus.CONFIRMED_ERROR:
            distro_slug = row.distro or "unknown"
            eco = row.ecosystem or "deb"
            row.corpus_case = {
                "id": f"fp-{str(row.id)[:8]}-{row.cve_or_advisory_id.lower()}",
                "distro": distro_slug,
                "package_class": "user_confirmed_fp",
                "description": row.reason,
                "endpoint": {
                    "asset_id": f"acc-{str(row.id)[:8]}",
                    "distro_slug": distro_slug,
                },
                "packages": (
                    [
                        {
                            "ecosystem": eco,
                            "name": row.package_name or "unknown",
                            "version": row.installed_version or "0",
                        }
                    ]
                    if row.package_name
                    else []
                ),
                "expected_cves": [],
                "candidate_cves": [row.cve_or_advisory_id],
            }
            # Optionally open a GitHub PR when GITHUB_TOKEN + GITHUB_REPOSITORY are set.
            from app.tests.accuracy.open_corpus_pr import open_corpus_case_pr

            pr_url = open_corpus_case_pr(row.corpus_case)
            if pr_url:
                row.review_note = (
                    f"{row.review_note}\nPR: {pr_url}" if row.review_note else f"PR: {pr_url}"
                )
        saved = await self._repo.save_accuracy_feedback(row)
        await self._audit.create_event(
            tenant_id=tenant_id,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action="accuracy.feedback_reviewed",
            target_type="finding_accuracy_feedback",
            target_id=str(saved.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "decision": saved.status,
                "cve_or_advisory_id": saved.cve_or_advisory_id,
            },
        )
        return _feedback_to_response(saved)

    def get_accuracy_scorecard(self) -> AccuracyScorecardResponse:
        report_path = (
            Path(__file__).resolve().parents[1] / "tests" / "accuracy" / "latest_report.json"
        )
        if not report_path.exists():
            return AccuracyScorecardResponse(status="not_generated")
        raw = json.loads(report_path.read_text(encoding="utf-8"))
        return AccuracyScorecardResponse.model_validate(raw)


def _feedback_to_response(row: FindingAccuracyFeedback) -> AccuracyFeedbackResponse:
    return AccuracyFeedbackResponse(
        id=row.id,
        tenant_id=row.tenant_id,
        finding_id=row.finding_id,
        asset_id=row.asset_id,
        vex_suppression_id=row.vex_suppression_id,
        cve_or_advisory_id=row.cve_or_advisory_id,
        package_name=row.package_name,
        installed_version=row.installed_version,
        fixed_version=row.fixed_version,
        distro=row.distro,
        ecosystem=row.ecosystem,
        reason=row.reason,
        status=AccuracyFeedbackStatus(row.status),
        reported_by_user_id=row.reported_by_user_id,
        reported_by_email=row.reported_by_email,
        reviewed_by_user_id=row.reviewed_by_user_id,
        reviewed_by_email=row.reviewed_by_email,
        review_note=row.review_note,
        reviewed_at=row.reviewed_at,
        corpus_case=row.corpus_case,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )
