from __future__ import annotations

import logging
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from app.core.config import Settings
from app.core.errors import NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import Principal
from app.models.scan import (
    EnrichmentFeed,
    EnrichmentSyncState,
    EnrichmentSyncStatus,
    FindingStatus,
    Severity,
    TenantRiskScoringConfig,
)
from app.repositories.audit_repository import AuditRepository
from app.repositories.enrichment_repository import (
    EnrichmentRepository,
    weights_and_sla_from_config,
)
from app.schemas.enrichment import (
    EnrichmentFeedStateResponse,
    EnrichmentSyncStepResult,
    RiskFactorBreakdownResponse,
    RiskScoreBreakdownResponse,
    TenantRiskScoringConfigResponse,
    TenantRiskScoringConfigUpdateRequest,
    VendorScoreBadge,
    VulnerabilityAffectedFindingResponse,
    VulnerabilityCatalogItemResponse,
    VulnerabilityCatalogListResponse,
    VulnerabilityDetailResponse,
)
from app.services.cvss import build_cvss_breakdown, format_cvss_display
from app.services.enrichment_clients import (
    CisaKevClient,
    EnrichmentClientError,
    EpssClient,
    NvdClient,
)
from app.services.identity_engine import extract_canonical_cve, format_seen_by_label
from app.services.risk_scoring import (
    RiskScoreInputs,
    compute_finding_risk_score,
    compute_sla_due,
    extract_vendor_scores,
    risk_tier_for_score,
)

logger = logging.getLogger("kavach.services.enrichment")


def _backoff_delay(consecutive_failures: int) -> timedelta:
    minutes = min(24 * 60, 15 * (2 ** min(max(0, consecutive_failures - 1), 10)))
    return timedelta(minutes=minutes)


def _config_to_response(
    *,
    tenant_id: UUID,
    config: TenantRiskScoringConfig | None,
    recomputed_findings_count: int = 0,
) -> TenantRiskScoringConfigResponse:
    weights, sla = weights_and_sla_from_config(config)
    return TenantRiskScoringConfigResponse(
        tenant_id=tenant_id,
        cvss_weight=weights.cvss,
        epss_weight=weights.epss,
        kev_weight=weights.kev,
        vendor_score_weight=weights.vendor_score,
        asset_criticality_weight=weights.asset_criticality,
        internet_exposure_weight=weights.internet_exposure,
        sla_critical_days=sla.critical_days,
        sla_high_days=sla.high_days,
        sla_medium_days=sla.medium_days,
        sla_low_days=sla.low_days,
        kev_sla_override=sla.kev_sla_override,
        is_custom=config is not None,
        updated_at=getattr(config, "updated_at", None),
        recomputed_findings_count=recomputed_findings_count,
    )


def _feed_state_to_response(state: EnrichmentSyncState) -> EnrichmentFeedStateResponse:
    return EnrichmentFeedStateResponse(
        feed_name=EnrichmentFeed(state.feed_name),
        status=EnrichmentSyncStatus(state.status),
        last_sync_at=state.last_sync_at,
        last_success_at=state.last_success_at,
        items_synced=int(state.items_synced or 0),
        findings_recomputed=int(state.findings_recomputed or 0),
        consecutive_failures=int(state.consecutive_failures or 0),
        next_retry_at=state.next_retry_at,
        last_error=state.last_error,
        cursor=dict(state.cursor) if state.cursor else None,
    )


def _breakdown_dict_to_schema(raw: dict[str, Any]) -> RiskScoreBreakdownResponse:
    return RiskScoreBreakdownResponse(
        score=float(raw.get("score", 0.0)),
        tier=str(raw.get("tier", "low")),
        factors=[
            RiskFactorBreakdownResponse.model_validate(item) for item in (raw.get("factors") or [])
        ],
        vendor_scores=[
            VendorScoreBadge.model_validate(item) for item in (raw.get("vendor_scores") or [])
        ],
    )


class EnrichmentSyncService:
    """Idempotent, rate-limit-aware sync orchestrator for NVD, CISA KEV, and FIRST EPSS feeds."""

    def __init__(
        self,
        *,
        enrichment_repo: EnrichmentRepository,
        settings: Settings,
        nvd_client: NvdClient | None = None,
        kev_client: CisaKevClient | None = None,
        epss_client: EpssClient | None = None,
    ) -> None:
        self._repo = enrichment_repo
        self._settings = settings
        api_key = (
            settings.nvd_api_key.get_secret_value() if settings.nvd_api_key is not None else None
        )
        self._nvd = nvd_client or NvdClient(api_key=api_key)
        self._kev = kev_client or CisaKevClient()
        self._epss = epss_client or EpssClient()

    def _interval_for_feed(self, feed: EnrichmentFeed) -> timedelta:
        if feed == EnrichmentFeed.NVD:
            return timedelta(hours=int(self._settings.enrichment_nvd_sync_interval_hours))
        if feed == EnrichmentFeed.CISA_KEV:
            return timedelta(hours=int(self._settings.enrichment_kev_sync_interval_hours))
        return timedelta(hours=int(self._settings.enrichment_epss_sync_interval_hours))

    def is_feed_due(
        self,
        state: EnrichmentSyncState,
        *,
        feed: EnrichmentFeed,
        now: datetime,
    ) -> bool:
        if state.next_retry_at is not None and state.next_retry_at > now:
            return False
        if state.status == EnrichmentSyncStatus.PARTIAL.value:
            return True
        if state.last_success_at is None:
            return True
        return (now - state.last_success_at) >= self._interval_for_feed(feed)

    async def sync_feed(
        self,
        *,
        feed: EnrichmentFeed,
        tenant_id: UUID | None = None,
        force: bool = False,
        now: datetime | None = None,
        max_nvd_cves: int = 25,
    ) -> EnrichmentSyncStepResult:
        """Execute one advisory-locked, idempotent enrichment sync step for a single feed."""
        ts = now or datetime.now(UTC)
        acquired = await self._repo.try_acquire_enrichment_lock(feed.value)
        if not acquired:
            return EnrichmentSyncStepResult(
                feed_name=feed,
                status="skipped_locked",
                skipped_locked=True,
                last_sync_at=ts,
            )

        state = await self._repo.get_or_create_sync_state(feed.value)
        if not force and not self.is_feed_due(state, feed=feed, now=ts):
            return EnrichmentSyncStepResult(
                feed_name=feed,
                status="not_due",
                last_sync_at=state.last_sync_at,
            )

        state.status = EnrichmentSyncStatus.RUNNING.value
        state.last_sync_at = ts
        await self._repo.save_sync_state(state)

        try:
            cves_enriched = 0
            affected_by_tenant: dict[UUID, set[UUID]] = {}
            not_modified = False
            next_cursor: dict[str, Any] = dict(state.cursor or {})

            if feed == EnrichmentFeed.CISA_KEV:
                saved_etag = next_cursor.get("etag") if not force else None
                kev_res = await self._kev.fetch_catalog(etag=saved_etag)
                if kev_res.not_modified:
                    not_modified = True
                else:
                    cves_enriched = len(kev_res.entries)
                    affected_by_tenant = await self._repo.apply_kev_entries(
                        kev_res.entries, tenant_id=tenant_id, now=ts
                    )
                    next_cursor = {
                        "catalog_version": kev_res.catalog_version,
                        "date_released": kev_res.date_released,
                        "etag": kev_res.etag,
                    }

            elif feed == EnrichmentFeed.EPSS:
                tracked_cves = await self._repo.list_distinct_cve_ids(
                    tenant_id=tenant_id, limit=500
                )
                if tracked_cves:
                    epss_entries = await self._epss.fetch_scores(tracked_cves)
                    cves_enriched = len(epss_entries)
                    affected_by_tenant = await self._repo.apply_epss_entries(
                        epss_entries, tenant_id=tenant_id, now=ts
                    )
                    latest_date = next(
                        (e.score_date.isoformat() for e in epss_entries if e.score_date),
                        None,
                    )
                    next_cursor = {
                        "last_score_date": latest_date or next_cursor.get("last_score_date"),
                        "tracked_cves": len(tracked_cves),
                    }

            elif feed == EnrichmentFeed.NVD:
                mode = str(next_cursor.get("mode") or "")
                last_mod_end_raw = next_cursor.get("last_mod_end")
                last_completed_raw = next_cursor.get("last_completed_at")
                should_incremental = (
                    mode == "incremental"
                    or (bool(last_completed_raw) and not force)
                    or (
                        bool(last_mod_end_raw)
                        and state.status == EnrichmentSyncStatus.PARTIAL.value
                    )
                )
                findings_recomputed = 0
                if should_incremental:
                    if (
                        state.status == EnrichmentSyncStatus.PARTIAL.value
                        and next_cursor.get("last_mod_start")
                        and last_mod_end_raw
                    ):
                        win_start = datetime.fromisoformat(str(next_cursor["last_mod_start"]))
                        win_end = datetime.fromisoformat(str(last_mod_end_raw))
                        start_idx = int(next_cursor.get("start_index", 0) or 0)
                    else:
                        if last_completed_raw:
                            win_start = datetime.fromisoformat(str(last_completed_raw))
                        else:
                            win_start = ts - timedelta(days=7)
                        win_end = ts
                        start_idx = 0
                    page_records, total_results = await self._nvd.fetch_modified_since(
                        last_mod_start=win_start,
                        last_mod_end=win_end,
                        start_index=start_idx,
                        results_per_page=max_nvd_cves,
                    )
                    cves_enriched = len(page_records)
                    affected_by_tenant = await self._repo.apply_nvd_records(
                        page_records, tenant_id=tenant_id, now=ts
                    )
                    # Recompute affected findings immediately after each batch.
                    for tid, vuln_ids in affected_by_tenant.items():
                        findings_recomputed += await self._repo.recompute_findings_risk(
                            tenant_id=tid,
                            vulnerability_ids=vuln_ids,
                            now=ts,
                        )
                    next_idx = start_idx + len(page_records)
                    has_more = bool(page_records) and next_idx < total_results
                    next_cursor = {
                        "mode": "incremental",
                        "last_mod_start": win_start.isoformat(),
                        "last_mod_end": win_end.isoformat(),
                        "start_index": next_idx if has_more else 0,
                        "total_results": total_results,
                        "last_completed_at": (
                            win_end.isoformat() if not has_more else last_completed_raw
                        ),
                    }
                    if has_more:
                        state.status = EnrichmentSyncStatus.PARTIAL.value
                else:
                    tracked_cves = await self._repo.list_distinct_cve_ids(
                        tenant_id=tenant_id, limit=500
                    )
                    if tracked_cves:
                        offset = int(next_cursor.get("offset", 0) or 0)
                        if offset >= len(tracked_cves):
                            offset = 0
                        batch = tracked_cves[offset : offset + max_nvd_cves]
                        nvd_records = await self._nvd.fetch_cves(batch, max_cves=max_nvd_cves)
                        cves_enriched = len(nvd_records)
                        affected_by_tenant = await self._repo.apply_nvd_records(
                            nvd_records, tenant_id=tenant_id, now=ts
                        )
                        for tid, vuln_ids in affected_by_tenant.items():
                            findings_recomputed += await self._repo.recompute_findings_risk(
                                tenant_id=tid,
                                vulnerability_ids=vuln_ids,
                                now=ts,
                            )
                        next_offset = offset + len(batch)
                        has_more = next_offset < len(tracked_cves)
                        next_cursor = {
                            "mode": "incremental" if not has_more else "backfill",
                            "offset": next_offset if has_more else 0,
                            "total_tracked": len(tracked_cves),
                            "last_completed_at": (
                                ts.isoformat() if not has_more else last_completed_raw
                            ),
                        }
                        if has_more:
                            state.status = EnrichmentSyncStatus.PARTIAL.value

                vulns_updated = sum(len(vids) for vids in affected_by_tenant.values())
                if state.status != EnrichmentSyncStatus.PARTIAL.value:
                    state.status = EnrichmentSyncStatus.COMPLETED.value
                    state.last_success_at = ts
                state.cursor = next_cursor
                state.items_synced = cves_enriched
                state.findings_recomputed = findings_recomputed
                state.consecutive_failures = 0
                state.next_retry_at = None
                state.last_error = None
                await self._repo.save_sync_state(state)

                return EnrichmentSyncStepResult(
                    feed_name=feed,
                    status=state.status,
                    not_modified=not_modified,
                    cves_enriched=cves_enriched,
                    vulnerabilities_updated=vulns_updated,
                    findings_recomputed=findings_recomputed,
                    last_sync_at=ts,
                )

            vulns_updated = sum(len(vids) for vids in affected_by_tenant.values())
            findings_recomputed = 0
            for tid, vuln_ids in affected_by_tenant.items():
                findings_recomputed += await self._repo.recompute_findings_risk(
                    tenant_id=tid,
                    vulnerability_ids=vuln_ids,
                    now=ts,
                )

            if state.status != EnrichmentSyncStatus.PARTIAL.value:
                state.status = EnrichmentSyncStatus.COMPLETED.value
                state.last_success_at = ts
            state.cursor = next_cursor
            state.items_synced = cves_enriched
            state.findings_recomputed = findings_recomputed
            state.consecutive_failures = 0
            state.next_retry_at = None
            state.last_error = None
            await self._repo.save_sync_state(state)

            return EnrichmentSyncStepResult(
                feed_name=feed,
                status=state.status,
                not_modified=not_modified,
                cves_enriched=cves_enriched,
                vulnerabilities_updated=vulns_updated,
                findings_recomputed=findings_recomputed,
                last_sync_at=ts,
            )

        except (EnrichmentClientError, Exception) as exc:
            failures = int(state.consecutive_failures or 0) + 1
            state.status = EnrichmentSyncStatus.FAILED.value
            state.consecutive_failures = failures
            state.next_retry_at = ts + _backoff_delay(failures)
            state.last_error = str(exc)[:500]
            await self._repo.save_sync_state(state)
            logger.warning(
                "enrichment_feed_sync_failed",
                extra={"feed": feed.value, "failures": failures, "error": state.last_error},
            )
            return EnrichmentSyncStepResult(
                feed_name=feed,
                status=EnrichmentSyncStatus.FAILED.value,
                error_summary=state.last_error,
                last_sync_at=ts,
            )

    async def sync_due_feeds(
        self,
        *,
        feeds: Sequence[EnrichmentFeed] | None = None,
        tenant_id: UUID | None = None,
        force: bool = False,
        now: datetime | None = None,
    ) -> list[EnrichmentSyncStepResult]:
        target_feeds = list(
            feeds or (EnrichmentFeed.CISA_KEV, EnrichmentFeed.EPSS, EnrichmentFeed.NVD)
        )
        results: list[EnrichmentSyncStepResult] = []
        for feed in target_feeds:
            res = await self.sync_feed(
                feed=feed,
                tenant_id=tenant_id,
                force=force,
                now=now,
            )
            results.append(res)
        return results


class VulnerabilityRiskService:
    """Tenant-scoped API service for vulnerability catalog, risk breakdowns, scoring config, and enrichment."""

    def __init__(
        self,
        *,
        enrichment_repo: EnrichmentRepository,
        audit_repo: AuditRepository,
        settings: Settings,
        sync_service: EnrichmentSyncService | None = None,
    ) -> None:
        self._repo = enrichment_repo
        self._audit_repo = audit_repo
        self._settings = settings
        self._sync_service = sync_service or EnrichmentSyncService(
            enrichment_repo=enrichment_repo,
            settings=settings,
        )

    async def list_vulnerabilities(
        self,
        *,
        principal: Principal,
        search: str | None = None,
        is_kev: bool | None = None,
        min_epss: float | None = None,
        severity: Severity | None = None,
        limit: int = 100,
    ) -> VulnerabilityCatalogListResponse:
        allowed_groups = None if principal.has_tenant_wide_read else set(principal.group_ids)
        rows, total, kev_count = await self._repo.list_tenant_vulnerabilities(
            tenant_id=principal.tenant_id,
            allowed_group_ids=allowed_groups,
            search=search,
            is_kev=is_kev,
            min_epss=min_epss,
            severity=severity.value if severity else None,
            limit=limit,
        )
        items: list[VulnerabilityCatalogItemResponse] = []
        for vuln, finding_pairs in rows:
            open_count = sum(
                1
                for f, _ in finding_pairs
                if f.status
                in (
                    FindingStatus.OPEN.value,
                    FindingStatus.REOPENED.value,
                    FindingStatus.IN_PROGRESS.value,
                )
            )
            max_risk = max((float(f.risk_score or 0.0) for f, _ in finding_pairs), default=0.0)
            slas = [f.sla_due for f, _ in finding_pairs if f.sla_due is not None]
            earliest_sla = min(slas) if slas else None
            canonical_cve = vuln.cve_id or extract_canonical_cve(external_id_hint=vuln.external_id)
            items.append(
                VulnerabilityCatalogItemResponse(
                    id=vuln.id,
                    tenant_id=vuln.tenant_id,
                    external_id=vuln.external_id,
                    cve_id=canonical_cve,
                    title=vuln.title,
                    severity=Severity(vuln.severity),
                    cvss_score=vuln.cvss_score,
                    cvss_vector=vuln.cvss_vector,
                    cvss_version=getattr(vuln, "cvss_version", None),
                    cvss_source=getattr(vuln, "cvss_source", None),
                    cvss_retrieved_at=getattr(vuln, "cvss_retrieved_at", None),
                    cvss_status=str(
                        getattr(
                            vuln,
                            "cvss_status",
                            "scored" if vuln.cvss_score is not None else "pending",
                        )
                    ),
                    cvss_display=format_cvss_display(
                        vuln.cvss_score,
                        getattr(vuln, "cvss_status", None),
                    ),
                    cvss_mismatch=bool(getattr(vuln, "cvss_mismatch", False)),
                    cvss_calculated_score=getattr(vuln, "cvss_calculated_score", None),
                    cvss_v4_score=getattr(vuln, "cvss_v4_score", None),
                    cvss_v4_vector=getattr(vuln, "cvss_v4_vector", None),
                    distro_severity=getattr(vuln, "distro_severity", None),
                    distro_severity_source=getattr(vuln, "distro_severity_source", None),
                    cwe=vuln.cwe or vuln.cwe_id,
                    epss_score=vuln.epss_score,
                    epss_percentile=vuln.epss_percentile,
                    is_kev=bool(vuln.is_kev),
                    kev_due_date=vuln.kev_due_date,
                    affected_findings_count=len(finding_pairs),
                    open_findings_count=open_count,
                    max_risk_score=round(max_risk, 1),
                    max_risk_tier=risk_tier_for_score(max_risk),
                    earliest_sla_due=earliest_sla,
                    enriched_at=vuln.enriched_at,
                    updated_at=vuln.updated_at,
                )
            )
        return VulnerabilityCatalogListResponse(
            items=items,
            total=total,
            kev_count=kev_count,
        )

    async def get_vulnerability_detail(
        self,
        *,
        vulnerability_id: UUID,
        principal: Principal,
    ) -> VulnerabilityDetailResponse:
        allowed_groups = None if principal.has_tenant_wide_read else set(principal.group_ids)
        detail = await self._repo.get_vulnerability_detail(
            tenant_id=principal.tenant_id,
            vulnerability_id=vulnerability_id,
            allowed_group_ids=allowed_groups,
        )
        if detail is None:
            raise NotFoundError("Vulnerability was not found in the active tenant.")

        vuln, finding_triples = detail
        config = await self._repo.get_tenant_scoring_config(tenant_id=principal.tenant_id)
        weights, sla_policy = weights_and_sla_from_config(config)
        now = datetime.now(UTC)

        affected_responses: list[VulnerabilityAffectedFindingResponse] = []
        for finding, asset, fs_rows in finding_triples:
            if (
                finding.risk_breakdown
                and isinstance(finding.risk_breakdown, dict)
                and finding.risk_breakdown.get("factors")
            ):
                breakdown_schema = _breakdown_dict_to_schema(finding.risk_breakdown)
                score_val = float(finding.risk_score or breakdown_schema.score)
                sla_due = finding.sla_due
            else:
                vendor_scores = extract_vendor_scores(
                    references=vuln.references or (),
                    finding_sources=fs_rows,
                )
                computed = compute_finding_risk_score(
                    RiskScoreInputs(
                        cvss_score=vuln.cvss_score,
                        cvss_status=getattr(vuln, "cvss_status", None),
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
                score_val = computed.score
                breakdown_schema = _breakdown_dict_to_schema(computed.to_dict())
                sla_due = compute_sla_due(
                    risk_score=score_val,
                    first_seen_at=finding.first_seen_at,
                    status=finding.status,
                    is_kev=bool(vuln.is_kev),
                    kev_due_date=vuln.kev_due_date,
                    sla_policy=sla_policy,
                )

            seen_sources = list(finding.seen_sources or [finding.scanner])
            sla_overdue = bool(
                sla_due is not None
                and sla_due < now
                and finding.status
                not in (
                    FindingStatus.FIXED.value,
                    FindingStatus.FALSE_POSITIVE.value,
                    FindingStatus.ACCEPTED_RISK.value,
                )
            )
            affected_responses.append(
                VulnerabilityAffectedFindingResponse(
                    finding_id=finding.id,
                    asset_id=asset.id,
                    asset_name=asset.name,
                    asset_environment=asset.environment,
                    asset_criticality=int(asset.criticality),
                    internet_exposed=bool(asset.internet_exposed),
                    owner_group_id=asset.owner_group_id,
                    status=FindingStatus(finding.status),
                    severity=Severity(finding.severity),
                    risk_score=round(score_val, 1),
                    risk_tier=risk_tier_for_score(score_val),
                    risk_breakdown=breakdown_schema,
                    sla_due=sla_due,
                    sla_overdue=sla_overdue,
                    seen_sources=seen_sources,
                    seen_by_label=format_seen_by_label(seen_sources),
                    has_source_conflict=bool(finding.has_source_conflict),
                    conflict_summary=finding.conflict_summary,
                    first_seen_at=finding.first_seen_at,
                    last_seen_at=finding.last_seen_at,
                )
            )

        max_risk = max((item.risk_score for item in affected_responses), default=0.0)
        canonical_cve = vuln.cve_id or extract_canonical_cve(external_id_hint=vuln.external_id)
        return VulnerabilityDetailResponse(
            id=vuln.id,
            tenant_id=vuln.tenant_id,
            external_id=vuln.external_id,
            cve_id=canonical_cve,
            title=vuln.title,
            description=vuln.description,
            severity=Severity(vuln.severity),
            cvss_score=vuln.cvss_score,
            cvss_vector=vuln.cvss_vector,
            cvss_version=getattr(vuln, "cvss_version", None),
            cvss_source=getattr(vuln, "cvss_source", None),
            cvss_retrieved_at=getattr(vuln, "cvss_retrieved_at", None),
            cvss_status=str(
                getattr(vuln, "cvss_status", "scored" if vuln.cvss_score is not None else "pending")
            ),
            cvss_display=format_cvss_display(
                vuln.cvss_score,
                getattr(vuln, "cvss_status", None),
            ),
            cvss_mismatch=bool(getattr(vuln, "cvss_mismatch", False)),
            cvss_calculated_score=getattr(vuln, "cvss_calculated_score", None),
            cvss_v4_score=getattr(vuln, "cvss_v4_score", None),
            cvss_v4_vector=getattr(vuln, "cvss_v4_vector", None),
            cvss_breakdown=build_cvss_breakdown(vuln.cvss_vector),
            distro_severity=getattr(vuln, "distro_severity", None),
            distro_severity_source=getattr(vuln, "distro_severity_source", None),
            cwe=vuln.cwe or vuln.cwe_id,
            epss_score=vuln.epss_score,
            epss_percentile=vuln.epss_percentile,
            is_kev=bool(vuln.is_kev),
            kev_due_date=vuln.kev_due_date,
            kev_date_added=vuln.kev_date_added,
            kev_ransomware_use=vuln.kev_ransomware_use,
            nvd_published_at=vuln.nvd_published_at,
            nvd_last_modified_at=vuln.nvd_last_modified_at,
            enriched_at=vuln.enriched_at,
            remediation=vuln.remediation,
            references=list(vuln.references or []),
            max_risk_score=round(max_risk, 1),
            max_risk_tier=risk_tier_for_score(max_risk),
            affected_findings=affected_responses,
            scoring_config=_config_to_response(
                tenant_id=principal.tenant_id,
                config=config,
            ),
        )

    async def get_scoring_config(
        self,
        *,
        principal: Principal,
    ) -> TenantRiskScoringConfigResponse:
        config = await self._repo.get_tenant_scoring_config(tenant_id=principal.tenant_id)
        return _config_to_response(tenant_id=principal.tenant_id, config=config)

    async def update_scoring_config(
        self,
        *,
        payload: TenantRiskScoringConfigUpdateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> TenantRiskScoringConfigResponse:
        saved = await self._repo.upsert_tenant_scoring_config(
            tenant_id=principal.tenant_id,
            cvss_weight=payload.cvss_weight,
            epss_weight=payload.epss_weight,
            kev_weight=payload.kev_weight,
            vendor_score_weight=payload.vendor_score_weight,
            asset_criticality_weight=payload.asset_criticality_weight,
            internet_exposure_weight=payload.internet_exposure_weight,
            sla_critical_days=payload.sla_critical_days,
            sla_high_days=payload.sla_high_days,
            sla_medium_days=payload.sla_medium_days,
            sla_low_days=payload.sla_low_days,
            kev_sla_override=payload.kev_sla_override,
            updated_by_user_id=principal.user_id,
        )
        recomputed = await self._repo.recompute_findings_risk(
            tenant_id=principal.tenant_id,
        )
        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="risk_scoring.config_updated",
            target_type="tenant_risk_scoring_config",
            target_id=str(saved.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "weights": {
                    "cvss": saved.cvss_weight,
                    "epss": saved.epss_weight,
                    "kev": saved.kev_weight,
                    "vendor_score": saved.vendor_score_weight,
                    "asset_criticality": saved.asset_criticality_weight,
                    "internet_exposure": saved.internet_exposure_weight,
                },
                "sla_days": {
                    "critical": saved.sla_critical_days,
                    "high": saved.sla_high_days,
                    "medium": saved.sla_medium_days,
                    "low": saved.sla_low_days,
                    "kev_sla_override": saved.kev_sla_override,
                },
                "recomputed_findings_count": recomputed,
            },
        )
        return _config_to_response(
            tenant_id=principal.tenant_id,
            config=saved,
            recomputed_findings_count=recomputed,
        )

    async def list_enrichment_status(self) -> list[EnrichmentFeedStateResponse]:
        states = await self._repo.list_sync_states()
        return [_feed_state_to_response(state) for state in states]

    async def trigger_enrichment_sync(
        self,
        *,
        feeds: Sequence[EnrichmentFeed] | None,
        force: bool,
        principal: Principal,
        ip_address: str | None = None,
    ) -> list[EnrichmentSyncStepResult]:
        results = await self._sync_service.sync_due_feeds(
            feeds=feeds,
            tenant_id=principal.tenant_id,
            force=force,
        )
        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="enrichment.sync_triggered",
            target_type="enrichment",
            target_id=None,
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "feeds": [r.feed_name.value for r in results],
                "statuses": {r.feed_name.value: r.status for r in results},
                "findings_recomputed": sum(r.findings_recomputed for r in results),
            },
        )
        return results
