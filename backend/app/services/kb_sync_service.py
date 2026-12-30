from __future__ import annotations

import json
import logging
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urljoin
from uuid import UUID

from app.core.config import Settings
from app.core.encryption import redact_sensitive_dict
from app.core.errors import NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import Principal
from app.models.knowledge_base import (
    KbAlertStatus,
    KbIngestionConfig,
    KbSource,
    KbSyncAlert,
    KbSyncState,
    KbSyncStatus,
)
from app.repositories.kb_repository import KbRepository
from app.schemas.knowledge_base import (
    KbAdvisoryDetailResponse,
    KbAdvisoryListResponse,
    KbAdvisorySummaryResponse,
    KbAffectedPackageResponse,
    KbDbSizeGuardResponse,
    KbEffectiveScopeResponse,
    KbFeedFreshnessItemResponse,
    KbFreshnessResponse,
    KbIngestionConfigResponse,
    KbIngestionConfigUpdateRequest,
    KbProvenanceResponse,
    KbPruneResponse,
    KbSyncAlertListResponse,
    KbSyncAlertResponse,
    KbSyncStateResponse,
    KbSyncStepResult,
    TenantKbConfigResponse,
    TenantKbConfigUpdateRequest,
)
from app.services.cvss import format_cvss_display
from app.services.kb.http_client import KbHttpClient
from app.services.kb.parsers import (
    parse_alpine_secdb_payload,
    parse_cisa_kev_payload,
    parse_csaf_changes_csv,
    parse_csaf_v2_payload,
    parse_debian_tracker_payload,
    parse_epss_csv_bytes,
    parse_msrc_cvrf_json,
    parse_msrc_updates_index,
    parse_nvd_cve_20_payload,
    parse_osv_modified_csv,
    parse_osv_zip_bytes,
    parse_ubuntu_oval_bytes,
)
from app.services.kb.storage_guard import (
    evaluate_db_size_guard,
    evaluate_feed_freshness,
)
from app.services.kb.types import (
    EffectiveKbScope,
    ParseBatchResult,
    parse_iso_datetime,
    resolve_effective_kb_scope,
)

logger = logging.getLogger("kavach.services.kb_sync")

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_CVE2_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_BULK_CSV_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
DEBIAN_TRACKER_URL = "https://security-tracker.debian.org/tracker/data/json"
REDHAT_CSAF_BASE = "https://security.access.redhat.com/data/csaf/v2/advisories/"
ROCKY_CSAF_LIST_URL = "https://errata.rockylinux.org/api/v3/csaf/advisories"
ALPINE_LAST_UPDATE_URL = "https://secdb.alpinelinux.org/last-update"
MSRC_UPDATES_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
OSV_BUCKET_BASE = "https://osv-vulnerabilities.storage.googleapis.com/"


@dataclass(frozen=True)
class KbTargetSpec:
    feed_key: str
    source: str
    scope: str
    interval_hours: int
    extra: dict[str, Any]


def _compute_kb_backoff(
    consecutive_failures: int, *, base_minutes: int = 15, max_hours: int = 24
) -> timedelta:
    if consecutive_failures <= 0:
        return timedelta(0)
    delay_mins = base_minutes * (2 ** min(consecutive_failures - 1, 12))
    return timedelta(minutes=min(delay_mins, max_hours * 60))


def _state_to_response(state: KbSyncState) -> KbSyncStateResponse:
    return KbSyncStateResponse(
        feed_key=state.feed_key,
        source=state.source,
        scope=state.scope,
        status=KbSyncStatus(state.status),
        etag=state.etag,
        last_modified=state.last_modified,
        cursor=dict(state.cursor or {}),
        last_sync_at=state.last_sync_at,
        last_success_at=state.last_success_at,
        items_processed=int(state.items_processed or 0),
        items_upserted=int(state.items_upserted or 0),
        records_malformed=int(state.records_malformed or 0),
        records_duplicate=int(state.records_duplicate or 0),
        consecutive_failures=int(state.consecutive_failures or 0),
        next_retry_at=state.next_retry_at,
        last_error=state.last_error,
    )


def _alert_to_response(alert: KbSyncAlert) -> KbSyncAlertResponse:
    return KbSyncAlertResponse(
        id=alert.id,
        feed_key=alert.feed_key,
        source=alert.source,
        status=KbAlertStatus(alert.status),
        consecutive_failures=int(alert.consecutive_failures or 0),
        message=alert.message,
        details=dict(alert.details or {}),
        first_triggered_at=alert.first_triggered_at,
        last_triggered_at=alert.last_triggered_at,
        acknowledged_at=alert.acknowledged_at,
        acknowledged_by_user_id=alert.acknowledged_by_user_id,
        resolved_at=alert.resolved_at,
    )


def _scope_to_response(scope: EffectiveKbScope) -> KbEffectiveScopeResponse:
    return KbEffectiveScopeResponse(
        enabled_sources=sorted(scope.enabled_sources),
        osv_ecosystems=sorted(scope.osv_ecosystems),
        normalized_ecosystems=sorted(scope.normalized_ecosystems),
        active_distros=sorted(scope.active_distros),
        debian_codenames=sorted(scope.debian_codenames),
        ubuntu_codenames=sorted(scope.ubuntu_codenames),
        redhat_majors=sorted(scope.redhat_majors),
        rocky_majors=sorted(scope.rocky_majors),
        alpine_branches=sorted(scope.alpine_branches),
        windows_enabled=scope.windows_enabled,
    )


class KbFeedSyncService:
    """Idempotent, rate-limit-compliant multi-source vulnerability knowledge base orchestrator."""

    def __init__(
        self,
        *,
        kb_repo: KbRepository,
        settings: Settings,
        http_client: KbHttpClient | None = None,
        matching_repo: Any = None,
    ) -> None:
        self._repo = kb_repo
        self._settings = settings
        nvd_key = settings.nvd_api_key.get_secret_value() if settings.nvd_api_key else None
        self._http = http_client or KbHttpClient(
            nvd_api_key=nvd_key,
            max_download_bytes=settings.kb_max_download_bytes,
        )
        self._matching_repo = matching_repo

    async def get_effective_config_and_scope(
        self,
    ) -> tuple[KbIngestionConfig | None, EffectiveKbScope]:
        cfg = await self._repo.get_ingestion_config()
        auto_discover = (
            cfg.auto_discover_from_inventory
            if cfg is not None
            else self._settings.kb_auto_discover_from_inventory
        )
        enabled_sources = (
            list(cfg.enabled_sources)
            if cfg is not None and cfg.enabled_sources
            else list(self._settings.kb_enabled_sources)
        )
        configured_ecosystems = (
            list(cfg.configured_ecosystems)
            if cfg is not None
            else list(self._settings.kb_enabled_ecosystems)
        )
        configured_distros = (
            list(cfg.configured_distros)
            if cfg is not None
            else list(self._settings.kb_enabled_distros)
        )
        inv_ecos, inv_os, tenant_ecos, tenant_distros = (
            await self._repo.discover_active_inventory_targets()
        )
        scope = resolve_effective_kb_scope(
            enabled_sources=enabled_sources,
            inventory_ecosystems=inv_ecos,
            inventory_os_tuples=inv_os,
            configured_ecosystems=configured_ecosystems,
            configured_distros=configured_distros,
            tenant_pinned_ecosystems=tenant_ecos,
            tenant_pinned_distros=tenant_distros,
            auto_discover=auto_discover,
        )
        return cfg, scope

    def build_target_plan(
        self,
        *,
        cfg: KbIngestionConfig | None,
        scope: EffectiveKbScope,
        sources_filter: Sequence[KbSource] | None = None,
    ) -> list[KbTargetSpec]:
        """Expand the minimal set of feed targets required for the active tenant scope."""
        overrides = dict(cfg.source_intervals_hours) if cfg and cfg.source_intervals_hours else {}
        requested = {s.value for s in sources_filter} if sources_filter else None

        def _want(source_name: str) -> bool:
            if source_name not in scope.enabled_sources:
                return False
            return requested is None or source_name in requested

        def _interval(source_name: str, default_hours: int) -> int:
            return max(1, int(overrides.get(source_name, default_hours)))

        plan: list[KbTargetSpec] = []
        if _want(KbSource.CISA_KEV.value):
            plan.append(
                KbTargetSpec(
                    feed_key="cisa_kev",
                    source=KbSource.CISA_KEV.value,
                    scope="global",
                    interval_hours=_interval(
                        KbSource.CISA_KEV.value, self._settings.enrichment_kev_sync_interval_hours
                    ),
                    extra={},
                )
            )
        if _want(KbSource.NVD.value):
            plan.append(
                KbTargetSpec(
                    feed_key="nvd:cve2",
                    source=KbSource.NVD.value,
                    scope="global",
                    interval_hours=_interval(
                        KbSource.NVD.value,
                        max(2, self._settings.enrichment_nvd_sync_interval_hours),
                    ),
                    extra={},
                )
            )
        if _want(KbSource.OSV.value):
            osv_int = _interval(KbSource.OSV.value, self._settings.kb_osv_sync_interval_hours)
            for osv_eco in sorted(scope.osv_ecosystems):
                plan.append(
                    KbTargetSpec(
                        feed_key=f"osv:{osv_eco}",
                        source=KbSource.OSV.value,
                        scope=osv_eco,
                        interval_hours=osv_int,
                        extra={"ecosystem": osv_eco},
                    )
                )
        if _want(KbSource.DEBIAN.value) and scope.debian_codenames:
            plan.append(
                KbTargetSpec(
                    feed_key="debian:tracker",
                    source=KbSource.DEBIAN.value,
                    scope=",".join(sorted(scope.debian_codenames)),
                    interval_hours=_interval(
                        KbSource.DEBIAN.value, self._settings.kb_distro_sync_interval_hours
                    ),
                    extra={"codenames": sorted(scope.debian_codenames)},
                )
            )
        if _want(KbSource.UBUNTU.value):
            ub_int = _interval(KbSource.UBUNTU.value, self._settings.kb_distro_sync_interval_hours)
            for codename in sorted(scope.ubuntu_codenames):
                plan.append(
                    KbTargetSpec(
                        feed_key=f"ubuntu:{codename}",
                        source=KbSource.UBUNTU.value,
                        scope=f"ubuntu:{codename}",
                        interval_hours=ub_int,
                        extra={"codename": codename},
                    )
                )
        if _want(KbSource.REDHAT.value) and scope.redhat_majors:
            plan.append(
                KbTargetSpec(
                    feed_key="redhat:csaf",
                    source=KbSource.REDHAT.value,
                    scope=",".join(f"rhel:{m}" for m in sorted(scope.redhat_majors)),
                    interval_hours=_interval(
                        KbSource.REDHAT.value, self._settings.kb_distro_sync_interval_hours
                    ),
                    extra={"majors": sorted(scope.redhat_majors)},
                )
            )
        if _want(KbSource.ROCKY.value) and scope.rocky_majors:
            plan.append(
                KbTargetSpec(
                    feed_key="rocky:csaf",
                    source=KbSource.ROCKY.value,
                    scope=",".join(f"rocky:{m}" for m in sorted(scope.rocky_majors)),
                    interval_hours=_interval(
                        KbSource.ROCKY.value, self._settings.kb_distro_sync_interval_hours
                    ),
                    extra={"majors": sorted(scope.rocky_majors)},
                )
            )
        if _want(KbSource.ALPINE.value):
            alp_int = _interval(KbSource.ALPINE.value, self._settings.kb_distro_sync_interval_hours)
            for branch in sorted(scope.alpine_branches):
                plan.append(
                    KbTargetSpec(
                        feed_key=f"alpine:{branch}",
                        source=KbSource.ALPINE.value,
                        scope=f"alpine:{branch}",
                        interval_hours=alp_int,
                        extra={"branch": branch},
                    )
                )
        if _want(KbSource.MSRC.value) and scope.windows_enabled:
            plan.append(
                KbTargetSpec(
                    feed_key="msrc:updates",
                    source=KbSource.MSRC.value,
                    scope="windows",
                    interval_hours=_interval(
                        KbSource.MSRC.value, self._settings.kb_msrc_sync_interval_hours
                    ),
                    extra={"windows_distros": sorted(scope.active_distros)},
                )
            )
        # Run EPSS last so any newly created CVEs receive EPSS enrichment scores immediately
        if _want(KbSource.EPSS.value):
            plan.append(
                KbTargetSpec(
                    feed_key="epss:csv",
                    source=KbSource.EPSS.value,
                    scope="global",
                    interval_hours=_interval(
                        KbSource.EPSS.value, self._settings.enrichment_epss_sync_interval_hours
                    ),
                    extra={},
                )
            )
        return plan

    async def sync_all_due(
        self,
        *,
        sources: Sequence[KbSource] | None = None,
        force: bool = False,
        prune_unused: bool = True,
        max_targets: int = 25,
        now: datetime | None = None,
    ) -> list[KbSyncStepResult]:
        ts = now or datetime.now(UTC)
        cfg, scope = await self.get_effective_config_and_scope()
        plan = self.build_target_plan(cfg=cfg, scope=scope, sources_filter=sources)[:max_targets]
        results: list[KbSyncStepResult] = []
        epss_store_all = (
            bool(cfg.epss_store_all) if cfg is not None else self._settings.kb_epss_store_all
        )
        should_prune = prune_unused and (
            bool(cfg.prune_unused_ranges)
            if cfg is not None
            else self._settings.kb_prune_unused_ranges
        )

        # Enforce Neon Free / small-DB size guard before ingesting new batches.
        db_bytes = await self._repo.get_database_size_bytes()
        guard = evaluate_db_size_guard(
            used_bytes=db_bytes,
            limit_bytes=self._settings.kb_db_size_limit_mb * 1024 * 1024,
            warn_pct=self._settings.kb_db_warn_percent,
            block_pct=self._settings.kb_db_block_percent,
        )
        if guard.ingestion_blocked:
            logger.warning(
                "kb_sync.blocked_db_size_guard",
                extra={"usage_pct": guard.usage_pct, "used_mb": guard.used_mb},
            )
            if should_prune:
                await self._repo.prune_rejected_and_superseded_advisories(
                    active_ecosystems=scope.normalized_ecosystems,
                    active_distros=scope.active_distros,
                )
            return [
                KbSyncStepResult(
                    feed_key=t.feed_key,
                    source=t.source,
                    scope=t.scope,
                    status=KbSyncStatus.SKIPPED_INACTIVE,
                    error_message=guard.warning_message,
                )
                for t in plan
            ]
        if guard.status == "warning":
            logger.warning(
                "kb_sync.db_size_warning",
                extra={"usage_pct": guard.usage_pct, "used_mb": guard.used_mb},
            )

        for target in plan:
            step = await self._sync_single_target(
                target=target,
                scope=scope,
                epss_store_all=epss_store_all,
                force=force,
                now=ts,
            )
            results.append(step)

        if should_prune:
            prune_counts = await self._repo.prune_rejected_and_superseded_advisories(
                active_ecosystems=scope.normalized_ecosystems,
                active_distros=scope.active_distros,
            )
            total_pruned = sum(prune_counts.values())
            if total_pruned > 0 and results:
                results[-1].ranges_pruned = total_pruned

        if self._matching_repo is not None and sum(r.items_upserted for r in results) > 0:
            await self._matching_repo.mark_all_tenants_pending_rematch(
                trigger_type="kb_update",
                kb_watermark_at=ts,
            )

        return results

    async def _sync_single_target(
        self,
        *,
        target: KbTargetSpec,
        scope: EffectiveKbScope,
        epss_store_all: bool,
        force: bool,
        now: datetime,
    ) -> KbSyncStepResult:
        locked = await self._repo.try_acquire_kb_lock(target.feed_key)
        if not locked:
            return KbSyncStepResult(
                feed_key=target.feed_key,
                source=target.source,
                scope=target.scope,
                status=KbSyncStatus.SKIPPED_INACTIVE,
                error_message="Advisory lock held by concurrent worker.",
            )

        state = await self._repo.get_or_create_sync_state(
            feed_key=target.feed_key,
            source=target.source,
            scope=target.scope,
        )
        if not force:
            if state.next_retry_at is not None and state.next_retry_at > now:
                return KbSyncStepResult(
                    feed_key=target.feed_key,
                    source=target.source,
                    scope=target.scope,
                    status=KbSyncStatus.NOT_MODIFIED,
                    not_modified=True,
                    next_retry_at=state.next_retry_at,
                )
            if state.last_success_at is not None and (now - state.last_success_at) < timedelta(
                hours=target.interval_hours
            ):
                return KbSyncStepResult(
                    feed_key=target.feed_key,
                    source=target.source,
                    scope=target.scope,
                    status=KbSyncStatus.NOT_MODIFIED,
                    not_modified=True,
                )

        state.status = KbSyncStatus.RUNNING.value
        state.last_sync_at = now
        await self._repo.save_sync_state(state)

        try:
            outcome = await self._execute_target_fetch(
                target=target,
                state=state,
                scope=scope,
                epss_store_all=epss_store_all,
                now=now,
            )
            state.status = (
                KbSyncStatus.NOT_MODIFIED.value
                if outcome.not_modified
                else KbSyncStatus.COMPLETED.value
            )
            state.last_success_at = now
            state.items_processed = outcome.items_processed
            state.items_upserted = outcome.items_upserted
            state.records_malformed = outcome.records_malformed
            state.records_duplicate = outcome.records_duplicate
            state.consecutive_failures = 0
            state.next_retry_at = None
            state.last_error = None
            await self._repo.save_sync_state(state)
            await self._repo.resolve_open_alerts(feed_key=target.feed_key, now=now)
            return outcome
        except Exception as exc:
            err_msg = str(exc).strip()[:1000] or type(exc).__name__
            failures = int(state.consecutive_failures or 0) + 1
            retry_at = now + _compute_kb_backoff(
                failures,
                base_minutes=self._settings.scheduler_backoff_base_minutes,
                max_hours=self._settings.scheduler_backoff_max_hours,
            )
            state.status = KbSyncStatus.FAILED.value
            state.consecutive_failures = failures
            state.next_retry_at = retry_at
            state.last_error = err_msg
            await self._repo.save_sync_state(state)

            alert_raised = False
            threshold = max(1, int(self._settings.kb_failure_alert_threshold))
            if failures >= threshold:
                await self._repo.upsert_open_alert(
                    feed_key=target.feed_key,
                    source=target.source,
                    consecutive_failures=failures,
                    message=(
                        f"Vulnerability KB feed '{target.feed_key}' failed {failures} consecutive "
                        f"sync attempts: {err_msg}. Next retry at {retry_at.isoformat()}."
                    ),
                    details={"scope": target.scope, "next_retry_at": retry_at.isoformat()},
                    now=now,
                )
                alert_raised = True

            logger.warning(
                "KB feed sync failed",
                extra={"feed_key": target.feed_key, "failures": failures, "error": err_msg},
            )
            return KbSyncStepResult(
                feed_key=target.feed_key,
                source=target.source,
                scope=target.scope,
                status=KbSyncStatus.FAILED,
                alert_raised=alert_raised,
                next_retry_at=retry_at,
                error_message=err_msg,
            )

    async def _persist_batch(
        self,
        *,
        target: KbTargetSpec,
        batch: ParseBatchResult,
        now: datetime,
    ) -> KbSyncStepResult:
        upserted = await self._repo.upsert_normalized_advisories(
            batch.advisories,
            drop_raw_payloads=self._settings.kb_drop_raw_payloads,
            now=now,
        )
        return KbSyncStepResult(
            feed_key=target.feed_key,
            source=target.source,
            scope=target.scope,
            status=KbSyncStatus.COMPLETED,
            items_processed=len(batch.advisories) + batch.malformed_count + batch.duplicate_count,
            items_upserted=upserted,
            records_malformed=batch.malformed_count,
            records_duplicate=batch.duplicate_count,
        )

    async def _execute_target_fetch(
        self,
        *,
        target: KbTargetSpec,
        state: KbSyncState,
        scope: EffectiveKbScope,
        epss_store_all: bool,
        now: datetime,
    ) -> KbSyncStepResult:
        cursor = dict(state.cursor or {})
        max_decomp = self._settings.kb_max_decompressed_bytes

        if target.source == KbSource.CISA_KEV.value:
            resp = await self._http.fetch_bytes(
                source=target.source,
                url=CISA_KEV_URL,
                etag=state.etag,
                last_modified=state.last_modified,
            )
            if resp.not_modified:
                return KbSyncStepResult(
                    feed_key=target.feed_key,
                    source=target.source,
                    scope=target.scope,
                    status=KbSyncStatus.NOT_MODIFIED,
                    not_modified=True,
                )
            payload = json.loads(resp.content.decode("utf-8"))
            batch = parse_cisa_kev_payload(
                payload, feed_key=target.feed_key, source_url=CISA_KEV_URL, fetched_at=now
            )
            state.etag = resp.etag
            state.last_modified = resp.last_modified
            state.cursor = {**cursor, **batch.feed_metadata}
            return await self._persist_batch(target=target, batch=batch, now=now)

        if target.source == KbSource.EPSS.value:
            resp = await self._http.fetch_bytes(
                source=target.source,
                url=EPSS_BULK_CSV_URL,
                etag=state.etag,
                last_modified=state.last_modified,
                accept="application/gzip, text/csv, */*",
            )
            if resp.not_modified:
                return KbSyncStepResult(
                    feed_key=target.feed_key,
                    source=target.source,
                    scope=target.scope,
                    status=KbSyncStatus.NOT_MODIFIED,
                    not_modified=True,
                )
            scores, meta, malformed, duplicates = parse_epss_csv_bytes(
                resp.content,
                is_gzip=resp.content[:2] == b"\x1f\x8b",
                feed_key=target.feed_key,
                source_url=EPSS_BULK_CSV_URL,
                max_decompressed_bytes=max_decomp,
            )
            upserted = await self._repo.apply_epss_scores(
                scores_by_cve=scores,
                feed_key=target.feed_key,
                source_url=EPSS_BULK_CSV_URL,
                store_all=epss_store_all,
                now=now,
            )
            state.etag = resp.etag
            state.last_modified = resp.last_modified
            state.cursor = {**cursor, **meta}
            return KbSyncStepResult(
                feed_key=target.feed_key,
                source=target.source,
                scope=target.scope,
                status=KbSyncStatus.COMPLETED,
                items_processed=len(scores) + malformed + duplicates,
                items_upserted=upserted,
                records_malformed=malformed,
                records_duplicate=duplicates,
            )

        if target.source == KbSource.NVD.value:
            last_mod_raw = cursor.get("last_mod_end")
            mod_start = (
                parse_iso_datetime(last_mod_raw)
                if isinstance(last_mod_raw, str)
                else (now - timedelta(days=7))
            )
            assert mod_start is not None
            # NVD enforces <= 120 consecutive days per request window
            mod_end = min(now, mod_start + timedelta(days=119))
            start_index = int(cursor.get("start_index") or 0)
            resp = await self._http.fetch_bytes(
                source=target.source,
                url=NVD_CVE2_URL,
                params={
                    "lastModStartDate": mod_start.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000"),
                    "lastModEndDate": mod_end.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000"),
                    "startIndex": str(start_index),
                    "resultsPerPage": "200",
                },
            )
            payload = json.loads(resp.content.decode("utf-8"))
            batch = parse_nvd_cve_20_payload(
                payload, feed_key=target.feed_key, source_url=NVD_CVE2_URL, fetched_at=now
            )
            total_results = int(batch.feed_metadata.get("total_results") or 0)
            next_index = start_index + len(payload.get("vulnerabilities") or [])
            if next_index < total_results:
                state.cursor = {"last_mod_end": mod_start.isoformat(), "start_index": next_index}
            else:
                state.cursor = {"last_mod_end": mod_end.isoformat(), "start_index": 0}
            return await self._persist_batch(target=target, batch=batch, now=now)

        if target.source == KbSource.OSV.value:
            eco = str(target.extra["ecosystem"])
            csv_url = f"{OSV_BUCKET_BASE}{eco}/modified_id.csv"
            zip_url = f"{OSV_BUCKET_BASE}{eco}/all.zip"
            watermark_dt = (
                parse_iso_datetime(cursor.get("watermark"))
                if isinstance(cursor.get("watermark"), str)
                else None
            )
            csv_resp = await self._http.fetch_bytes(
                source=target.source,
                url=csv_url,
                etag=cursor.get("csv_etag"),
                last_modified=cursor.get("csv_last_modified"),
                accept="text/csv, text/plain",
            )
            if csv_resp.not_modified:
                return KbSyncStepResult(
                    feed_key=target.feed_key,
                    source=target.source,
                    scope=target.scope,
                    status=KbSyncStatus.NOT_MODIFIED,
                    not_modified=True,
                )
            mod_rows, csv_malformed = parse_osv_modified_csv(
                csv_resp.content.decode("utf-8", errors="replace"),
                since_watermark=watermark_dt,
            )
            if watermark_dt is not None and not mod_rows:
                state.cursor = {
                    **cursor,
                    "csv_etag": csv_resp.etag,
                    "csv_last_modified": csv_resp.last_modified,
                }
                return KbSyncStepResult(
                    feed_key=target.feed_key,
                    source=target.source,
                    scope=target.scope,
                    status=KbSyncStatus.NOT_MODIFIED,
                    not_modified=True,
                    records_malformed=csv_malformed,
                )
            zip_resp = await self._http.fetch_bytes(
                source=target.source,
                url=zip_url,
                etag=state.etag if watermark_dt is None else None,
                last_modified=state.last_modified if watermark_dt is None else None,
                accept="application/zip",
            )
            if zip_resp.not_modified:
                return KbSyncStepResult(
                    feed_key=target.feed_key,
                    source=target.source,
                    scope=target.scope,
                    status=KbSyncStatus.NOT_MODIFIED,
                    not_modified=True,
                )
            target_ids = (
                {p for _, p in mod_rows} if (watermark_dt is not None and mod_rows) else None
            )
            batch = parse_osv_zip_bytes(
                zip_resp.content,
                feed_key=target.feed_key,
                source_url=zip_url,
                allowed_ecosystems=scope.osv_ecosystems | scope.normalized_ecosystems,
                target_ids=target_ids,
                max_decompressed_bytes=max_decomp,
                fetched_at=now,
            )
            batch.malformed_count += csv_malformed
            new_watermark = mod_rows[-1][0].isoformat() if mod_rows else now.isoformat()
            state.etag = zip_resp.etag
            state.last_modified = zip_resp.last_modified
            state.cursor = {
                "watermark": new_watermark,
                "csv_etag": csv_resp.etag,
                "csv_last_modified": csv_resp.last_modified,
            }
            return await self._persist_batch(target=target, batch=batch, now=now)

        if target.source == KbSource.DEBIAN.value:
            resp = await self._http.fetch_bytes(
                source=target.source,
                url=DEBIAN_TRACKER_URL,
                etag=state.etag,
                last_modified=state.last_modified,
            )
            if resp.not_modified:
                return KbSyncStepResult(
                    feed_key=target.feed_key,
                    source=target.source,
                    scope=target.scope,
                    status=KbSyncStatus.NOT_MODIFIED,
                    not_modified=True,
                )
            payload = json.loads(resp.content.decode("utf-8"))
            batch = parse_debian_tracker_payload(
                payload,
                allowed_codenames=scope.debian_codenames,
                feed_key=target.feed_key,
                source_url=DEBIAN_TRACKER_URL,
                fetched_at=now,
            )
            state.etag = resp.etag
            state.last_modified = resp.last_modified
            return await self._persist_batch(target=target, batch=batch, now=now)

        if target.source == KbSource.UBUNTU.value:
            codename = str(target.extra["codename"])
            oval_url = f"https://security-metadata.canonical.com/oval/com.ubuntu.{codename}.usn.oval.xml.bz2"
            resp = await self._http.fetch_bytes(
                source=target.source,
                url=oval_url,
                etag=state.etag,
                last_modified=state.last_modified,
                accept="application/x-bzip2, application/xml, */*",
            )
            if resp.not_modified:
                return KbSyncStepResult(
                    feed_key=target.feed_key,
                    source=target.source,
                    scope=target.scope,
                    status=KbSyncStatus.NOT_MODIFIED,
                    not_modified=True,
                )
            batch = parse_ubuntu_oval_bytes(
                resp.content,
                codename=codename,
                is_bzip2=resp.content[:3] == b"BZh",
                feed_key=target.feed_key,
                source_url=oval_url,
                max_decompressed_bytes=max_decomp,
                fetched_at=now,
            )
            state.etag = resp.etag
            state.last_modified = resp.last_modified
            return await self._persist_batch(target=target, batch=batch, now=now)

        if target.source == KbSource.REDHAT.value:
            changes_url = urljoin(REDHAT_CSAF_BASE, "changes.csv")
            resp = await self._http.fetch_bytes(
                source=target.source,
                url=changes_url,
                etag=state.etag,
                last_modified=state.last_modified,
                accept="text/csv, text/plain",
            )
            if resp.not_modified:
                return KbSyncStepResult(
                    feed_key=target.feed_key,
                    source=target.source,
                    scope=target.scope,
                    status=KbSyncStatus.NOT_MODIFIED,
                    not_modified=True,
                )
            wm = (
                parse_iso_datetime(cursor.get("watermark"))
                if isinstance(cursor.get("watermark"), str)
                else None
            )
            entries, csv_malformed = parse_csaf_changes_csv(
                resp.content.decode("utf-8", errors="replace"),
                since_watermark=wm,
            )
            combined = ParseBatchResult(malformed_count=csv_malformed)
            for _dt, rel_path in entries[-25:]:
                doc_url = urljoin(REDHAT_CSAF_BASE, rel_path)
                doc_resp = await self._http.fetch_bytes(source=target.source, url=doc_url)
                sub = parse_csaf_v2_payload(
                    json.loads(doc_resp.content.decode("utf-8")),
                    vendor_source="redhat",
                    allowed_major_versions=scope.redhat_majors,
                    feed_key=target.feed_key,
                    source_url=doc_url,
                    fetched_at=now,
                )
                combined.advisories.extend(sub.advisories)
                combined.malformed_count += sub.malformed_count
                combined.duplicate_count += sub.duplicate_count
            state.etag = resp.etag
            state.last_modified = resp.last_modified
            if entries:
                state.cursor = {"watermark": entries[-1][0].isoformat()}
            return await self._persist_batch(target=target, batch=combined, now=now)

        if target.source == KbSource.ROCKY.value:
            resp = await self._http.fetch_bytes(
                source=target.source,
                url=ROCKY_CSAF_LIST_URL,
                etag=state.etag,
                last_modified=state.last_modified,
            )
            if resp.not_modified:
                return KbSyncStepResult(
                    feed_key=target.feed_key,
                    source=target.source,
                    scope=target.scope,
                    status=KbSyncStatus.NOT_MODIFIED,
                    not_modified=True,
                )
            payload = json.loads(resp.content.decode("utf-8"))
            docs = payload if isinstance(payload, list) else payload.get("advisories") or [payload]
            combined = ParseBatchResult()
            for doc in docs:
                sub = parse_csaf_v2_payload(
                    doc,
                    vendor_source="rocky",
                    allowed_major_versions=scope.rocky_majors,
                    feed_key=target.feed_key,
                    source_url=ROCKY_CSAF_LIST_URL,
                    fetched_at=now,
                )
                combined.advisories.extend(sub.advisories)
                combined.malformed_count += sub.malformed_count
                combined.duplicate_count += sub.duplicate_count
            state.etag = resp.etag
            state.last_modified = resp.last_modified
            return await self._persist_batch(target=target, batch=combined, now=now)

        if target.source == KbSource.ALPINE.value:
            branch = str(target.extra["branch"])
            lu_resp = await self._http.fetch_bytes(
                source=target.source,
                url=ALPINE_LAST_UPDATE_URL,
                etag=cursor.get("last_update_etag"),
                last_modified=cursor.get("last_update_modified"),
                accept="text/plain",
            )
            lu_token = (
                lu_resp.content.decode("utf-8", errors="replace").strip()
                if not lu_resp.not_modified
                else None
            )
            if lu_resp.not_modified or (lu_token and lu_token == cursor.get("last_update_token")):
                return KbSyncStepResult(
                    feed_key=target.feed_key,
                    source=target.source,
                    scope=target.scope,
                    status=KbSyncStatus.NOT_MODIFIED,
                    not_modified=True,
                )
            combined = ParseBatchResult()
            for repo_name in ("main", "community"):
                repo_url = f"https://secdb.alpinelinux.org/v{branch}/{repo_name}.json"
                r_resp = await self._http.fetch_bytes(source=target.source, url=repo_url)
                sub = parse_alpine_secdb_payload(
                    json.loads(r_resp.content.decode("utf-8")),
                    allowed_branches=scope.alpine_branches,
                    feed_key=target.feed_key,
                    source_url=repo_url,
                    fetched_at=now,
                )
                combined.advisories.extend(sub.advisories)
                combined.malformed_count += sub.malformed_count
                combined.duplicate_count += sub.duplicate_count
            state.etag = lu_resp.etag
            state.last_modified = lu_resp.last_modified
            if lu_token:
                state.cursor = {
                    "last_update_token": lu_token,
                    "last_update_etag": lu_resp.etag,
                    "last_update_modified": lu_resp.last_modified,
                }
            return await self._persist_batch(target=target, batch=combined, now=now)

        if target.source == KbSource.MSRC.value:
            idx_resp = await self._http.fetch_bytes(
                source=target.source,
                url=MSRC_UPDATES_URL,
                etag=state.etag,
                last_modified=state.last_modified,
                accept="application/json",
            )
            if idx_resp.not_modified:
                return KbSyncStepResult(
                    feed_key=target.feed_key,
                    source=target.source,
                    scope=target.scope,
                    status=KbSyncStatus.NOT_MODIFIED,
                    not_modified=True,
                )
            raw_idx = idx_resp.content.decode("utf-8").strip()
            if not raw_idx:
                raise ValueError("MSRC updates index returned an empty response body.")
            wm = (
                parse_iso_datetime(cursor.get("last_release_date"))
                if isinstance(cursor.get("last_release_date"), str)
                else None
            )
            releases, idx_malformed = parse_msrc_updates_index(
                json.loads(raw_idx),
                since_modified=wm,
            )
            combined = ParseBatchResult(malformed_count=idx_malformed)
            # Fetch up to the 2 most recent releases on initial sync (wm is None) so a tiny
            # mid-month advisory doesn't mask the preceding monthly Patch Tuesday CVRF document,
            # and only the newest release on subsequent incremental syncs.
            msrc_batch = releases[-2:] if wm is None else releases[-1:]
            for rel in msrc_batch:
                cvrf_url = str(rel["cvrf_url"])
                doc_resp = await self._http.fetch_bytes(
                    source=target.source,
                    url=cvrf_url,
                    accept="application/json",
                )
                raw_doc = doc_resp.content.decode("utf-8").strip()
                if not raw_doc:
                    combined.malformed_count += 1
                    continue
                sub = parse_msrc_cvrf_json(
                    json.loads(raw_doc),
                    allowed_windows_distros=frozenset(
                        target.extra.get("windows_distros") or ("windows",)
                    ),
                    feed_key=target.feed_key,
                    source_url=cvrf_url,
                    fetched_at=now,
                )
                combined.advisories.extend(sub.advisories)
                combined.malformed_count += sub.malformed_count
                combined.duplicate_count += sub.duplicate_count
            state.etag = idx_resp.etag
            state.last_modified = idx_resp.last_modified
            if releases:
                newest = releases[-1]
                wm_dt = newest.get("current_release_date") or newest.get("initial_release_date")
                if wm_dt is not None:
                    state.cursor = {
                        "last_release_date": wm_dt.isoformat(),
                        "last_release_id": str(newest.get("id") or ""),
                    }
            return await self._persist_batch(target=target, batch=combined, now=now)

        return KbSyncStepResult(
            feed_key=target.feed_key,
            source=target.source,
            scope=target.scope,
            status=KbSyncStatus.SKIPPED_INACTIVE,
        )


class KbQueryService:
    """API-facing KB status, configuration, alert management, and normalized advisory search service."""

    def __init__(
        self,
        *,
        kb_repo: KbRepository,
        audit_repo: Any,
        settings: Settings,
        sync_service: KbFeedSyncService | None = None,
    ) -> None:
        self._repo = kb_repo
        self._audit = audit_repo
        self._settings = settings
        self._sync = sync_service or KbFeedSyncService(kb_repo=kb_repo, settings=settings)

    async def get_config(self) -> KbIngestionConfigResponse:
        cfg, scope = await self._sync.get_effective_config_and_scope()
        return KbIngestionConfigResponse(
            auto_discover_from_inventory=(
                bool(cfg.auto_discover_from_inventory)
                if cfg is not None
                else self._settings.kb_auto_discover_from_inventory
            ),
            enabled_sources=(
                list(cfg.enabled_sources)
                if cfg is not None and cfg.enabled_sources
                else list(self._settings.kb_enabled_sources)
            ),
            configured_ecosystems=(
                list(cfg.configured_ecosystems)
                if cfg is not None
                else list(self._settings.kb_enabled_ecosystems)
            ),
            configured_distros=(
                list(cfg.configured_distros)
                if cfg is not None
                else list(self._settings.kb_enabled_distros)
            ),
            prune_unused_ranges=(
                bool(cfg.prune_unused_ranges)
                if cfg is not None
                else self._settings.kb_prune_unused_ranges
            ),
            epss_store_all=(
                bool(cfg.epss_store_all) if cfg is not None else self._settings.kb_epss_store_all
            ),
            source_intervals_hours=(dict(cfg.source_intervals_hours) if cfg is not None else {}),
            effective_scope=_scope_to_response(scope),
        )

    async def update_config(
        self,
        *,
        payload: KbIngestionConfigUpdateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> KbIngestionConfigResponse:
        await self._repo.upsert_ingestion_config(
            auto_discover_from_inventory=payload.auto_discover_from_inventory,
            enabled_sources=[s.value for s in payload.enabled_sources],
            configured_ecosystems=payload.configured_ecosystems,
            configured_distros=payload.configured_distros,
            prune_unused_ranges=payload.prune_unused_ranges,
            epss_store_all=payload.epss_store_all,
            source_intervals_hours=payload.source_intervals_hours,
            updated_by_user_id=principal.user_id,
        )
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="kb.config_updated",
            target_type="kb_ingestion_config",
            target_id="default",
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details=redact_sensitive_dict(payload.model_dump(mode="json")),
        )
        return await self.get_config()

    async def get_tenant_config(self, *, tenant_id: UUID) -> TenantKbConfigResponse:
        row = await self._repo.get_tenant_kb_config(tenant_id=tenant_id)
        if row is None:
            return TenantKbConfigResponse(tenant_id=tenant_id)
        return TenantKbConfigResponse(
            tenant_id=row.tenant_id,
            pinned_ecosystems=list(row.pinned_ecosystems or []),
            pinned_distros=list(row.pinned_distros or []),
            disabled_sources=list(row.disabled_sources or []),
            updated_at=row.updated_at,
        )

    async def update_tenant_config(
        self,
        *,
        payload: TenantKbConfigUpdateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> TenantKbConfigResponse:
        row = await self._repo.upsert_tenant_kb_config(
            tenant_id=principal.tenant_id,
            pinned_ecosystems=payload.pinned_ecosystems,
            pinned_distros=payload.pinned_distros,
            disabled_sources=[s.value for s in payload.disabled_sources],
            updated_by_user_id=principal.user_id,
        )
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="kb.tenant_config_updated",
            target_type="tenant_kb_config",
            target_id=str(principal.tenant_id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details=redact_sensitive_dict(payload.model_dump(mode="json")),
        )
        return TenantKbConfigResponse(
            tenant_id=row.tenant_id,
            pinned_ecosystems=list(row.pinned_ecosystems or []),
            pinned_distros=list(row.pinned_distros or []),
            disabled_sources=list(row.disabled_sources or []),
            updated_at=row.updated_at,
        )

    async def list_sync_states(self) -> list[KbSyncStateResponse]:
        states = await self._repo.list_sync_states()
        return [_state_to_response(s) for s in states]

    async def get_freshness_report(self, *, now: datetime | None = None) -> KbFreshnessResponse:
        ts = now or datetime.now(UTC)
        sync_service = self._sync or KbFeedSyncService(kb_repo=self._repo, settings=self._settings)
        cfg, scope = await sync_service.get_effective_config_and_scope()
        overrides = dict(cfg.source_intervals_hours) if cfg and cfg.source_intervals_hours else {}

        db_bytes = await self._repo.get_database_size_bytes()
        guard = evaluate_db_size_guard(
            used_bytes=db_bytes,
            limit_bytes=self._settings.kb_db_size_limit_mb * 1024 * 1024,
            warn_pct=self._settings.kb_db_warn_percent,
            block_pct=self._settings.kb_db_block_percent,
        )
        adv_count, rng_count, kb_bytes, per_feed = await self._repo.get_kb_storage_metrics()
        states = await self._repo.list_sync_states()

        feed_items: list[KbFeedFreshnessItemResponse] = []
        for st in states:
            stored_count, stored_bytes = per_feed.get(st.feed_key, (int(st.items_upserted or 0), 0))
            item = evaluate_feed_freshness(
                feed_key=st.feed_key,
                source=st.source,
                scope=st.scope,
                status=st.status,
                last_sync_at=st.last_sync_at,
                last_success_at=st.last_success_at,
                expected_interval_hours=overrides.get(st.source),
                record_count=stored_count,
                stored_bytes=stored_bytes,
                consecutive_failures=int(st.consecutive_failures or 0),
                failure_alert_threshold=self._settings.kb_failure_alert_threshold,
                now=ts,
            )
            feed_items.append(
                KbFeedFreshnessItemResponse(
                    feed_key=item.feed_key,
                    source=item.source,
                    scope=item.scope,
                    status=item.status,
                    freshness_status=item.freshness_status,
                    last_sync_at=item.last_sync_at,
                    last_success_at=item.last_success_at,
                    expected_interval_hours=item.expected_interval_hours,
                    lag_hours=item.lag_hours,
                    record_count=item.record_count,
                    stored_bytes=item.stored_bytes,
                    consecutive_failures=item.consecutive_failures,
                    is_stale=item.is_stale,
                    alert_message=item.alert_message,
                )
            )

        stale_count = sum(1 for f in feed_items if f.is_stale)
        return KbFreshnessResponse(
            generated_at=ts,
            db_guard=KbDbSizeGuardResponse(
                used_bytes=guard.used_bytes,
                limit_bytes=guard.limit_bytes,
                used_mb=guard.used_mb,
                limit_mb=guard.limit_mb,
                usage_pct=guard.usage_pct,
                warn_pct=guard.warn_pct,
                block_pct=guard.block_pct,
                status=guard.status,
                ingestion_blocked=guard.ingestion_blocked,
                warning_message=guard.warning_message,
            ),
            auto_discover_from_inventory=(
                bool(cfg.auto_discover_from_inventory)
                if cfg is not None
                else self._settings.kb_auto_discover_from_inventory
            ),
            drop_raw_payloads=self._settings.kb_drop_raw_payloads,
            total_advisories=adv_count,
            total_package_ranges=rng_count,
            total_kb_bytes=kb_bytes,
            stale_feed_count=stale_count,
            feeds=feed_items,
            effective_scope=_scope_to_response(scope),
        )

    async def prune_storage(
        self,
        *,
        principal: Principal,
        ip_address: str | None = None,
    ) -> KbPruneResponse:
        sync_service = self._sync or KbFeedSyncService(kb_repo=self._repo, settings=self._settings)
        _cfg, scope = await sync_service.get_effective_config_and_scope()
        counts = await self._repo.prune_rejected_and_superseded_advisories(
            active_ecosystems=scope.normalized_ecosystems,
            active_distros=scope.active_distros,
        )
        db_bytes = await self._repo.get_database_size_bytes()
        guard = evaluate_db_size_guard(
            used_bytes=db_bytes,
            limit_bytes=self._settings.kb_db_size_limit_mb * 1024 * 1024,
            warn_pct=self._settings.kb_db_warn_percent,
            block_pct=self._settings.kb_db_block_percent,
        )
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="kb.storage_pruned",
            target_type="kb_storage",
            target_id="default",
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details=counts,
        )
        return KbPruneResponse(
            unused_ranges_pruned=counts["unused_ranges_pruned"],
            rejected_pruned=counts["rejected_pruned"],
            superseded_pruned=counts["superseded_pruned"],
            orphaned_pruned=counts["orphaned_pruned"],
            db_guard=KbDbSizeGuardResponse(
                used_bytes=guard.used_bytes,
                limit_bytes=guard.limit_bytes,
                used_mb=guard.used_mb,
                limit_mb=guard.limit_mb,
                usage_pct=guard.usage_pct,
                warn_pct=guard.warn_pct,
                block_pct=guard.block_pct,
                status=guard.status,
                ingestion_blocked=guard.ingestion_blocked,
                warning_message=guard.warning_message,
            ),
        )

    async def trigger_sync(
        self,
        *,
        sources: Sequence[KbSource] | None,
        force: bool,
        prune_unused: bool,
        principal: Principal,
        ip_address: str | None = None,
    ) -> list[KbSyncStepResult]:
        results = await self._sync.sync_all_due(
            sources=sources,
            force=force,
            prune_unused=prune_unused,
        )
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="kb.sync_triggered",
            target_type="kb_sync",
            target_id=",".join(r.feed_key for r in results) or "none",
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "force": force,
                "prune_unused": prune_unused,
                "steps": [r.model_dump(mode="json") for r in results],
            },
        )
        return results

    async def list_alerts(
        self,
        *,
        status_filter: KbAlertStatus | None = None,
        limit: int = 50,
    ) -> KbSyncAlertListResponse:
        alerts, total, open_count = await self._repo.list_sync_alerts(
            status_filter=status_filter,
            limit=limit,
        )
        return KbSyncAlertListResponse(
            items=[_alert_to_response(a) for a in alerts],
            total=total,
            open_count=open_count,
        )

    async def acknowledge_alert(
        self,
        *,
        alert_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> KbSyncAlertResponse:
        alert = await self._repo.acknowledge_sync_alert(
            alert_id=alert_id,
            user_id=principal.user_id,
            now=datetime.now(UTC),
        )
        if alert is None:
            raise NotFoundError("KB sync alert was not found.")
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="kb.alert_acknowledged",
            target_type="kb_sync_alert",
            target_id=str(alert.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={"feed_key": alert.feed_key, "source": alert.source},
        )
        return _alert_to_response(alert)

    async def search_advisories(
        self,
        *,
        search: str | None = None,
        source: str | None = None,
        ecosystem: str | None = None,
        severity: str | None = None,
        is_kev: bool | None = None,
        limit: int = 50,
    ) -> KbAdvisoryListResponse:
        rows, total = await self._repo.search_advisories(
            search=search,
            source=source,
            ecosystem=ecosystem,
            severity=severity,
            is_kev=is_kev,
            limit=limit,
        )
        return KbAdvisoryListResponse(
            items=[
                KbAdvisorySummaryResponse(
                    id=adv.id,
                    advisory_id=adv.advisory_id,
                    aliases=list(adv.aliases or []),
                    cve_ids=list(adv.cve_ids or []),
                    title=adv.title,
                    summary=adv.summary,
                    severity=adv.severity,
                    cvss_score=adv.cvss_score,
                    cvss_vector=adv.cvss_vector,
                    cvss_version=getattr(adv, "cvss_version", None),
                    cvss_source=getattr(adv, "cvss_source", None),
                    cvss_retrieved_at=getattr(adv, "cvss_retrieved_at", None),
                    cvss_status=str(
                        getattr(
                            adv,
                            "cvss_status",
                            "scored" if adv.cvss_score is not None else "pending",
                        )
                    ),
                    cvss_display=format_cvss_display(
                        adv.cvss_score, getattr(adv, "cvss_status", None)
                    ),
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
                    kev_date_added=adv.kev_date_added,
                    kev_due_date=adv.kev_due_date,
                    kev_ransomware_use=adv.kev_ransomware_use,
                    published_at=adv.published_at,
                    modified_at=adv.modified_at,
                    source=adv.source,
                    references=list(adv.references or []),
                    affected_range_count=range_count,
                    provenance_sources=prov_sources,
                )
                for adv, range_count, prov_sources in rows
            ],
            total=total,
        )

    async def get_advisory_detail(self, *, advisory_id: str) -> KbAdvisoryDetailResponse:
        found = await self._repo.get_advisory_detail(advisory_id_or_uuid=advisory_id)
        if found is None:
            raise NotFoundError(f"KB advisory '{advisory_id}' was not found.")
        adv, ranges, provs = found
        return KbAdvisoryDetailResponse(
            id=adv.id,
            advisory_id=adv.advisory_id,
            aliases=list(adv.aliases or []),
            cve_ids=list(adv.cve_ids or []),
            title=adv.title,
            summary=adv.summary,
            severity=adv.severity,
            cvss_score=adv.cvss_score,
            cvss_vector=adv.cvss_vector,
            cvss_version=getattr(adv, "cvss_version", None),
            cvss_source=getattr(adv, "cvss_source", None),
            cvss_retrieved_at=getattr(adv, "cvss_retrieved_at", None),
            cvss_status=str(
                getattr(adv, "cvss_status", "scored" if adv.cvss_score is not None else "pending")
            ),
            cvss_display=format_cvss_display(adv.cvss_score, getattr(adv, "cvss_status", None)),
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
            kev_date_added=adv.kev_date_added,
            kev_due_date=adv.kev_due_date,
            kev_ransomware_use=adv.kev_ransomware_use,
            published_at=adv.published_at,
            modified_at=adv.modified_at,
            source=adv.source,
            references=list(adv.references or []),
            affected_range_count=len(ranges),
            provenance_sources=list(dict.fromkeys(p.source for p in provs)),
            affected_packages=[
                KbAffectedPackageResponse(
                    id=r.id,
                    ecosystem=r.ecosystem,
                    distro=r.distro,
                    package_name=r.package_name,
                    package_arch=r.package_arch,
                    range_type=r.range_type,  # type: ignore[arg-type]
                    introduced_version=r.introduced_version,
                    fixed_version=r.fixed_version,
                    last_affected_version=r.last_affected_version,
                    status=r.status,  # type: ignore[arg-type]
                    kb_article_ids=list(r.kb_article_ids or []),
                    target_products=list(r.target_products or []),
                )
                for r in ranges
            ],
            provenance=[
                KbProvenanceResponse(
                    id=p.id,
                    source=p.source,  # type: ignore[arg-type]
                    source_record_id=p.source_record_id,
                    feed_key=p.feed_key,
                    source_url=p.source_url,
                    source_license=p.source_license,
                    payload_sha256=p.payload_sha256,
                    source_published_at=p.source_published_at,
                    source_modified_at=p.source_modified_at,
                    fetched_at=p.fetched_at,
                )
                for p in provs
            ],
        )
