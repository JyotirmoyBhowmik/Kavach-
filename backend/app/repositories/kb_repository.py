from __future__ import annotations

import hashlib
from collections.abc import Sequence
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import delete, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent import Agent, AgentStatus
from app.models.agent_inventory import AssetPackage
from app.models.knowledge_base import (
    KbAdvisory,
    KbAdvisoryProvenance,
    KbAffectedPackage,
    KbAlertStatus,
    KbIngestionConfig,
    KbSyncAlert,
    KbSyncState,
    KbSyncStatus,
    TenantKbConfig,
)
from app.models.scan import Vulnerability
from app.services.cvss import should_replace_cvss
from app.services.kb.storage_guard import (
    compact_advisory_for_storage,
    select_records_to_prune,
)
from app.services.kb.types import (
    NormalizedAdvisory,
    NormalizedAffectedRange,
    sanitize_http_urls,
)


def kb_advisory_lock_key(feed_key: str) -> int:
    """Derive a deterministic signed 64-bit PostgreSQL advisory lock key for a KB feed."""
    digest = hashlib.sha256(f"kavach:kb-sync:{feed_key}".encode()).digest()
    return int.from_bytes(digest[:8], byteorder="big", signed=True)


class KbRepository:
    """Persistence layer for normalized vulnerability KB advisories, ranges, provenance, state, and alerts."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def try_acquire_kb_lock(self, feed_key: str) -> bool:
        """Acquire a transaction-scoped PostgreSQL advisory lock (PgBouncer-safe) for a KB feed."""
        lock_key = kb_advisory_lock_key(feed_key)
        res = await self._session.execute(
            text("SELECT pg_try_advisory_xact_lock(:lock_key)"),
            {"lock_key": lock_key},
        )
        return bool(res.scalar())

    async def discover_active_inventory_targets(
        self,
    ) -> tuple[list[str], list[tuple[str, str, str]], list[str], list[str]]:
        """Inspect distinct ecosystems & agent OS distributions used across active tenants."""
        eco_rows = (
            (await self._session.execute(select(func.distinct(AssetPackage.ecosystem))))
            .scalars()
            .all()
        )
        ecosystems = sorted({str(e).strip().lower() for e in eco_rows if e and str(e).strip()})

        agent_rows = (
            await self._session.execute(
                select(
                    Agent.os_family,
                    Agent.os_name,
                    Agent.os_version,
                )
                .where(Agent.status.in_([AgentStatus.ACTIVE.value, AgentStatus.OFFLINE.value]))
                .distinct()
            )
        ).all()
        os_tuples = [
            (str(fam or ""), str(name or ""), str(ver or "")) for fam, name, ver in agent_rows
        ]

        pinned_ecos: set[str] = set()
        pinned_distros: set[str] = set()
        tenant_cfgs = (await self._session.execute(select(TenantKbConfig))).scalars().all()
        for cfg in tenant_cfgs:
            for e in cfg.pinned_ecosystems or []:
                if isinstance(e, str) and e.strip():
                    pinned_ecos.add(e.strip())
            for d in cfg.pinned_distros or []:
                if isinstance(d, str) and d.strip():
                    pinned_distros.add(d.strip())

        return ecosystems, os_tuples, sorted(pinned_ecos), sorted(pinned_distros)

    async def get_ingestion_config(self) -> KbIngestionConfig | None:
        return await self._session.get(KbIngestionConfig, "default")

    async def upsert_ingestion_config(
        self,
        *,
        auto_discover_from_inventory: bool,
        enabled_sources: Sequence[str],
        configured_ecosystems: Sequence[str],
        configured_distros: Sequence[str],
        prune_unused_ranges: bool,
        epss_store_all: bool,
        source_intervals_hours: dict[str, int],
        updated_by_user_id: UUID | None,
    ) -> KbIngestionConfig:
        row = await self._session.get(KbIngestionConfig, "default")
        now = datetime.now(UTC)
        if row is None:
            row = KbIngestionConfig(
                config_key="default",
                auto_discover_from_inventory=auto_discover_from_inventory,
                enabled_sources=list(dict.fromkeys(enabled_sources)),
                configured_ecosystems=list(
                    dict.fromkeys(e.strip() for e in configured_ecosystems if e.strip())
                ),
                configured_distros=list(
                    dict.fromkeys(d.strip() for d in configured_distros if d.strip())
                ),
                prune_unused_ranges=prune_unused_ranges,
                epss_store_all=epss_store_all,
                source_intervals_hours=dict(source_intervals_hours),
                updated_by_user_id=updated_by_user_id,
            )
            self._session.add(row)
        else:
            row.auto_discover_from_inventory = auto_discover_from_inventory
            row.enabled_sources = list(dict.fromkeys(enabled_sources))
            row.configured_ecosystems = list(
                dict.fromkeys(e.strip() for e in configured_ecosystems if e.strip())
            )
            row.configured_distros = list(
                dict.fromkeys(d.strip() for d in configured_distros if d.strip())
            )
            row.prune_unused_ranges = prune_unused_ranges
            row.epss_store_all = epss_store_all
            row.source_intervals_hours = dict(source_intervals_hours)
            row.updated_by_user_id = updated_by_user_id
            row.updated_at = now
            self._session.add(row)
        await self._session.flush()
        return row

    async def get_tenant_kb_config(self, *, tenant_id: UUID) -> TenantKbConfig | None:
        stmt = select(TenantKbConfig).where(TenantKbConfig.tenant_id == tenant_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def upsert_tenant_kb_config(
        self,
        *,
        tenant_id: UUID,
        pinned_ecosystems: Sequence[str],
        pinned_distros: Sequence[str],
        disabled_sources: Sequence[str],
        updated_by_user_id: UUID | None,
    ) -> TenantKbConfig:
        row = await self.get_tenant_kb_config(tenant_id=tenant_id)
        now = datetime.now(UTC)
        if row is None:
            row = TenantKbConfig(
                tenant_id=tenant_id,
                pinned_ecosystems=list(
                    dict.fromkeys(e.strip() for e in pinned_ecosystems if e.strip())
                ),
                pinned_distros=list(dict.fromkeys(d.strip() for d in pinned_distros if d.strip())),
                disabled_sources=list(dict.fromkeys(disabled_sources)),
                updated_by_user_id=updated_by_user_id,
            )
            self._session.add(row)
        else:
            row.pinned_ecosystems = list(
                dict.fromkeys(e.strip() for e in pinned_ecosystems if e.strip())
            )
            row.pinned_distros = list(dict.fromkeys(d.strip() for d in pinned_distros if d.strip()))
            row.disabled_sources = list(dict.fromkeys(disabled_sources))
            row.updated_by_user_id = updated_by_user_id
            row.updated_at = now
            self._session.add(row)
        await self._session.flush()
        return row

    async def get_or_create_sync_state(
        self,
        *,
        feed_key: str,
        source: str,
        scope: str = "global",
    ) -> KbSyncState:
        row = await self._session.get(KbSyncState, feed_key)
        if row is not None:
            return row
        row = KbSyncState(
            feed_key=feed_key,
            source=source,
            scope=scope,
            status=KbSyncStatus.IDLE.value,
            cursor={},
            items_processed=0,
            items_upserted=0,
            records_malformed=0,
            records_duplicate=0,
            consecutive_failures=0,
        )
        self._session.add(row)
        await self._session.flush()
        return row

    async def list_sync_states(self) -> list[KbSyncState]:
        stmt = select(KbSyncState).order_by(KbSyncState.feed_key.asc())
        return list((await self._session.execute(stmt)).scalars().all())

    async def save_sync_state(self, state: KbSyncState) -> KbSyncState:
        state.updated_at = datetime.now(UTC)
        self._session.add(state)
        await self._session.flush()
        return state

    async def upsert_normalized_advisories(
        self,
        advisories: Sequence[NormalizedAdvisory],
        *,
        drop_raw_payloads: bool = True,
        now: datetime | None = None,
    ) -> int:
        """Idempotently upsert normalized advisories, deduplicated affected ranges, and provenance."""
        if not advisories:
            return 0
        from uuid import uuid4

        ts = now or datetime.now(UTC)
        sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        compacted = [
            (
                compact_advisory_for_storage(raw_item, drop_raw_events=True, drop_raw_metadata=True)
                if drop_raw_payloads
                else raw_item
            )
            for raw_item in advisories
        ]

        # Prefetch all existing KbAdvisory rows in chunked IN clauses (eliminates N+1 SELECTs).
        adv_ids = list({item.advisory_id for item in compacted})
        existing_by_adv_id: dict[str, KbAdvisory] = {}
        chunk_size = 5000
        for i in range(0, len(adv_ids), chunk_size):
            chunk = adv_ids[i : i + chunk_size]
            found = (
                (
                    await self._session.execute(
                        select(KbAdvisory).where(KbAdvisory.advisory_id.in_(chunk))
                    )
                )
                .scalars()
                .all()
            )
            for existing_row in found:
                existing_by_adv_id[existing_row.advisory_id] = existing_row

        rows_for_items: list[tuple[KbAdvisory, NormalizedAdvisory]] = []
        for item in compacted:
            row = existing_by_adv_id.get(item.advisory_id)
            if row is None:
                row = KbAdvisory(
                    id=uuid4(),
                    advisory_id=item.advisory_id,
                    aliases=list(dict.fromkeys(item.aliases)),
                    cve_ids=list(dict.fromkeys(item.cve_ids)),
                    title=item.title[:300],
                    summary=item.summary,
                    severity=item.severity,
                    cvss_score=item.cvss_score,
                    cvss_vector=item.cvss_vector,
                    cvss_version=item.cvss_version,
                    cvss_source=item.cvss_source,
                    cvss_retrieved_at=item.cvss_retrieved_at,
                    cvss_status=item.cvss_status,
                    cvss_mismatch=item.cvss_mismatch,
                    cvss_calculated_score=item.cvss_calculated_score,
                    cvss_v4_score=item.cvss_v4_score,
                    cvss_v4_vector=item.cvss_v4_vector,
                    distro_severity=item.distro_severity,
                    distro_severity_source=item.distro_severity_source,
                    cwe=item.cwe,
                    epss_score=item.epss_score,
                    epss_percentile=item.epss_percentile,
                    is_kev=item.is_kev,
                    kev_date_added=item.kev_date_added,
                    kev_due_date=item.kev_due_date,
                    kev_ransomware_use=item.kev_ransomware_use,
                    published_at=item.published_at,
                    modified_at=item.modified_at,
                    source=item.source,
                    references=sanitize_http_urls(item.references),
                )
                self._session.add(row)
                existing_by_adv_id[item.advisory_id] = row
            else:
                merged_aliases = list(dict.fromkeys([*(row.aliases or []), *item.aliases]))
                merged_cves = list(dict.fromkeys([*(row.cve_ids or []), *item.cve_ids]))
                row.aliases = merged_aliases
                row.cve_ids = merged_cves
                if item.summary and (not row.summary or len(item.summary) > len(row.summary)):
                    row.summary = item.summary
                if item.title and (not row.title or row.title == row.advisory_id):
                    row.title = item.title[:300]
                if sev_rank.get(item.severity, 0) > sev_rank.get(row.severity, 0):
                    row.severity = item.severity
                if item.distro_severity and not row.distro_severity:
                    row.distro_severity = item.distro_severity
                    row.distro_severity_source = item.distro_severity_source
                if should_replace_cvss(
                    existing_source=row.cvss_source,
                    existing_score=row.cvss_score,
                    existing_status=row.cvss_status,
                    new_source=item.cvss_source or item.source,
                    new_score=item.cvss_score,
                    new_status=item.cvss_status,
                ):
                    row.cvss_score = item.cvss_score
                    row.cvss_vector = item.cvss_vector
                    row.cvss_version = item.cvss_version
                    row.cvss_source = item.cvss_source
                    row.cvss_retrieved_at = item.cvss_retrieved_at or ts
                    row.cvss_status = item.cvss_status
                    row.cvss_mismatch = item.cvss_mismatch
                    row.cvss_calculated_score = item.cvss_calculated_score
                if item.cvss_v4_score is not None and (
                    row.cvss_v4_score is None or item.source == "nvd"
                ):
                    row.cvss_v4_score = item.cvss_v4_score
                    row.cvss_v4_vector = item.cvss_v4_vector
                if item.cwe and not row.cwe:
                    row.cwe = item.cwe
                if item.epss_score is not None:
                    row.epss_score = item.epss_score
                    row.epss_percentile = item.epss_percentile
                if item.is_kev:
                    row.is_kev = True
                    row.kev_date_added = item.kev_date_added or row.kev_date_added
                    row.kev_due_date = item.kev_due_date or row.kev_due_date
                    row.kev_ransomware_use = item.kev_ransomware_use or row.kev_ransomware_use
                if item.published_at and (
                    not row.published_at or item.published_at < row.published_at
                ):
                    row.published_at = item.published_at
                if item.modified_at and (not row.modified_at or item.modified_at > row.modified_at):
                    row.modified_at = item.modified_at
                if item.references:
                    row.references = sanitize_http_urls([*(row.references or []), *item.references])
                row.updated_at = ts
                self._session.add(row)
            rows_for_items.append((row, item))

        # Single batched flush for all advisories before FK-dependent ranges/provenance.
        await self._session.flush()

        # Prefetch existing affected package ranges in chunked IN clauses to avoid N+1 selects/flushes.
        range_row_ids = list({row.id for row, item in rows_for_items if item.affected_ranges})
        existing_ranges: set[tuple[UUID, str]] = set()
        for i in range(0, len(range_row_ids), chunk_size):
            chunk_ids = range_row_ids[i : i + chunk_size]
            found_ranges = (
                await self._session.execute(
                    select(
                        KbAffectedPackage.advisory_row_id,
                        KbAffectedPackage.dedup_hash,
                    ).where(KbAffectedPackage.advisory_row_id.in_(chunk_ids))
                )
            ).all()
            for adv_id, d_hash in found_ranges:
                existing_ranges.add((adv_id, d_hash))

        # Prefetch existing provenance rows in chunked IN clauses.
        prov_row_ids = list({row.id for row, item in rows_for_items if item.provenance is not None})
        existing_prov: dict[tuple[UUID, str, str, str], KbAdvisoryProvenance] = {}
        for i in range(0, len(prov_row_ids), chunk_size):
            chunk_ids = prov_row_ids[i : i + chunk_size]
            found_prov = (
                (
                    await self._session.execute(
                        select(KbAdvisoryProvenance).where(
                            KbAdvisoryProvenance.advisory_row_id.in_(chunk_ids)
                        )
                    )
                )
                .scalars()
                .all()
            )
            for ep in found_prov:
                existing_prov[(ep.advisory_row_id, ep.source, ep.source_record_id, ep.feed_key)] = (
                    ep
                )

        for row, item in rows_for_items:
            for rng in item.affected_ranges:
                rkey = (row.id, rng.dedup_hash)
                if rkey in existing_ranges:
                    continue
                self._session.add(
                    KbAffectedPackage(
                        advisory_row_id=row.id,
                        ecosystem=rng.ecosystem,
                        distro=rng.distro,
                        package_name=rng.package_name,
                        package_arch=rng.package_arch,
                        range_type=rng.range_type,
                        introduced_version=rng.introduced_version,
                        fixed_version=rng.fixed_version,
                        last_affected_version=rng.last_affected_version,
                        status=rng.status,
                        kb_article_ids=list(rng.kb_article_ids),
                        target_products=list(rng.target_products),
                        raw_events=list(rng.raw_events),
                        dedup_hash=rng.dedup_hash,
                        created_at=ts,
                        updated_at=ts,
                    )
                )
                existing_ranges.add(rkey)
            prov = item.provenance
            if prov is not None:
                pkey = (row.id, prov.source, prov.source_record_id, prov.feed_key)
                existing = existing_prov.get(pkey)
                if existing is None:
                    new_prov = KbAdvisoryProvenance(
                        advisory_row_id=row.id,
                        source=prov.source,
                        source_record_id=prov.source_record_id,
                        feed_key=prov.feed_key,
                        source_url=prov.source_url,
                        source_license=prov.source_license,
                        payload_sha256=prov.payload_sha256,
                        source_published_at=prov.source_published_at,
                        source_modified_at=prov.source_modified_at,
                        fetched_at=prov.fetched_at,
                        raw_metadata=dict(prov.raw_metadata),
                        created_at=ts,
                        updated_at=ts,
                    )
                    self._session.add(new_prov)
                    existing_prov[pkey] = new_prov
                else:
                    existing.source_url = prov.source_url
                    existing.source_license = prov.source_license or existing.source_license
                    existing.payload_sha256 = prov.payload_sha256
                    existing.source_published_at = (
                        prov.source_published_at or existing.source_published_at
                    )
                    existing.source_modified_at = (
                        prov.source_modified_at or existing.source_modified_at
                    )
                    existing.fetched_at = prov.fetched_at
                    existing.raw_metadata = dict(prov.raw_metadata)
                    existing.updated_at = ts
                    self._session.add(existing)

        await self._session.flush()
        return len(rows_for_items)

    async def _upsert_ranges(
        self,
        *,
        advisory_row_id: UUID,
        ranges: Sequence[NormalizedAffectedRange],
        now: datetime,
    ) -> None:
        if not ranges:
            return
        existing_hashes = {
            row.dedup_hash: row
            for row in (
                await self._session.execute(
                    select(KbAffectedPackage).where(
                        KbAffectedPackage.advisory_row_id == advisory_row_id
                    )
                )
            )
            .scalars()
            .all()
        }
        for rng in ranges:
            d_hash = rng.dedup_hash
            if d_hash in existing_hashes:
                continue
            rec = KbAffectedPackage(
                advisory_row_id=advisory_row_id,
                ecosystem=rng.ecosystem,
                distro=rng.distro,
                package_name=rng.package_name,
                package_arch=rng.package_arch,
                range_type=rng.range_type,
                introduced_version=rng.introduced_version,
                fixed_version=rng.fixed_version,
                last_affected_version=rng.last_affected_version,
                status=rng.status,
                kb_article_ids=list(rng.kb_article_ids),
                target_products=list(rng.target_products),
                raw_events=list(rng.raw_events),
                dedup_hash=d_hash,
                created_at=now,
                updated_at=now,
            )
            self._session.add(rec)
            existing_hashes[d_hash] = rec
        await self._session.flush()

    async def _upsert_provenance(
        self,
        *,
        advisory_row_id: UUID,
        adv: NormalizedAdvisory,
        now: datetime,
    ) -> None:
        prov = adv.provenance
        if prov is None:
            return
        stmt = select(KbAdvisoryProvenance).where(
            KbAdvisoryProvenance.advisory_row_id == advisory_row_id,
            KbAdvisoryProvenance.source == prov.source,
            KbAdvisoryProvenance.source_record_id == prov.source_record_id,
            KbAdvisoryProvenance.feed_key == prov.feed_key,
        )
        existing = (await self._session.execute(stmt)).scalar_one_or_none()
        if existing is None:
            self._session.add(
                KbAdvisoryProvenance(
                    advisory_row_id=advisory_row_id,
                    source=prov.source,
                    source_record_id=prov.source_record_id,
                    feed_key=prov.feed_key,
                    source_url=prov.source_url,
                    source_license=prov.source_license,
                    payload_sha256=prov.payload_sha256,
                    source_published_at=prov.source_published_at,
                    source_modified_at=prov.source_modified_at,
                    fetched_at=prov.fetched_at,
                    raw_metadata=dict(prov.raw_metadata),
                    created_at=now,
                    updated_at=now,
                )
            )
        else:
            existing.source_url = prov.source_url
            existing.source_license = prov.source_license or existing.source_license
            existing.payload_sha256 = prov.payload_sha256
            existing.source_published_at = prov.source_published_at or existing.source_published_at
            existing.source_modified_at = prov.source_modified_at or existing.source_modified_at
            existing.fetched_at = prov.fetched_at
            existing.raw_metadata = dict(prov.raw_metadata)
            existing.updated_at = now
            self._session.add(existing)
        await self._session.flush()

    async def apply_epss_scores(
        self,
        *,
        scores_by_cve: dict[str, tuple[float, float]],
        feed_key: str,
        source_url: str,
        store_all: bool = False,
        now: datetime | None = None,
    ) -> int:
        """Apply FIRST EPSS daily CSV scores to existing KB advisories (or insert all if ``store_all=True``)."""
        if not scores_by_cve:
            return 0
        ts = now or datetime.now(UTC)
        if not store_all:
            # Fast path: fetch existing advisories once and look up EPSS scores in memory
            # instead of sending ~260k CVE IDs in an IN (...) clause (asyncpg 32,767 arg limit).
            rows = (await self._session.execute(select(KbAdvisory))).scalars().all()
        else:
            rows = []
            cve_keys = list(scores_by_cve.keys())
            chunk_size = 5000
            for i in range(0, len(cve_keys), chunk_size):
                chunk = cve_keys[i : i + chunk_size]
                chunk_rows = (
                    (
                        await self._session.execute(
                            select(KbAdvisory).where(KbAdvisory.advisory_id.in_(chunk))
                        )
                    )
                    .scalars()
                    .all()
                )
                rows.extend(chunk_rows)
        updated = 0
        seen: set[str] = set()
        for row in rows:
            score_pair = scores_by_cve.get(row.advisory_id)
            if score_pair is None and row.cve_ids:
                for raw_cve in row.cve_ids:
                    score_pair = scores_by_cve.get(str(raw_cve).strip().upper())
                    if score_pair is not None:
                        break
            if score_pair is None:
                continue
            seen.add(row.advisory_id)
            score, pct = score_pair
            row.epss_score = score
            row.epss_percentile = pct
            row.updated_at = ts
            self._session.add(row)
            updated += 1

        if store_all:
            for cve_id, (score, pct) in scores_by_cve.items():
                if cve_id in seen:
                    continue
                adv = KbAdvisory(
                    advisory_id=cve_id,
                    aliases=[cve_id],
                    cve_ids=[cve_id],
                    title=cve_id,
                    severity="info",
                    epss_score=score,
                    epss_percentile=pct,
                    source="epss",
                    references=[f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
                )
                self._session.add(adv)
                await self._session.flush()
                self._session.add(
                    KbAdvisoryProvenance(
                        advisory_row_id=adv.id,
                        source="epss",
                        source_record_id=cve_id,
                        feed_key=feed_key,
                        source_url=source_url,
                        source_license="FIRST-EPSS-Attribution",
                        payload_sha256=hashlib.sha256(
                            f"{cve_id}:{score}:{pct}".encode()
                        ).hexdigest(),
                        fetched_at=ts,
                    )
                )
                updated += 1
        await self._session.flush()
        return updated

    async def prune_unused_package_ranges(
        self,
        *,
        active_ecosystems: frozenset[str],
        active_distros: frozenset[str],
    ) -> int:
        """Delete package ranges belonging to ecosystems/distros no longer used by any tenant."""
        if not active_ecosystems and not active_distros:
            return 0
        rows = (await self._session.execute(select(KbAffectedPackage))).scalars().all()
        remove_ids = []
        for rng in rows:
            eco_ok = rng.ecosystem.lower() in active_ecosystems
            distro_ok = rng.distro is not None and rng.distro.lower() in active_distros
            if not eco_ok and not distro_ok:
                remove_ids.append(rng.id)
        if not remove_ids:
            return 0
        await self._session.execute(
            delete(KbAffectedPackage).where(KbAffectedPackage.id.in_(remove_ids))
        )
        await self._session.flush()
        return len(remove_ids)

    async def get_database_size_bytes(self) -> int:
        """Return total PostgreSQL database size in bytes (safe fallback to 0 on restricted roles)."""
        try:
            async with self._session.begin_nested():
                res = await self._session.execute(
                    text("SELECT pg_database_size(current_database())")
                )
                val = res.scalar()
                return max(0, int(val or 0))
        except Exception:
            return 0

    async def get_kb_storage_metrics(self) -> tuple[int, int, int, dict[str, tuple[int, int]]]:
        """Measure advisory count, package range count, total KB bytes, and (count, bytes) per feed_key."""
        adv_count = int(
            (await self._session.execute(select(func.count(KbAdvisory.id)))).scalar() or 0
        )
        rng_count = int(
            (await self._session.execute(select(func.count(KbAffectedPackage.id)))).scalar() or 0
        )
        per_feed: dict[str, tuple[int, int]] = {}
        total_bytes = 0
        try:
            async with self._session.begin_nested():
                tbl_res = await self._session.execute(
                    text(
                        "SELECT "
                        "COALESCE(pg_total_relation_size('kb_advisories'), 0) + "
                        "COALESCE(pg_total_relation_size('kb_affected_packages'), 0) + "
                        "COALESCE(pg_total_relation_size('kb_advisory_provenance'), 0)"
                    )
                )
                total_bytes = max(0, int(tbl_res.scalar() or 0))

                feed_res = await self._session.execute(
                    text(
                        "SELECT p.feed_key, COUNT(DISTINCT p.advisory_row_id) AS rec_count, "
                        "COALESCE(SUM(pg_column_size(p.*)), 0) AS prov_bytes "
                        "FROM kb_advisory_provenance p GROUP BY p.feed_key"
                    )
                )
                for row in feed_res.all():
                    per_feed[str(row[0])] = (int(row[1] or 0), max(0, int(row[2] or 0)))
        except Exception:  # noqa: S110
            pass
        return adv_count, rng_count, total_bytes, per_feed

    async def prune_rejected_and_superseded_advisories(
        self,
        *,
        active_ecosystems: frozenset[str],
        active_distros: frozenset[str],
    ) -> dict[str, int]:
        """Prune unused ranges, rejected CVEs, superseded duplicates, and unreferenced orphans."""
        adv_rows = (await self._session.execute(select(KbAdvisory))).scalars().all()
        rng_rows = (await self._session.execute(select(KbAffectedPackage))).scalars().all()

        # Protect advisories referenced by any tenant vulnerability finding.
        referenced_cves: set[str] = set()
        try:
            async with self._session.begin_nested():
                cve_res = await self._session.execute(
                    select(func.upper(Vulnerability.cve_id))
                    .where(Vulnerability.cve_id.is_not(None))
                    .distinct()
                )
                referenced_cves = {str(r[0]).upper() for r in cve_res.all() if r[0]}
        except Exception:
            referenced_cves = set()

        protected_ids: set[str] = set()
        if referenced_cves:
            for a in adv_rows:
                candidates = {str(a.advisory_id).upper()}
                candidates.update(str(x).upper() for x in (a.cve_ids or []))
                candidates.update(str(x).upper() for x in (a.aliases or []))
                if candidates & referenced_cves:
                    protected_ids.add(str(a.id))

        plan = select_records_to_prune(
            advisories=[
                {
                    "id": str(a.id),
                    "advisory_id": a.advisory_id,
                    "source": a.source,
                    "cvss_status": a.cvss_status,
                    "is_kev": bool(a.is_kev),
                    "modified_at": a.modified_at or a.updated_at,
                    "aliases": list(a.aliases or []),
                }
                for a in adv_rows
            ],
            ranges=[
                {
                    "id": str(r.id),
                    "advisory_row_id": str(r.advisory_row_id),
                    "ecosystem": r.ecosystem,
                    "distro": r.distro,
                }
                for r in rng_rows
            ],
            active_ecosystems=active_ecosystems,
            active_distros=active_distros,
            protected_advisory_ids=frozenset(protected_ids),
        )

        if plan.prune_range_ids:
            rng_uuids = [UUID(rid) for rid in plan.prune_range_ids]
            await self._session.execute(
                delete(KbAffectedPackage).where(KbAffectedPackage.id.in_(rng_uuids))
            )
        if plan.prune_advisory_ids:
            adv_uuids = [UUID(aid) for aid in plan.prune_advisory_ids]
            await self._session.execute(delete(KbAdvisory).where(KbAdvisory.id.in_(adv_uuids)))
        if plan.prune_range_ids or plan.prune_advisory_ids:
            await self._session.flush()

        return {
            "unused_ranges_pruned": plan.unused_ranges_pruned,
            "rejected_pruned": plan.rejected_pruned,
            "superseded_pruned": plan.superseded_pruned,
            "orphaned_pruned": plan.orphaned_pruned,
        }

    async def upsert_open_alert(
        self,
        *,
        feed_key: str,
        source: str,
        consecutive_failures: int,
        message: str,
        details: dict[str, object],
        now: datetime,
    ) -> tuple[KbSyncAlert, bool]:
        stmt = (
            select(KbSyncAlert)
            .where(
                KbSyncAlert.feed_key == feed_key,
                KbSyncAlert.status.in_(
                    [KbAlertStatus.OPEN.value, KbAlertStatus.ACKNOWLEDGED.value]
                ),
            )
            .limit(1)
        )
        existing = (await self._session.execute(stmt)).scalar_one_or_none()
        if existing is not None:
            existing.consecutive_failures = consecutive_failures
            existing.message = message
            existing.details = dict(details)
            existing.last_triggered_at = now
            existing.updated_at = now
            self._session.add(existing)
            await self._session.flush()
            return existing, False

        alert = KbSyncAlert(
            feed_key=feed_key,
            source=source,
            status=KbAlertStatus.OPEN.value,
            consecutive_failures=consecutive_failures,
            message=message,
            details=dict(details),
            first_triggered_at=now,
            last_triggered_at=now,
        )
        self._session.add(alert)
        await self._session.flush()
        return alert, True

    async def resolve_open_alerts(self, *, feed_key: str, now: datetime) -> int:
        stmt = select(KbSyncAlert).where(
            KbSyncAlert.feed_key == feed_key,
            KbSyncAlert.status.in_([KbAlertStatus.OPEN.value, KbAlertStatus.ACKNOWLEDGED.value]),
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        for alert in rows:
            alert.status = KbAlertStatus.RESOLVED.value
            alert.resolved_at = now
            alert.updated_at = now
            self._session.add(alert)
        if rows:
            await self._session.flush()
        return len(rows)

    async def list_sync_alerts(
        self,
        *,
        status_filter: KbAlertStatus | None = None,
        limit: int = 50,
    ) -> tuple[list[KbSyncAlert], int, int]:
        stmt = select(KbSyncAlert).order_by(KbSyncAlert.last_triggered_at.desc())
        if status_filter is not None:
            stmt = stmt.where(KbSyncAlert.status == status_filter.value)
        rows = list((await self._session.execute(stmt)).scalars().all())
        open_count = sum(1 for r in rows if r.status == KbAlertStatus.OPEN.value)
        return rows[:limit], len(rows), open_count

    async def acknowledge_sync_alert(
        self,
        *,
        alert_id: UUID,
        user_id: UUID,
        now: datetime,
    ) -> KbSyncAlert | None:
        alert = await self._session.get(KbSyncAlert, alert_id)
        if alert is None:
            return None
        if alert.status == KbAlertStatus.OPEN.value:
            alert.status = KbAlertStatus.ACKNOWLEDGED.value
            alert.acknowledged_at = now
            alert.acknowledged_by_user_id = user_id
            alert.updated_at = now
            self._session.add(alert)
            await self._session.flush()
        return alert

    async def search_advisories(
        self,
        *,
        search: str | None = None,
        source: str | None = None,
        ecosystem: str | None = None,
        severity: str | None = None,
        is_kev: bool | None = None,
        limit: int = 50,
    ) -> tuple[list[tuple[KbAdvisory, int, list[str]]], int]:
        stmt = select(KbAdvisory)
        if source:
            stmt = stmt.where(KbAdvisory.source == source)
        if severity:
            stmt = stmt.where(KbAdvisory.severity == severity)
        if is_kev is not None:
            stmt = stmt.where(KbAdvisory.is_kev.is_(is_kev))
        if search and search.strip():
            term = f"%{search.strip()}%"
            stmt = stmt.where(
                KbAdvisory.advisory_id.ilike(term)
                | KbAdvisory.title.ilike(term)
                | KbAdvisory.cwe.ilike(term)
            )
        if ecosystem and ecosystem.strip():
            eco_term = ecosystem.strip().lower()
            subq = select(KbAffectedPackage.advisory_row_id).where(
                (func.lower(KbAffectedPackage.ecosystem) == eco_term)
                | (func.lower(KbAffectedPackage.distro) == eco_term)
            )
            stmt = stmt.where(KbAdvisory.id.in_(subq))

        stmt = stmt.order_by(KbAdvisory.is_kev.desc(), KbAdvisory.cvss_score.desc().nullslast())
        rows = list((await self._session.execute(stmt)).scalars().all())
        total = len(rows)
        page = rows[:limit]
        if not page:
            return [], total

        ids = [r.id for r in page]
        ranges_rows = (
            (
                await self._session.execute(
                    select(KbAffectedPackage.advisory_row_id).where(
                        KbAffectedPackage.advisory_row_id.in_(ids)
                    )
                )
            )
            .scalars()
            .all()
        )
        range_counts: dict[UUID, int] = {}
        for aid in ranges_rows:
            range_counts[aid] = range_counts.get(aid, 0) + 1

        prov_rows = (
            await self._session.execute(
                select(KbAdvisoryProvenance.advisory_row_id, KbAdvisoryProvenance.source).where(
                    KbAdvisoryProvenance.advisory_row_id.in_(ids)
                )
            )
        ).all()
        prov_sources: dict[UUID, list[str]] = {}
        for aid, src in prov_rows:
            lst = prov_sources.setdefault(aid, [])
            if src not in lst:
                lst.append(src)

        return [(r, range_counts.get(r.id, 0), prov_sources.get(r.id, [])) for r in page], total

    async def get_advisory_detail(
        self,
        *,
        advisory_id_or_uuid: str,
    ) -> tuple[KbAdvisory, list[KbAffectedPackage], list[KbAdvisoryProvenance]] | None:
        raw = advisory_id_or_uuid.strip()
        adv: KbAdvisory | None = None
        try:
            parsed_uuid = UUID(raw)
        except ValueError:
            parsed_uuid = None
        if parsed_uuid is not None:
            adv = await self._session.get(KbAdvisory, parsed_uuid)
        if adv is None:
            stmt = select(KbAdvisory).where(func.upper(KbAdvisory.advisory_id) == raw.upper())
            adv = (await self._session.execute(stmt)).scalar_one_or_none()
        if adv is None:
            return None

        ranges = list(
            (
                await self._session.execute(
                    select(KbAffectedPackage).where(KbAffectedPackage.advisory_row_id == adv.id)
                )
            )
            .scalars()
            .all()
        )
        provs = list(
            (
                await self._session.execute(
                    select(KbAdvisoryProvenance).where(
                        KbAdvisoryProvenance.advisory_row_id == adv.id
                    )
                )
            )
            .scalars()
            .all()
        )
        return adv, ranges, provs
