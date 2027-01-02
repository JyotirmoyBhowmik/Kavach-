from __future__ import annotations

import hashlib
from collections.abc import Sequence
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import func, select, text
from sqlalchemy.exc import InvalidRequestError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset import Asset
from app.models.connector import FindingSource
from app.models.remediation import TenantSlaPolicy
from app.models.scan import (
    EnrichmentFeed,
    EnrichmentSyncState,
    EnrichmentSyncStatus,
    Finding,
    TenantRiskScoringConfig,
    Vulnerability,
)
from app.services.cvss import should_replace_cvss
from app.services.db_rollups import normalize_fts_query
from app.services.enrichment_clients import (
    EpssScoreEntry,
    KevCatalogEntry,
    NvdVulnerabilityRecord,
    sanitize_reference_urls,
)
from app.services.finding_workflow import SeveritySlaPolicy, compute_severity_sla_due
from app.services.identity_engine import extract_canonical_cve
from app.services.risk_scoring import (
    DEFAULT_RISK_WEIGHTS,
    DEFAULT_SLA_POLICY,
    RiskScoreInputs,
    RiskScoringWeights,
    SlaPolicy,
    compute_finding_risk_score,
    compute_sla_due,
    extract_vendor_scores,
)


def enrichment_advisory_lock_key(feed_name: str) -> int:
    """Derive a deterministic signed 64-bit PostgreSQL advisory lock key for an enrichment feed."""
    digest = hashlib.sha256(f"kavach:enrichment-sync:{feed_name}".encode()).digest()
    return int.from_bytes(digest[:8], byteorder="big", signed=True)


def weights_and_sla_from_config(
    config: TenantRiskScoringConfig | None,
) -> tuple[RiskScoringWeights, SlaPolicy]:
    if config is None:
        return DEFAULT_RISK_WEIGHTS, DEFAULT_SLA_POLICY
    return (
        RiskScoringWeights(
            cvss=float(config.cvss_weight),
            epss=float(config.epss_weight),
            kev=float(config.kev_weight),
            vendor_score=float(config.vendor_score_weight),
            asset_criticality=float(config.asset_criticality_weight),
            internet_exposure=float(config.internet_exposure_weight),
        ),
        SlaPolicy(
            critical_days=int(config.sla_critical_days),
            high_days=int(config.sla_high_days),
            medium_days=int(config.sla_medium_days),
            low_days=int(config.sla_low_days),
            kev_sla_override=bool(config.kev_sla_override),
        ),
    )


class EnrichmentRepository:
    """Persistence for NVD/KEV/EPSS enrichment, tenant risk scoring configs, and finding recomputation."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def try_acquire_enrichment_lock(self, feed_name: str) -> bool:
        """Acquire a transaction-scoped Postgres advisory lock (PgBouncer-safe) for a feed."""
        lock_key = enrichment_advisory_lock_key(feed_name)
        result = await self._session.execute(
            text("SELECT pg_try_advisory_xact_lock(:lock_key)"),
            {"lock_key": lock_key},
        )
        return bool(result.scalar())

    async def get_or_create_sync_state(self, feed_name: str) -> EnrichmentSyncState:
        row = await self._session.get(EnrichmentSyncState, feed_name)
        if row is not None:
            return row
        row = EnrichmentSyncState(
            feed_name=feed_name,
            status=EnrichmentSyncStatus.IDLE.value,
            items_synced=0,
            findings_recomputed=0,
            consecutive_failures=0,
        )
        self._session.add(row)
        await self._session.flush()
        return row

    async def list_sync_states(self) -> list[EnrichmentSyncState]:
        stmt = select(EnrichmentSyncState).order_by(EnrichmentSyncState.feed_name.asc())
        existing = {
            row.feed_name: row for row in (await self._session.execute(stmt)).scalars().all()
        }
        ordered: list[EnrichmentSyncState] = []
        for feed in (EnrichmentFeed.NVD, EnrichmentFeed.CISA_KEV, EnrichmentFeed.EPSS):
            row = existing.get(feed.value)
            if row is None:
                row = EnrichmentSyncState(
                    feed_name=feed.value,
                    status=EnrichmentSyncStatus.IDLE.value,
                    items_synced=0,
                    findings_recomputed=0,
                    consecutive_failures=0,
                )
            ordered.append(row)
        return ordered

    async def save_sync_state(self, state: EnrichmentSyncState) -> EnrichmentSyncState:
        state.updated_at = datetime.now(UTC)
        self._session.add(state)
        await self._session.flush()
        return state

    async def get_tenant_scoring_config(self, *, tenant_id: UUID) -> TenantRiskScoringConfig | None:
        stmt = select(TenantRiskScoringConfig).where(TenantRiskScoringConfig.tenant_id == tenant_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_tenant_sla_policy(self, *, tenant_id: UUID) -> TenantSlaPolicy | None:
        stmt = select(TenantSlaPolicy).where(TenantSlaPolicy.tenant_id == tenant_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def upsert_tenant_scoring_config(
        self,
        *,
        tenant_id: UUID,
        cvss_weight: float,
        epss_weight: float,
        kev_weight: float,
        vendor_score_weight: float,
        asset_criticality_weight: float,
        internet_exposure_weight: float,
        sla_critical_days: int,
        sla_high_days: int,
        sla_medium_days: int,
        sla_low_days: int,
        kev_sla_override: bool,
        updated_by_user_id: UUID | None,
    ) -> TenantRiskScoringConfig:
        existing = await self.get_tenant_scoring_config(tenant_id=tenant_id)
        now = datetime.now(UTC)
        if existing is None:
            existing = TenantRiskScoringConfig(
                tenant_id=tenant_id,
                cvss_weight=cvss_weight,
                epss_weight=epss_weight,
                kev_weight=kev_weight,
                vendor_score_weight=vendor_score_weight,
                asset_criticality_weight=asset_criticality_weight,
                internet_exposure_weight=internet_exposure_weight,
                sla_critical_days=sla_critical_days,
                sla_high_days=sla_high_days,
                sla_medium_days=sla_medium_days,
                sla_low_days=sla_low_days,
                kev_sla_override=kev_sla_override,
                updated_by_user_id=updated_by_user_id,
            )
            self._session.add(existing)
        else:
            existing.cvss_weight = cvss_weight
            existing.epss_weight = epss_weight
            existing.kev_weight = kev_weight
            existing.vendor_score_weight = vendor_score_weight
            existing.asset_criticality_weight = asset_criticality_weight
            existing.internet_exposure_weight = internet_exposure_weight
            existing.sla_critical_days = sla_critical_days
            existing.sla_high_days = sla_high_days
            existing.sla_medium_days = sla_medium_days
            existing.sla_low_days = sla_low_days
            existing.kev_sla_override = kev_sla_override
            existing.updated_by_user_id = updated_by_user_id
            existing.updated_at = now
            self._session.add(existing)
        await self._session.flush()
        return existing

    async def list_distinct_cve_ids(
        self,
        *,
        tenant_id: UUID | None = None,
        limit: int = 500,
    ) -> list[str]:
        """Return distinct canonical uppercase CVE IDs currently tracked in vulnerabilities."""
        stmt = select(Vulnerability.cve_id, Vulnerability.external_id)
        if tenant_id is not None:
            stmt = stmt.where(Vulnerability.tenant_id == tenant_id)
        stmt = stmt.order_by(Vulnerability.enriched_at.asc().nullsfirst()).limit(limit * 2)
        rows = (await self._session.execute(stmt)).all()
        seen: list[str] = []
        seen_set: set[str] = set()
        for raw_cve, ext_id in rows:
            canonical = extract_canonical_cve(cve_id=raw_cve, external_id_hint=ext_id)
            if canonical and canonical not in seen_set:
                seen_set.add(canonical)
                seen.append(canonical)
                if len(seen) >= limit:
                    break
        return seen

    async def _find_vulnerabilities_by_cves(
        self,
        *,
        cve_ids: Sequence[str],
        tenant_id: UUID | None = None,
    ) -> list[Vulnerability]:
        normalized = sorted({c.strip().upper() for c in cve_ids if c and c.strip()})
        if not normalized:
            return []
        stmt = select(Vulnerability).where(
            (func.upper(Vulnerability.cve_id).in_(normalized))
            | (func.upper(Vulnerability.external_id).in_(normalized))
        )
        if tenant_id is not None:
            stmt = stmt.where(Vulnerability.tenant_id == tenant_id)
        return list((await self._session.execute(stmt)).scalars().all())

    async def apply_nvd_records(
        self,
        records: Sequence[NvdVulnerabilityRecord],
        *,
        tenant_id: UUID | None = None,
        now: datetime | None = None,
    ) -> dict[UUID, set[UUID]]:
        """Idempotently enrich matching Vulnerability rows from NVD CVE 2.0 records."""
        if not records:
            return {}
        by_cve = {r.cve_id.upper(): r for r in records}
        vulns = await self._find_vulnerabilities_by_cves(
            cve_ids=list(by_cve.keys()), tenant_id=tenant_id
        )
        ts = now or datetime.now(UTC)
        affected: dict[UUID, set[UUID]] = {}
        for vuln in vulns:
            canonical = extract_canonical_cve(cve_id=vuln.cve_id, external_id_hint=vuln.external_id)
            if not canonical or canonical not in by_cve:
                continue
            rec = by_cve[canonical]
            vuln.cve_id = canonical
            if rec.title and (not vuln.title or vuln.title.upper() == canonical):
                vuln.title = rec.title[:300]
            if rec.description:
                vuln.description = rec.description
            rec_status = getattr(
                rec, "cvss_status", "scored" if rec.cvss_score is not None else "pending"
            )
            rec_source = getattr(rec, "cvss_source", "nvd" if rec.cvss_score is not None else None)
            if should_replace_cvss(
                existing_source=vuln.cvss_source,
                existing_score=vuln.cvss_score,
                existing_status=vuln.cvss_status,
                new_source=rec_source,
                new_score=rec.cvss_score,
                new_status=rec_status,
            ):
                vuln.cvss_score = rec.cvss_score
                vuln.cvss_vector = rec.cvss_vector[:128] if rec.cvss_vector else None
                vuln.cvss_version = getattr(rec, "cvss_version", None)
                vuln.cvss_source = rec_source
                vuln.cvss_retrieved_at = getattr(rec, "cvss_retrieved_at", None) or ts
                vuln.cvss_status = rec_status
                vuln.cvss_mismatch = bool(getattr(rec, "cvss_mismatch", False))
                vuln.cvss_calculated_score = getattr(rec, "cvss_calculated_score", None)
            if getattr(rec, "cvss_v4_score", None) is not None and (
                vuln.cvss_v4_score is None or rec_source == "nvd"
            ):
                vuln.cvss_v4_score = rec.cvss_v4_score
                v4_vec = getattr(rec, "cvss_v4_vector", None)
                vuln.cvss_v4_vector = v4_vec[:128] if v4_vec else None
            if rec.cwe:
                vuln.cwe = rec.cwe[:64]
                vuln.cwe_id = rec.cwe[:32]
            if rec.references:
                merged_refs = list(
                    dict.fromkeys(
                        [*(vuln.references or []), *sanitize_reference_urls(rec.references)]
                    )
                )
                vuln.references = merged_refs
            if rec.published_at is not None:
                vuln.nvd_published_at = rec.published_at
            if rec.last_modified_at is not None:
                vuln.nvd_last_modified_at = rec.last_modified_at
            vuln.enriched_at = ts
            vuln.updated_at = ts
            self._session.add(vuln)
            affected.setdefault(vuln.tenant_id, set()).add(vuln.id)
        if affected:
            await self._session.flush()
        return affected

    async def apply_kev_entries(
        self,
        entries: Sequence[KevCatalogEntry],
        *,
        tenant_id: UUID | None = None,
        now: datetime | None = None,
    ) -> dict[UUID, set[UUID]]:
        """Idempotently enrich matching Vulnerability rows from the CISA KEV catalog."""
        if not entries:
            return {}
        by_cve = {e.cve_id.upper(): e for e in entries}
        vulns = await self._find_vulnerabilities_by_cves(
            cve_ids=list(by_cve.keys()), tenant_id=tenant_id
        )
        ts = now or datetime.now(UTC)
        affected: dict[UUID, set[UUID]] = {}
        for vuln in vulns:
            canonical = extract_canonical_cve(cve_id=vuln.cve_id, external_id_hint=vuln.external_id)
            if not canonical or canonical not in by_cve:
                continue
            entry = by_cve[canonical]
            vuln.cve_id = canonical
            vuln.is_kev = True
            vuln.kev_due_date = entry.due_date
            vuln.kev_date_added = entry.date_added
            vuln.kev_ransomware_use = entry.known_ransomware_use
            if entry.cwe and not vuln.cwe:
                vuln.cwe = entry.cwe[:64]
                vuln.cwe_id = entry.cwe[:32]
            if entry.required_action and not vuln.remediation:
                vuln.remediation = entry.required_action
            if entry.short_description and not vuln.description:
                vuln.description = entry.short_description
            vuln.enriched_at = ts
            vuln.updated_at = ts
            self._session.add(vuln)
            affected.setdefault(vuln.tenant_id, set()).add(vuln.id)
        if affected:
            await self._session.flush()
        return affected

    async def apply_epss_entries(
        self,
        entries: Sequence[EpssScoreEntry],
        *,
        tenant_id: UUID | None = None,
        now: datetime | None = None,
    ) -> dict[UUID, set[UUID]]:
        """Idempotently enrich matching Vulnerability rows from FIRST.org EPSS scores."""
        if not entries:
            return {}
        by_cve = {e.cve_id.upper(): e for e in entries}
        vulns = await self._find_vulnerabilities_by_cves(
            cve_ids=list(by_cve.keys()), tenant_id=tenant_id
        )
        ts = now or datetime.now(UTC)
        affected: dict[UUID, set[UUID]] = {}
        for vuln in vulns:
            canonical = extract_canonical_cve(cve_id=vuln.cve_id, external_id_hint=vuln.external_id)
            if not canonical or canonical not in by_cve:
                continue
            entry = by_cve[canonical]
            vuln.cve_id = canonical
            vuln.epss_score = entry.epss_score
            vuln.epss_percentile = entry.epss_percentile
            vuln.enriched_at = ts
            vuln.updated_at = ts
            self._session.add(vuln)
            affected.setdefault(vuln.tenant_id, set()).add(vuln.id)
        if affected:
            await self._session.flush()
        return affected

    async def recompute_findings_risk(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID | None = None,
        vulnerability_ids: Sequence[UUID] | set[UUID] | None = None,
        finding_ids: Sequence[UUID] | set[UUID] | None = None,
        now: datetime | None = None,
    ) -> int:
        """Recompute ``risk_score``, ``risk_breakdown``, and ``sla_due`` for matching tenant findings."""
        config = await self.get_tenant_scoring_config(tenant_id=tenant_id)
        weights, sla_policy = weights_and_sla_from_config(config)
        tenant_sla_row = await self.get_tenant_sla_policy(tenant_id=tenant_id)
        severity_sla_policy = (
            SeveritySlaPolicy(
                critical_days=int(tenant_sla_row.critical_days),
                high_days=int(tenant_sla_row.high_days),
                medium_days=int(tenant_sla_row.medium_days),
                low_days=int(tenant_sla_row.low_days),
                info_days=int(tenant_sla_row.info_days),
                approaching_threshold_hours=int(tenant_sla_row.approaching_threshold_hours),
                kev_sla_override=bool(tenant_sla_row.kev_sla_override),
            )
            if tenant_sla_row is not None
            else None
        )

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
            .where(Finding.tenant_id == tenant_id, Asset.deleted_at.is_(None))
        )
        if asset_id is not None:
            stmt = stmt.where(Finding.asset_id == asset_id)
        if vulnerability_ids is not None:
            vuln_id_list = list(vulnerability_ids)
            if not vuln_id_list:
                return 0
            stmt = stmt.where(Finding.vulnerability_id.in_(vuln_id_list))
        if finding_ids is not None:
            f_id_list = list(finding_ids)
            if not f_id_list:
                return 0
            stmt = stmt.where(Finding.id.in_(f_id_list))

        rows = (await self._session.execute(stmt)).all()
        if not rows:
            return 0

        fids = [row[0].id for row in rows]
        fs_stmt = select(FindingSource).where(
            FindingSource.tenant_id == tenant_id,
            FindingSource.finding_id.in_(fids),
        )
        sources_by_finding: dict[UUID, list[FindingSource]] = {}
        for fs in (await self._session.execute(fs_stmt)).scalars().all():
            sources_by_finding.setdefault(fs.finding_id, []).append(fs)

        ts = now or datetime.now(UTC)
        recomputed = 0
        for finding, asset, vuln in rows:
            fs_rows = sources_by_finding.get(finding.id, [])
            vendor_scores = extract_vendor_scores(
                references=vuln.references or (),
                finding_sources=fs_rows,
            )
            result = compute_finding_risk_score(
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
            if severity_sla_policy is not None:
                sla_due = compute_severity_sla_due(
                    severity=finding.severity,
                    first_seen_at=finding.first_seen_at,
                    status=finding.status,
                    policy=severity_sla_policy,
                    is_kev=bool(vuln.is_kev),
                    kev_due_date=vuln.kev_due_date,
                )
            else:
                sla_due = compute_sla_due(
                    risk_score=result.score,
                    first_seen_at=finding.first_seen_at,
                    status=finding.status,
                    is_kev=bool(vuln.is_kev),
                    kev_due_date=vuln.kev_due_date,
                    sla_policy=sla_policy,
                )
            finding.risk_score = result.score
            finding.risk_breakdown = result.to_dict()
            finding.sla_due = sla_due
            finding.risk_scored_at = ts
            finding.updated_at = ts
            self._session.add(finding)
            recomputed += 1

        await self._session.flush()
        from app.repositories.rating_repository import RatingRepository

        await RatingRepository(self._session).recompute_tenant_ratings(
            tenant_id=tenant_id,
            now=ts,
            record_snapshots=True,
        )
        return recomputed

    async def list_tenant_vulnerabilities(
        self,
        *,
        tenant_id: UUID,
        allowed_group_ids: set[UUID] | None,
        search: str | None = None,
        is_kev: bool | None = None,
        min_epss: float | None = None,
        severity: str | None = None,
        limit: int = 100,
    ) -> tuple[list[tuple[Vulnerability, list[tuple[Finding, Asset]]]], int, int]:
        """List tenant vulnerabilities along with caller-visible findings and assets."""
        v_stmt = select(Vulnerability).where(Vulnerability.tenant_id == tenant_id)
        if is_kev is not None:
            v_stmt = v_stmt.where(Vulnerability.is_kev.is_(is_kev))
        if min_epss is not None:
            v_stmt = v_stmt.where(Vulnerability.epss_score >= min_epss)
        if severity is not None:
            v_stmt = v_stmt.where(Vulnerability.severity == severity)
        if search and search.strip():
            term = f"%{search.strip()}%"
            search_clause = (
                Vulnerability.external_id.ilike(term)
                | Vulnerability.cve_id.ilike(term)
                | Vulnerability.title.ilike(term)
                | Vulnerability.cwe.ilike(term)
            )
            fts_q = normalize_fts_query(search)
            if fts_q:
                try:
                    bind = self._session.get_bind()
                    is_pg = bind.dialect.name == "postgresql"
                except (AttributeError, InvalidRequestError):
                    is_pg = False
                if is_pg:
                    fts_clause = text(
                        "vulnerabilities.search_vector @@ websearch_to_tsquery('english', :fts_q)"
                    ).bindparams(fts_q=fts_q)
                    search_clause = search_clause | fts_clause
            v_stmt = v_stmt.where(search_clause)
        vulns = list((await self._session.execute(v_stmt)).scalars().all())
        if not vulns:
            return [], 0, 0

        vuln_ids = [v.id for v in vulns]
        f_stmt = (
            select(Finding, Asset)
            .join(
                Asset,
                (Asset.id == Finding.asset_id) & (Asset.tenant_id == Finding.tenant_id),
            )
            .where(
                Finding.tenant_id == tenant_id,
                Finding.vulnerability_id.in_(vuln_ids),
                Asset.deleted_at.is_(None),
            )
        )
        if allowed_group_ids is not None:
            if not allowed_group_ids:
                return [], 0, 0
            f_stmt = f_stmt.where(Asset.owner_group_id.in_(allowed_group_ids))

        findings_by_vuln: dict[UUID, list[tuple[Finding, Asset]]] = {}
        for f, a in (await self._session.execute(f_stmt)).all():
            findings_by_vuln.setdefault(f.vulnerability_id, []).append((f, a))

        paired: list[tuple[Vulnerability, list[tuple[Finding, Asset]]]] = []
        kev_count = 0
        for vuln in vulns:
            f_list = findings_by_vuln.get(vuln.id, [])
            if allowed_group_ids is not None and not f_list:
                continue
            if vuln.is_kev:
                kev_count += 1
            paired.append((vuln, f_list))

        paired.sort(
            key=lambda item: (
                max((f.risk_score for f, _ in item[1]), default=0.0),
                1 if item[0].is_kev else 0,
                item[0].cvss_score or 0.0,
            ),
            reverse=True,
        )
        return paired[:limit], len(paired), kev_count

    async def get_vulnerability_detail(
        self,
        *,
        tenant_id: UUID,
        vulnerability_id: UUID,
        allowed_group_ids: set[UUID] | None,
    ) -> tuple[Vulnerability, list[tuple[Finding, Asset, list[FindingSource]]]] | None:
        v_stmt = select(Vulnerability).where(
            Vulnerability.tenant_id == tenant_id,
            Vulnerability.id == vulnerability_id,
        )
        vuln = (await self._session.execute(v_stmt)).scalar_one_or_none()
        if vuln is None:
            return None

        f_stmt = (
            select(Finding, Asset)
            .join(
                Asset,
                (Asset.id == Finding.asset_id) & (Asset.tenant_id == Finding.tenant_id),
            )
            .where(
                Finding.tenant_id == tenant_id,
                Finding.vulnerability_id == vuln.id,
                Asset.deleted_at.is_(None),
            )
            .order_by(Finding.risk_score.desc(), Finding.last_seen_at.desc())
        )
        if allowed_group_ids is not None:
            if not allowed_group_ids:
                return vuln, []
            f_stmt = f_stmt.where(Asset.owner_group_id.in_(allowed_group_ids))

        rows = (await self._session.execute(f_stmt)).all()
        fids = [f.id for f, _ in rows]
        sources_by_finding: dict[UUID, list[FindingSource]] = {}
        if fids:
            fs_stmt = select(FindingSource).where(
                FindingSource.tenant_id == tenant_id,
                FindingSource.finding_id.in_(fids),
            )
            for fs in (await self._session.execute(fs_stmt)).scalars().all():
                sources_by_finding.setdefault(fs.finding_id, []).append(fs)

        detailed = [(f, a, sources_by_finding.get(f.id, [])) for f, a in rows]
        return vuln, detailed
