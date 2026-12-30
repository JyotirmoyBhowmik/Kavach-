from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import delete, func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import Role
from app.models.connector import (
    Connector,
    ConnectorAlert,
    ConnectorAlertStatus,
    ConnectorAlertType,
    ConnectorStatus,
    InternalJobNonce,
    SyncRun,
    SyncRunStatus,
)
from app.models.iam import RoleModel, User


def connector_advisory_lock_key(connector_id: UUID) -> int:
    """Derive a deterministic signed 64-bit PostgreSQL advisory lock key for a connector.

    PostgreSQL ``pg_try_advisory_xact_lock(bigint)`` expects a signed 64-bit integer
    in ``[-2^63, 2^63 - 1]``. Hashing the namespaced UUID produces a collision-resistant
    key without requiring Redis or a separate lock table.
    """
    digest = hashlib.sha256(f"kavach:connector-sync:{connector_id}".encode()).digest()
    return int.from_bytes(digest[:8], byteorder="big", signed=True)


class SchedulerRepository:
    """Data-access layer for Postgres advisory locking, replay protection, due sync discovery, and alerts."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def try_acquire_connector_lock(self, connector_id: UUID) -> bool:
        """Attempt to acquire a transaction-scoped PostgreSQL advisory lock for a connector.

        Uses ``pg_try_advisory_xact_lock`` rather than session-level advisory locks so locks
        work safely with Neon/PgBouncer transaction pooling and auto-release on COMMIT or ROLLBACK.
        """
        lock_key = connector_advisory_lock_key(connector_id)
        result = await self._session.execute(
            text("SELECT pg_try_advisory_xact_lock(:lock_key)"),
            {"lock_key": lock_key},
        )
        return bool(result.scalar())

    async def record_nonce_if_unused(
        self,
        *,
        nonce: str,
        endpoint: str,
        now: datetime,
        expires_at: datetime,
    ) -> bool:
        """Atomically record an internal-job replay nonce and prune expired entries.

        Returns ``True`` if the nonce was unused and recorded, or ``False`` if it was
        already seen within the replay window.
        """
        await self._session.execute(
            delete(InternalJobNonce).where(InternalJobNonce.expires_at <= now)
        )
        stmt = (
            pg_insert(InternalJobNonce)
            .values(
                nonce=nonce,
                endpoint=endpoint,
                received_at=now,
                expires_at=expires_at,
            )
            .on_conflict_do_nothing(index_elements=["nonce"])
            .returning(InternalJobNonce.nonce)
        )
        result = await self._session.execute(stmt)
        inserted = result.scalar_one_or_none()
        return inserted is not None

    async def find_stuck_running_sync_runs(
        self,
        *,
        cutoff: datetime,
        limit: int = 50,
    ) -> list[tuple[SyncRun, Connector]]:
        """Discover ``running`` sync runs older than ``cutoff`` across all tenants (bypass_rls session)."""
        stmt = (
            select(SyncRun, Connector)
            .join(
                Connector,
                (Connector.id == SyncRun.connector_id) & (Connector.tenant_id == SyncRun.tenant_id),
            )
            .where(
                SyncRun.status == SyncRunStatus.RUNNING.value,
                SyncRun.started_at <= cutoff,
            )
            .order_by(SyncRun.started_at.asc())
            .limit(limit)
        )
        result = await self._session.execute(stmt)
        return [(row[0], row[1]) for row in result.all()]

    async def find_due_connector_candidates(
        self,
        *,
        limit: int = 100,
    ) -> list[tuple[Connector, SyncRun | None]]:
        """Discover non-disabled connectors that either have a partial run or a non-manual schedule.

        Runs in the system discovery transaction; exact eligibility and advisory lock acquisition
        are re-verified per connector inside a tenant-RLS-bound transaction.
        """
        partial_stmt = (
            select(SyncRun)
            .where(SyncRun.status == SyncRunStatus.PARTIAL.value)
            .order_by(SyncRun.started_at.asc())
            .limit(limit)
        )
        partial_rows = list((await self._session.execute(partial_stmt)).scalars().all())
        partial_by_connector: dict[UUID, SyncRun] = {}
        for run in partial_rows:
            if run.connector_id not in partial_by_connector:
                partial_by_connector[run.connector_id] = run

        connector_stmt = (
            select(Connector)
            .where(Connector.status != ConnectorStatus.DISABLED.value)
            .order_by(Connector.last_success_at.asc().nullsfirst(), Connector.updated_at.asc())
            .limit(limit * 2)
        )
        connectors = list((await self._session.execute(connector_stmt)).scalars().all())

        prioritized_partials: list[tuple[Connector, SyncRun | None]] = []
        scheduled_candidates: list[tuple[Connector, SyncRun | None]] = []
        for connector in connectors:
            partial_run = partial_by_connector.get(connector.id)
            if partial_run is not None:
                prioritized_partials.append((connector, partial_run))
            elif connector.schedule != "manual":
                scheduled_candidates.append((connector, None))

        # Order partials oldest-first so unfinished work completes promptly
        prioritized_partials.sort(
            key=lambda pair: (
                pair[1].started_at
                if (pair[1] is not None and pair[1].started_at is not None)
                else datetime.max.replace(tzinfo=UTC)
            )
        )
        combined = prioritized_partials + scheduled_candidates
        return combined[:limit]

    async def get_connector_and_sync_run(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        run_id: UUID,
    ) -> tuple[Connector | None, SyncRun | None]:
        """Re-fetch connector and sync run inside a tenant-RLS + advisory-locked transaction."""
        conn_stmt = select(Connector).where(
            Connector.tenant_id == tenant_id,
            Connector.id == connector_id,
        )
        run_stmt = select(SyncRun).where(
            SyncRun.tenant_id == tenant_id,
            SyncRun.connector_id == connector_id,
            SyncRun.id == run_id,
        )
        connector = (await self._session.execute(conn_stmt)).scalar_one_or_none()
        run = (await self._session.execute(run_stmt)).scalar_one_or_none()
        return connector, run

    async def get_connector_for_scheduled_step(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
    ) -> tuple[Connector | None, SyncRun | None, SyncRun | None]:
        """Re-fetch connector, active running run (if any), and latest partial run inside tenant RLS."""
        connector = (
            await self._session.execute(
                select(Connector).where(
                    Connector.tenant_id == tenant_id,
                    Connector.id == connector_id,
                )
            )
        ).scalar_one_or_none()
        if connector is None:
            return None, None, None

        active_running = (
            await self._session.execute(
                select(SyncRun)
                .where(
                    SyncRun.tenant_id == tenant_id,
                    SyncRun.connector_id == connector_id,
                    SyncRun.status == SyncRunStatus.RUNNING.value,
                )
                .order_by(SyncRun.started_at.desc())
                .limit(1)
            )
        ).scalar_one_or_none()

        latest_partial = (
            await self._session.execute(
                select(SyncRun)
                .where(
                    SyncRun.tenant_id == tenant_id,
                    SyncRun.connector_id == connector_id,
                    SyncRun.status == SyncRunStatus.PARTIAL.value,
                )
                .order_by(SyncRun.started_at.desc())
                .limit(1)
            )
        ).scalar_one_or_none()

        return connector, active_running, latest_partial

    async def list_tenant_admin_emails(self, *, tenant_id: UUID) -> list[str]:
        """Return active tenant admin email addresses for repeated-failure alerting."""
        stmt = (
            select(User.email)
            .join(RoleModel, User.role_id == RoleModel.id)
            .where(
                User.tenant_id == tenant_id,
                User.is_active.is_(True),
                RoleModel.name.in_([Role.TENANT_ADMIN.value, Role.PLATFORM_ADMIN.value]),
            )
            .order_by(User.email.asc())
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return sorted({str(email) for email in rows if email})

    async def upsert_open_alert(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        owner_group_id: UUID,
        alert_type: ConnectorAlertType,
        consecutive_failures: int,
        message: str,
        notified_emails: list[str],
        now: datetime,
    ) -> tuple[ConnectorAlert, bool]:
        """Create or refresh an open tenant-scoped alert for a failing or stuck connector."""
        existing = (
            await self._session.execute(
                select(ConnectorAlert)
                .where(
                    ConnectorAlert.tenant_id == tenant_id,
                    ConnectorAlert.connector_id == connector_id,
                    ConnectorAlert.alert_type == alert_type.value,
                    ConnectorAlert.status == ConnectorAlertStatus.OPEN.value,
                )
                .order_by(ConnectorAlert.created_at.desc())
                .limit(1)
            )
        ).scalar_one_or_none()

        if existing is not None:
            existing.consecutive_failures = consecutive_failures
            existing.message = message[:1000]
            existing.notified_admin_emails = list(notified_emails)
            existing.updated_at = now
            self._session.add(existing)
            await self._session.flush()
            return existing, False

        alert = ConnectorAlert(
            tenant_id=tenant_id,
            connector_id=connector_id,
            owner_group_id=owner_group_id,
            alert_type=alert_type.value,
            status=ConnectorAlertStatus.OPEN.value,
            consecutive_failures=consecutive_failures,
            message=message[:1000],
            notified_admin_emails=list(notified_emails),
            created_at=now,
            updated_at=now,
        )
        self._session.add(alert)
        await self._session.flush()
        return alert, True

    async def resolve_open_alerts_for_connector(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        now: datetime,
    ) -> int:
        """Auto-resolve open/acknowledged alerts once a connector completes a clean sync."""
        stmt = select(ConnectorAlert).where(
            ConnectorAlert.tenant_id == tenant_id,
            ConnectorAlert.connector_id == connector_id,
            ConnectorAlert.status.in_(
                [ConnectorAlertStatus.OPEN.value, ConnectorAlertStatus.ACKNOWLEDGED.value]
            ),
        )
        alerts = list((await self._session.execute(stmt)).scalars().all())
        for alert in alerts:
            alert.status = ConnectorAlertStatus.RESOLVED.value
            alert.resolved_at = now
            self._session.add(alert)
        if alerts:
            await self._session.flush()
        return len(alerts)

    async def list_alerts(
        self,
        *,
        tenant_id: UUID,
        allowed_group_ids: set[UUID] | None,
        status_filter: ConnectorAlertStatus | None = None,
        connector_id: UUID | None = None,
        limit: int = 50,
    ) -> tuple[list[tuple[ConnectorAlert, str | None]], int, int]:
        """List connector alerts scoped strictly to tenant and allowed owner groups."""
        base_stmt = (
            select(ConnectorAlert, Connector.name)
            .join(
                Connector,
                (Connector.id == ConnectorAlert.connector_id)
                & (Connector.tenant_id == ConnectorAlert.tenant_id),
            )
            .where(ConnectorAlert.tenant_id == tenant_id)
        )
        if allowed_group_ids is not None:
            if not allowed_group_ids:
                return [], 0, 0
            base_stmt = base_stmt.where(
                (Connector.owner_group_id.is_(None))
                | (Connector.owner_group_id.in_(allowed_group_ids))
            )
        if connector_id is not None:
            base_stmt = base_stmt.where(ConnectorAlert.connector_id == connector_id)

        open_count_stmt = select(func.count()).select_from(
            base_stmt.where(ConnectorAlert.status == ConnectorAlertStatus.OPEN.value).subquery()
        )
        open_count = int((await self._session.execute(open_count_stmt)).scalar() or 0)

        filtered_stmt = base_stmt
        if status_filter is not None:
            filtered_stmt = filtered_stmt.where(ConnectorAlert.status == status_filter.value)

        total_stmt = select(func.count()).select_from(filtered_stmt.subquery())
        total = int((await self._session.execute(total_stmt)).scalar() or 0)

        rows_stmt = filtered_stmt.order_by(ConnectorAlert.updated_at.desc()).limit(limit)
        rows = [(row[0], row[1]) for row in (await self._session.execute(rows_stmt)).all()]
        return rows, total, open_count

    async def get_alert_by_id(
        self,
        *,
        tenant_id: UUID,
        alert_id: UUID,
    ) -> tuple[ConnectorAlert | None, Connector | None]:
        stmt = (
            select(ConnectorAlert, Connector)
            .join(
                Connector,
                (Connector.id == ConnectorAlert.connector_id)
                & (Connector.tenant_id == ConnectorAlert.tenant_id),
            )
            .where(
                ConnectorAlert.tenant_id == tenant_id,
                ConnectorAlert.id == alert_id,
            )
        )
        row = (await self._session.execute(stmt)).first()
        if row is None:
            return None, None
        return row[0], row[1]

    async def save_alert(self, alert: ConnectorAlert) -> ConnectorAlert:
        self._session.add(alert)
        await self._session.flush()
        return alert
