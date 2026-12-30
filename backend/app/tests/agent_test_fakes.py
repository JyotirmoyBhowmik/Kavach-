from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from app.core.pagination import decode_cursor
from app.models.agent import AgentStatus
from app.schemas.agent_inventory import (
    AgentConfigCheckItem,
    AgentListeningPortItem,
    AgentPackageItem,
    ConfigCheckSectionDiff,
    PackageSectionDiff,
    PortSectionDiff,
)
from app.tests.conftest import InMemoryStore


@dataclass
class FakeEnrollmentTokenRecord:
    id: UUID
    tenant_id: UUID
    owner_group_id: UUID
    label: str
    token_hash: str
    max_uses: int
    uses_remaining: int
    expires_at: datetime
    used_at: datetime | None = None
    revoked_at: datetime | None = None
    revoked_by_user_id: UUID | None = None
    allowed_cidr: str | None = None
    scope_config: dict[str, Any] = field(default_factory=dict)
    created_by_user_id: UUID | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakeAgentRecord:
    id: UUID
    tenant_id: UUID
    owner_group_id: UUID
    asset_id: UUID
    enrollment_token_id: UUID | None
    hostname: str
    status: str = AgentStatus.ACTIVE.value
    version: str = "1.0.0"
    os_family: str = "linux"
    os_name: str = "ubuntu"
    os_version: str = "24.04"
    os_arch: str = "amd64"
    kernel_release: str | None = None
    machine_id_sha256: str = ""
    bios_system_uuid: str | None = None
    boot_id: str | None = None
    last_seen: datetime | None = None
    uptime_seconds: int = 0
    health_status: str = "healthy"
    resource_use: dict[str, Any] = field(default_factory=dict)
    credential_fingerprint: str | None = None
    credential_expires_at: datetime | None = None
    previous_credential_fingerprint: str | None = None
    credential_grace_until: datetime | None = None
    pop_public_key_jwk: dict[str, Any] | None = None
    config_version: int = 1
    config: dict[str, Any] = field(default_factory=dict)
    last_snapshot_id: UUID | None = None
    last_inventory_sequence: int = 0
    last_state_digest_sha256: str | None = None
    update_status: dict[str, Any] = field(default_factory=dict)
    update_reported_at: datetime | None = None
    offline_alerted_at: datetime | None = None
    revoked_at: datetime | None = None
    revoked_by_user_id: UUID | None = None
    revoked_reason: str | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakeAgentReleaseRecord:
    id: UUID
    tenant_id: UUID
    version: str
    channel: str
    rollout_percent: int
    target_group_ids: list[str]
    min_supported_version: str | None
    artifacts: list[dict[str, Any]]
    key_id: str
    signature: str
    release_notes: str | None
    issued_at: datetime
    expires_at: datetime
    is_active: bool = True
    halted_at: datetime | None = None
    halted_reason: str | None = None
    created_by_user_id: UUID | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakeIngestRecord:
    id: UUID
    tenant_id: UUID
    agent_id: UUID
    idempotency_key: str
    endpoint_type: str
    payload_sha256: str
    snapshot_id: UUID | None
    response_summary: dict[str, Any]
    expires_at: datetime
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakeSnapshotRecord:
    tenant_id: UUID
    agent_id: UUID
    asset_id: UUID
    snapshot_id: UUID
    sequence: int
    snapshot_kind: str
    base_snapshot_id: UUID | None
    state_hash: str
    taken_at: datetime
    os_info: dict[str, Any]
    kernel_info: dict[str, Any]
    services: list[dict[str, Any]]
    package_count: int
    port_count: int
    service_count: int
    config_check_count: int
    delta_summary: dict[str, Any]
    id: UUID = field(default_factory=uuid4)
    is_latest: bool = True


@dataclass
class FakeAssetPackageRecord:
    id: UUID
    tenant_id: UUID
    asset_id: UUID
    ecosystem: str
    name: str
    version: str
    release: str | None
    epoch: str | None
    arch: str
    source: str
    purl: str | None
    first_seen: datetime
    last_seen: datetime


@dataclass
class FakeAssetPortRecord:
    id: UUID
    tenant_id: UUID
    asset_id: UUID
    protocol: str
    bind_address: str
    port: int
    process_name: str | None
    pid: int | None
    loopback_only: bool
    first_seen: datetime
    last_seen: datetime


@dataclass
class FakeAssetConfigRecord:
    id: UUID
    tenant_id: UUID
    asset_id: UUID
    check_id: str
    benchmark: str
    title: str
    status: str
    expected: str | None
    observed_summary: str | None
    checked_at: datetime


class AgentMemorySpace:
    def __init__(self, store: InMemoryStore) -> None:
        self.store = store
        self.tokens: dict[UUID, FakeEnrollmentTokenRecord] = {}
        self.agents: dict[UUID, FakeAgentRecord] = {}
        self.ingests: dict[tuple[UUID, UUID, str], FakeIngestRecord] = {}
        self.snapshots: dict[UUID, FakeSnapshotRecord] = {}
        self.packages: dict[UUID, FakeAssetPackageRecord] = {}
        self.ports: dict[UUID, FakeAssetPortRecord] = {}
        self.checks: dict[UUID, FakeAssetConfigRecord] = {}
        self.releases: dict[UUID, FakeAgentReleaseRecord] = {}


class FakeAgentRepository:
    def __init__(self, mem: AgentMemorySpace) -> None:
        self._m = mem

    async def bind_tenant_rls(self, tenant_id: UUID) -> None:
        return None

    async def create_enrollment_token(self, **kwargs: Any) -> FakeEnrollmentTokenRecord:
        row = FakeEnrollmentTokenRecord(id=uuid4(), uses_remaining=kwargs["max_uses"], **kwargs)
        self._m.tokens[row.id] = row
        return row

    async def list_enrollment_tokens(
        self, *, tenant_id: UUID, allowed_group_ids: Iterable[UUID] | None = None
    ) -> list[FakeEnrollmentTokenRecord]:
        gset = set(allowed_group_ids) if allowed_group_ids is not None else None
        rows = [
            t
            for t in self._m.tokens.values()
            if t.tenant_id == tenant_id and (gset is None or t.owner_group_id in gset)
        ]
        rows.sort(key=lambda t: (t.created_at, t.id), reverse=True)
        return rows

    async def get_enrollment_token_by_id(
        self, *, tenant_id: UUID, token_id: UUID
    ) -> FakeEnrollmentTokenRecord | None:
        row = self._m.tokens.get(token_id)
        return row if row and row.tenant_id == tenant_id else None

    async def get_enrollment_token_by_hash_for_auth(
        self, token_hash: str
    ) -> FakeEnrollmentTokenRecord | None:
        return next((t for t in self._m.tokens.values() if t.token_hash == token_hash), None)

    async def consume_enrollment_token(
        self, *, tenant_id: UUID, token_id: UUID, now: datetime
    ) -> bool:
        row = self._m.tokens.get(token_id)
        if (
            not row
            or row.tenant_id != tenant_id
            or row.revoked_at is not None
            or row.expires_at <= now
            or row.uses_remaining <= 0
        ):
            return False
        row.uses_remaining -= 1
        row.used_at = now
        return True

    async def revoke_enrollment_token(
        self, *, token: FakeEnrollmentTokenRecord, revoked_by_user_id: UUID | None, now: datetime
    ) -> FakeEnrollmentTokenRecord:
        token.revoked_at, token.revoked_by_user_id, token.uses_remaining = (
            now,
            revoked_by_user_id,
            0,
        )
        return token

    async def get_agent_by_id(self, *, tenant_id: UUID, agent_id: UUID) -> FakeAgentRecord | None:
        row = self._m.agents.get(agent_id)
        return row if row and row.tenant_id == tenant_id else None

    async def get_agent_by_id_for_auth(self, agent_id: UUID) -> FakeAgentRecord | None:
        return self._m.agents.get(agent_id)

    async def get_agent_by_cert_fingerprint_for_auth(
        self, cert_sha256: str
    ) -> FakeAgentRecord | None:
        return next(
            (
                a
                for a in self._m.agents.values()
                if cert_sha256 in (a.credential_fingerprint, a.previous_credential_fingerprint)
            ),
            None,
        )

    async def list_agents(
        self,
        *,
        tenant_id: UUID,
        allowed_group_ids: Iterable[UUID] | None = None,
        status_filter: AgentStatus | None = None,
        limit: int = 25,
        cursor: str | None = None,
    ) -> tuple[list[FakeAgentRecord], int, bool]:
        gset = set(allowed_group_ids) if allowed_group_ids is not None else None
        rows = [
            a
            for a in self._m.agents.values()
            if a.tenant_id == tenant_id
            and (gset is None or a.owner_group_id in gset)
            and (status_filter is None or a.status == status_filter.value)
        ]
        rows.sort(key=lambda a: (a.created_at, a.id), reverse=True)
        total = len(rows)
        if cursor:
            dec = decode_cursor(cursor, expected_sort_by="created_at", expected_sort_dir="desc")
            rows = [a for a in rows if (a.created_at, a.id) < (dec.sort_value, dec.item_id)]
        return rows[:limit], total, len(rows) > limit

    async def list_all_for_alerts(
        self, *, tenant_id: UUID, allowed_group_ids: Iterable[UUID] | None = None
    ) -> list[FakeAgentRecord]:
        gset = set(allowed_group_ids) if allowed_group_ids is not None else None
        return [
            a
            for a in self._m.agents.values()
            if a.tenant_id == tenant_id
            and a.status in (AgentStatus.ACTIVE.value, AgentStatus.OFFLINE.value)
            and (gset is None or a.owner_group_id in gset)
        ]

    async def list_active_by_machine_id(
        self, *, tenant_id: UUID, machine_id_sha256: str
    ) -> list[FakeAgentRecord]:
        return [
            a
            for a in self._m.agents.values()
            if a.tenant_id == tenant_id
            and a.machine_id_sha256 == machine_id_sha256
            and a.status in (AgentStatus.ACTIVE.value, AgentStatus.OFFLINE.value)
        ]

    async def create_agent(self, agent: Any) -> FakeAgentRecord:
        rec = FakeAgentRecord(
            id=agent.id,
            tenant_id=agent.tenant_id,
            owner_group_id=agent.owner_group_id,
            asset_id=agent.asset_id,
            enrollment_token_id=agent.enrollment_token_id,
            hostname=agent.hostname,
            status=agent.status,
            version=agent.version,
            os_family=agent.os_family,
            os_name=agent.os_name,
            os_version=agent.os_version,
            os_arch=agent.os_arch,
            machine_id_sha256=agent.machine_id_sha256,
            bios_system_uuid=agent.bios_system_uuid,
            boot_id=agent.boot_id,
            last_seen=agent.last_seen,
            credential_fingerprint=agent.credential_fingerprint,
            credential_expires_at=agent.credential_expires_at,
            pop_public_key_jwk=agent.pop_public_key_jwk,
            config_version=agent.config_version,
            config=dict(agent.config),
        )
        self._m.agents[rec.id] = rec
        return rec

    async def save_agent(self, agent: FakeAgentRecord) -> FakeAgentRecord:
        agent.updated_at = datetime.now(UTC)
        self._m.agents[agent.id] = agent
        return agent

    async def get_ingest_record(
        self, *, tenant_id: UUID, agent_id: UUID, idempotency_key: str
    ) -> FakeIngestRecord | None:
        return self._m.ingests.get((tenant_id, agent_id, idempotency_key))

    async def create_ingest_record(self, **kwargs: Any) -> FakeIngestRecord:
        ttl = kwargs.pop("ttl_hours", 72)
        rec = FakeIngestRecord(
            id=uuid4(), expires_at=datetime.now(UTC) + timedelta(hours=ttl), **kwargs
        )
        self._m.ingests[(rec.tenant_id, rec.agent_id, rec.idempotency_key)] = rec
        return rec


class FakeAgentReleaseRepository:
    def __init__(self, mem: AgentMemorySpace) -> None:
        self._m = mem

    async def create_release(self, release: Any) -> FakeAgentReleaseRecord:
        rec = FakeAgentReleaseRecord(
            id=getattr(release, "id", None) or uuid4(),
            tenant_id=release.tenant_id,
            version=release.version,
            channel=release.channel,
            rollout_percent=release.rollout_percent,
            target_group_ids=list(release.target_group_ids or []),
            min_supported_version=release.min_supported_version,
            artifacts=list(release.artifacts or []),
            key_id=release.key_id,
            signature=release.signature,
            release_notes=release.release_notes,
            issued_at=release.issued_at,
            expires_at=release.expires_at,
            is_active=release.is_active,
            halted_at=release.halted_at,
            halted_reason=release.halted_reason,
            created_by_user_id=release.created_by_user_id,
        )
        self._m.releases[rec.id] = rec
        return rec

    async def list_releases(self, *, tenant_id: UUID) -> list[FakeAgentReleaseRecord]:
        rows = [r for r in self._m.releases.values() if r.tenant_id == tenant_id]
        rows.sort(key=lambda r: (r.created_at, r.id), reverse=True)
        return rows

    async def list_active_releases(
        self, *, tenant_id: UUID, now: datetime | None = None
    ) -> list[FakeAgentReleaseRecord]:
        current = now or datetime.now(UTC)
        rows = [
            r
            for r in self._m.releases.values()
            if r.tenant_id == tenant_id
            and r.is_active
            and r.halted_at is None
            and r.expires_at > current
        ]
        rows.sort(key=lambda r: (r.issued_at, r.id), reverse=True)
        return rows

    async def get_release_by_id(
        self, *, tenant_id: UUID, release_id: UUID
    ) -> FakeAgentReleaseRecord | None:
        row = self._m.releases.get(release_id)
        return row if row and row.tenant_id == tenant_id else None

    async def get_release_by_version(
        self, *, tenant_id: UUID, version: str
    ) -> FakeAgentReleaseRecord | None:
        cleaned = version.strip()
        return next(
            (
                r
                for r in self._m.releases.values()
                if r.tenant_id == tenant_id and r.version == cleaned
            ),
            None,
        )

    async def save_release(self, release: FakeAgentReleaseRecord) -> FakeAgentReleaseRecord:
        release.updated_at = datetime.now(UTC)
        self._m.releases[release.id] = release
        return release


class FakeAgentInventoryAndSnapshotRepo:
    def __init__(self, mem: AgentMemorySpace) -> None:
        self._m = mem

    async def replace_full_inventory(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID,
        packages: list[AgentPackageItem],
        listening_ports: list[AgentListeningPortItem],
        config_checks: list[AgentConfigCheckItem],
        collected_at: datetime,
    ) -> tuple[int, int, int]:
        for store in (self._m.packages, self._m.ports, self._m.checks):
            for k in [
                k for k, v in store.items() if v.tenant_id == tenant_id and v.asset_id == asset_id
            ]:
                del store[k]
        for p in packages:
            row = FakeAssetPackageRecord(
                uuid4(),
                tenant_id,
                asset_id,
                p.ecosystem.value,
                p.name,
                p.version,
                p.release,
                p.epoch,
                p.architecture,
                p.source,
                p.purl,
                collected_at,
                collected_at,
            )
            self._m.packages[row.id] = row
        for lp in listening_ports:
            row = FakeAssetPortRecord(
                uuid4(),
                tenant_id,
                asset_id,
                lp.protocol.value,
                lp.bind_address,
                lp.port,
                lp.process_name,
                lp.pid,
                lp.loopback_only,
                collected_at,
                collected_at,
            )
            self._m.ports[row.id] = row
        for c in config_checks:
            row = FakeAssetConfigRecord(
                uuid4(),
                tenant_id,
                asset_id,
                c.check_id,
                c.benchmark,
                c.title,
                c.status.value,
                c.expected,
                c.observed_summary,
                c.checked_at or collected_at,
            )
            self._m.checks[row.id] = row
        return len(packages), len(listening_ports), len(config_checks)

    async def apply_inventory_delta(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID,
        packages_diff: PackageSectionDiff | None,
        ports_diff: PortSectionDiff | None,
        checks_diff: ConfigCheckSectionDiff | None,
        collected_at: datetime,
    ) -> tuple[int, int, int]:
        if packages_diff:
            for rem in packages_diff.removed:
                for k, v in list(self._m.packages.items()):
                    if (v.tenant_id, v.asset_id, v.name, v.version) == (
                        tenant_id,
                        asset_id,
                        rem.name,
                        rem.version,
                    ):
                        del self._m.packages[k]
            for p in [*packages_diff.added, *packages_diff.updated]:
                row = FakeAssetPackageRecord(
                    uuid4(),
                    tenant_id,
                    asset_id,
                    p.ecosystem.value,
                    p.name,
                    p.version,
                    p.release,
                    p.epoch,
                    p.architecture,
                    p.source,
                    p.purl,
                    collected_at,
                    collected_at,
                )
                self._m.packages[row.id] = row
        if ports_diff:
            for rem in ports_diff.removed:
                for k, v in list(self._m.ports.items()):
                    if (v.tenant_id, v.asset_id, v.port, v.protocol) == (
                        tenant_id,
                        asset_id,
                        rem.port,
                        rem.protocol.value,
                    ):
                        del self._m.ports[k]
            for lp in [*ports_diff.added, *ports_diff.updated]:
                row = FakeAssetPortRecord(
                    uuid4(),
                    tenant_id,
                    asset_id,
                    lp.protocol.value,
                    lp.bind_address,
                    lp.port,
                    lp.process_name,
                    lp.pid,
                    lp.loopback_only,
                    collected_at,
                    collected_at,
                )
                self._m.ports[row.id] = row
        return (
            sum(
                1
                for v in self._m.packages.values()
                if v.tenant_id == tenant_id and v.asset_id == asset_id
            ),
            sum(
                1
                for v in self._m.ports.values()
                if v.tenant_id == tenant_id and v.asset_id == asset_id
            ),
            sum(
                1
                for v in self._m.checks.values()
                if v.tenant_id == tenant_id and v.asset_id == asset_id
            ),
        )

    async def get_latest_snapshot(
        self, *, tenant_id: UUID, agent_id: UUID
    ) -> FakeSnapshotRecord | None:
        snaps = [
            s
            for s in self._m.snapshots.values()
            if s.tenant_id == tenant_id and s.agent_id == agent_id
        ]
        snaps.sort(key=lambda s: (s.sequence, s.taken_at), reverse=True)
        return snaps[0] if snaps else None

    async def record_snapshot_and_prune(self, *, snapshot: Any, max_retained: int) -> int:
        rec = FakeSnapshotRecord(
            tenant_id=snapshot.tenant_id,
            agent_id=snapshot.agent_id,
            asset_id=snapshot.asset_id,
            snapshot_id=snapshot.snapshot_id,
            sequence=snapshot.sequence,
            snapshot_kind=snapshot.snapshot_kind,
            base_snapshot_id=snapshot.base_snapshot_id,
            state_hash=snapshot.state_hash,
            taken_at=snapshot.taken_at,
            os_info=snapshot.os_info,
            kernel_info=snapshot.kernel_info,
            services=snapshot.services,
            package_count=snapshot.package_count,
            port_count=snapshot.port_count,
            service_count=snapshot.service_count,
            config_check_count=snapshot.config_check_count,
            delta_summary=snapshot.delta_summary,
        )
        self._m.snapshots[rec.id] = rec
        snaps = [
            s
            for s in self._m.snapshots.values()
            if s.tenant_id == rec.tenant_id and s.agent_id == rec.agent_id
        ]
        snaps.sort(key=lambda s: (s.sequence, s.taken_at), reverse=True)
        if len(snaps) > max_retained:
            for stale in snaps[max_retained:]:
                self._m.snapshots.pop(stale.id, None)
            return max_retained
        return len(snaps)

    async def list_asset_inventory(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID,
        search: str | None = None,
        ecosystem: str | None = None,
        package_limit: int = 200,
    ) -> dict[str, Any]:
        snaps = [
            s
            for s in self._m.snapshots.values()
            if s.tenant_id == tenant_id and s.asset_id == asset_id
        ]
        snaps.sort(key=lambda s: (s.taken_at, s.sequence), reverse=True)
        pkgs = [
            p
            for p in self._m.packages.values()
            if p.tenant_id == tenant_id and p.asset_id == asset_id
        ]
        if ecosystem:
            pkgs = [p for p in pkgs if p.ecosystem == ecosystem.lower()]
        if search and search.strip():
            term = search.strip().lower()
            pkgs = [p for p in pkgs if term in p.name.lower() or term in p.version.lower()]
        ports = [
            p for p in self._m.ports.values() if p.tenant_id == tenant_id and p.asset_id == asset_id
        ]
        checks = [
            c
            for c in self._m.checks.values()
            if c.tenant_id == tenant_id and c.asset_id == asset_id
        ]
        return {
            "latest_snapshot": snaps[0] if snaps else None,
            "packages": pkgs[:package_limit],
            "listening_ports": ports,
            "config_results": checks,
            "packages_total": len(pkgs),
            "ports_total": len(ports),
            "config_results_total": len(checks),
        }
