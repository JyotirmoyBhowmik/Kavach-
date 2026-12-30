from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime
from uuid import UUID, uuid4

from pydantic import ValidationError

from app.core.agent_auth import validate_agent_idempotency_key
from app.core.config import Settings
from app.core.encoding import validate_json_depth
from app.core.errors import ConflictError, ErrorCode, KavachError
from app.core.logging import request_id_ctx
from app.models.agent import Agent, AgentStatus
from app.models.agent_inventory import InventorySnapshot
from app.repositories.agent_inventory_repository import AgentInventoryRepository
from app.repositories.agent_repository import AgentRepository
from app.repositories.agent_snapshot_repository import AgentSnapshotRepository
from app.repositories.audit_repository import AuditRepository
from app.schemas.agent import (
    AgentInventoryDeltaPayload,
    AgentInventoryIngestResponse,
    AgentInventorySnapshotPayload,
)


def parse_inventory_payload(
    raw_bytes: bytes,
) -> AgentInventorySnapshotPayload | AgentInventoryDeltaPayload:
    """Strictly parse and schema-validate full snapshot or delta payloads."""
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="Inventory body must be valid UTF-8 JSON.",
            status_code=400,
        ) from exc

    if not isinstance(parsed, dict):
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="Inventory payload must be a JSON object.",
            status_code=422,
        )

    validate_json_depth(parsed, max_depth=16, max_nodes=100_000)

    schema_ver = str(parsed.get("schema_version", ""))
    if schema_ver and not schema_ver.startswith("1."):
        raise KavachError(
            code=ErrorCode.UNSUPPORTED_SCHEMA_VERSION,
            message=f"Unsupported inventory schema_version '{schema_ver}'. Expected 1.x.",
            status_code=400,
        )

    is_delta = (
        parsed.get("mode") == "delta"
        or ("base_state_digest_sha256" in parsed and isinstance(parsed.get("packages"), dict))
        or ("base_snapshot_id" in parsed)
    )
    try:
        if is_delta:
            return AgentInventoryDeltaPayload.model_validate(parsed)
        return AgentInventorySnapshotPayload.model_validate(parsed)
    except ValidationError as exc:
        details = [
            {
                "field": ".".join(str(p) for p in err.get("loc", ())),
                "loc": [str(p) for p in err.get("loc", ())],
                "message": str(err.get("msg", "Invalid field")),
                "code": str(err.get("type", "value_error")),
            }
            for err in exc.errors()[:25]
        ]
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="Agent inventory payload failed schema validation.",
            status_code=422,
            details=details,
        ) from exc


class AgentInventoryService:
    """Handles deduplicated full snapshots, validated delta reconciliation, and bounded history."""

    def __init__(
        self,
        *,
        agent_repo: AgentRepository,
        inventory_repo: AgentInventoryRepository,
        snapshot_repo: AgentSnapshotRepository,
        audit_repo: AuditRepository,
        settings: Settings,
        ops_repo: object | None = None,
    ) -> None:
        self._agent_repo = agent_repo
        self._inv_repo = inventory_repo
        self._snapshot_repo = snapshot_repo
        self._audit_repo = audit_repo
        self._settings = settings
        self._ops = ops_repo

    async def _touch_asset_freshness(self, *, agent: Agent, collected_at: datetime) -> None:
        agent.last_inventory_at = collected_at
        if self._ops is not None:
            await self._ops.touch_asset_last_inventory(  # type: ignore[attr-defined]
                tenant_id=agent.tenant_id,
                asset_id=agent.asset_id,
                collected_at=collected_at,
            )

    async def ingest_inventory(
        self,
        *,
        agent: Agent,
        idempotency_key_header: str | None,
        raw_bytes: bytes,
        ip_address: str | None = None,
    ) -> AgentInventoryIngestResponse:
        idempotency_key = validate_agent_idempotency_key(idempotency_key_header)
        payload_sha256 = hashlib.sha256(raw_bytes).hexdigest()

        existing = await self._agent_repo.get_ingest_record(
            tenant_id=agent.tenant_id,
            agent_id=agent.id,
            idempotency_key=idempotency_key,
        )
        if existing is not None:
            if not hmac.compare_digest(existing.payload_sha256, payload_sha256):
                raise ConflictError(
                    "Idempotency-Key was already used with a different payload digest."
                )
            summary = existing.response_summary or {}
            return AgentInventoryIngestResponse(
                agent_id=agent.id,
                asset_id=agent.asset_id,
                snapshot_id=UUID(
                    str(
                        summary.get("snapshot_id") or existing.snapshot_id or agent.last_snapshot_id
                    )
                ),
                mode=summary.get("mode", "full"),
                sequence=int(summary.get("sequence", agent.last_inventory_sequence)),
                state_digest_sha256=str(
                    summary.get("state_digest_sha256", agent.last_state_digest_sha256 or "")
                ),
                deduplicated=bool(summary.get("deduplicated", False)),
                replayed=True,
                packages_total=int(summary.get("packages_total", 0)),
                ports_total=int(summary.get("ports_total", 0)),
                config_checks_total=int(summary.get("config_checks_total", 0)),
                retained_snapshots=int(summary.get("retained_snapshots", 1)),
                received_at=existing.created_at,
            )

        payload = parse_inventory_payload(raw_bytes)
        now = datetime.now(UTC)

        if isinstance(payload, AgentInventorySnapshotPayload):
            result = await self._ingest_full_snapshot(agent=agent, payload=payload, now=now)
        else:
            result = await self._ingest_delta(agent=agent, payload=payload, now=now)

        await self._agent_repo.create_ingest_record(
            tenant_id=agent.tenant_id,
            agent_id=agent.id,
            idempotency_key=idempotency_key,
            endpoint_type=f"inventory:{result.mode}",
            payload_sha256=payload_sha256,
            snapshot_id=result.snapshot_id,
            response_summary=result.model_dump(mode="json"),
        )
        await self._audit_repo.create_event(
            tenant_id=agent.tenant_id,
            actor_user_id=None,
            actor_email=f"agent+{agent.id}@system.kavach",
            action=f"agent.inventory_{result.mode}",
            target_type="agent",
            target_id=str(agent.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={
                "asset_id": str(agent.asset_id),
                "sequence": result.sequence,
                "deduplicated": result.deduplicated,
                "packages_total": result.packages_total,
                "ports_total": result.ports_total,
            },
        )
        return result

    async def _ingest_full_snapshot(
        self, *, agent: Agent, payload: AgentInventorySnapshotPayload, now: datetime
    ) -> AgentInventoryIngestResponse:
        if agent.last_state_digest_sha256 and hmac.compare_digest(
            agent.last_state_digest_sha256, payload.state_digest_sha256
        ):
            latest = await self._snapshot_repo.get_latest_snapshot(
                tenant_id=agent.tenant_id, agent_id=agent.id
            )
            agent.last_seen = now
            agent.status = AgentStatus.ACTIVE.value
            agent.offline_alerted_at = None
            agent.last_inventory_sequence = max(agent.last_inventory_sequence, payload.sequence)
            await self._touch_asset_freshness(agent=agent, collected_at=now)
            await self._agent_repo.save_agent(agent)
            return AgentInventoryIngestResponse(
                agent_id=agent.id,
                asset_id=agent.asset_id,
                snapshot_id=latest.snapshot_id if latest else payload.snapshot_id,
                mode="full",
                sequence=agent.last_inventory_sequence,
                state_digest_sha256=payload.state_digest_sha256,
                deduplicated=True,
                replayed=False,
                packages_total=latest.package_count if latest else len(payload.packages),
                ports_total=latest.port_count if latest else len(payload.listening_ports),
                config_checks_total=(
                    latest.config_check_count if latest else len(payload.configuration_checks)
                ),
                retained_snapshots=1,
                received_at=now,
            )

        pkg_total, port_total, chk_total = await self._inv_repo.replace_full_inventory(
            tenant_id=agent.tenant_id,
            asset_id=agent.asset_id,
            packages=payload.packages,
            listening_ports=payload.listening_ports,
            config_checks=payload.configuration_checks,
            collected_at=payload.collected_at,
        )

        snapshot = InventorySnapshot(
            tenant_id=agent.tenant_id,
            agent_id=agent.id,
            asset_id=agent.asset_id,
            snapshot_id=payload.snapshot_id,
            sequence=payload.sequence,
            snapshot_kind="full",
            base_snapshot_id=None,
            state_hash=payload.state_digest_sha256,
            taken_at=payload.collected_at,
            os_info=payload.os.model_dump(mode="json"),
            kernel_info=payload.kernel_build.model_dump(mode="json"),
            services=[s.model_dump(mode="json") for s in payload.services[:500]],
            package_count=pkg_total,
            port_count=port_total,
            service_count=len(payload.services),
            config_check_count=chk_total,
            delta_summary={},
        )
        retained = await self._snapshot_repo.record_snapshot_and_prune(
            snapshot=snapshot,
            max_retained=self._settings.agent_max_retained_snapshots,
        )

        agent.os_family, agent.os_name = payload.os.family, payload.os.name
        agent.os_version, agent.os_arch = payload.os.version, payload.os.arch
        agent.kernel_release = payload.kernel_build.release
        agent.hostname = payload.identity_signals.hostname
        agent.last_seen, agent.status = now, AgentStatus.ACTIVE.value
        agent.offline_alerted_at = None
        agent.last_snapshot_id = payload.snapshot_id
        agent.last_inventory_sequence = payload.sequence
        agent.last_state_digest_sha256 = payload.state_digest_sha256
        await self._touch_asset_freshness(agent=agent, collected_at=now)
        await self._agent_repo.save_agent(agent)

        return AgentInventoryIngestResponse(
            agent_id=agent.id,
            asset_id=agent.asset_id,
            snapshot_id=payload.snapshot_id,
            mode="full",
            sequence=payload.sequence,
            state_digest_sha256=payload.state_digest_sha256,
            deduplicated=False,
            replayed=False,
            packages_total=pkg_total,
            ports_total=port_total,
            config_checks_total=chk_total,
            retained_snapshots=retained,
            received_at=now,
        )

    async def _ingest_delta(
        self, *, agent: Agent, payload: AgentInventoryDeltaPayload, now: datetime
    ) -> AgentInventoryIngestResponse:
        if (
            agent.last_snapshot_id is None
            or payload.base_snapshot_id != agent.last_snapshot_id
            or payload.base_sequence != agent.last_inventory_sequence
            or not agent.last_state_digest_sha256
            or not hmac.compare_digest(
                agent.last_state_digest_sha256, payload.base_state_digest_sha256
            )
        ):
            raise KavachError(
                code=ErrorCode.AGENT_DELTA_BASE_MISMATCH,
                message="Inventory delta base snapshot, sequence, or state digest does not match latest server state; send a full snapshot.",
                status_code=409,
            )

        pkg_total, port_total, chk_total = await self._inv_repo.apply_inventory_delta(
            tenant_id=agent.tenant_id,
            asset_id=agent.asset_id,
            packages_diff=payload.packages,
            ports_diff=payload.listening_ports,
            checks_diff=payload.configuration_checks,
            collected_at=payload.collected_at,
        )

        prev_snapshot = await self._snapshot_repo.get_latest_snapshot(
            tenant_id=agent.tenant_id, agent_id=agent.id
        )
        new_snapshot_id = payload.snapshot_id or uuid4()
        os_info = (
            payload.os.model_dump(mode="json")
            if payload.os
            else (prev_snapshot.os_info if prev_snapshot else {})
        )
        kernel_info = (
            payload.kernel_build.model_dump(mode="json")
            if payload.kernel_build
            else (prev_snapshot.kernel_info if prev_snapshot else {})
        )
        prev_services = list(prev_snapshot.services) if prev_snapshot else []
        if payload.services:
            svc_map = {str(s.get("name")): s for s in prev_services if isinstance(s, dict)}
            for rem in payload.services.removed:
                svc_map.pop(rem.name, None)
            for upd in [*payload.services.added, *payload.services.updated]:
                svc_map[upd.name] = upd.model_dump(mode="json")
            prev_services = list(svc_map.values())[:500]

        snapshot = InventorySnapshot(
            tenant_id=agent.tenant_id,
            agent_id=agent.id,
            asset_id=agent.asset_id,
            snapshot_id=new_snapshot_id,
            sequence=payload.sequence,
            snapshot_kind="delta",
            base_snapshot_id=payload.base_snapshot_id,
            state_hash=payload.new_state_digest_sha256,
            taken_at=payload.collected_at,
            os_info=os_info,
            kernel_info=kernel_info,
            services=prev_services,
            package_count=pkg_total,
            port_count=port_total,
            service_count=len(prev_services),
            config_check_count=chk_total,
            delta_summary={
                "packages": {
                    "added": len(payload.packages.added) if payload.packages else 0,
                    "updated": len(payload.packages.updated) if payload.packages else 0,
                    "removed": len(payload.packages.removed) if payload.packages else 0,
                },
                "ports": {
                    "added": len(payload.listening_ports.added) if payload.listening_ports else 0,
                    "updated": (
                        len(payload.listening_ports.updated) if payload.listening_ports else 0
                    ),
                    "removed": (
                        len(payload.listening_ports.removed) if payload.listening_ports else 0
                    ),
                },
            },
        )
        retained = await self._snapshot_repo.record_snapshot_and_prune(
            snapshot=snapshot,
            max_retained=self._settings.agent_max_retained_snapshots,
        )

        if payload.os:
            agent.os_family, agent.os_name = payload.os.family, payload.os.name
            agent.os_version, agent.os_arch = payload.os.version, payload.os.arch
        if payload.kernel_build:
            agent.kernel_release = payload.kernel_build.release
        agent.last_seen, agent.status = now, AgentStatus.ACTIVE.value
        agent.offline_alerted_at = None
        agent.last_snapshot_id = new_snapshot_id
        agent.last_inventory_sequence = payload.sequence
        agent.last_state_digest_sha256 = payload.new_state_digest_sha256
        await self._touch_asset_freshness(agent=agent, collected_at=now)
        await self._agent_repo.save_agent(agent)

        return AgentInventoryIngestResponse(
            agent_id=agent.id,
            asset_id=agent.asset_id,
            snapshot_id=new_snapshot_id,
            mode="delta",
            sequence=payload.sequence,
            state_digest_sha256=payload.new_state_digest_sha256,
            deduplicated=False,
            replayed=False,
            packages_total=pkg_total,
            ports_total=port_total,
            config_checks_total=chk_total,
            retained_snapshots=retained,
            received_at=now,
        )
