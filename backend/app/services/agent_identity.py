from __future__ import annotations

import logging
from datetime import datetime, timedelta
from uuid import UUID

from app.connectors.base import NormalizedAsset, NormalizedAssetIdentifier
from app.core.agent_auth import sign_agent_config_ed25519
from app.core.agent_release_signing import compare_semver, parse_semver
from app.core.config import Settings
from app.core.logging import request_id_ctx
from app.core.redis import get_redis_client
from app.models.agent import Agent, AgentStatus
from app.models.asset import AssetType, Environment
from app.models.connector import AssetIdentifierKind
from app.repositories.agent_repository import AgentRepository
from app.repositories.audit_repository import AuditRepository
from app.repositories.connector_repository import ConnectorRepository
from app.schemas.agent import (
    AgentPolicyConfig,
    IdentitySignals,
    SignedAgentConfigEnvelope,
)

logger = logging.getLogger("kavach.services.agent_identity")


def get_config_signing_secret(settings: Settings) -> str:
    if settings.agent_config_signing_key is not None:
        return settings.agent_config_signing_key.get_secret_value()
    return settings.secret_key.get_secret_value()


def build_signed_config(
    agent: Agent,
    *,
    settings: Settings,
    now: datetime,
    group_schedule: object | None = None,
) -> SignedAgentConfigEnvelope:
    from app.services.agent_operations import apply_group_schedule_to_policy

    base_dict, effective_version = apply_group_schedule_to_policy(
        agent.config or {},
        int(agent.config_version or 1),
        group_schedule,  # type: ignore[arg-type]
    )
    policy = AgentPolicyConfig.model_validate(base_dict)
    if settings.agent_min_supported_version:
        floor = settings.agent_min_supported_version.strip().lstrip("v")
        try:
            parse_semver(floor)
            if not policy.min_agent_version or compare_semver(policy.min_agent_version, floor) < 0:
                policy.min_agent_version = floor
        except Exception:  # noqa: S110
            pass
    cfg_dict = policy.model_dump(mode="json")
    issued = now.replace(microsecond=0)
    expires = issued + timedelta(hours=24)
    sig, kid = sign_agent_config_ed25519(
        master_secret=get_config_signing_secret(settings),
        agent_id=agent.id,
        tenant_id=agent.tenant_id,
        owner_group_id=agent.owner_group_id,
        config_version=effective_version,
        issued_at=issued,
        expires_at=expires,
        config=cfg_dict,
    )
    return SignedAgentConfigEnvelope(
        schema_version="1.0",
        agent_id=agent.id,
        tenant_id=agent.tenant_id,
        owner_group_id=agent.owner_group_id,
        config_version=effective_version,
        issued_at=issued,
        expires_at=expires,
        algorithm="ed25519",
        key_id=kid,
        signature=sig,
        config=policy,
    )


def is_agent_offline(agent: Agent, *, settings: Settings, now: datetime) -> bool:
    if agent.status not in (AgentStatus.ACTIVE.value, AgentStatus.OFFLINE.value):
        return False
    baseline = agent.last_seen or agent.created_at
    return (now - baseline).total_seconds() > settings.agent_offline_threshold_seconds


async def blocklist_revoked_fingerprints(
    settings: Settings,
    fingerprints: list[str | None],
    expires_at: datetime | None,
    now: datetime,
) -> None:
    redis_client = get_redis_client(settings)
    if redis_client is None:
        return
    ttl = max(300, int((expires_at - now).total_seconds())) if expires_at else 7 * 86400
    for fp in fingerprints:
        if fp:
            try:
                await redis_client.setex(f"kavach:agent:revoked:{fp}", ttl, "1")
            except Exception:
                logger.warning("Failed to populate Redis agent revocation cache")


async def is_fingerprint_blocklisted(settings: Settings, fingerprint: str) -> bool:
    redis_client = get_redis_client(settings)
    if redis_client is None:
        return False
    try:
        return bool(await redis_client.get(f"kavach:agent:revoked:{fingerprint}"))
    except Exception:
        return False


async def resolve_or_create_asset_for_agent(
    *,
    agent_repo: AgentRepository,
    connector_repo: ConnectorRepository,
    audit_repo: AuditRepository,
    tenant_id: UUID,
    owner_group_id: UUID,
    agent_id: UUID,
    signals: IdentitySignals,
    ip_address: str | None,
) -> tuple[UUID, bool]:
    existing_same_machine = await agent_repo.list_active_by_machine_id(
        tenant_id=tenant_id, machine_id_sha256=signals.machine_id_sha256
    )
    clone_detected = False
    for prior in existing_same_machine:
        if (
            prior.bios_system_uuid
            and signals.bios_system_uuid
            and prior.bios_system_uuid == signals.bios_system_uuid
        ):
            prior.status = AgentStatus.SUPERSEDED.value
            await agent_repo.save_agent(prior)
            await audit_repo.create_event(
                tenant_id=tenant_id,
                actor_user_id=None,
                actor_email=f"agent+{agent_id}@system.kavach",
                action="asset.agent_reassociated",
                target_type="asset",
                target_id=str(prior.asset_id),
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="success",
                details={"previous_agent_id": str(prior.id), "new_agent_id": str(agent_id)},
            )
            return prior.asset_id, False
        if prior.boot_id and prior.boot_id != signals.boot_id:
            clone_detected = True

    identifiers: list[NormalizedAssetIdentifier] = [
        NormalizedAssetIdentifier(kind=AssetIdentifierKind.AGENT_ID, value=str(agent_id)),
        NormalizedAssetIdentifier(
            kind=AssetIdentifierKind.MACHINE_ID_HASH, value=signals.machine_id_sha256
        ),
        NormalizedAssetIdentifier(kind=AssetIdentifierKind.HOSTNAME, value=signals.hostname),
    ]
    if signals.fqdn:
        identifiers.append(
            NormalizedAssetIdentifier(kind=AssetIdentifierKind.FQDN, value=signals.fqdn)
        )
    if signals.bios_system_uuid:
        identifiers.append(
            NormalizedAssetIdentifier(
                kind=AssetIdentifierKind.BIOS_UUID, value=signals.bios_system_uuid
            )
        )
    for mac in signals.mac_addresses[:4]:
        identifiers.append(NormalizedAssetIdentifier(kind=AssetIdentifierKind.MAC, value=mac))
    for ip_val in signals.primary_ips[:4]:
        identifiers.append(NormalizedAssetIdentifier(kind=AssetIdentifierKind.IP, value=ip_val))
    if signals.cloud is not None:
        identifiers.append(
            NormalizedAssetIdentifier(
                kind=AssetIdentifierKind.CLOUD_INSTANCE_ID, value=signals.cloud.instance_id
            )
        )

    tags: list[tuple[str, str]] = [("managed_by", "kavach-agent")]
    if signals.cloud and signals.cloud.autoscaling_group:
        tags.append(("autoscaling_group", signals.cloud.autoscaling_group))
        tags.append(("ephemeral", "true"))

    asset = await connector_repo.resolve_or_create_asset(
        tenant_id=tenant_id,
        owner_group_id=owner_group_id,
        source="kavach-agent",
        normalized_asset=NormalizedAsset(
            name=signals.hostname[:160],
            asset_type=AssetType.HOST,
            hostname=signals.hostname,
            ip_address=signals.primary_ips[0] if signals.primary_ips else ip_address,
            environment=Environment.PROD,
            criticality=3,
            tags=tuple(tags),
            identifiers=tuple(identifiers),
        ),
    )
    if clone_detected:
        await audit_repo.create_event(
            tenant_id=tenant_id,
            actor_user_id=None,
            actor_email=f"agent+{agent_id}@system.kavach",
            action="asset.clone_detected",
            target_type="asset",
            target_id=str(asset.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={"machine_id_sha256": signals.machine_id_sha256, "agent_id": str(agent_id)},
        )
    return asset.id, clone_detected
