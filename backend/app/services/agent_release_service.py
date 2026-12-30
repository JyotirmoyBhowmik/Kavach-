from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from app.core.agent_release_signing import (
    compare_semver,
    compute_rollout_cohort_bucket,
    parse_semver,
    sign_release_manifest,
    validate_release_download_url,
    verify_presigned_release_manifest,
)
from app.core.config import Settings
from app.core.errors import AuthorizationError, ConflictError, ErrorCode, KavachError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import Principal, Role
from app.models.agent import Agent, AgentRelease, AgentReleaseChannel
from app.repositories.agent_release_repository import AgentReleaseRepository
from app.repositories.audit_repository import AuditRepository
from app.repositories.iam_repository import IamRepository
from app.schemas.agent import (
    AgentPolicyConfig,
    AgentReleaseArtifact,
    AgentReleaseCreateRequest,
    AgentReleaseListResponse,
    AgentReleaseResponse,
    AgentReleaseUpdateRequest,
    AgentUpdateManifestPollResponse,
    SignedAgentReleaseManifest,
)

_CHANNEL_ALLOWED: dict[str, frozenset[str]] = {
    "canary": frozenset({"canary", "early", "stable"}),
    "early": frozenset({"early", "stable"}),
    "stable": frozenset({"stable"}),
    "pinned": frozenset({"stable"}),
}


class AgentReleaseService:
    """Manages signed endpoint agent releases, deterministic staged rollouts, and version floor enforcement."""

    def __init__(
        self,
        *,
        release_repo: AgentReleaseRepository,
        iam_repo: IamRepository,
        audit_repo: AuditRepository,
        settings: Settings,
    ) -> None:
        self._repo = release_repo
        self._iam_repo = iam_repo
        self._audit_repo = audit_repo
        self._settings = settings

    async def create_release(
        self,
        *,
        payload: AgentReleaseCreateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> AgentReleaseResponse:
        self._require_admin(principal)
        version = payload.version.strip().lstrip("v")
        parse_semver(version)

        min_ver = (
            payload.min_supported_version.strip().lstrip("v")
            if payload.min_supported_version
            else None
        )
        if min_ver is not None:
            parse_semver(min_ver)
            if compare_semver(min_ver, version) > 0:
                raise KavachError(
                    code=ErrorCode.VALIDATION_ERROR,
                    message="min_supported_version cannot exceed release version.",
                    status_code=422,
                )

        existing = await self._repo.get_release_by_version(
            tenant_id=principal.tenant_id, version=version
        )
        if existing is not None:
            raise ConflictError(
                f"Agent release version '{version}' already exists for this tenant."
            )

        group_strs: list[str] = []
        for gid in payload.target_group_ids:
            grp = await self._iam_repo.get_group_by_id(tenant_id=principal.tenant_id, group_id=gid)
            if grp is None:
                raise NotFoundError(f"Target group '{gid}' was not found in the active tenant.")
            group_strs.append(str(gid))

        normalized_artifacts: list[dict[str, Any]] = []
        seen_targets: set[tuple[str, str, str]] = set()
        for art in payload.artifacts:
            key = (art.os, art.arch, art.package_type)
            if key in seen_targets:
                raise ConflictError(
                    f"Duplicate artifact entry for {art.os}/{art.arch} ({art.package_type})."
                )
            seen_targets.add(key)
            safe_url = validate_release_download_url(art.download_url, settings=self._settings)
            item = art.model_dump(mode="json")
            item["download_url"] = safe_url
            item["sha256"] = art.sha256.lower()
            normalized_artifacts.append(item)

        now = datetime.now(UTC).replace(microsecond=0)
        issued_at = (payload.issued_at or now).astimezone(UTC).replace(microsecond=0)
        expires_at = (
            (payload.expires_at or (issued_at + timedelta(days=payload.valid_days)))
            .astimezone(UTC)
            .replace(microsecond=0)
        )
        if expires_at <= issued_at:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message="Release manifest expires_at must be after issued_at.",
                status_code=422,
            )

        if payload.signature and payload.key_id:
            if not verify_presigned_release_manifest(
                settings=self._settings,
                version=version,
                channel=payload.channel.value,
                min_supported_version=min_ver,
                issued_at=issued_at,
                expires_at=expires_at,
                key_id=payload.key_id,
                signature=payload.signature,
                artifacts=normalized_artifacts,
            ):
                raise KavachError(
                    code=ErrorCode.AGENT_RELEASE_INVALID,
                    message="Pre-signed release manifest signature failed verification against configured release keys.",
                    status_code=422,
                )
            signature = payload.signature
            key_id = payload.key_id
            signed_artifacts = normalized_artifacts
        else:
            signature, key_id, signed_artifacts = sign_release_manifest(
                settings=self._settings,
                version=version,
                channel=payload.channel.value,
                min_supported_version=min_ver,
                issued_at=issued_at,
                expires_at=expires_at,
                artifacts=normalized_artifacts,
            )

        row = AgentRelease(
            id=uuid4(),
            tenant_id=principal.tenant_id,
            version=version,
            channel=payload.channel.value,
            rollout_percent=payload.rollout_percent,
            target_group_ids=group_strs,
            min_supported_version=min_ver,
            artifacts=signed_artifacts,
            key_id=key_id,
            signature=signature,
            release_notes=payload.release_notes,
            issued_at=issued_at,
            expires_at=expires_at,
            is_active=True,
            created_by_user_id=principal.user_id,
            created_at=issued_at,
            updated_at=issued_at,
        )
        created = await self._repo.create_release(row)
        if created is not None:
            row = created
        await self._audit(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="agent.release_published",
            target_id=str(row.id),
            ip_address=ip_address,
            details={
                "version": row.version,
                "channel": row.channel,
                "rollout_percent": row.rollout_percent,
                "min_supported_version": row.min_supported_version,
                "target_group_ids": row.target_group_ids,
                "key_id": row.key_id,
            },
        )
        return self._to_response(row)

    async def list_releases(self, *, principal: Principal) -> AgentReleaseListResponse:
        rows = await self._repo.list_releases(tenant_id=principal.tenant_id)
        rows.sort(key=lambda r: parse_semver(r.version), reverse=True)
        return AgentReleaseListResponse(
            items=[self._to_response(r) for r in rows],
            total=len(rows),
        )

    async def update_release(
        self,
        *,
        release_id: UUID,
        payload: AgentReleaseUpdateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> AgentReleaseResponse:
        self._require_admin(principal)
        row = await self._repo.get_release_by_id(
            tenant_id=principal.tenant_id, release_id=release_id
        )
        if row is None:
            raise NotFoundError("Agent release was not found.")

        if payload.target_group_ids is not None:
            group_strs: list[str] = []
            for gid in payload.target_group_ids:
                grp = await self._iam_repo.get_group_by_id(
                    tenant_id=principal.tenant_id, group_id=gid
                )
                if grp is None:
                    raise NotFoundError(f"Target group '{gid}' was not found in the active tenant.")
                group_strs.append(str(gid))
            row.target_group_ids = group_strs

        if payload.rollout_percent is not None:
            row.rollout_percent = payload.rollout_percent
        if payload.is_active is not None:
            row.is_active = payload.is_active
            if payload.is_active:
                row.halted_at = None
                row.halted_reason = None

        signed_fields_changed = False
        if payload.channel is not None and payload.channel.value != row.channel:
            row.channel = payload.channel.value
            signed_fields_changed = True
        if payload.min_supported_version is not None:
            cleaned_min = payload.min_supported_version.strip().lstrip("v")
            parse_semver(cleaned_min)
            if compare_semver(cleaned_min, row.version) > 0:
                raise KavachError(
                    code=ErrorCode.VALIDATION_ERROR,
                    message="min_supported_version cannot exceed release version.",
                    status_code=422,
                )
            if cleaned_min != row.min_supported_version:
                row.min_supported_version = cleaned_min
                signed_fields_changed = True

        if signed_fields_changed:
            row.signature, row.key_id, row.artifacts = sign_release_manifest(
                settings=self._settings,
                version=row.version,
                channel=row.channel,
                min_supported_version=row.min_supported_version,
                issued_at=row.issued_at,
                expires_at=row.expires_at,
                artifacts=row.artifacts,
            )

        await self._repo.save_release(row)
        await self._audit(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="agent.release_rollout_updated",
            target_id=str(row.id),
            ip_address=ip_address,
            details={
                "version": row.version,
                "channel": row.channel,
                "rollout_percent": row.rollout_percent,
                "min_supported_version": row.min_supported_version,
                "is_active": row.is_active,
            },
        )
        return self._to_response(row)

    async def halt_release(
        self,
        *,
        release_id: UUID,
        reason: str,
        principal: Principal,
        ip_address: str | None = None,
    ) -> AgentReleaseResponse:
        self._require_admin(principal)
        row = await self._repo.get_release_by_id(
            tenant_id=principal.tenant_id, release_id=release_id
        )
        if row is None:
            raise NotFoundError("Agent release was not found.")

        now = datetime.now(UTC)
        row.rollout_percent = 0
        row.is_active = False
        row.halted_at = now
        row.halted_reason = reason.strip()
        await self._repo.save_release(row)
        await self._audit(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="agent.release_halted",
            target_id=str(row.id),
            ip_address=ip_address,
            details={"version": row.version, "reason": row.halted_reason},
        )
        return self._to_response(row)

    async def poll_update_manifest(
        self,
        *,
        agent: Agent,
        target_os: str,
        target_arch: str,
        now: datetime | None = None,
    ) -> AgentUpdateManifestPollResponse:
        current_time = now or datetime.now(UTC)
        policy = AgentPolicyConfig.model_validate(agent.config or {})
        active_releases = await self._repo.list_active_releases(
            tenant_id=agent.tenant_id, now=current_time
        )

        agent_channel = policy.update_policy.channel
        allowed_channels = _CHANNEL_ALLOWED.get(agent_channel, frozenset({"stable"}))
        effective_min = self._resolve_min_supported_version(
            policy, active_releases, allowed_channels=allowed_channels
        )
        update_required = False
        if effective_min is not None:
            try:
                update_required = compare_semver(agent.version, effective_min) < 0
            except KavachError:
                update_required = False

        pinned_ver = (
            policy.update_policy.pinned_version.strip().lstrip("v")
            if policy.update_policy.pinned_version
            else None
        )

        candidates: list[AgentRelease] = []
        matched_versions: list[str] = []
        for rel in active_releases:
            if not any(
                str(a.get("os", "")).lower() == target_os
                and str(a.get("arch", "")).lower() == target_arch
                for a in (rel.artifacts or [])
            ):
                continue
            try:
                if compare_semver(rel.version, agent.version) <= 0:
                    continue
            except KavachError:
                continue

            if rel.channel not in allowed_channels:
                continue
            if agent_channel == "pinned" and not update_required:
                if not pinned_ver or rel.version != pinned_ver:
                    continue

            if rel.target_group_ids and str(agent.owner_group_id) not in rel.target_group_ids:
                if not update_required:
                    continue

            matched_versions.append(rel.version)
            cohort = compute_rollout_cohort_bucket(agent_id=agent.id, version=rel.version)
            if cohort >= rel.rollout_percent and not update_required:
                continue

            candidates.append(rel)

        candidates.sort(key=lambda r: parse_semver(r.version), reverse=True)
        selected = candidates[0] if candidates else None

        if selected is None or (not policy.update_policy.auto_update and not update_required):
            fallback_version = (
                selected.version
                if selected
                else (
                    max(matched_versions, key=parse_semver) if matched_versions else agent.version
                )
            )
            fallback_bucket = compute_rollout_cohort_bucket(
                agent_id=agent.id,
                version=fallback_version,
            )
            return AgentUpdateManifestPollResponse(
                agent_id=agent.id,
                current_version=agent.version,
                update_available=False,
                update_required=update_required,
                min_supported_version=effective_min,
                channel=agent_channel,
                rollout_cohort_bucket=fallback_bucket,
                manifest=None,
            )

        cohort_bucket = compute_rollout_cohort_bucket(agent_id=agent.id, version=selected.version)
        manifest = SignedAgentReleaseManifest(
            schema_version="1.0",
            version=selected.version,
            channel=AgentReleaseChannel(selected.channel),
            min_supported_version=selected.min_supported_version,
            issued_at=selected.issued_at,
            expires_at=selected.expires_at,
            algorithm="ed25519",
            key_id=selected.key_id,
            signature=selected.signature,
            artifacts=[AgentReleaseArtifact.model_validate(a) for a in selected.artifacts],
        )
        return AgentUpdateManifestPollResponse(
            agent_id=agent.id,
            current_version=agent.version,
            update_available=True,
            update_required=update_required,
            min_supported_version=effective_min,
            channel=agent_channel,
            rollout_cohort_bucket=cohort_bucket,
            manifest=manifest,
        )

    def _resolve_min_supported_version(
        self,
        policy: AgentPolicyConfig,
        active_releases: list[AgentRelease],
        *,
        allowed_channels: frozenset[str] | None = None,
    ) -> str | None:
        floors: list[str] = []
        release_floors = [
            r.min_supported_version
            for r in active_releases
            if allowed_channels is None or r.channel in allowed_channels
        ]
        for raw in (
            self._settings.agent_min_supported_version,
            policy.min_agent_version,
            *release_floors,
        ):
            if raw and raw.strip():
                cleaned = raw.strip().lstrip("v")
                try:
                    parse_semver(cleaned)
                    floors.append(cleaned)
                except KavachError:
                    continue
        if not floors:
            return None
        floors.sort(key=parse_semver, reverse=True)
        return floors[0]

    @staticmethod
    def _require_admin(principal: Principal) -> None:
        if principal.role not in (Role.PLATFORM_ADMIN, Role.TENANT_ADMIN):
            raise AuthorizationError(
                "Administrator privileges are required for agent release management."
            )

    def _to_response(self, row: AgentRelease) -> AgentReleaseResponse:
        return AgentReleaseResponse(
            id=row.id,
            tenant_id=row.tenant_id,
            version=row.version,
            channel=AgentReleaseChannel(row.channel),
            rollout_percent=row.rollout_percent,
            target_group_ids=[UUID(g) for g in (row.target_group_ids or [])],
            min_supported_version=row.min_supported_version,
            artifacts=[AgentReleaseArtifact.model_validate(a) for a in (row.artifacts or [])],
            key_id=row.key_id,
            signature=row.signature,
            release_notes=row.release_notes,
            issued_at=row.issued_at,
            expires_at=row.expires_at,
            is_active=row.is_active,
            halted_at=row.halted_at,
            halted_reason=row.halted_reason,
            created_at=row.created_at,
            updated_at=row.updated_at,
        )

    async def _audit(
        self,
        *,
        tenant_id: UUID,
        actor_user_id: UUID | None,
        actor_email: str | None,
        action: str,
        target_id: str,
        ip_address: str | None,
        details: dict[str, Any],
    ) -> None:
        await self._audit_repo.create_event(
            tenant_id=tenant_id,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action=action,
            target_type="agent_release",
            target_id=target_id,
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details=details,
        )
