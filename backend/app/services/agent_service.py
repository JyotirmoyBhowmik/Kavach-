from __future__ import annotations

import hmac
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from app.core.agent_auth import (
    check_cidr_allowlist,
    get_agent_config_public_key_jwk,
    hash_enrollment_token,
    issue_agent_mtls_certificate,
    normalize_cert_fingerprint,
    reject_if_user_jwt_presented,
    validate_agent_pop_jwk,
    verify_agent_pop_jwt_claims,
)
from app.core.config import Settings
from app.core.errors import AuthenticationError, AuthorizationError, ErrorCode, KavachError
from app.core.logging import request_id_ctx
from app.core.rate_limit import AuthRateLimiter
from app.models.agent import Agent, AgentStatus
from app.repositories.agent_operations_repository import AgentOperationsRepository
from app.repositories.agent_repository import AgentRepository
from app.repositories.audit_repository import AuditRepository
from app.repositories.connector_repository import ConnectorRepository
from app.schemas.agent import (
    AgentEnrollRequest,
    AgentEnrollResponse,
    AgentHeartbeatRequest,
    AgentHeartbeatResponse,
    AgentPolicyConfig,
    AgentRotateRequest,
    AgentRotateResponse,
    SignedAgentConfigEnvelope,
)
from app.services.agent_identity import (
    build_signed_config,
    get_config_signing_secret,
    is_fingerprint_blocklisted,
    resolve_or_create_asset_for_agent,
)
from app.services.agent_operations_service import (
    scan_request_to_directive,
    schedule_spec_from_row,
)

AGENT_CERT_ROTATION_WINDOW_DAYS: int = 3


class AgentService:
    """Machine-to-machine enrollment, credential auth/rotation, heartbeats, and signed config."""

    def __init__(
        self,
        *,
        agent_repo: AgentRepository,
        connector_repo: ConnectorRepository,
        audit_repo: AuditRepository,
        rate_limiter: AuthRateLimiter,
        settings: Settings,
        ops_repo: AgentOperationsRepository | None = None,
    ) -> None:
        self._repo = agent_repo
        self._connector_repo = connector_repo
        self._audit_repo = audit_repo
        self._rate_limiter = rate_limiter
        self._settings = settings
        self._ops = ops_repo

    async def _load_group_schedule(self, *, tenant_id: UUID, owner_group_id: UUID) -> Any:
        if self._ops is None:
            return None
        row = await self._ops.get_group_schedule(tenant_id=tenant_id, owner_group_id=owner_group_id)
        return schedule_spec_from_row(row)

    async def _ensure_tenant_not_suspended(self, tenant_id: UUID, *, action_label: str) -> None:
        lookup = getattr(self._repo, "get_tenant_by_id_for_auth", None)
        if lookup is None:
            return
        tenant = await lookup(tenant_id)
        if tenant is None:
            return
        status_val = getattr(tenant, "status", None)
        is_active = bool(getattr(tenant, "is_active", True))
        deleted_at = getattr(tenant, "deleted_at", None)
        if (
            deleted_at is not None
            or (
                status_val is not None
                and str(status_val).lower() in ("suspended", "pending_delete")
            )
            or not is_active
        ):
            raise AuthorizationError(f"{action_label}: tenant organization is suspended.")

    async def enroll(
        self,
        *,
        payload: AgentEnrollRequest,
        authorization_header: str | None = None,
        ip_address: str | None = None,
    ) -> AgentEnrollResponse:
        reject_if_user_jwt_presented(authorization_header)
        token_hash = hash_enrollment_token(payload.enrollment_token)
        token_row = await self._repo.get_enrollment_token_by_hash_for_auth(token_hash)
        if token_row is None:
            raise AuthenticationError(
                "Enrollment token is invalid, expired, or already used.",
                code=ErrorCode.AGENT_ENROLLMENT_INVALID,
            )

        await self._repo.bind_tenant_rls(token_row.tenant_id)
        await self._ensure_tenant_not_suspended(
            token_row.tenant_id,
            action_label="Agent enrollment rejected",
        )
        now = datetime.now(UTC)

        if token_row.revoked_at is not None:
            raise AuthenticationError(
                "Enrollment token has been revoked.",
                code=ErrorCode.AGENT_ENROLLMENT_INVALID,
            )
        if token_row.expires_at <= now:
            raise AuthenticationError(
                "Enrollment token has expired.",
                code=ErrorCode.AGENT_ENROLLMENT_INVALID,
            )
        if token_row.uses_remaining <= 0:
            raise AuthenticationError(
                "Enrollment token has already been used.",
                code=ErrorCode.AGENT_ENROLLMENT_INVALID,
            )
        if not check_cidr_allowlist(token_row.allowed_cidr, ip_address):
            raise AuthorizationError("Agent IP is outside token allowed_cidr scope.")

        consumed = await self._repo.consume_enrollment_token(
            tenant_id=token_row.tenant_id, token_id=token_row.id, now=now
        )
        if not consumed:
            raise AuthenticationError(
                "Enrollment token is no longer valid or has reached max uses.",
                code=ErrorCode.AGENT_ENROLLMENT_INVALID,
            )

        validated_pop_jwk = validate_agent_pop_jwk(payload.pop_public_key_jwk)
        agent_id = uuid4()
        secret = get_config_signing_secret(self._settings)
        cert_pem, ca_pem, cert_sha256, cert_expires_at = issue_agent_mtls_certificate(
            master_secret=secret,
            csr_pem=payload.csr_pem,
            tenant_id=token_row.tenant_id,
            owner_group_id=token_row.owner_group_id,
            agent_id=agent_id,
            ttl_days=self._settings.agent_cert_ttl_days,
        )

        asset_id, clone_detected = await resolve_or_create_asset_for_agent(
            agent_repo=self._repo,
            connector_repo=self._connector_repo,
            audit_repo=self._audit_repo,
            tenant_id=token_row.tenant_id,
            owner_group_id=token_row.owner_group_id,
            agent_id=agent_id,
            signals=payload.identity_signals,
            ip_address=ip_address,
        )

        default_cfg = AgentPolicyConfig.model_validate(token_row.scope_config or {}).model_dump(
            mode="json"
        )
        agent = Agent(
            id=agent_id,
            tenant_id=token_row.tenant_id,
            owner_group_id=token_row.owner_group_id,
            asset_id=asset_id,
            enrollment_token_id=token_row.id,
            hostname=payload.identity_signals.hostname,
            status=AgentStatus.ACTIVE.value,
            version=payload.agent_version,
            os_family=payload.os.family,
            os_name=payload.os.name,
            os_version=payload.os.version,
            os_arch=payload.os.arch,
            machine_id_sha256=payload.identity_signals.machine_id_sha256,
            bios_system_uuid=payload.identity_signals.bios_system_uuid,
            boot_id=payload.identity_signals.boot_id,
            last_seen=now,
            credential_fingerprint=cert_sha256,
            credential_expires_at=cert_expires_at,
            pop_public_key_jwk=validated_pop_jwk,
            config_version=1,
            config=default_cfg,
        )
        await self._repo.create_agent(agent)
        repo_session = getattr(self._repo, "_session", None)
        if repo_session is not None:
            from app.services.onboarding_service import record_onboarding_milestone

            await record_onboarding_milestone(
                session=repo_session,
                tenant_id=agent.tenant_id,
                milestone="first_agent_at",
            )
        await self._audit(
            tenant_id=agent.tenant_id,
            actor_id=agent.id,
            action="agent.enrolled",
            ip_address=ip_address,
            details={
                "asset_id": str(asset_id),
                "cert_fingerprint": cert_sha256,
                "clone_detected": clone_detected,
            },
        )
        group_schedule = await self._load_group_schedule(
            tenant_id=agent.tenant_id, owner_group_id=agent.owner_group_id
        )
        return AgentEnrollResponse(
            agent_id=agent.id,
            tenant_id=agent.tenant_id,
            owner_group_id=agent.owner_group_id,
            asset_id=asset_id,
            client_certificate_pem=cert_pem,
            ca_chain_pem=ca_pem,
            certificate_fingerprint_sha256=cert_sha256,
            certificate_expires_at=cert_expires_at,
            config_public_keys=[get_agent_config_public_key_jwk(secret)],
            signed_config=build_signed_config(
                agent, settings=self._settings, now=now, group_schedule=group_schedule
            ),
        )

    def _verify_mtls_proxy_secret(self, proxy_auth_header: str | None) -> None:
        """Fail-closed check ensuring X-Client-Cert-SHA256 originates from the trusted mTLS proxy."""
        expected_secret = self._settings.trusted_mtls_proxy_secret
        secret_value = (
            expected_secret.get_secret_value().strip() if expected_secret is not None else ""
        )
        if secret_value:
            provided = (proxy_auth_header or "").strip()
            if not provided or not hmac.compare_digest(provided, secret_value):
                raise KavachError(
                    code=ErrorCode.FORBIDDEN,
                    message="Untrusted mTLS client certificate header; valid proxy secret required.",
                    status_code=403,
                )
        elif self._settings.app_env == "production":
            raise KavachError(
                code=ErrorCode.FORBIDDEN,
                message="mTLS header authentication requires TRUSTED_MTLS_PROXY_SECRET in production.",
                status_code=403,
            )

    async def _enforce_agent_rate_limits(
        self,
        *,
        agent: Agent,
        rate_limit_scope: str,
        max_requests: int,
        window_seconds: int,
    ) -> None:
        await self._rate_limiter.check(
            key=f"agent:{agent.id}:{rate_limit_scope}",
            tenant_id=agent.tenant_id,
            max_requests=max_requests,
            window_seconds=window_seconds,
        )
        tenant_cap = max(max_requests * 20, self._settings.tenant_api_rate_limit_requests)
        await self._rate_limiter.check(
            key=f"agent_tenant:{rate_limit_scope}",
            tenant_id=agent.tenant_id,
            max_requests=tenant_cap,
            window_seconds=window_seconds,
        )

    async def preflight_mtls_auth(
        self,
        *,
        client_cert_sha256: str | None,
        proxy_auth_header: str | None = None,
        rate_limit_scope: str,
        max_requests: int,
        window_seconds: int = 60,
    ) -> Agent | None:
        """Authenticate mTLS-presented requests BEFORE decompressing large request bodies."""
        fp = normalize_cert_fingerprint(client_cert_sha256)
        if not fp:
            return None
        return await self.authenticate_agent_request(
            client_cert_sha256=client_cert_sha256,
            agent_id_header=None,
            authorization_header=None,
            proxy_auth_header=proxy_auth_header,
            method="",
            path="",
            raw_body=b"",
            rate_limit_scope=rate_limit_scope,
            max_requests=max_requests,
            window_seconds=window_seconds,
        )

    async def authenticate_agent_request(
        self,
        *,
        client_cert_sha256: str | None,
        agent_id_header: str | None,
        authorization_header: str | None,
        method: str,
        path: str,
        raw_body: bytes,
        rate_limit_scope: str,
        max_requests: int,
        window_seconds: int = 60,
        proxy_auth_header: str | None = None,
        skip_rate_limit: bool = False,
    ) -> Agent:
        reject_if_user_jwt_presented(authorization_header)
        fp = normalize_cert_fingerprint(client_cert_sha256)
        now = datetime.now(UTC)

        agent: Agent | None = None
        if fp:
            self._verify_mtls_proxy_secret(proxy_auth_header)
            if await is_fingerprint_blocklisted(self._settings, fp):
                raise AuthenticationError(
                    "Agent certificate has been revoked.",
                    code=ErrorCode.AGENT_REVOKED,
                )
            agent = await self._repo.get_agent_by_cert_fingerprint_for_auth(fp)
            if agent is not None:
                await self._repo.bind_tenant_rls(agent.tenant_id)
        elif agent_id_header:
            try:
                parsed_id = UUID(agent_id_header.strip())
            except ValueError as exc:
                raise AuthenticationError(
                    "Invalid X-Kavach-Agent-Id header.",
                    code=ErrorCode.AGENT_CERT_INVALID,
                ) from exc
            agent = await self._repo.get_agent_by_id_for_auth(parsed_id)
            if agent is not None:
                await self._repo.bind_tenant_rls(agent.tenant_id)
                if agent.status == AgentStatus.REVOKED.value:
                    raise AuthenticationError(
                        "Agent has been revoked.",
                        code=ErrorCode.AGENT_REVOKED,
                    )
                claims = verify_agent_pop_jwt_claims(
                    authorization_header=authorization_header,
                    pop_public_key_jwk=agent.pop_public_key_jwk,
                    expected_agent_id=agent.id,
                    expected_tenant_id=agent.tenant_id,
                    expected_method=method,
                    expected_path=path,
                    raw_body=raw_body,
                )
                if claims is None:
                    agent = None
                else:
                    jti = str(claims["jti"]).strip()
                    exp_ts = int(claims["exp"])
                    ttl = max(60, min(600, exp_ts - int(now.timestamp()) + 60))
                    fresh = await self._rate_limiter.claim_nonce(
                        key=f"agent_pop_jti:{agent.tenant_id}:{agent.id}:{jti}",
                        ttl_seconds=ttl,
                    )
                    if not fresh:
                        raise AuthenticationError(
                            "Replayed agent PoP-JWT detected.",
                            code=ErrorCode.AGENT_CERT_INVALID,
                        )

        if agent is None:
            raise AuthenticationError(
                "Missing or unrecognized agent credential.",
                code=ErrorCode.AGENT_CERT_INVALID,
            )

        await self._ensure_tenant_not_suspended(
            agent.tenant_id,
            action_label="Agent check-in rejected",
        )

        if agent.status == AgentStatus.REVOKED.value:
            raise AuthenticationError("Agent has been revoked.", code=ErrorCode.AGENT_REVOKED)
        if agent.status in (AgentStatus.DECOMMISSIONED.value, AgentStatus.SUPERSEDED.value):
            raise AuthenticationError(
                f"Agent is {agent.status} and cannot authenticate.",
                code=ErrorCode.AGENT_CERT_INVALID,
            )

        if fp:
            if agent.credential_fingerprint == fp:
                if agent.credential_expires_at and agent.credential_expires_at <= now:
                    raise AuthenticationError(
                        "Agent mTLS certificate has expired.", code=ErrorCode.TOKEN_EXPIRED
                    )
            elif agent.previous_credential_fingerprint == fp:
                if not agent.credential_grace_until or agent.credential_grace_until <= now:
                    raise AuthenticationError(
                        "Rotated agent certificate grace window expired.",
                        code=ErrorCode.TOKEN_EXPIRED,
                    )
            else:
                raise AuthenticationError(
                    "Agent certificate fingerprint mismatch.", code=ErrorCode.AGENT_CERT_INVALID
                )

        if not skip_rate_limit:
            await self._enforce_agent_rate_limits(
                agent=agent,
                rate_limit_scope=rate_limit_scope,
                max_requests=max_requests,
                window_seconds=window_seconds,
            )
        return agent

    async def rotate(
        self,
        *,
        agent: Agent,
        payload: AgentRotateRequest,
        ip_address: str | None = None,
    ) -> AgentRotateResponse:
        now = datetime.now(UTC)
        grace_until = (
            now + timedelta(minutes=self._settings.agent_rotation_grace_minutes)
            if self._settings.agent_rotation_grace_minutes > 0
            else None
        )
        cert_pem, ca_pem, cert_sha256, cert_expires_at = issue_agent_mtls_certificate(
            master_secret=get_config_signing_secret(self._settings),
            csr_pem=payload.csr_pem,
            tenant_id=agent.tenant_id,
            owner_group_id=agent.owner_group_id,
            agent_id=agent.id,
            ttl_days=self._settings.agent_cert_ttl_days,
        )
        agent.previous_credential_fingerprint = agent.credential_fingerprint
        agent.credential_grace_until = grace_until
        agent.credential_fingerprint = cert_sha256
        agent.credential_expires_at = cert_expires_at
        if payload.pop_public_key_jwk is not None:
            agent.pop_public_key_jwk = validate_agent_pop_jwk(payload.pop_public_key_jwk)
        await self._repo.save_agent(agent)
        await self._audit(
            tenant_id=agent.tenant_id,
            actor_id=agent.id,
            action="agent.credential_rotated",
            ip_address=ip_address,
            details={"new_fingerprint": cert_sha256},
        )
        group_schedule = await self._load_group_schedule(
            tenant_id=agent.tenant_id, owner_group_id=agent.owner_group_id
        )
        return AgentRotateResponse(
            agent_id=agent.id,
            client_certificate_pem=cert_pem,
            ca_chain_pem=ca_pem,
            certificate_fingerprint_sha256=cert_sha256,
            certificate_expires_at=cert_expires_at,
            previous_cert_grace_until=grace_until,
            signed_config=build_signed_config(
                agent, settings=self._settings, now=now, group_schedule=group_schedule
            ),
        )

    async def heartbeat(
        self,
        *,
        agent: Agent,
        payload: AgentHeartbeatRequest,
        ip_address: str | None = None,
    ) -> AgentHeartbeatResponse:
        now = datetime.now(UTC)
        was_offline = (
            agent.status == AgentStatus.OFFLINE.value or agent.offline_alerted_at is not None
        )
        agent.status = AgentStatus.ACTIVE.value
        agent.version = payload.agent_version.strip()[:64]
        agent.uptime_seconds = payload.uptime_seconds
        agent.resource_use = payload.resource_use.model_dump(mode="json")
        agent.health_status = payload.health.status
        agent.collector_errors = [
            item.model_dump(mode="json") for item in payload.health.collector_errors
        ]
        agent.last_seen = now
        agent.offline_alerted_at = None
        if payload.update_status is not None:
            agent.update_status = payload.update_status.model_dump(mode="json")
            agent.update_reported_at = now
        await self._repo.save_agent(agent)

        if self._ops is not None and payload.completed_scan_now_nonce:
            consumed = await self._ops.mark_scan_request_consumed(
                tenant_id=agent.tenant_id,
                agent_id=agent.id,
                nonce=payload.completed_scan_now_nonce,
                now=now,
            )
            if consumed:
                await self._audit(
                    tenant_id=agent.tenant_id,
                    actor_id=agent.id,
                    action="agent.scan_now_consumed",
                    ip_address=ip_address,
                    details={"nonce": payload.completed_scan_now_nonce},
                )

        if payload.update_status is not None and payload.update_status.state in (
            "verified",
            "rolled_back",
            "failed",
        ):
            await self._audit(
                tenant_id=agent.tenant_id,
                actor_id=agent.id,
                action=f"agent.update_{payload.update_status.state}",
                ip_address=ip_address,
                details={
                    "running_version": agent.version,
                    "target_version": payload.update_status.target_version,
                    "last_error_code": payload.update_status.last_error_code,
                },
            )

        if was_offline:
            await self._audit(
                tenant_id=agent.tenant_id,
                actor_id=agent.id,
                action="agent.recovered",
                ip_address=ip_address,
                details={"version": agent.version},
            )

        rotation_recommended = bool(
            agent.credential_expires_at
            and agent.credential_expires_at - now <= timedelta(days=AGENT_CERT_ROTATION_WINDOW_DAYS)
        )
        resync_needed = (
            payload.last_inventory_sequence > 0
            and agent.last_state_digest_sha256 is not None
            and payload.last_snapshot_sha256 is not None
            and payload.last_snapshot_sha256 != agent.last_state_digest_sha256
        )
        group_schedule = await self._load_group_schedule(
            tenant_id=agent.tenant_id, owner_group_id=agent.owner_group_id
        )
        scan_now_directive = None
        if self._ops is not None:
            pending_req = await self._ops.claim_next_pending_scan_request(
                tenant_id=agent.tenant_id, agent_id=agent.id, now=now
            )
            if pending_req is not None:
                scan_now_directive = scan_request_to_directive(pending_req)
                await self._audit(
                    tenant_id=agent.tenant_id,
                    actor_id=agent.id,
                    action="agent.scan_now_delivered",
                    ip_address=ip_address,
                    details={
                        "request_id": str(pending_req.id),
                        "expires_at": pending_req.expires_at.isoformat(),
                    },
                )
        return AgentHeartbeatResponse(
            agent_id=agent.id,
            status=AgentStatus.ACTIVE,
            server_time=now,
            rotation_recommended=rotation_recommended,
            resync_snapshot_required=resync_needed,
            signed_config=build_signed_config(
                agent, settings=self._settings, now=now, group_schedule=group_schedule
            ),
            scan_now=scan_now_directive,
        )

    def get_signed_config(
        self, *, agent: Agent, group_schedule: object | None = None
    ) -> SignedAgentConfigEnvelope:
        return build_signed_config(
            agent, settings=self._settings, now=datetime.now(UTC), group_schedule=group_schedule
        )

    async def get_signed_config_async(self, *, agent: Agent) -> SignedAgentConfigEnvelope:
        group_schedule = await self._load_group_schedule(
            tenant_id=agent.tenant_id, owner_group_id=agent.owner_group_id
        )
        return self.get_signed_config(agent=agent, group_schedule=group_schedule)

    async def _audit(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        action: str,
        ip_address: str | None,
        details: dict[str, Any],
    ) -> None:
        await self._audit_repo.create_event(
            tenant_id=tenant_id,
            actor_user_id=None,
            actor_email=f"agent+{actor_id}@system.kavach",
            action=action,
            target_type="agent",
            target_id=str(actor_id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details=details,
        )
