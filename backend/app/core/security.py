from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Protocol
from uuid import UUID

from fastapi import Depends, Header, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, model_validator
from sqlalchemy import select

from app.core.config import Settings, get_settings
from app.core.crypto import decode_acting_token, hash_opaque_token
from app.core.errors import AuthenticationError, AuthorizationError
from app.core.identity_provider import get_identity_provider
from app.core.logging import acting_context_ctx, actor_id_ctx, request_id_ctx, tenant_id_ctx
from app.core.observability import bind_observability_context

logger = logging.getLogger("kavach.security")

_bearer_scheme = HTTPBearer(auto_error=False)
API_KEY_PREFIX = "kvc_"
ACTING_TOKEN_HEADER = "X-Kavach-Acting-Token"  # noqa: S105
ACTING_TENANT_HEADER = "X-Kavach-Acting-Tenant"


class Role(StrEnum):
    """Canonical multi-tenant RBAC roles across Kavach.

    - ``platform_admin``: platform operator above tenants (tenant provisioning & invites).
    - ``tenant_admin``: full administration within a single tenant.
    - ``analyst``: triage findings, manage assets/scans within assigned domains/groups.
    - ``remediator``: remediate assets/findings within assigned domains/groups.
    - ``auditor``: read-only visibility across all domains/groups in a single tenant.
    - ``executive``: read-only dashboards within a single tenant.
    """

    PLATFORM_ADMIN = "platform_admin"
    TENANT_ADMIN = "tenant_admin"
    ANALYST = "analyst"
    REMEDIATOR = "remediator"
    AUDITOR = "auditor"
    EXECUTIVE = "executive"

    # Backward-compatible alias mapping legacy "admin" to tenant_admin
    ADMIN = "tenant_admin"

    @classmethod
    def _missing_(cls, value: object) -> Role | None:
        if isinstance(value, str) and value.strip().lower() == "admin":
            return cls.TENANT_ADMIN
        return None


TENANT_WIDE_READ_ROLES: frozenset[Role] = frozenset(
    {Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.AUDITOR}
)
TENANT_ADMIN_ROLES: frozenset[Role] = frozenset({Role.PLATFORM_ADMIN, Role.TENANT_ADMIN})


class Principal(BaseModel):
    """Authenticated caller identity derived strictly from a server-signed JWT or verified API key."""

    model_config = ConfigDict(frozen=True)

    user_id: UUID
    tenant_id: UUID
    email: str
    role: Role
    domain_ids: tuple[UUID, ...] = ()
    group_ids: tuple[UUID, ...] = ()
    domain_roles: dict[UUID, Role] = {}
    group_roles: dict[UUID, Role] = {}
    mfa_verified: bool = False
    auth_provider: str = "local"
    auth_method: str = "jwt"
    api_key_id: UUID | None = None
    api_key_scopes: tuple[str, ...] = ()
    actor_tenant_id: UUID | None = None
    acting_session_id: UUID | None = None
    acting_reason: str | None = None
    acting_read_only: bool = False

    @model_validator(mode="before")
    @classmethod
    def _coerce_legacy_aliases(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        payload = dict(data)
        if "tenant_id" not in payload and "organization_id" in payload:
            payload["tenant_id"] = payload.pop("organization_id")
        if "group_ids" not in payload and "team_ids" in payload:
            payload["group_ids"] = payload.pop("team_ids")
        return payload

    @property
    def organization_id(self) -> UUID:
        """Backward-compatible alias for tenant_id."""
        return self.tenant_id

    @property
    def team_ids(self) -> tuple[UUID, ...]:
        """Backward-compatible alias for group_ids."""
        return self.group_ids

    @property
    def is_platform_admin(self) -> bool:
        return self.role == Role.PLATFORM_ADMIN

    @property
    def is_acting(self) -> bool:
        return self.acting_session_id is not None

    @property
    def home_tenant_id(self) -> UUID:
        return self.actor_tenant_id or self.tenant_id

    @property
    def audit_actor_user_id(self) -> UUID | None:
        if self.is_acting and self.actor_tenant_id != self.tenant_id:
            return None
        return self.user_id

    @property
    def is_tenant_admin(self) -> bool:
        return self.role in TENANT_ADMIN_ROLES

    @property
    def has_tenant_wide_read(self) -> bool:
        return self.role in TENANT_WIDE_READ_ROLES

    def has_scope(self, required_scope: str) -> bool:
        """Enforce scoped permissions for API keys while keeping human JWT sessions unaffected."""
        if self.api_key_id is None:
            return True
        if "*" in self.api_key_scopes:
            return True
        return required_scope in self.api_key_scopes

    def has_group_scope(self, group_id: UUID, *, domain_id: UUID | None = None) -> bool:
        if self.has_tenant_wide_read:
            return True
        if group_id in self.group_ids:
            return True
        return bool(domain_id is not None and domain_id in self.domain_ids)

    def has_group_write_role(self, group_id: UUID, *, domain_id: UUID | None = None) -> bool:
        """Enforce per-membership write role when a user belongs to multiple domains/groups."""
        if self.is_tenant_admin:
            return True
        if group_id in self.group_roles:
            return self.group_roles[group_id] in (Role.TENANT_ADMIN, Role.ANALYST)
        if domain_id is not None and domain_id in self.domain_roles:
            return self.domain_roles[domain_id] in (Role.TENANT_ADMIN, Role.ANALYST)
        return bool(
            self.role == Role.ANALYST and self.has_group_scope(group_id, domain_id=domain_id)
        )


class ScopedResource(Protocol):
    """Protocol implemented by domain objects subject to tenant + domain/group authorization."""

    tenant_id: UUID


def _resource_tenant_id(resource: Any) -> UUID:
    tid = getattr(resource, "tenant_id", None)
    if tid is None:
        tid = getattr(resource, "organization_id", None)
    if tid is None:
        raise AuthorizationError("Resource is missing mandatory tenant ownership binding.")
    return tid


def _resource_group_id(resource: Any) -> UUID | None:
    gid = getattr(resource, "owner_group_id", None)
    if gid is None:
        gid = getattr(resource, "owner_team_id", None)
    return gid


def _resource_domain_id(resource: Any) -> UUID | None:
    return getattr(resource, "domain_id", None)


AuditDenialCallback = Callable[..., Awaitable[None]]
ApiKeyAuthenticatorCallback = Callable[[str, str | None], Awaitable[Principal]]
ActingSessionVerifierCallback = Callable[[UUID, UUID, UUID, bool], Awaitable[tuple[bool, bool]]]


async def _noop_denial_recorder(**_kwargs: Any) -> None:
    return None


def get_denial_audit_recorder() -> AuditDenialCallback:
    """Dependency hook overridden by the app/tests to persist 403 denials into audit_logs."""
    return _noop_denial_recorder


async def _default_api_key_authenticator(raw_key: str, client_ip: str | None) -> Principal:
    """Verify a hashed automation API key in Postgres under ``app.auth_lookup = 'on'``."""
    from app.core.database import get_session_factory, set_rls_context
    from app.models.iam import Tenant
    from app.repositories.integration_repository import IntegrationRepository

    key_hash = hash_opaque_token(raw_key.strip())
    session_factory = get_session_factory()
    async with session_factory() as session:
        await set_rls_context(session, tenant_id=None, bypass_rls=False, auth_lookup=True)
        repo = IntegrationRepository(session)
        record = await repo.get_api_key_by_hash(key_hash=key_hash)
        if record is None:
            raise AuthenticationError("Invalid or unrecognized API key.")
        now = datetime.now(UTC)
        if record.revoked_at is not None:
            raise AuthenticationError("This API key has been revoked.")
        if record.expires_at is not None and record.expires_at <= now:
            raise AuthenticationError("This API key has expired.")

        tenant = (
            await session.execute(select(Tenant).where(Tenant.id == record.tenant_id))
        ).scalar_one_or_none()
        if tenant is None or tenant.is_suspended:
            raise AuthorizationError("Tenant organization is suspended.")

        try:
            role = Role(record.role)
        except ValueError as exc:
            raise AuthenticationError("API key carries an unrecognized role.") from exc

        record.last_used_at = now
        if client_ip:
            record.last_used_ip = client_ip[:64]
        await repo.save_api_key(record)
        await session.commit()

        return Principal(
            user_id=record.created_by_user_id or record.id,
            tenant_id=record.tenant_id,
            email=f"api-key:{record.key_prefix}",
            role=role,
            auth_provider="api_key",
            auth_method="api_key",
            api_key_id=record.id,
            api_key_scopes=tuple(record.scopes or ()),
        )


def get_api_key_authenticator() -> ApiKeyAuthenticatorCallback:
    """Dependency hook overridden in tests to authenticate ``kvc_...`` API keys."""
    return _default_api_key_authenticator


async def _default_acting_session_verifier(
    session_id: UUID,
    actor_user_id: UUID,
    target_tenant_id: UUID,
    token_read_only: bool,
) -> tuple[bool, bool]:
    """Verify server-side acting session existence, actor match, expiry, and revocation status."""
    from app.core.database import get_session_factory, set_rls_context
    from app.models.iam import Tenant
    from app.models.platform import PlatformActingSession

    session_factory = get_session_factory()
    async with session_factory() as session:
        await set_rls_context(session, tenant_id=None, bypass_rls=False, auth_lookup=True)
        row = (
            await session.execute(
                select(PlatformActingSession).where(PlatformActingSession.id == session_id)
            )
        ).scalar_one_or_none()
        if row is None:
            return False, True
        now = datetime.now(UTC)
        if row.ended_at is not None or row.expires_at <= now:
            return False, True
        if row.actor_user_id != actor_user_id or row.target_tenant_id != target_tenant_id:
            return False, True
        if not token_read_only and row.read_only:
            return False, True
        target_tenant = (
            await session.execute(select(Tenant).where(Tenant.id == target_tenant_id))
        ).scalar_one_or_none()
        if target_tenant is None or target_tenant.is_suspended:
            return False, True
        return True, bool(row.read_only)


def get_acting_session_verifier() -> ActingSessionVerifierCallback:
    """Dependency hook overridden in tests to verify server-side acting sessions."""
    return _default_acting_session_verifier


def _is_exempt_from_tenant_acting_gate(path: str) -> bool:
    normalized = "/" + path.strip("/")
    if normalized == "/api/v1/auth" or normalized.startswith("/api/v1/auth/"):
        return True
    if normalized == "/api/v1/sessions" or normalized.startswith("/api/v1/sessions/"):
        return True
    if normalized == "/api/v1/platform" or normalized.startswith("/api/v1/platform/"):
        return True
    if normalized == "/api/v1/tenants":
        return True
    if normalized.startswith("/api/v1/tenants/") and not normalized.startswith(
        "/api/v1/tenants/current"
    ):
        return True
    if normalized == "/api/v1/kb" or (
        normalized.startswith("/api/v1/kb/")
        and not normalized.startswith("/api/v1/kb/tenant-config")
    ):
        return True
    if normalized == "/api/v1/agentless/controls/global-kill-switch":
        return True
    return normalized == "/api/v1/webhooks/health"


async def get_current_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    x_kavach_acting_token: str | None = Header(default=None, alias=ACTING_TOKEN_HEADER),
    x_kavach_acting_tenant: str | None = Header(default=None, alias=ACTING_TENANT_HEADER),
    api_key_auth: ApiKeyAuthenticatorCallback = Depends(get_api_key_authenticator),
    acting_verifier: ActingSessionVerifierCallback = Depends(get_acting_session_verifier),
    settings: Settings = Depends(get_settings),
) -> Principal:
    """Verify Bearer JWT or scoped automation API key, plus optional signed platform acting session."""
    client_ip = request.client.host if request.client else None

    raw_api_key: str | None = None
    if x_api_key and x_api_key.strip():
        raw_api_key = x_api_key.strip()
    elif (
        credentials is not None
        and credentials.scheme.lower() == "bearer"
        and credentials.credentials
        and credentials.credentials.strip().startswith(API_KEY_PREFIX)
    ):
        raw_api_key = credentials.credentials.strip()

    if raw_api_key is not None:
        if x_kavach_acting_token or x_kavach_acting_tenant:
            raise AuthorizationError(
                "API keys cannot initiate or assume acting-as-tenant sessions."
            )
        principal = await api_key_auth(raw_api_key, client_ip)
        actor_id_ctx.set(str(principal.user_id))
        tenant_id_ctx.set(str(principal.tenant_id))
        bind_observability_context(
            tenant_id=str(principal.tenant_id),
            actor_id=str(principal.user_id),
        )
        request.state.principal = principal
        return principal

    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise AuthenticationError("Authentication credentials were not provided.")

    provider = get_identity_provider(settings)
    claims = provider.verify_bearer_token(credentials.credentials)

    if claims.user_id is None or claims.tenant_id is None:
        raise AuthenticationError("Token is missing required user or tenant bindings.")

    try:
        role = Role(claims.role)
        domain_roles = {did: Role(r) for did, r in claims.domain_roles.items()}
        group_roles = {gid: Role(r) for gid, r in claims.group_roles.items()}
    except ValueError as exc:
        raise AuthenticationError("Token carries an unrecognized role.") from exc

    principal = Principal(
        user_id=claims.user_id,
        tenant_id=claims.tenant_id,
        email=claims.email,
        role=role,
        domain_ids=claims.domain_ids,
        group_ids=claims.group_ids,
        domain_roles=domain_roles,
        group_roles=group_roles,
        mfa_verified=claims.mfa_verified,
        auth_provider=claims.provider,
        auth_method="jwt",
    )

    if x_kavach_acting_tenant and not (x_kavach_acting_token and x_kavach_acting_token.strip()):
        raise AuthorizationError(
            "X-Kavach-Acting-Tenant header requires a valid signed X-Kavach-Acting-Token."
        )

    if x_kavach_acting_token and x_kavach_acting_token.strip():
        if principal.role != Role.PLATFORM_ADMIN:
            raise AuthorizationError("Only platform administrators may act as a tenant.")
        if not principal.mfa_verified:
            raise AuthorizationError(
                "MFA must be verified in the current session to act as a tenant."
            )

        acting_claims = decode_acting_token(x_kavach_acting_token.strip(), settings=settings)
        try:
            token_actor_id = UUID(str(acting_claims["sub"]))
            token_actor_tenant_id = UUID(str(acting_claims["actor_tenant_id"]))
            target_tenant_id = UUID(str(acting_claims["target_tenant_id"]))
            acting_session_id = UUID(str(acting_claims["acting_session_id"]))
        except ValueError as exc:
            raise AuthenticationError(
                "Acting token contains malformed session identifiers."
            ) from exc

        if token_actor_id != principal.user_id or token_actor_tenant_id != principal.tenant_id:
            raise AuthorizationError(
                "Acting token does not belong to the authenticated platform administrator."
            )

        if x_kavach_acting_tenant and x_kavach_acting_tenant.strip():
            try:
                header_tenant_id = UUID(x_kavach_acting_tenant.strip())
            except ValueError as exc:
                raise AuthorizationError("Malformed X-Kavach-Acting-Tenant header.") from exc
            if header_tenant_id != target_tenant_id:
                raise AuthorizationError(
                    "X-Kavach-Acting-Tenant does not match the signed acting token."
                )

        token_read_only = bool(acting_claims.get("read_only", True))
        is_valid, db_read_only = await acting_verifier(
            acting_session_id,
            principal.user_id,
            target_tenant_id,
            token_read_only,
        )
        if not is_valid:
            raise AuthenticationError("Acting session is invalid, expired, or has been ended.")

        effective_read_only = bool(token_read_only or db_read_only)
        acting_reason = str(acting_claims.get("reason") or "").strip()
        principal = principal.model_copy(
            update={
                "tenant_id": target_tenant_id,
                "actor_tenant_id": principal.tenant_id,
                "acting_session_id": acting_session_id,
                "acting_reason": acting_reason,
                "acting_read_only": effective_read_only,
                "domain_ids": (),
                "group_ids": (),
                "domain_roles": {},
                "group_roles": {},
            }
        )
        acting_context_ctx.set(
            {
                "acting_session_id": acting_session_id,
                "actor_user_id": principal.user_id,
                "actor_email": principal.email,
                "actor_tenant_id": principal.actor_tenant_id,
                "target_tenant_id": target_tenant_id,
                "acting_reason": acting_reason,
                "acting_read_only": effective_read_only,
            }
        )
    else:
        acting_context_ctx.set(None)

    actor_id_ctx.set(str(principal.user_id))
    tenant_id_ctx.set(str(principal.tenant_id))
    bind_observability_context(
        tenant_id=str(principal.tenant_id),
        actor_id=str(principal.user_id),
    )
    request.state.principal = principal
    return principal


def require_scope(*required_scopes: str) -> Callable[..., Awaitable[Principal]]:
    """FastAPI dependency enforcing API-key scopes (no-op for human JWT sessions)."""

    async def _scope_checker(
        request: Request,
        principal: Principal = Depends(get_current_principal),
        record_denial: AuditDenialCallback = Depends(get_denial_audit_recorder),
    ) -> Principal:
        if principal.api_key_id is None:
            return principal
        if any(principal.has_scope(scope) for scope in required_scopes):
            return principal
        await record_denial(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="permission.denied",
            target_type="api_key_scope",
            target_id=str(principal.api_key_id),
            request_id=request_id_ctx.get(),
            ip_address=request.client.host if request.client else None,
            outcome="denied",
            details={
                "reason": "missing_api_key_scope",
                "required_scopes": list(required_scopes),
                "granted_scopes": list(principal.api_key_scopes),
            },
        )
        raise AuthorizationError(
            f"API key lacks required permission scope ({' or '.join(required_scopes)})."
        )

    return _scope_checker


def require_role(
    *allowed_roles: Role,
    required_scopes: tuple[str, ...] | None = None,
) -> Callable[..., Awaitable[Principal]]:
    """Reusable FastAPI dependency enforcing RBAC role membership, API key scopes, and auditing denials.

    ``platform_admin`` is implicitly permitted wherever ``tenant_admin`` is permitted,
    unless a route explicitly requires only ``Role.PLATFORM_ADMIN``.
    When an automation API key invokes a ``require_role`` route, it must ALSO hold either
    one of ``required_scopes`` (if specified) or an explicit wildcard/admin scope (``*``)
    so narrowly scoped API keys (e.g., ``findings:read``) cannot escalate to admin endpoints.
    """
    expanded = set(allowed_roles)
    if Role.TENANT_ADMIN in expanded:
        expanded.add(Role.PLATFORM_ADMIN)
    allowed = frozenset(expanded)

    async def _checker(
        request: Request,
        principal: Principal = Depends(get_current_principal),
        record_denial: AuditDenialCallback = Depends(get_denial_audit_recorder),
    ) -> Principal:
        actor_id_ctx.set(str(principal.user_id))
        tenant_id_ctx.set(str(principal.tenant_id))
        bind_observability_context(
            tenant_id=str(principal.tenant_id),
            actor_id=str(principal.user_id),
        )
        if principal.role not in allowed:
            reason = f"Role '{principal.role.value}' is not authorized to perform this action."
            logger.warning(
                "RBAC permission denied",
                extra={
                    "tenant_id": str(principal.tenant_id),
                    "role": principal.role.value,
                    "required_roles": sorted(r.value for r in allowed),
                    "path": request.url.path,
                    "method": request.method,
                },
            )
            await record_denial(
                tenant_id=principal.tenant_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                action="permission.denied",
                target_type="endpoint",
                target_id=f"{request.method} {request.url.path}",
                request_id=request_id_ctx.get(),
                ip_address=request.client.host if request.client else None,
                outcome="denied",
                details={
                    "reason": "insufficient_role",
                    "caller_role": principal.role.value,
                    "allowed_roles": sorted(r.value for r in allowed),
                },
            )
            raise AuthorizationError(reason)

        if principal.api_key_id is not None:
            effective_scopes = required_scopes or ("*",)
            if not any(principal.has_scope(scope) for scope in effective_scopes):
                await record_denial(
                    tenant_id=principal.tenant_id,
                    actor_user_id=principal.audit_actor_user_id,
                    actor_email=principal.email,
                    action="permission.denied",
                    target_type="api_key_scope",
                    target_id=str(principal.api_key_id),
                    request_id=request_id_ctx.get(),
                    ip_address=request.client.host if request.client else None,
                    outcome="denied",
                    details={
                        "reason": "api_key_scope_required_for_route",
                        "required_scopes": list(effective_scopes),
                        "granted_scopes": list(principal.api_key_scopes),
                        "path": request.url.path,
                    },
                )
                raise AuthorizationError(
                    "API key does not have permission scope for this endpoint."
                )

        if (
            principal.is_platform_admin
            and not principal.is_acting
            and request.url.path.startswith("/api/v1/")
            and not _is_exempt_from_tenant_acting_gate(request.url.path)
        ):
            raise AuthorizationError(
                "Platform administrators must start an acting session (POST /api/v1/platform/act-as) to access tenant data."
            )

        if (
            principal.is_acting
            and principal.acting_read_only
            and request.method.upper() not in ("GET", "HEAD", "OPTIONS")
            and not request.url.path.rstrip("/").startswith("/api/v1/platform/act-as")
        ):
            await record_denial(
                tenant_id=principal.tenant_id,
                actor_user_id=None,
                actor_email=principal.email,
                action="permission.denied",
                target_type="acting_session",
                target_id=str(principal.acting_session_id),
                request_id=request_id_ctx.get(),
                ip_address=request.client.host if request.client else None,
                outcome="denied",
                details={
                    "reason": "acting_session_read_only",
                    "method": request.method,
                    "path": request.url.path,
                    "acting_reason": principal.acting_reason,
                },
            )
            raise AuthorizationError(
                "Acting session is read-only. Start an acting session with read_only=false and an explicit reason to modify data."
            )
        return principal

    return _checker


require_roles = require_role


def can_access_team_resource(principal: Principal, resource: Any) -> bool:
    """Return True iff caller is in the same tenant AND holds domain/group scope."""
    res_tenant_id = _resource_tenant_id(resource)
    if res_tenant_id != principal.tenant_id:
        return False

    if principal.has_tenant_wide_read:
        return True

    res_group_id = _resource_group_id(resource)
    res_domain_id = _resource_domain_id(resource)
    if res_group_id is None and res_domain_id is None:
        return True

    if res_group_id is not None and res_group_id in principal.group_ids:
        return True
    return bool(res_domain_id is not None and res_domain_id in principal.domain_ids)


def enforce_object_access(
    principal: Principal,
    resource: Any,
    *,
    require_team_membership_for_remediator: bool = True,
) -> None:
    """Enforce tenant and domain/group object authorization to prevent IDOR."""
    res_tenant_id = _resource_tenant_id(resource)
    if res_tenant_id != principal.tenant_id:
        raise AuthorizationError("Access to resources outside your tenant is forbidden.")

    if principal.has_tenant_wide_read:
        return

    res_group_id = _resource_group_id(resource)
    res_domain_id = _resource_domain_id(resource)
    if (
        require_team_membership_for_remediator
        and (res_group_id is not None or res_domain_id is not None)
        and not can_access_team_resource(principal, resource)
    ):
        raise AuthorizationError(
            "Access to resources outside your assigned domains or groups is forbidden."
        )


async def enforce_object_access_with_audit(
    principal: Principal,
    resource: Any,
    *,
    target_type: str,
    target_id: str,
    record_denial: AuditDenialCallback | None = None,
    ip_address: str | None = None,
) -> None:
    """Enforce object-level authorization and append a tenant-scoped permission.denied audit log."""
    res_tenant_id = _resource_tenant_id(resource)
    if not can_access_team_resource(principal, resource):
        is_cross_tenant = res_tenant_id != principal.tenant_id
        reason = "cross_tenant_idor" if is_cross_tenant else "cross_group_idor"
        if record_denial is not None:
            await record_denial(
                tenant_id=principal.tenant_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                action="permission.denied",
                target_type=target_type,
                target_id=target_id,
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="denied",
                details={
                    "reason": reason,
                    "caller_role": principal.role.value,
                    "resource_tenant_id": str(res_tenant_id),
                    "resource_group_id": (
                        str(_resource_group_id(resource)) if _resource_group_id(resource) else None
                    ),
                    "resource_domain_id": (
                        str(_resource_domain_id(resource))
                        if _resource_domain_id(resource)
                        else None
                    ),
                },
            )
        if is_cross_tenant:
            raise AuthorizationError("Access to resources outside your tenant is forbidden.")
        raise AuthorizationError(
            "Access to resources outside your assigned domains or groups is forbidden."
        )
