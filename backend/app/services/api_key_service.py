from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from app.core.crypto import hash_opaque_token
from app.core.errors import AuthorizationError, ConflictError, NotFoundError
from app.core.logging import request_id_ctx
from app.core.security import Principal
from app.models.integration import TenantApiKey
from app.schemas.integration import (
    ApiKeyCreatedResponse,
    ApiKeyCreateRequest,
    ApiKeyListResponse,
    ApiKeyResponse,
    ApiKeyUpdateRequest,
)

API_KEY_TOKEN_PREFIX = "kvc_live_"  # noqa: S105


def _to_api_key_response(record: TenantApiKey, *, now: datetime | None = None) -> ApiKeyResponse:
    ts = now or datetime.now(UTC)
    expired = record.expires_at is not None and record.expires_at <= ts
    is_active = record.revoked_at is None and not expired
    return ApiKeyResponse(
        id=record.id,
        tenant_id=record.tenant_id,
        name=record.name,
        description=record.description,
        key_prefix=record.key_prefix,
        role=record.role,
        scopes=list(record.scopes or []),
        created_by_user_id=record.created_by_user_id,
        expires_at=record.expires_at,
        revoked_at=record.revoked_at,
        is_active=is_active,
        last_used_at=record.last_used_at,
        last_used_ip=record.last_used_ip,
        created_at=record.created_at,
        updated_at=record.updated_at,
    )


class ApiKeyService:
    """Manage tenant-scoped automation API keys with hashed storage, one-time reveal, scopes, expiry, and revocation."""

    def __init__(self, *, integration_repo: Any, audit_repo: Any) -> None:
        self._repo = integration_repo
        self._audit = audit_repo

    def _require_admin_or_auditor_read(self, principal: Principal) -> None:
        if not principal.has_tenant_wide_read:
            raise AuthorizationError(
                "Only tenant_admin or auditor users can view automation API keys."
            )

    async def _require_admin_write(
        self,
        *,
        principal: Principal,
        target_id: str,
        ip_address: str | None,
    ) -> None:
        if not principal.is_tenant_admin:
            await self._audit.create_event(
                tenant_id=principal.tenant_id,
                actor_user_id=principal.audit_actor_user_id,
                actor_email=principal.email,
                action="permission.denied",
                target_type="tenant_api_key",
                target_id=target_id,
                outcome="denied",
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                details={"reason": "tenant_admin_required"},
            )
            raise AuthorizationError(
                "Only tenant_admin users can create, update, or revoke automation API keys."
            )

    async def list_api_keys(self, *, principal: Principal) -> ApiKeyListResponse:
        self._require_admin_or_auditor_read(principal)
        rows = await self._repo.list_api_keys(tenant_id=principal.tenant_id)
        now = datetime.now(UTC)
        items = [_to_api_key_response(row, now=now) for row in rows]
        return ApiKeyListResponse(items=items, total=len(items))

    async def create_api_key(
        self,
        *,
        payload: ApiKeyCreateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> ApiKeyCreatedResponse:
        await self._require_admin_write(
            principal=principal,
            target_id=str(principal.tenant_id),
            ip_address=ip_address,
        )

        # Generate plaintext token: kvc_live_<8hex>_<random>
        short_id = secrets.token_hex(4)
        secret_body = secrets.token_urlsafe(32)
        plaintext_key = f"{API_KEY_TOKEN_PREFIX}{short_id}_{secret_body}"
        key_prefix = f"{API_KEY_TOKEN_PREFIX}{short_id}"
        key_hash = hash_opaque_token(plaintext_key)

        now = datetime.now(UTC)
        expires_at = (
            now + timedelta(days=int(payload.expires_in_days))
            if payload.expires_in_days is not None
            else None
        )

        record = TenantApiKey(
            tenant_id=principal.tenant_id,
            name=payload.name,
            description=(payload.description or "").strip() or None,
            key_prefix=key_prefix,
            key_hash=key_hash,
            role=payload.role,
            scopes=list(payload.scopes),
            created_by_user_id=principal.audit_actor_user_id,
            expires_at=expires_at,
        )
        saved = await self._repo.save_api_key(record)

        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.audit_actor_user_id,
            actor_email=principal.email,
            action="api_key.created",
            target_type="tenant_api_key",
            target_id=str(saved.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "name": saved.name,
                "key_prefix": saved.key_prefix,
                "role": saved.role,
                "scopes": list(saved.scopes or []),
                "expires_at": saved.expires_at.isoformat() if saved.expires_at else None,
            },
        )
        return ApiKeyCreatedResponse(
            api_key=_to_api_key_response(saved, now=now),
            plaintext_key=plaintext_key,
        )

    async def update_api_key(
        self,
        *,
        key_id: UUID,
        payload: ApiKeyUpdateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> ApiKeyResponse:
        await self._require_admin_write(
            principal=principal,
            target_id=str(key_id),
            ip_address=ip_address,
        )
        record = await self._repo.get_api_key_by_id(
            tenant_id=principal.tenant_id,
            key_id=key_id,
        )
        if record is None:
            raise NotFoundError("Automation API key was not found in this tenant.")
        now = datetime.now(UTC)
        if record.revoked_at is not None:
            raise ConflictError("Revoked automation API keys cannot be modified.")
        if record.expires_at is not None and record.expires_at <= now:
            raise ConflictError("Expired automation API keys cannot be modified.")

        changes: dict[str, Any] = {}
        if payload.name is not None and payload.name != record.name:
            changes["name"] = {"from": record.name, "to": payload.name}
            record.name = payload.name
        if payload.description is not None:
            cleaned_desc = payload.description.strip() or None
            if cleaned_desc != record.description:
                changes["description"] = {"from": record.description, "to": cleaned_desc}
                record.description = cleaned_desc
        if payload.role is not None and payload.role != record.role:
            changes["role"] = {"from": record.role, "to": payload.role}
            record.role = payload.role
        if payload.scopes is not None and list(payload.scopes) != list(record.scopes or []):
            changes["scopes"] = {"from": list(record.scopes or []), "to": list(payload.scopes)}
            record.scopes = list(payload.scopes)

        saved = await self._repo.save_api_key(record) if changes else record
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.audit_actor_user_id,
            actor_email=principal.email,
            action="api_key.updated",
            target_type="tenant_api_key",
            target_id=str(saved.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={"key_prefix": saved.key_prefix, "changes": changes},
        )
        return _to_api_key_response(saved, now=now)

    async def revoke_api_key(
        self,
        *,
        key_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> ApiKeyResponse:
        await self._require_admin_write(
            principal=principal,
            target_id=str(key_id),
            ip_address=ip_address,
        )
        record = await self._repo.get_api_key_by_id(
            tenant_id=principal.tenant_id,
            key_id=key_id,
        )
        if record is None:
            raise NotFoundError("Automation API key was not found in this tenant.")
        if record.revoked_at is not None:
            raise ConflictError("Automation API key is already revoked.")

        now = datetime.now(UTC)
        record.revoked_at = now
        record.revoked_by_user_id = principal.audit_actor_user_id
        saved = await self._repo.save_api_key(record)

        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.audit_actor_user_id,
            actor_email=principal.email,
            action="api_key.revoked",
            target_type="tenant_api_key",
            target_id=str(saved.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={"key_prefix": saved.key_prefix, "name": saved.name},
        )
        return _to_api_key_response(saved, now=now)
