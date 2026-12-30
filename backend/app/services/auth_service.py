from __future__ import annotations

import hmac
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from app.core.config import Settings
from app.core.crypto import (
    build_totp_provisioning_uri,
    create_access_token,
    create_mfa_challenge_token,
    decode_jwt_token,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_opaque_token,
    generate_recovery_codes,
    generate_totp_secret,
    hash_opaque_token,
    hash_password,
    hash_recovery_code,
    needs_password_rehash,
    verify_password,
    verify_totp_code,
)
from app.core.errors import (
    AccountLockedError,
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    KavachError,
    SessionRevokedError,
    TokenReuseDetectedError,
)
from app.core.logging import request_id_ctx
from app.core.security import Principal, Role
from app.models.iam import User
from app.models.mobile import ClientType
from app.repositories.audit_repository import AuditRepository
from app.repositories.auth_repository import AuthRepository
from app.repositories.notification_repository import NotificationRepository
from app.repositories.session_repository import SessionRepository
from app.schemas.auth import (
    AuthSessionResponse,
    ChangePasswordResponse,
    LoginResponse,
    MfaConfirmResponse,
    MfaEnrollResponse,
    SessionTenantSummary,
    TokenResponse,
    UserSummary,
)

logger = logging.getLogger("kavach.auth")


@dataclass(frozen=True, slots=True)
class IssuedSession:
    response: LoginResponse | TokenResponse
    refresh_token: str | None = None
    client_type: ClientType = ClientType.WEB
    session_id: UUID | None = None


def _is_tenant_suspended(tenant: object | None) -> bool:
    if tenant is None:
        return True
    status_val = getattr(tenant, "status", None)
    is_active = bool(getattr(tenant, "is_active", True))
    deleted_at = getattr(tenant, "deleted_at", None)
    if deleted_at is not None:
        return True
    if status_val is not None and str(status_val).lower() in ("suspended", "pending_delete"):
        return True
    return not is_active


def user_to_summary(user: User) -> UserSummary:
    mfa_enrollment_required = bool(
        getattr(user, "mfa_enrollment_required", False) and not user.mfa_enabled
    )
    tenant_id = getattr(user, "tenant_id", None) or user.organization_id
    domain_ids = list(getattr(user, "domain_ids", None) or ())
    group_ids = list(getattr(user, "group_ids", None) or getattr(user, "team_ids", None) or ())
    domain_roles_raw = getattr(user, "domain_roles", {}) or {}
    group_roles_raw = getattr(user, "group_roles", {}) or {}
    return UserSummary(
        id=user.id,
        tenant_id=tenant_id,
        organization_id=tenant_id,
        email=user.email,
        full_name=user.full_name,
        role=Role(user.role_name),
        domain_ids=domain_ids,
        group_ids=group_ids,
        team_ids=group_ids,
        domain_roles={k: Role(v) for k, v in domain_roles_raw.items()},
        group_roles={k: Role(v) for k, v in group_roles_raw.items()},
        mfa_enabled=user.mfa_enabled,
        mfa_enrollment_required=mfa_enrollment_required,
        must_change_password=bool(getattr(user, "must_change_password", False)),
        is_active=user.is_active,
        auth_provider=user.auth_provider,
        last_login_at=user.last_login_at,
    )


class AuthService:
    """Orchestrates Argon2id login, lockout, TOTP MFA, device sessions, and web/mobile refresh rotation."""

    def __init__(
        self,
        *,
        auth_repo: AuthRepository,
        audit_repo: AuditRepository,
        settings: Settings,
        session_repo: SessionRepository | None = None,
        notification_repo: NotificationRepository | None = None,
    ) -> None:
        self._auth_repo = auth_repo
        self._audit_repo = audit_repo
        self._settings = settings
        self._session_repo = session_repo
        self._notification_repo = notification_repo

    async def login(
        self,
        *,
        email: str,
        password: str,
        tenant_slug: str | None = None,
        client_type: ClientType = ClientType.WEB,
        device_name: str | None = None,
        device_os: str | None = None,
        app_version: str | None = None,
        user_agent: str | None = None,
        ip_address: str | None = None,
    ) -> IssuedSession:
        normalized_email = email.strip().lower()
        target_tenant_id: UUID | None = None
        if tenant_slug:
            tenant = await self._auth_repo.get_tenant_by_slug(tenant_slug)
            if tenant is None:
                verify_password(password, None)
                raise AuthenticationError("Invalid email or password.")
            if _is_tenant_suspended(tenant):
                verify_password(password, None)
                raise AuthorizationError(
                    "Tenant organization is suspended. Contact your platform administrator."
                )
            target_tenant_id = tenant.id

        user = await self._auth_repo.get_user_by_email(
            normalized_email,
            tenant_id=target_tenant_id,
        )
        now = datetime.now(UTC)

        if user is None:
            # Constant-time dummy Argon2id verification mitigates email enumeration timing attacks
            verify_password(password, None)
            logger.warning(
                "Login failed for unknown account",
                extra={"actor_email": normalized_email, "ip_address": ip_address},
            )
            raise AuthenticationError("Invalid email or password.")

        tenant_record = await self._auth_repo.get_tenant_by_id(user.tenant_id)
        if _is_tenant_suspended(tenant_record):
            verify_password(password, None)
            await self._audit_repo.create_event(
                tenant_id=user.tenant_id,
                actor_user_id=user.id,
                actor_email=user.email,
                action="auth.login.denied",
                target_type="tenant",
                target_id=str(user.tenant_id),
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="denied",
                details={"reason": "tenant_suspended"},
            )
            raise AuthorizationError(
                "Tenant organization is suspended. Contact your platform administrator."
            )

        if not user.is_active:
            verify_password(password, None)
            await self._audit_repo.create_event(
                tenant_id=user.tenant_id,
                actor_user_id=user.id,
                actor_email=user.email,
                action="auth.login.failed",
                target_type="user",
                target_id=str(user.id),
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="failure",
                details={"reason": "account_inactive"},
            )
            raise AuthenticationError("Invalid email or password.")

        if user.locked_until is not None and user.locked_until > now:
            remaining = max(1, int((user.locked_until - now).total_seconds()))
            await self._audit_repo.create_event(
                tenant_id=user.tenant_id,
                actor_user_id=user.id,
                actor_email=user.email,
                action="auth.login.locked",
                target_type="user",
                target_id=str(user.id),
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="denied",
                details={"retry_after_seconds": remaining},
            )
            raise AccountLockedError(retry_after_seconds=remaining)

        if not verify_password(password, user.password_hash):
            user.failed_login_attempts += 1
            locked_now = False
            if user.failed_login_attempts >= self._settings.max_failed_login_attempts:
                user.locked_until = now + timedelta(minutes=self._settings.account_lockout_minutes)
                locked_now = True
            await self._auth_repo.save_user(user)
            await self._audit_repo.create_event(
                tenant_id=user.tenant_id,
                actor_user_id=user.id,
                actor_email=user.email,
                action="auth.login.locked" if locked_now else "auth.login.failed",
                target_type="user",
                target_id=str(user.id),
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="failure",
                details={
                    "failed_attempts": user.failed_login_attempts,
                    "locked": locked_now,
                },
            )
            if locked_now:
                raise AccountLockedError(
                    retry_after_seconds=self._settings.account_lockout_minutes * 60
                )
            raise AuthenticationError("Invalid email or password.")

        # Password matched: reset lockout counters and transparently rehash if parameters upgraded
        user.failed_login_attempts = 0
        user.locked_until = None
        if user.password_hash and needs_password_rehash(user.password_hash):
            user.password_hash = hash_password(password)
        await self._auth_repo.save_user(user)

        if user.mfa_enabled:
            challenge_token, challenge_ttl = create_mfa_challenge_token(
                user_id=user.id,
                tenant_id=user.tenant_id,
                settings=self._settings,
            )
            await self._audit_repo.create_event(
                tenant_id=user.tenant_id,
                actor_user_id=user.id,
                actor_email=user.email,
                action="auth.mfa.challenged",
                target_type="user",
                target_id=str(user.id),
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="success",
            )
            return IssuedSession(
                response=LoginResponse(
                    mfa_required=True,
                    mfa_challenge_token=challenge_token,
                    expires_in=challenge_ttl,
                ),
                refresh_token=None,
                client_type=client_type,
            )

        return await self.issue_authenticated_session(
            user=user,
            mfa_verified=False,
            client_type=client_type,
            device_name=device_name,
            device_os=device_os,
            app_version=app_version,
            user_agent=user_agent,
            ip_address=ip_address,
            audit_action="auth.login.succeeded",
        )

    async def verify_mfa_login(
        self,
        *,
        mfa_challenge_token: str,
        code: str,
        client_type: ClientType = ClientType.WEB,
        device_name: str | None = None,
        device_os: str | None = None,
        app_version: str | None = None,
        user_agent: str | None = None,
        ip_address: str | None = None,
    ) -> IssuedSession:
        claims = decode_jwt_token(
            mfa_challenge_token,
            expected_type="mfa_challenge",
            settings=self._settings,
        )
        user_id = UUID(str(claims["sub"]))
        tenant_id = UUID(str(claims["tenant_id"]))
        user = await self._auth_repo.get_user_by_id(tenant_id=tenant_id, user_id=user_id)
        if (
            user is None
            or not user.is_active
            or not user.mfa_enabled
            or not user.mfa_secret_encrypted
        ):
            raise AuthenticationError("MFA verification could not be completed.")
        tenant_record = await self._auth_repo.get_tenant_by_id(user.tenant_id)
        if _is_tenant_suspended(tenant_record):
            raise AuthorizationError(
                "Tenant organization is suspended. Contact your platform administrator."
            )

        secret_key = self._settings.secret_key.get_secret_value()
        totp_secret = decrypt_totp_secret(user.mfa_secret_encrypted, secret_key=secret_key)
        used_recovery = False

        verified = verify_totp_code(totp_secret, code)
        if not verified:
            candidate_hash = hash_recovery_code(code, user_id=user.id, secret_key=secret_key)
            unused_codes = await self._auth_repo.list_unused_recovery_codes(
                tenant_id=user.tenant_id,
                user_id=user.id,
            )
            for rec in unused_codes:
                if hmac.compare_digest(rec.code_hash, candidate_hash):
                    await self._auth_repo.mark_recovery_code_used(rec)
                    verified = True
                    used_recovery = True
                    break

        if not verified:
            await self._audit_repo.create_event(
                tenant_id=user.tenant_id,
                actor_user_id=user.id,
                actor_email=user.email,
                action="auth.mfa.failed",
                target_type="user",
                target_id=str(user.id),
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="failure",
            )
            raise AuthenticationError("Invalid MFA verification code.")

        return await self.issue_authenticated_session(
            user=user,
            mfa_verified=True,
            client_type=client_type,
            device_name=device_name,
            device_os=device_os,
            app_version=app_version,
            user_agent=user_agent,
            ip_address=ip_address,
            audit_action="auth.login.succeeded",
            extra_audit={"mfa_method": "recovery_code" if used_recovery else "totp"},
        )

    async def enroll_mfa(
        self,
        *,
        principal: Principal,
        ip_address: str | None = None,
    ) -> MfaEnrollResponse:
        user = await self._auth_repo.get_user_by_id(
            tenant_id=principal.home_tenant_id,
            user_id=principal.user_id,
        )
        if user is None or not user.is_active:
            raise AuthenticationError("Authenticated user not found.")

        secret_key = self._settings.secret_key.get_secret_value()
        totp_secret = generate_totp_secret()
        recovery_codes = generate_recovery_codes(count=8)
        recovery_hashes = [
            hash_recovery_code(raw, user_id=user.id, secret_key=secret_key)
            for raw in recovery_codes
        ]

        user.mfa_secret_encrypted = encrypt_totp_secret(totp_secret, secret_key=secret_key)
        user.mfa_enabled = False
        await self._auth_repo.save_user(user)
        await self._auth_repo.replace_recovery_codes(
            tenant_id=user.tenant_id,
            user_id=user.id,
            code_hashes=recovery_hashes,
        )

        await self._audit_repo.create_event(
            tenant_id=user.tenant_id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="auth.mfa.enrollment_started",
            target_type="user",
            target_id=str(user.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
        )

        return MfaEnrollResponse(
            secret=totp_secret,
            provisioning_uri=build_totp_provisioning_uri(secret=totp_secret, email=user.email),
            recovery_codes=recovery_codes,
        )

    async def confirm_mfa_enrollment(
        self,
        *,
        principal: Principal,
        code: str,
        ip_address: str | None = None,
    ) -> MfaConfirmResponse:
        user = await self._auth_repo.get_user_by_id(
            tenant_id=principal.home_tenant_id,
            user_id=principal.user_id,
        )
        if user is None or not user.mfa_secret_encrypted:
            raise ConflictError("MFA enrollment has not been initiated.")

        totp_secret = decrypt_totp_secret(
            user.mfa_secret_encrypted,
            secret_key=self._settings.secret_key.get_secret_value(),
        )
        if not verify_totp_code(totp_secret, code):
            raise AuthenticationError("Invalid 6-digit TOTP code.")

        user.mfa_enabled = True
        user.mfa_enrollment_required = False
        await self._auth_repo.save_user(user)
        await self._audit_repo.create_event(
            tenant_id=user.tenant_id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="auth.mfa.enrolled",
            target_type="user",
            target_id=str(user.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
        )
        return MfaConfirmResponse(mfa_enabled=True)

    async def change_password(
        self,
        *,
        principal: Principal,
        current_password: str,
        new_password: str,
        ip_address: str | None = None,
    ) -> ChangePasswordResponse:
        user = await self._auth_repo.get_user_by_id(
            tenant_id=principal.home_tenant_id,
            user_id=principal.user_id,
        )
        if user is None or not user.is_active:
            raise AuthenticationError("Authenticated user not found.")

        if not verify_password(current_password, user.password_hash):
            await self._audit_repo.create_event(
                tenant_id=user.tenant_id,
                actor_user_id=user.id,
                actor_email=user.email,
                action="auth.password.change_failed",
                target_type="user",
                target_id=str(user.id),
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="failure",
                details={"reason": "invalid_current_password"},
            )
            raise AuthenticationError("Current password is incorrect.")

        if current_password == new_password:
            raise KavachError(
                code="VALIDATION_ERROR",
                message="New password must be different from your current password.",
                status_code=422,
            )

        has_upper = any(c.isupper() for c in new_password)
        has_lower = any(c.islower() for c in new_password)
        has_digit = any(c.isdigit() for c in new_password)
        has_symbol = any(not c.isalnum() for c in new_password)
        if len(new_password) < 12 or not (has_upper and has_lower and has_digit and has_symbol):
            raise KavachError(
                code="VALIDATION_ERROR",
                message=(
                    "Password must be at least 12 characters and include uppercase, "
                    "lowercase, numeric, and symbol characters."
                ),
                status_code=422,
            )

        user.password_hash = hash_password(new_password)
        user.must_change_password = False
        user.failed_login_attempts = 0
        user.locked_until = None
        await self._auth_repo.save_user(user)
        await self._auth_repo.revoke_all_user_tokens(tenant_id=user.tenant_id, user_id=user.id)
        if self._session_repo is not None:
            await self._session_repo.revoke_all_user_sessions(
                tenant_id=user.tenant_id,
                user_id=user.id,
                reason="password_changed",
            )

        await self._audit_repo.create_event(
            tenant_id=user.tenant_id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="auth.password.changed",
            target_type="user",
            target_id=str(user.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details={"must_change_password": False},
        )
        return ChangePasswordResponse(must_change_password=False)

    async def refresh_session(
        self,
        *,
        raw_refresh_token: str | None,
        client_type: ClientType = ClientType.WEB,
        ip_address: str | None = None,
        user_agent: str | None = None,
        app_version: str | None = None,
    ) -> IssuedSession:
        if not raw_refresh_token:
            raise AuthenticationError("Refresh token is missing.")

        token_hash = hash_opaque_token(raw_refresh_token)
        stored = await self._auth_repo.get_refresh_token_by_hash(token_hash)
        now = datetime.now(UTC)

        if stored is None:
            raise AuthenticationError("Invalid refresh token.")

        device_session = None
        if self._session_repo is not None:
            device_session_id = getattr(stored, "device_session_id", None)
            if device_session_id is not None:
                device_session = await self._session_repo.get_by_id(
                    tenant_id=stored.tenant_id,
                    session_id=device_session_id,
                )
            if device_session is None:
                device_session = await self._session_repo.get_by_family_id(
                    tenant_id=stored.tenant_id,
                    family_id=stored.family_id,
                )

        if (
            device_session is not None
            and device_session.client_type == ClientType.WEB.value
            and client_type == ClientType.MOBILE
        ):
            await self._audit_repo.create_event(
                tenant_id=stored.tenant_id,
                actor_user_id=stored.user_id,
                actor_email=None,
                action="auth.refresh.channel_mismatch",
                target_type="refresh_token_family",
                target_id=str(stored.family_id),
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="denied",
                details={"expected_client_type": "web", "received_client_type": "mobile"},
            )
            raise AuthenticationError("Web sessions must refresh via the HttpOnly cookie channel.")

        effective_client_type = (
            ClientType(device_session.client_type) if device_session is not None else client_type
        )

        # Replay / reuse detection: revoke entire token family AND its device session
        if stored.revoked_at is not None:
            await self._auth_repo.revoke_token_family(
                tenant_id=stored.tenant_id,
                family_id=stored.family_id,
            )
            if self._session_repo is not None:
                revoked_sess = await self._session_repo.revoke_by_family_id(
                    tenant_id=stored.tenant_id,
                    family_id=stored.family_id,
                    reason="token_reuse_detected",
                )
                if revoked_sess is not None and self._notification_repo is not None:
                    await self._notification_repo.deactivate_tokens_for_session(
                        tenant_id=stored.tenant_id,
                        device_session_id=revoked_sess.id,
                    )
            await self._audit_repo.create_event(
                tenant_id=stored.tenant_id,
                actor_user_id=stored.user_id,
                actor_email=None,
                action="auth.refresh.reuse_detected",
                target_type="refresh_token_family",
                target_id=str(stored.family_id),
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="denied",
                details={
                    "revoked_family_id": str(stored.family_id),
                    "client_type": effective_client_type.value,
                },
            )
            raise TokenReuseDetectedError()

        if device_session is not None and device_session.revoked_at is not None:
            await self._auth_repo.revoke_token_family(
                tenant_id=stored.tenant_id,
                family_id=stored.family_id,
            )
            raise SessionRevokedError()

        if stored.expires_at <= now:
            await self._auth_repo.revoke_refresh_token(stored)
            if device_session is not None and self._session_repo is not None:
                await self._session_repo.revoke_session(device_session, reason="expired")
            raise AuthenticationError("Refresh token has expired.")

        user = await self._auth_repo.get_user_by_id(
            tenant_id=stored.tenant_id,
            user_id=stored.user_id,
        )
        if user is None or not user.is_active:
            await self._auth_repo.revoke_token_family(
                tenant_id=stored.tenant_id,
                family_id=stored.family_id,
            )
            if device_session is not None and self._session_repo is not None:
                await self._session_repo.revoke_session(device_session, reason="account_inactive")
            raise AuthenticationError("Account is inactive.")

        tenant_record = await self._auth_repo.get_tenant_by_id(user.tenant_id)
        if _is_tenant_suspended(tenant_record):
            await self._auth_repo.revoke_token_family(
                tenant_id=stored.tenant_id,
                family_id=stored.family_id,
            )
            if device_session is not None and self._session_repo is not None:
                await self._session_repo.revoke_session(device_session, reason="tenant_suspended")
            raise AuthorizationError(
                "Tenant organization is suspended. Contact your platform administrator."
            )

        if device_session is not None and self._session_repo is not None:
            await self._session_repo.touch_session(
                device_session,
                ip_address=ip_address,
                user_agent=user_agent,
                app_version=app_version,
            )

        new_raw_refresh = generate_opaque_token()
        new_record = await self._auth_repo.create_refresh_token(
            tenant_id=user.tenant_id,
            user_id=user.id,
            family_id=stored.family_id,
            token_hash=hash_opaque_token(new_raw_refresh),
            expires_at=now + timedelta(days=self._settings.refresh_token_expire_days),
            device_session_id=device_session.id if device_session is not None else None,
        )
        await self._auth_repo.revoke_refresh_token(stored, replaced_by_token_id=new_record.id)

        effective_group_ids = await self._auth_repo.resolve_effective_group_ids(
            tenant_id=user.tenant_id,
            direct_group_ids=user.group_ids,
            domain_ids=user.domain_ids,
        )
        access_token, expires_in = create_access_token(
            user_id=user.id,
            tenant_id=user.tenant_id,
            email=user.email,
            role=user.role_name,
            domain_ids=user.domain_ids,
            group_ids=effective_group_ids,
            domain_roles=user.domain_roles,
            group_roles=user.group_roles,
            mfa_verified=user.mfa_enabled,
            settings=self._settings,
        )

        # Only mobile clients receive refresh_token in the JSON body; web clients use HttpOnly cookies only
        body_refresh = new_raw_refresh if effective_client_type == ClientType.MOBILE else None
        session_id = device_session.id if device_session is not None else None
        return IssuedSession(
            response=TokenResponse(
                access_token=access_token,
                refresh_token=body_refresh,
                session_id=session_id,
                expires_in=expires_in,
                user=user_to_summary(user),
            ),
            refresh_token=new_raw_refresh,
            client_type=effective_client_type,
            session_id=session_id,
        )

    async def logout(
        self,
        *,
        raw_refresh_token: str | None,
        principal: Principal | None = None,
        ip_address: str | None = None,
    ) -> None:
        if raw_refresh_token:
            stored = await self._auth_repo.get_refresh_token_by_hash(
                hash_opaque_token(raw_refresh_token)
            )
            if stored is not None:
                await self._auth_repo.revoke_token_family(
                    tenant_id=stored.tenant_id,
                    family_id=stored.family_id,
                )
                if self._session_repo is not None:
                    revoked_sess = await self._session_repo.revoke_by_family_id(
                        tenant_id=stored.tenant_id,
                        family_id=stored.family_id,
                        reason="logout",
                    )
                    if revoked_sess is not None and self._notification_repo is not None:
                        await self._notification_repo.deactivate_tokens_for_session(
                            tenant_id=stored.tenant_id,
                            device_session_id=revoked_sess.id,
                        )
                await self._audit_repo.create_event(
                    tenant_id=stored.tenant_id,
                    actor_user_id=stored.user_id,
                    actor_email=principal.email if principal else None,
                    action="auth.logout",
                    target_type="session",
                    target_id=str(stored.family_id),
                    request_id=request_id_ctx.get(),
                    ip_address=ip_address,
                    outcome="success",
                )

    async def get_current_user_summary(self, principal: Principal) -> UserSummary:
        user = await self._auth_repo.get_user_by_id(
            tenant_id=principal.home_tenant_id,
            user_id=principal.user_id,
        )
        if user is None or not user.is_active:
            raise AuthenticationError("Authenticated user is inactive or missing.")
        return user_to_summary(user)

    async def get_session_context(self, principal: Principal) -> AuthSessionResponse:
        user = await self._auth_repo.get_user_by_id(
            tenant_id=principal.home_tenant_id,
            user_id=principal.user_id,
        )
        if user is None or not user.is_active:
            raise AuthenticationError("Authenticated user is inactive or missing.")

        tenant = await self._auth_repo.get_tenant_by_id(user.tenant_id)
        if tenant is None or _is_tenant_suspended(tenant):
            raise AuthorizationError("Authenticated tenant is suspended or inactive.")

        summary = user_to_summary(user)
        unique_roles: list[Role] = []
        for candidate_role in (
            summary.role,
            *summary.domain_roles.values(),
            *summary.group_roles.values(),
        ):
            if candidate_role not in unique_roles:
                unique_roles.append(candidate_role)

        return AuthSessionResponse(
            authenticated=True,
            user=summary,
            tenant=SessionTenantSummary(
                id=tenant.id,
                name=tenant.name,
                slug=tenant.slug,
                is_active=tenant.is_active,
                status=getattr(tenant, "status", "active"),
            ),
            role=summary.role,
            roles=unique_roles,
            domain_roles=summary.domain_roles,
            group_roles=summary.group_roles,
            mfa_enabled=summary.mfa_enabled,
            mfa_enrollment_required=summary.mfa_enrollment_required,
            must_change_password=summary.must_change_password,
        )

    async def issue_authenticated_session(
        self,
        *,
        user: User,
        mfa_verified: bool,
        client_type: ClientType = ClientType.WEB,
        device_name: str | None = None,
        device_os: str | None = None,
        app_version: str | None = None,
        user_agent: str | None = None,
        ip_address: str | None = None,
        audit_action: str = "auth.login.succeeded",
        extra_audit: dict[str, object] | None = None,
    ) -> IssuedSession:
        now = datetime.now(UTC)
        user.last_login_at = now
        await self._auth_repo.save_user(user)

        effective_group_ids = await self._auth_repo.resolve_effective_group_ids(
            tenant_id=user.tenant_id,
            direct_group_ids=user.group_ids,
            domain_ids=user.domain_ids,
        )

        access_token, expires_in = create_access_token(
            user_id=user.id,
            tenant_id=user.tenant_id,
            email=user.email,
            role=user.role_name,
            domain_ids=user.domain_ids,
            group_ids=effective_group_ids,
            domain_roles=user.domain_roles,
            group_roles=user.group_roles,
            mfa_verified=mfa_verified,
            settings=self._settings,
        )

        family_id = uuid4()
        session_id: UUID | None = None
        if self._session_repo is not None:
            device_session = await self._session_repo.create_session(
                tenant_id=user.tenant_id,
                user_id=user.id,
                family_id=family_id,
                client_type=client_type.value,
                device_name=device_name,
                device_os=device_os,
                app_version=app_version,
                user_agent=user_agent,
                ip_address=ip_address,
            )
            session_id = device_session.id

        raw_refresh = generate_opaque_token()
        await self._auth_repo.create_refresh_token(
            tenant_id=user.tenant_id,
            user_id=user.id,
            family_id=family_id,
            token_hash=hash_opaque_token(raw_refresh),
            expires_at=now + timedelta(days=self._settings.refresh_token_expire_days),
            device_session_id=session_id,
        )

        must_change_password = bool(getattr(user, "must_change_password", False))
        mfa_enrollment_required = bool(
            getattr(user, "mfa_enrollment_required", False) and not user.mfa_enabled
        )
        audit_details: dict[str, object] = {
            **(extra_audit or {"mfa_verified": mfa_verified}),
            "client_type": client_type.value,
            "session_id": str(session_id) if session_id else None,
            "must_change_password": must_change_password,
            "mfa_enrollment_required": mfa_enrollment_required,
        }

        await self._audit_repo.create_event(
            tenant_id=user.tenant_id,
            actor_user_id=user.id,
            actor_email=user.email,
            action=audit_action,
            target_type="user",
            target_id=str(user.id),
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            outcome="success",
            details=audit_details,
        )

        # Web clients NEVER receive refresh_token in the JSON body; mobile clients store it in Keychain/Keystore
        body_refresh = raw_refresh if client_type == ClientType.MOBILE else None
        return IssuedSession(
            response=LoginResponse(
                mfa_required=False,
                mfa_enrollment_required=mfa_enrollment_required,
                must_change_password=must_change_password,
                access_token=access_token,
                refresh_token=body_refresh,
                session_id=session_id,
                expires_in=expires_in,
                user=user_to_summary(user),
            ),
            refresh_token=raw_refresh,
            client_type=client_type,
            session_id=session_id,
        )
