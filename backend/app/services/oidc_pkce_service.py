from __future__ import annotations

import hmac
import secrets
from typing import Any, Protocol
from urllib.parse import urlencode
from uuid import UUID

import httpx
import jwt

from app.core.config import Settings
from app.core.crypto import (
    create_oidc_pkce_state_token,
    decode_oidc_pkce_state_token,
    validate_external_https_url,
    verify_pkce_s256,
)
from app.core.errors import (
    AuthenticationError,
    AuthorizationError,
    ErrorCode,
    NotFoundError,
    OidcNotConfiguredError,
    OidcPkceError,
)
from app.core.logging import request_id_ctx
from app.models.mobile import ClientType
from app.repositories.audit_repository import AuditRepository
from app.repositories.auth_repository import AuthRepository
from app.schemas.mobile import (
    OidcPkceExchangeRequest,
    OidcPkceStartRequest,
    OidcPkceStartResponse,
)
from app.services.auth_service import AuthService, IssuedSession


class OidcTokenExchanger(Protocol):
    """Protocol for exchanging an OIDC authorization code + PKCE verifier at the IdP token endpoint."""

    async def exchange_code(
        self,
        *,
        token_url: str,
        client_id: str,
        code: str,
        redirect_uri: str,
        code_verifier: str,
    ) -> dict[str, Any]: ...


class OidcIdTokenVerifier(Protocol):
    """Protocol for verifying an OIDC ID token's signature, issuer, audience, and nonce."""

    def verify_id_token(self, id_token: str, *, expected_nonce: str) -> dict[str, Any]: ...


class HttpxOidcTokenExchanger:
    """Default HTTPS-only, SSRF-hardened OIDC token endpoint exchanger."""

    async def exchange_code(
        self,
        *,
        token_url: str,
        client_id: str,
        code: str,
        redirect_uri: str,
        code_verifier: str,
    ) -> dict[str, Any]:
        safe_url = validate_external_https_url(token_url, field_name="OIDC_TOKEN_URL")
        form_data = {
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
        }
        try:
            async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
                resp = await client.post(
                    safe_url,
                    data=form_data,
                    headers={"Accept": "application/json"},
                )
        except httpx.HTTPError as exc:
            raise OidcPkceError(
                "Unable to reach upstream OIDC token endpoint.",
                code=ErrorCode.OIDC_EXCHANGE_FAILED,
                status_code=502,
            ) from exc

        if resp.status_code != 200:
            raise OidcPkceError(
                "Upstream OIDC identity provider rejected the authorization code exchange.",
                code=ErrorCode.OIDC_EXCHANGE_FAILED,
                status_code=401,
            )

        try:
            payload = resp.json()
        except ValueError as exc:
            raise OidcPkceError(
                "Upstream OIDC token endpoint returned invalid JSON.",
                code=ErrorCode.OIDC_EXCHANGE_FAILED,
                status_code=502,
            ) from exc

        if not isinstance(payload, dict) or not payload.get("id_token"):
            raise OidcPkceError(
                "Upstream OIDC token response is missing an id_token.",
                code=ErrorCode.OIDC_EXCHANGE_FAILED,
                status_code=502,
            )
        return payload


class JwksOidcIdTokenVerifier:
    """Verifies OIDC ID tokens using the IdP's JWKS endpoint, issuer, audience, and nonce."""

    def __init__(self, settings: Settings) -> None:
        if (
            not settings.oidc_issuer_url
            or not settings.oidc_jwks_url
            or not settings.oidc_client_id
        ):
            raise OidcNotConfiguredError()
        safe_jwks = validate_external_https_url(settings.oidc_jwks_url, field_name="OIDC_JWKS_URL")
        self._issuer = settings.oidc_issuer_url
        self._audience = settings.oidc_client_id
        self._jwk_client = jwt.PyJWKClient(safe_jwks)

    def verify_id_token(self, id_token: str, *, expected_nonce: str) -> dict[str, Any]:
        try:
            signing_key = self._jwk_client.get_signing_key_from_jwt(id_token)
            claims: dict[str, Any] = jwt.decode(
                id_token,
                signing_key.key,
                algorithms=["RS256", "ES256"],
                issuer=self._issuer,
                audience=self._audience,
                options={"require": ["exp", "iat", "sub", "nonce"]},
            )
        except jwt.PyJWTError as exc:
            raise OidcPkceError(
                "OIDC ID token signature or claims could not be verified.",
                code=ErrorCode.OIDC_EXCHANGE_FAILED,
                status_code=401,
            ) from exc

        token_nonce = str(claims.get("nonce", ""))
        if not hmac.compare_digest(token_nonce, expected_nonce):
            raise OidcPkceError(
                "OIDC ID token nonce mismatch.",
                code=ErrorCode.OIDC_PKCE_INVALID,
                status_code=401,
            )
        return claims


class OidcPkceService:
    """Implements OIDC Authorization Code Flow with PKCE (S256) for web and mobile apps."""

    def __init__(
        self,
        *,
        auth_repo: AuthRepository,
        audit_repo: AuditRepository,
        auth_service: AuthService,
        settings: Settings,
        token_exchanger: OidcTokenExchanger | None = None,
        id_token_verifier: OidcIdTokenVerifier | None = None,
    ) -> None:
        self._auth_repo = auth_repo
        self._audit_repo = audit_repo
        self._auth_service = auth_service
        self._settings = settings
        self._token_exchanger = token_exchanger or HttpxOidcTokenExchanger()
        self._id_token_verifier = id_token_verifier

    def _require_oidc_pkce_configured(self) -> tuple[str, str, str]:
        if (
            not self._settings.oidc_authorize_url
            or not self._settings.oidc_token_url
            or not self._settings.oidc_client_id
            or not self._settings.oidc_issuer_url
            or not self._settings.oidc_jwks_url
            or not self._settings.oidc_redirect_uris
        ):
            raise OidcNotConfiguredError()
        authorize_url = validate_external_https_url(
            self._settings.oidc_authorize_url, field_name="OIDC_AUTHORIZE_URL"
        )
        token_url = validate_external_https_url(
            self._settings.oidc_token_url, field_name="OIDC_TOKEN_URL"
        )
        return authorize_url, token_url, self._settings.oidc_client_id

    def _validate_redirect_uri(self, redirect_uri: str) -> str:
        cleaned = redirect_uri.strip()
        if cleaned not in self._settings.oidc_redirect_uris:
            raise OidcPkceError(
                "Requested redirect_uri is not on the configured allowlist.",
                code=ErrorCode.OIDC_REDIRECT_URI_INVALID,
                status_code=400,
            )
        return cleaned

    async def start_pkce_flow(
        self,
        *,
        payload: OidcPkceStartRequest,
    ) -> OidcPkceStartResponse:
        authorize_url, _token_url, client_id = self._require_oidc_pkce_configured()
        redirect_uri = self._validate_redirect_uri(payload.redirect_uri)

        tenant = await self._auth_repo.get_tenant_by_slug(payload.tenant_slug)
        if tenant is None:
            raise NotFoundError("Tenant not found.")
        if (
            getattr(tenant, "status", "active") in ("suspended", "pending_delete")
            or getattr(tenant, "deleted_at", None) is not None
            or not tenant.is_active
        ):
            raise AuthorizationError("Tenant organization is suspended.")

        nonce = secrets.token_urlsafe(24)
        state, expires_in = create_oidc_pkce_state_token(
            tenant_id=tenant.id,
            tenant_slug=tenant.slug,
            code_challenge=payload.code_challenge,
            redirect_uri=redirect_uri,
            nonce=nonce,
            client_type=payload.client_type.value,
            settings=self._settings,
        )

        query = urlencode(
            {
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "scope": self._settings.oidc_scopes,
                "state": state,
                "nonce": nonce,
                "code_challenge": payload.code_challenge,
                "code_challenge_method": "S256",
            }
        )
        separator = "&" if "?" in authorize_url else "?"
        return OidcPkceStartResponse(
            authorization_url=f"{authorize_url}{separator}{query}",
            state=state,
            nonce=nonce,
            code_challenge_method="S256",
            expires_in=expires_in,
        )

    async def exchange_code(
        self,
        *,
        payload: OidcPkceExchangeRequest,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> IssuedSession:
        _authorize_url, token_url, client_id = self._require_oidc_pkce_configured()
        redirect_uri = self._validate_redirect_uri(payload.redirect_uri)

        try:
            state_claims = decode_oidc_pkce_state_token(payload.state, settings=self._settings)
        except AuthenticationError as exc:
            raise OidcPkceError(
                "OIDC PKCE state token is invalid or expired.",
                code=ErrorCode.OIDC_PKCE_INVALID,
                status_code=401,
            ) from exc

        expected_redirect_uri = str(state_claims.get("redirect_uri", ""))
        expected_challenge = str(state_claims.get("code_challenge", ""))
        expected_nonce = str(state_claims.get("nonce", ""))
        tenant_id = UUID(str(state_claims["tenant_id"]))
        client_type = ClientType(str(state_claims.get("client_type", ClientType.MOBILE.value)))

        if not hmac.compare_digest(redirect_uri, expected_redirect_uri):
            raise OidcPkceError(
                "redirect_uri does not match the signed PKCE state.",
                code=ErrorCode.OIDC_REDIRECT_URI_INVALID,
                status_code=400,
            )

        if not verify_pkce_s256(payload.code_verifier, expected_challenge):
            await self._audit_repo.create_event(
                tenant_id=tenant_id,
                actor_user_id=None,
                actor_email=None,
                action="auth.oidc.pkce_failed",
                target_type="tenant",
                target_id=str(tenant_id),
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="denied",
                details={"reason": "code_verifier_mismatch"},
            )
            raise OidcPkceError(
                "PKCE S256 code_verifier does not match code_challenge.",
                code=ErrorCode.OIDC_PKCE_INVALID,
                status_code=400,
            )

        token_payload = await self._token_exchanger.exchange_code(
            token_url=token_url,
            client_id=client_id,
            code=payload.code,
            redirect_uri=redirect_uri,
            code_verifier=payload.code_verifier,
        )

        verifier = self._id_token_verifier or JwksOidcIdTokenVerifier(self._settings)
        id_claims = verifier.verify_id_token(
            str(token_payload["id_token"]),
            expected_nonce=expected_nonce,
        )

        external_subject = str(id_claims["sub"])
        email = str(id_claims.get("email", "")).strip().lower()
        email_verified = bool(id_claims.get("email_verified", True))

        user = await self._auth_repo.get_user_by_external_subject(
            tenant_id=tenant_id,
            auth_provider="oidc",
            external_subject=external_subject,
        )
        if user is None and email and email_verified:
            candidate = await self._auth_repo.get_user_by_email(email, tenant_id=tenant_id)
            if candidate is not None:
                candidate.auth_provider = "oidc"
                candidate.external_subject = external_subject
                user = await self._auth_repo.save_user(candidate)

        tenant = await self._auth_repo.get_tenant_by_id(tenant_id)
        if (
            tenant is None
            or getattr(tenant, "status", "active") == "suspended"
            or not tenant.is_active
        ):
            raise AuthorizationError("Tenant organization is suspended.")

        if user is None or not user.is_active:
            await self._audit_repo.create_event(
                tenant_id=tenant_id,
                actor_user_id=user.id if user else None,
                actor_email=email or None,
                action="auth.oidc.login_denied",
                target_type="user",
                target_id=str(user.id) if user else None,
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                outcome="denied",
                details={"reason": "user_not_provisioned_in_tenant"},
            )
            raise AuthenticationError("Account is not provisioned or active in this tenant.")

        amr = id_claims.get("amr") or []
        mfa_verified = "mfa" in amr or "otp" in amr or bool(id_claims.get("mfa_verified", False))

        return await self._auth_service.issue_authenticated_session(
            user=user,
            mfa_verified=mfa_verified,
            client_type=client_type,
            device_name=payload.device_name,
            device_os=payload.device_os,
            app_version=payload.app_version,
            user_agent=user_agent,
            ip_address=ip_address,
            audit_action="auth.oidc.login_succeeded",
            extra_audit={"auth_flow": "oidc_pkce_s256", "client_type": client_type.value},
        )
