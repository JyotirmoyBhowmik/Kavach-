from __future__ import annotations

from typing import Protocol
from uuid import UUID

import jwt
from pydantic import BaseModel, ConfigDict

from app.core.config import Settings
from app.core.crypto import decode_jwt_token
from app.core.errors import AuthenticationError


class IdentityClaims(BaseModel):
    """Normalized identity claims returned by either Local JWT or external OIDC providers."""

    model_config = ConfigDict(frozen=True)

    user_id: UUID | None = None
    tenant_id: UUID | None = None
    email: str
    role: str
    domain_ids: tuple[UUID, ...] = ()
    group_ids: tuple[UUID, ...] = ()
    domain_roles: dict[UUID, str] = {}
    group_roles: dict[UUID, str] = {}
    provider: str
    external_subject: str
    mfa_verified: bool = False

    @property
    def organization_id(self) -> UUID | None:
        return self.tenant_id

    @property
    def team_ids(self) -> tuple[UUID, ...]:
        return self.group_ids


class IdentityProvider(Protocol):
    """Strategy interface allowing local JWT auth or Keycloak/Auth0 OIDC to plug in cleanly."""

    provider_name: str

    def verify_bearer_token(self, token: str) -> IdentityClaims:
        """Verify an incoming Bearer access token and return normalized IdentityClaims."""
        ...


class LocalJwtIdentityProvider:
    """Default local HS256 JWT identity provider backed by Kavach's own token signer."""

    provider_name = "local"

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def verify_bearer_token(self, token: str) -> IdentityClaims:
        payload = decode_jwt_token(token, expected_type="access", settings=self._settings)
        try:
            user_id = UUID(str(payload["sub"]))
            tenant_raw = payload.get("tenant_id") or payload.get("org_id")
            if not tenant_raw:
                raise KeyError("tenant_id")
            tenant_id = UUID(str(tenant_raw))
            domain_ids = tuple(UUID(str(did)) for did in payload.get("domain_ids", []))
            raw_group_ids = payload.get("group_ids")
            if raw_group_ids is None:
                raw_group_ids = payload.get("team_ids", [])
            group_ids = tuple(UUID(str(gid)) for gid in raw_group_ids)
            domain_roles = {
                UUID(str(k)): str(v) for k, v in (payload.get("domain_roles") or {}).items()
            }
            group_roles = {
                UUID(str(k)): str(v) for k, v in (payload.get("group_roles") or {}).items()
            }
        except (KeyError, ValueError, TypeError) as exc:
            raise AuthenticationError("Malformed identity claims in token.") from exc

        return IdentityClaims(
            user_id=user_id,
            tenant_id=tenant_id,
            email=str(payload.get("email", "")),
            role=str(payload["role"]),
            domain_ids=domain_ids,
            group_ids=group_ids,
            domain_roles=domain_roles,
            group_roles=group_roles,
            provider=self.provider_name,
            external_subject=str(user_id),
            mfa_verified=bool(payload.get("mfa_verified", False)),
        )


class OidcIdentityProvider:
    """OIDC adapter for Keycloak / Auth0 using JWKS signature, issuer, and audience validation."""

    provider_name = "oidc"

    def __init__(self, settings: Settings) -> None:
        if not settings.oidc_issuer_url or not settings.oidc_jwks_url or not settings.oidc_audience:
            raise AuthenticationError("OIDC identity provider is not fully configured.")
        self._issuer = settings.oidc_issuer_url
        self._audience = settings.oidc_audience
        self._jwk_client = jwt.PyJWKClient(settings.oidc_jwks_url)

    def verify_bearer_token(self, token: str) -> IdentityClaims:
        try:
            signing_key = self._jwk_client.get_signing_key_from_jwt(token)
            payload = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256", "ES256"],
                issuer=self._issuer,
                audience=self._audience,
                options={"require": ["exp", "iat", "sub"]},
            )
        except jwt.PyJWTError as exc:
            raise AuthenticationError("Invalid or expired OIDC bearer token.") from exc

        email = str(payload.get("email", "")).strip().lower()
        subject = str(payload["sub"])
        role = str(payload.get("kavach_role") or payload.get("role") or "remediator")
        tenant_raw = payload.get("tenant_id") or payload.get("org_id")
        tenant_id = UUID(str(tenant_raw)) if tenant_raw else None
        domain_ids = tuple(UUID(str(did)) for did in payload.get("domain_ids", []))
        group_ids = tuple(
            UUID(str(gid)) for gid in (payload.get("group_ids") or payload.get("team_ids", []))
        )
        amr = payload.get("amr") or []
        mfa_verified = "mfa" in amr or "otp" in amr or bool(payload.get("mfa_verified", False))

        return IdentityClaims(
            user_id=None,
            tenant_id=tenant_id,
            email=email,
            role=role,
            domain_ids=domain_ids,
            group_ids=group_ids,
            provider=self.provider_name,
            external_subject=subject,
            mfa_verified=mfa_verified,
        )


def get_identity_provider(settings: Settings) -> IdentityProvider:
    """Resolve the active IdentityProvider based on AUTH_PROVIDER env setting."""
    if settings.auth_provider == "oidc":
        return OidcIdentityProvider(settings)
    return LocalJwtIdentityProvider(settings)
