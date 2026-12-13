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
    organization_id: UUID | None = None
    email: str
    role: str
    team_ids: tuple[UUID, ...] = ()
    provider: str
    external_subject: str
    mfa_verified: bool = False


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
            org_id = UUID(str(payload["org_id"]))
            team_ids = tuple(UUID(str(tid)) for tid in payload.get("team_ids", []))
        except (KeyError, ValueError, TypeError) as exc:
            raise AuthenticationError("Malformed identity claims in token.") from exc

        return IdentityClaims(
            user_id=user_id,
            organization_id=org_id,
            email=str(payload.get("email", "")),
            role=str(payload["role"]),
            team_ids=team_ids,
            provider=self.provider_name,
            external_subject=str(user_id),
            mfa_verified=bool(payload.get("mfa_verified", False)),
        )


class OidcIdentityProvider:
    """OIDC adapter for Keycloak / Auth0 using JWKS signature, issuer, and audience validation.

    Activate by configuring AUTH_PROVIDER=oidc, OIDC_ISSUER_URL, OIDC_AUDIENCE, and OIDC_JWKS_URL.
    """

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
        # Map standard Keycloak/Auth0 custom claims to Kavach RBAC role
        role = str(payload.get("kavach_role") or payload.get("role") or "remediator")
        org_raw = payload.get("org_id")
        org_id = UUID(str(org_raw)) if org_raw else None
        team_ids = tuple(UUID(str(tid)) for tid in payload.get("team_ids", []))
        amr = payload.get("amr") or []
        mfa_verified = "mfa" in amr or "otp" in amr or bool(payload.get("mfa_verified", False))

        return IdentityClaims(
            user_id=None,
            organization_id=org_id,
            email=email,
            role=role,
            team_ids=team_ids,
            provider=self.provider_name,
            external_subject=subject,
            mfa_verified=mfa_verified,
        )


def get_identity_provider(settings: Settings) -> IdentityProvider:
    """Resolve the active IdentityProvider based on AUTH_PROVIDER env setting."""
    if settings.auth_provider == "oidc":
        return OidcIdentityProvider(settings)
    return LocalJwtIdentityProvider(settings)
