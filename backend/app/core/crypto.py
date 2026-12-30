from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken

from app.core.config import Settings
from app.core.errors import AuthenticationError

_PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)
_DUMMY_ARGON2_HASH = _PASSWORD_HASHER.hash("kavach-constant-time-dummy-password")


def hash_password(plain_password: str) -> str:
    """Hash a password using Argon2id."""
    return _PASSWORD_HASHER.hash(plain_password)


def verify_password(plain_password: str, password_hash: str | None) -> bool:
    """Verify a password against an Argon2id hash with constant-time dummy fallback."""
    target = password_hash or _DUMMY_ARGON2_HASH
    try:
        matched = _PASSWORD_HASHER.verify(target, plain_password)
        return bool(password_hash and matched)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_password_rehash(password_hash: str) -> bool:
    return _PASSWORD_HASHER.check_needs_rehash(password_hash)


def generate_opaque_token(num_bytes: int = 48) -> str:
    """Generate a high-entropy URL-safe opaque token."""
    return secrets.token_urlsafe(num_bytes)


def hash_opaque_token(raw_token: str) -> str:
    """Return hex SHA-256 digest for storing refresh/invite tokens safely at rest."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def hash_recovery_code(raw_code: str, *, user_id: UUID, secret_key: str) -> str:
    """Compute keyed HMAC-SHA256 for single-use MFA recovery codes."""
    normalized = raw_code.strip().upper().replace("-", "").replace(" ", "")
    message = f"{user_id}:{normalized}".encode()
    return hmac.new(secret_key.encode("utf-8"), message, hashlib.sha256).hexdigest()


def generate_recovery_codes(count: int = 8) -> list[str]:
    """Generate human-readable single-use recovery codes (e.g., A1B2-C3D4)."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    codes: list[str] = []
    for _ in range(count):
        left = "".join(secrets.choice(alphabet) for _ in range(4))
        right = "".join(secrets.choice(alphabet) for _ in range(4))
        codes.append(f"{left}-{right}")
    return codes


def _derive_fernet(secret_key: str) -> Fernet:
    digest = hashlib.sha256(f"kavach-mfa-encryption:{secret_key}".encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_totp_secret(secret: str, *, secret_key: str) -> str:
    """Encrypt a base32 TOTP secret before persisting in PostgreSQL."""
    return _derive_fernet(secret_key).encrypt(secret.encode("utf-8")).decode("utf-8")


def decrypt_totp_secret(ciphertext: str, *, secret_key: str) -> str:
    """Decrypt a stored TOTP secret."""
    try:
        return _derive_fernet(secret_key).decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise AuthenticationError("Stored MFA configuration could not be verified.") from exc


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def build_totp_provisioning_uri(*, secret: str, email: str, issuer: str = "Kavach") -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer)


def verify_totp_code(secret: str, code: str) -> bool:
    cleaned = code.strip().replace(" ", "")
    if not cleaned.isdigit() or len(cleaned) != 6:
        return False
    return bool(pyotp.TOTP(secret).verify(cleaned, valid_window=1))


def create_access_token(
    *,
    user_id: UUID,
    tenant_id: UUID | None = None,
    organization_id: UUID | None = None,
    email: str,
    role: str,
    group_ids: tuple[UUID, ...] = (),
    team_ids: tuple[UUID, ...] = (),
    domain_ids: tuple[UUID, ...] = (),
    group_roles: Mapping[UUID, str] | None = None,
    domain_roles: Mapping[UUID, str] | None = None,
    mfa_verified: bool,
    settings: Settings,
) -> tuple[str, int]:
    """Sign a 15-minute HS256 JWT access token with server-set tenant_id and hierarchy claims."""
    resolved_tenant_id = tenant_id or organization_id
    if resolved_tenant_id is None:
        raise ValueError("tenant_id is required when minting an access token.")

    resolved_group_ids = tuple(dict.fromkeys((*group_ids, *team_ids)))
    resolved_domain_ids = tuple(dict.fromkeys(domain_ids))

    now = datetime.now(UTC)
    expires_delta = timedelta(minutes=settings.access_token_expire_minutes)
    exp = now + expires_delta
    payload: dict[str, Any] = {
        "iss": settings.jwt_issuer,
        "sub": str(user_id),
        "tenant_id": str(resolved_tenant_id),
        "org_id": str(resolved_tenant_id),
        "email": email,
        "role": role,
        "domain_ids": [str(did) for did in resolved_domain_ids],
        "group_ids": [str(gid) for gid in resolved_group_ids],
        "team_ids": [str(gid) for gid in resolved_group_ids],
        "domain_roles": {str(k): str(v) for k, v in (domain_roles or {}).items()},
        "group_roles": {str(k): str(v) for k, v in (group_roles or {}).items()},
        "mfa_verified": mfa_verified,
        "type": "access",
        "jti": str(uuid4()),
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    encoded = jwt.encode(payload, settings.secret_key.get_secret_value(), algorithm="HS256")
    return encoded, int(expires_delta.total_seconds())


def create_mfa_challenge_token(
    *,
    user_id: UUID,
    tenant_id: UUID | None = None,
    organization_id: UUID | None = None,
    settings: Settings,
) -> tuple[str, int]:
    """Sign a short-lived MFA challenge token binding user_id and server-set tenant_id."""
    resolved_tenant_id = tenant_id or organization_id
    if resolved_tenant_id is None:
        raise ValueError("tenant_id is required when minting an MFA challenge token.")

    now = datetime.now(UTC)
    expires_delta = timedelta(minutes=settings.mfa_challenge_expire_minutes)
    exp = now + expires_delta
    payload: dict[str, Any] = {
        "iss": settings.jwt_issuer,
        "sub": str(user_id),
        "tenant_id": str(resolved_tenant_id),
        "org_id": str(resolved_tenant_id),
        "type": "mfa_challenge",
        "jti": str(uuid4()),
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    encoded = jwt.encode(payload, settings.secret_key.get_secret_value(), algorithm="HS256")
    return encoded, int(expires_delta.total_seconds())


def decode_jwt_token(
    token: str,
    *,
    expected_type: str,
    settings: Settings,
) -> dict[str, Any]:
    """Decode and validate a Kavach HS256 JWT ensuring algorithm, issuer, expiry, and tenant_id."""
    try:
        payload: dict[str, Any] = jwt.decode(
            token,
            settings.secret_key.get_secret_value(),
            algorithms=["HS256"],
            issuer=settings.jwt_issuer,
            options={"require": ["exp", "iat", "sub", "tenant_id", "type", "jti"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise AuthenticationError("Token has expired.") from exc
    except jwt.InvalidTokenError as exc:
        raise AuthenticationError("Invalid authentication token.") from exc

    if payload.get("type") != expected_type:
        raise AuthenticationError("Invalid token type for this operation.")
    return payload


def compute_pkce_s256_challenge(code_verifier: str) -> str:
    """Compute RFC 7636 S256 code_challenge = BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))."""
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def verify_pkce_s256(code_verifier: str, expected_code_challenge: str) -> bool:
    """Verify an RFC 7636 S256 PKCE code_verifier against its code_challenge in constant time."""
    if not (43 <= len(code_verifier) <= 128):
        return False
    try:
        computed = compute_pkce_s256_challenge(code_verifier)
    except UnicodeEncodeError:
        return False
    return hmac.compare_digest(computed, expected_code_challenge.strip())


def create_oidc_pkce_state_token(
    *,
    tenant_id: UUID,
    tenant_slug: str,
    code_challenge: str,
    redirect_uri: str,
    nonce: str,
    client_type: str,
    settings: Settings,
) -> tuple[str, int]:
    """Sign a short-lived stateless PKCE state JWT preventing CSRF and parameter tampering."""
    now = datetime.now(UTC)
    expires_delta = timedelta(minutes=settings.oidc_pkce_state_expire_minutes)
    exp = now + expires_delta
    payload: dict[str, Any] = {
        "iss": settings.jwt_issuer,
        "sub": tenant_slug,
        "tenant_id": str(tenant_id),
        "tenant_slug": tenant_slug,
        "code_challenge": code_challenge,
        "redirect_uri": redirect_uri,
        "nonce": nonce,
        "client_type": client_type,
        "type": "oidc_pkce_state",
        "jti": str(uuid4()),
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    encoded = jwt.encode(payload, settings.secret_key.get_secret_value(), algorithm="HS256")
    return encoded, int(expires_delta.total_seconds())


def decode_oidc_pkce_state_token(token: str, *, settings: Settings) -> dict[str, Any]:
    """Decode and verify a signed OIDC PKCE state token."""
    return decode_jwt_token(token, expected_type="oidc_pkce_state", settings=settings)


PLATFORM_ACTING_TTL_MINUTES: int = 30


def create_acting_token(
    *,
    acting_session_id: UUID,
    actor_user_id: UUID,
    actor_tenant_id: UUID,
    target_tenant_id: UUID,
    read_only: bool,
    reason: str,
    settings: Settings,
    ttl_minutes: int = PLATFORM_ACTING_TTL_MINUTES,
) -> tuple[str, int, datetime]:
    """Sign a 30-minute HS256 JWT binding a platform_admin acting session to a single target tenant."""
    bounded_minutes = max(1, min(PLATFORM_ACTING_TTL_MINUTES, int(ttl_minutes)))
    now = datetime.now(UTC)
    expires_delta = timedelta(minutes=bounded_minutes)
    exp = now + expires_delta
    payload: dict[str, Any] = {
        "iss": settings.jwt_issuer,
        "sub": str(actor_user_id),
        "tenant_id": str(target_tenant_id),
        "actor_tenant_id": str(actor_tenant_id),
        "target_tenant_id": str(target_tenant_id),
        "acting_session_id": str(acting_session_id),
        "read_only": bool(read_only),
        "reason": reason[:500],
        "type": "platform_acting",
        "jti": str(uuid4()),
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    encoded = jwt.encode(payload, settings.secret_key.get_secret_value(), algorithm="HS256")
    return encoded, int(expires_delta.total_seconds()), exp


def decode_acting_token(token: str, *, settings: Settings) -> dict[str, Any]:
    """Decode and validate a signed platform_acting JWT."""
    claims = decode_jwt_token(token, expected_type="platform_acting", settings=settings)
    for req in ("actor_tenant_id", "target_tenant_id", "acting_session_id"):
        if not claims.get(req):
            raise AuthenticationError("Acting token is missing required session claims.")
    return claims


def validate_external_https_url(url: str, *, field_name: str = "OIDC endpoint") -> str:
    """Enforce HTTPS and reject loopback/private/link-local hosts to prevent SSRF."""
    import ipaddress
    from urllib.parse import urlsplit

    from app.core.errors import ErrorCode, OidcPkceError

    parsed = urlsplit(url.strip())
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise OidcPkceError(
            f"{field_name} must be a valid https:// URL.",
            code=ErrorCode.OIDC_EXCHANGE_FAILED,
            status_code=502,
        )

    host = parsed.hostname.lower().rstrip(".")
    if (
        host in ("localhost", "localhost.localdomain")
        or host.endswith(".local")
        or host.endswith(".internal")
    ):
        raise OidcPkceError(
            f"{field_name} host is not permitted.",
            code=ErrorCode.OIDC_EXCHANGE_FAILED,
            status_code=502,
        )

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None and (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        raise OidcPkceError(
            f"{field_name} cannot target private or link-local IP ranges.",
            code=ErrorCode.OIDC_EXCHANGE_FAILED,
            status_code=502,
        )

    return url.strip()
