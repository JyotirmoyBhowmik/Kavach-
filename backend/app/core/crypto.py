from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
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
    """Return hex SHA-256 digest for storing refresh tokens safely at rest."""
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
    organization_id: UUID,
    email: str,
    role: str,
    team_ids: tuple[UUID, ...],
    mfa_verified: bool,
    settings: Settings,
) -> tuple[str, int]:
    """Sign a 15-minute HS256 JWT access token and return (token, expires_in_seconds)."""
    now = datetime.now(UTC)
    expires_delta = timedelta(minutes=settings.access_token_expire_minutes)
    exp = now + expires_delta
    payload: dict[str, Any] = {
        "iss": settings.jwt_issuer,
        "sub": str(user_id),
        "org_id": str(organization_id),
        "email": email,
        "role": role,
        "team_ids": [str(tid) for tid in team_ids],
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
    organization_id: UUID,
    settings: Settings,
) -> tuple[str, int]:
    """Sign a short-lived MFA challenge token returned when password succeeds and TOTP is required."""
    now = datetime.now(UTC)
    expires_delta = timedelta(minutes=settings.mfa_challenge_expire_minutes)
    exp = now + expires_delta
    payload: dict[str, Any] = {
        "iss": settings.jwt_issuer,
        "sub": str(user_id),
        "org_id": str(organization_id),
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
    """Decode and validate a Kavach HS256 JWT ensuring algorithm, issuer, expiry, and token type."""
    try:
        payload: dict[str, Any] = jwt.decode(
            token,
            settings.secret_key.get_secret_value(),
            algorithms=["HS256"],
            issuer=settings.jwt_issuer,
            options={"require": ["exp", "iat", "sub", "org_id", "type"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise AuthenticationError("Token has expired.") from exc
    except jwt.InvalidTokenError as exc:
        raise AuthenticationError("Invalid authentication token.") from exc

    if payload.get("type") != expected_type:
        raise AuthenticationError("Invalid token type for this operation.")
    return payload
