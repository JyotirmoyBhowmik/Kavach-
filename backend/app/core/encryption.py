from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import Settings
from app.core.errors import EncryptionError

ENVELOPE_VERSION = "v1"
NONCE_SIZE_BYTES = 12
MIN_SECRET_LENGTH = 32
DEFAULT_KEY_ID = "primary"

_SENSITIVE_KEY_MARKERS: tuple[str, ...] = (
    "secret",
    "token",
    "key",
    "password",
    "passwd",
    "credential",
    "auth",
    "private",
    "client_secret",
    "access_key",
    "api_key",
)


@dataclass(frozen=True, slots=True)
class KeyMaterial:
    """Resolved AES-256 key paired with its logical key identifier for rotation."""

    key_id: str
    raw_key: bytes


def _derive_aes256_key(raw_secret: str) -> bytes:
    """Derive a 32-byte AES-256 key from either a base64url 32-byte key or a high-entropy passphrase."""
    cleaned = raw_secret.strip()
    if not cleaned:
        raise EncryptionError("Encryption key material must not be empty.")
    try:
        padded = cleaned + "=" * (-len(cleaned) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        if len(decoded) == 32:
            return decoded
    except Exception:  # noqa: S110
        pass

    if len(cleaned) < MIN_SECRET_LENGTH:
        raise EncryptionError(
            f"Encryption key secret must be at least {MIN_SECRET_LENGTH} characters "
            "or a URL-safe base64-encoded 32-byte key."
        )
    return hashlib.sha256(f"kavach:connector-encryption:v1:{cleaned}".encode()).digest()


def _parse_key_spec(spec: str, *, default_kid: str) -> KeyMaterial:
    """Parse ``<kid>:<secret>`` or bare ``<secret>`` into a KeyMaterial entry."""
    cleaned = spec.strip()
    if not cleaned:
        raise EncryptionError("Encryption key specification must not be empty.")
    if ":" in cleaned:
        candidate_kid, secret = cleaned.split(":", 1)
        kid = candidate_kid.strip()
        if not kid or len(kid) > 64 or any(ch.isspace() for ch in kid):
            raise EncryptionError(
                "Encryption key identifier must be 1-64 non-whitespace characters."
            )
        return KeyMaterial(key_id=kid, raw_key=_derive_aes256_key(secret))
    return KeyMaterial(key_id=default_kid, raw_key=_derive_aes256_key(cleaned))


def generate_encryption_key(key_id: str | None = None) -> str:
    """Generate a random 256-bit key specification in ``<kid>:<base64url>`` format."""
    kid = (key_id or f"k-{secrets.token_hex(4)}").strip()
    if not kid or ":" in kid or len(kid) > 64 or any(ch.isspace() for ch in kid):
        raise EncryptionError("Encryption key identifier must be 1-64 valid characters.")
    secret_b64 = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
    return f"{kid}:{secret_b64}"


def redact_sensitive_dict(data: Mapping[str, Any]) -> dict[str, Any]:
    """Return a shallowly redacted copy of a dict so credentials are never logged or exposed."""
    redacted: dict[str, Any] = {}
    for key, value in data.items():
        lower_key = key.lower()
        if any(marker in lower_key for marker in _SENSITIVE_KEY_MARKERS):
            redacted[key] = "[REDACTED]"
        elif isinstance(value, Mapping):
            redacted[key] = redact_sensitive_dict(value)
        else:
            redacted[key] = value
    return redacted


class CredentialEncryptionService:
    """Envelope AES-256-GCM encryption for connector credentials with zero-downtime key rotation.

    Ciphertext format: ``v1:<kid>:<base64url(12-byte-nonce || ciphertext || 16-byte-tag)>``.
    Tenant ID is bound as Additional Authenticated Data (AAD) so ciphertext cannot be replayed
    across tenant boundaries even if copied directly in storage.
    """

    def __init__(
        self,
        primary_key_spec: str | None = None,
        previous_key_specs: Sequence[str] = (),
        *,
        active_key: str | None = None,
        previous_keys: Sequence[str] | None = None,
    ) -> None:
        resolved_primary = primary_key_spec if primary_key_spec is not None else active_key
        if not resolved_primary:
            raise EncryptionError("Primary encryption key specification is required.")
        resolved_previous = previous_keys if previous_keys is not None else previous_key_specs
        primary = _parse_key_spec(resolved_primary, default_kid=DEFAULT_KEY_ID)
        keyring: dict[str, bytes] = {primary.key_id: primary.raw_key}
        ordered_fallback_ids: list[str] = [primary.key_id]

        for idx, prev_spec in enumerate(resolved_previous, start=1):
            if not prev_spec or not prev_spec.strip():
                continue
            mat = _parse_key_spec(prev_spec, default_kid=f"legacy-{idx}")
            if mat.key_id not in keyring:
                keyring[mat.key_id] = mat.raw_key
                ordered_fallback_ids.append(mat.key_id)

        self._primary_key_id: str = primary.key_id
        self._keyring: dict[str, bytes] = keyring
        self._ordered_key_ids: tuple[str, ...] = tuple(ordered_fallback_ids)

    @classmethod
    def from_settings(cls, settings: Settings) -> CredentialEncryptionService:
        """Instantiate from Settings. Production requires ENCRYPTION_KEY; dev/test falls back safely."""
        if (
            settings.encryption_key is not None
            and settings.encryption_key.get_secret_value().strip()
        ):
            primary_spec = settings.encryption_key.get_secret_value().strip()
        elif settings.app_env == "production":
            raise EncryptionError("ENCRYPTION_KEY environment variable is required in production.")
        else:
            # Non-production deterministic derivation from SECRET_KEY so local/test setups work seamlessly.
            dev_derived = hashlib.sha256(
                f"kavach-dev-encryption:{settings.secret_key.get_secret_value()}".encode()
            ).digest()
            primary_spec = f"dev-primary:{base64.urlsafe_b64encode(dev_derived).decode('ascii')}"
        return cls(
            primary_key_spec=primary_spec,
            previous_key_specs=settings.encryption_previous_keys,
        )

    @property
    def active_key_id(self) -> str:
        return self._primary_key_id

    @staticmethod
    def _build_aad(tenant_id: str) -> bytes:
        normalized = tenant_id.strip()
        if not normalized:
            raise EncryptionError("tenant_id is required to bind credential ciphertext.")
        return f"kavach:connector-creds:{ENVELOPE_VERSION}:{normalized}".encode()

    def encrypt_dict(self, credentials: Mapping[str, Any], *, tenant_id: str) -> tuple[str, str]:
        """Encrypt a credentials mapping with the active key; returns (ciphertext, key_id)."""
        if not isinstance(credentials, Mapping) or not credentials:
            raise EncryptionError("Credentials payload must be a non-empty JSON object.")
        plaintext = json.dumps(
            dict(credentials),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        nonce = os.urandom(NONCE_SIZE_BYTES)
        aesgcm = AESGCM(self._keyring[self._primary_key_id])
        encrypted = aesgcm.encrypt(nonce, plaintext, self._build_aad(tenant_id))
        encoded = base64.urlsafe_b64encode(nonce + encrypted).decode("ascii")
        envelope = f"{ENVELOPE_VERSION}:{self._primary_key_id}:{encoded}"
        return envelope, self._primary_key_id

    def extract_key_id(self, envelope: str) -> str:
        """Extract the key ID recorded on an encrypted credential envelope without decrypting."""
        parts = envelope.split(":", 2)
        if len(parts) != 3 or parts[0] != ENVELOPE_VERSION or not parts[1]:
            raise EncryptionError("Malformed credential ciphertext envelope.")
        return parts[1]

    def needs_rotation(self, envelope: str) -> bool:
        """Return True if the envelope was encrypted with a non-active (legacy) key."""
        return self.extract_key_id(envelope) != self._primary_key_id

    def decrypt_dict(self, envelope: str, *, tenant_id: str) -> dict[str, Any]:
        """Decrypt a credential envelope and verify tenant-bound AAD integrity."""
        parts = envelope.split(":", 2)
        if len(parts) != 3 or parts[0] != ENVELOPE_VERSION:
            raise EncryptionError("Unsupported or malformed credential ciphertext envelope.")
        _, key_id, encoded = parts
        try:
            raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
        except Exception as exc:
            raise EncryptionError("Credential ciphertext encoding is invalid.") from exc
        if len(raw) <= NONCE_SIZE_BYTES + 16:
            raise EncryptionError("Credential ciphertext is truncated or corrupted.")

        nonce = raw[:NONCE_SIZE_BYTES]
        ciphertext = raw[NONCE_SIZE_BYTES:]
        aad = self._build_aad(tenant_id)

        candidate_ids = (
            [key_id] + [kid for kid in self._ordered_key_ids if kid != key_id]
            if key_id in self._keyring
            else list(self._ordered_key_ids)
        )

        for candidate_id in candidate_ids:
            aesgcm = AESGCM(self._keyring[candidate_id])
            try:
                plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
                decoded = json.loads(plaintext.decode("utf-8"))
                if not isinstance(decoded, dict):
                    raise EncryptionError("Decrypted credential payload is not a JSON object.")
                return decoded
            except InvalidTag:
                continue
            except EncryptionError:
                raise
            except Exception as exc:
                raise EncryptionError("Decrypted credential payload could not be parsed.") from exc

        raise EncryptionError(
            "Failed to decrypt connector credentials; key mismatch or tenant AAD verification failed."
        )

    def rotate_ciphertext(self, envelope: str, *, tenant_id: str) -> tuple[str, str, bool]:
        """Re-encrypt an envelope under the active key if needed.

        Returns ``(new_envelope, active_key_id, rotated)``.
        """
        if not self.needs_rotation(envelope):
            return envelope, self._primary_key_id, False
        plaintext_creds = self.decrypt_dict(envelope, tenant_id=tenant_id)
        new_envelope, new_kid = self.encrypt_dict(plaintext_creds, tenant_id=tenant_id)
        return new_envelope, new_kid, True
