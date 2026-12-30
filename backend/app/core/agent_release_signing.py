from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from app.core.config import Settings
from app.core.errors import ErrorCode, KavachError

_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def parse_semver(version: str) -> tuple[int, int, int, int, tuple[tuple[int, int | str], ...]]:
    """Parse strict semver (RFC 2.0) into a sortable comparison tuple."""
    match = _SEMVER_RE.fullmatch(version.strip())
    if not match:
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message=f"Invalid semantic version '{version}'. Expected MAJOR.MINOR.PATCH.",
            status_code=422,
        )
    major, minor, patch = int(match.group(1)), int(match.group(2)), int(match.group(3))
    prerelease = match.group(4)
    if not prerelease:
        return (major, minor, patch, 1, ())
    pre_parts: list[tuple[int, int | str]] = []
    for part in prerelease.split("."):
        if part.isdigit():
            pre_parts.append((0, int(part)))
        else:
            pre_parts.append((1, part))
    return (major, minor, patch, 0, tuple(pre_parts))


def compare_semver(left: str, right: str) -> int:
    """Return -1 if left < right, 0 if equal, 1 if left > right."""
    lhs = parse_semver(left)
    rhs = parse_semver(right)
    if lhs < rhs:
        return -1
    if lhs > rhs:
        return 1
    return 0


def compute_rollout_cohort_bucket(*, agent_id: UUID, version: str) -> int:
    """Deterministic 0..99 rollout bucket stable across retries for a given (agent_id, version)."""
    digest = hashlib.sha256(f"{agent_id}:{version.strip()}".encode()).digest()
    return int.from_bytes(digest[:4], "big") % 100


def validate_release_download_url(raw_url: str, *, settings: Settings) -> str:
    """Enforce HTTPS and explicit host allowlist for release artifact download URLs."""
    cleaned = raw_url.strip()
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not host or not parsed.path or parsed.username or parsed.password:
        raise KavachError(
            code=ErrorCode.AGENT_RELEASE_INVALID,
            message="Artifact download_url must be a clean URL without embedded credentials.",
            status_code=422,
        )

    is_dev_or_test = settings.app_env in ("development", "test")
    if scheme != "https" and not (
        is_dev_or_test and scheme == "http" and host in {"127.0.0.1", "localhost", "testserver"}
    ):
        raise KavachError(
            code=ErrorCode.AGENT_RELEASE_INVALID,
            message="Artifact download_url must use https://.",
            status_code=422,
        )

    if not is_dev_or_test:
        try:
            ip = ipaddress.ip_address(host)
            if (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_reserved
                or ip.is_multicast
            ):
                raise KavachError(
                    code=ErrorCode.AGENT_RELEASE_INVALID,
                    message="Artifact download_url cannot target private or loopback IP addresses.",
                    status_code=422,
                )
        except ValueError:
            pass

        allowed_hosts = {
            h.strip().lower() for h in settings.agent_release_allowed_download_hosts if h.strip()
        }
        if not any(host == allowed or host.endswith(f".{allowed}") for allowed in allowed_hosts):
            raise KavachError(
                code=ErrorCode.AGENT_RELEASE_INVALID,
                message=f"Artifact download host '{host}' is not on AGENT_RELEASE_ALLOWED_DOWNLOAD_HOSTS.",
                status_code=422,
            )

    return cleaned


def _decode_ed25519_seed(raw_secret: str) -> bytes:
    cleaned = raw_secret.strip()
    if len(cleaned) == 64:
        try:
            return bytes.fromhex(cleaned)
        except ValueError:
            pass
    padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        if len(raw) == 32:
            return raw
    except Exception:  # noqa: S110
        pass
    return hashlib.sha256(f"kavach-agent-release-ed25519-v1:{cleaned}".encode()).digest()


def derive_release_signing_key(
    settings: Settings,
) -> tuple[ed25519.Ed25519PrivateKey, str, dict[str, str]]:
    """Derive or load the Ed25519 release signing key (strictly distinct from config/TLS keys)."""
    if settings.agent_release_signing_private_key is not None:
        seed = _decode_ed25519_seed(settings.agent_release_signing_private_key.get_secret_value())
    elif settings.app_env in ("development", "test"):
        seed = hashlib.sha256(
            f"kavach-agent-release-dev-ed25519-v1:{settings.secret_key.get_secret_value()}".encode()
        ).digest()
    else:
        raise KavachError(
            code=ErrorCode.AGENT_RELEASE_INVALID,
            message=(
                "No AGENT_RELEASE_SIGNING_PRIVATE_KEY configured; upload a pre-signed manifest "
                "signed with an offline CI key matching AGENT_RELEASE_SIGNING_PUBLIC_KEYS."
            ),
            status_code=400,
        )

    private_key = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    pub_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    x_b64 = base64.urlsafe_b64encode(pub_bytes).rstrip(b"=").decode("ascii")
    kid = "rel-" + hashlib.sha256(pub_bytes).hexdigest()[:12]
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": x_b64, "kid": kid}
    return private_key, kid, jwk


def parse_configured_release_public_keys(settings: Settings) -> dict[str, ed25519.Ed25519PublicKey]:
    """Parse ``kid:base64url_pubkey`` entries from AGENT_RELEASE_SIGNING_PUBLIC_KEYS."""
    keys: dict[str, ed25519.Ed25519PublicKey] = {}
    for entry in settings.agent_release_signing_public_keys:
        if ":" not in entry:
            continue
        kid, raw_b64 = entry.split(":", 1)
        kid = kid.strip()
        raw_b64 = raw_b64.strip()
        if not kid or not raw_b64:
            continue
        padded = raw_b64 + ("=" * ((4 - len(raw_b64) % 4) % 4))
        try:
            pub_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
            keys[kid] = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
        except Exception:  # noqa: S112
            continue
    return keys


def build_canonical_release_manifest_dict(
    *,
    version: str,
    channel: str,
    min_supported_version: str | None,
    issued_at: datetime,
    expires_at: datetime,
    key_id: str,
    artifacts: list[dict[str, Any]],
) -> dict[str, Any]:
    canonical_artifacts: list[dict[str, Any]] = []
    for item in artifacts:
        canonical_artifacts.append(
            {
                "os": str(item["os"]).lower(),
                "arch": str(item["arch"]).lower(),
                "package_type": str(item["package_type"]).lower(),
                "download_url": str(item["download_url"]),
                "sha256": str(item["sha256"]).lower(),
                "size_bytes": int(item["size_bytes"]),
                "signature": str(item.get("signature") or ""),
            }
        )
    canonical_artifacts.sort(key=lambda a: (a["os"], a["arch"], a["package_type"]))

    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "version": version.strip(),
        "channel": channel.strip().lower(),
        "min_supported_version": min_supported_version.strip() if min_supported_version else None,
        "issued_at": issued_at.astimezone(UTC).replace(microsecond=0).isoformat(),
        "expires_at": expires_at.astimezone(UTC).replace(microsecond=0).isoformat(),
        "algorithm": "ed25519",
        "key_id": key_id,
        "artifacts": canonical_artifacts,
    }
    return payload


def sign_release_manifest(
    *,
    settings: Settings,
    version: str,
    channel: str,
    min_supported_version: str | None,
    issued_at: datetime,
    expires_at: datetime,
    artifacts: list[dict[str, Any]],
) -> tuple[str, str, list[dict[str, Any]]]:
    """Sign release artifacts & canonical manifest with the Ed25519 release signing key."""
    private_key, kid, _ = derive_release_signing_key(settings)
    signed_artifacts: list[dict[str, Any]] = []
    for item in artifacts:
        art = dict(item)
        if not art.get("signature"):
            art_digest_msg = (
                f"kavach-agent-artifact-v1:{version.strip()}:{art['os'].lower()}:"
                f"{art['arch'].lower()}:{art['package_type'].lower()}:"
                f"{int(art['size_bytes'])}:{str(art['sha256']).lower()}"
            ).encode()
            art_sig = private_key.sign(art_digest_msg)
            art["signature"] = base64.urlsafe_b64encode(art_sig).rstrip(b"=").decode("ascii")
        signed_artifacts.append(art)

    canonical = build_canonical_release_manifest_dict(
        version=version,
        channel=channel,
        min_supported_version=min_supported_version,
        issued_at=issued_at,
        expires_at=expires_at,
        key_id=kid,
        artifacts=signed_artifacts,
    )
    raw = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_bytes = private_key.sign(raw)
    sig_b64 = base64.urlsafe_b64encode(sig_bytes).rstrip(b"=").decode("ascii")
    return sig_b64, kid, signed_artifacts


def verify_presigned_release_manifest(
    *,
    settings: Settings,
    version: str,
    channel: str,
    min_supported_version: str | None,
    issued_at: datetime,
    expires_at: datetime,
    key_id: str,
    signature: str,
    artifacts: list[dict[str, Any]],
) -> bool:
    """Verify a CI pre-signed release manifest against configured AGENT_RELEASE_SIGNING_PUBLIC_KEYS."""
    keys = parse_configured_release_public_keys(settings)
    if key_id not in keys and settings.app_env in ("development", "test"):
        priv, dev_kid, _ = derive_release_signing_key(settings)
        if dev_kid == key_id:
            keys[dev_kid] = priv.public_key()
    pub = keys.get(key_id)
    if pub is None:
        return False

    canonical = build_canonical_release_manifest_dict(
        version=version,
        channel=channel,
        min_supported_version=min_supported_version,
        issued_at=issued_at,
        expires_at=expires_at,
        key_id=key_id,
        artifacts=artifacts,
    )
    raw = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    padded = signature + ("=" * ((4 - len(signature) % 4) % 4))
    try:
        sig_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
        pub.verify(sig_bytes, raw)
        return True
    except (ValueError, InvalidSignature):
        return False
