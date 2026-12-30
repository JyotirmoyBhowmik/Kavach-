from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import ipaddress
import json
import re
import zlib
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app.core.errors import AuthenticationError, ErrorCode, KavachError

try:
    import zstandard as zstd  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - optional runtime wheel
    zstd = None  # type: ignore[assignment]

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9._:@/-]{8,128}$")
_DECOMPRESS_CHUNK_SIZE = 32 * 1024


def hash_enrollment_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()


def normalize_cert_fingerprint(raw: str | None) -> str | None:
    if not raw:
        return None
    cleaned = raw.strip().lower()
    if cleaned.startswith("sha256:"):
        cleaned = cleaned[7:]
    cleaned = cleaned.replace(":", "")
    if not _HEX64_RE.fullmatch(cleaned):
        return None
    return cleaned


def validate_agent_idempotency_key(raw: str | None) -> str:
    if not raw or not raw.strip():
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="Missing mandatory Idempotency-Key header.",
            status_code=400,
        )
    cleaned = raw.strip()
    if not _SAFE_IDEMPOTENCY_RE.fullmatch(cleaned):
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="Idempotency-Key must be 8-128 chars matching [A-Za-z0-9._:@/-].",
            status_code=400,
        )
    return cleaned


def check_cidr_allowlist(allowed_cidr: str | None, client_ip: str | None) -> bool:
    if not allowed_cidr:
        return True
    if not client_ip:
        return False
    try:
        network = ipaddress.ip_network(allowed_cidr.strip(), strict=False)
        addr = ipaddress.ip_address(client_ip.strip())
    except ValueError:
        return False
    return addr in network


def decompress_agent_payload(
    *,
    raw_bytes: bytes,
    content_encoding: str | None,
    max_wire_bytes: int,
    max_decompressed_bytes: int,
) -> bytes:
    """Safely enforce wire & bounded decompressed limits (zip-bomb defense)."""
    if len(raw_bytes) > max_wire_bytes:
        raise KavachError(
            code=ErrorCode.REQUEST_BODY_TOO_LARGE,
            message=f"Compressed request body exceeds {max_wire_bytes} bytes.",
            status_code=413,
        )

    encoding = (content_encoding or "identity").strip().lower()
    if encoding in ("", "identity"):
        if len(raw_bytes) > max_decompressed_bytes:
            raise KavachError(
                code=ErrorCode.REQUEST_BODY_TOO_LARGE,
                message=f"Request body exceeds {max_decompressed_bytes} bytes.",
                status_code=413,
            )
        return raw_bytes

    if encoding == "gzip":
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = bytearray()
        idx = 0
        try:
            while idx < len(raw_bytes):
                chunk = raw_bytes[idx : idx + _DECOMPRESS_CHUNK_SIZE]
                idx += _DECOMPRESS_CHUNK_SIZE
                piece = decompressor.decompress(
                    chunk, max_length=max_decompressed_bytes - len(out) + 1
                )
                out.extend(piece)
                if len(out) > max_decompressed_bytes or decompressor.unconsumed_tail:
                    raise KavachError(
                        code=ErrorCode.REQUEST_BODY_TOO_LARGE,
                        message=f"Decompressed payload exceeds {max_decompressed_bytes} bytes.",
                        status_code=413,
                    )
            tail = decompressor.flush()
            if len(out) + len(tail) > max_decompressed_bytes:
                raise KavachError(
                    code=ErrorCode.REQUEST_BODY_TOO_LARGE,
                    message=f"Decompressed payload exceeds {max_decompressed_bytes} bytes.",
                    status_code=413,
                )
            out.extend(tail)
            return bytes(out)
        except KavachError:
            raise
        except (zlib.error, gzip.BadGzipFile, EOFError) as exc:
            raise KavachError(
                code=ErrorCode.PAYLOAD_DECOMPRESSION_ERROR,
                message="Malformed gzip payload.",
                status_code=400,
            ) from exc

    if encoding == "zstd":
        if zstd is None:
            raise KavachError(
                code=ErrorCode.PAYLOAD_DECOMPRESSION_ERROR,
                message="zstd compression runtime library is not available on this worker; retry with gzip.",
                status_code=415,
            )
        try:
            dctx = zstd.ZstdDecompressor()
            with dctx.stream_reader(raw_bytes) as reader:
                out = bytearray()
                while True:
                    chunk = reader.read(_DECOMPRESS_CHUNK_SIZE)
                    if not chunk:
                        break
                    if len(out) + len(chunk) > max_decompressed_bytes:
                        raise KavachError(
                            code=ErrorCode.REQUEST_BODY_TOO_LARGE,
                            message=f"Decompressed payload exceeds {max_decompressed_bytes} bytes.",
                            status_code=413,
                        )
                    out.extend(chunk)
                return bytes(out)
        except KavachError:
            raise
        except Exception as exc:
            raise KavachError(
                code=ErrorCode.PAYLOAD_DECOMPRESSION_ERROR,
                message="Malformed zstd payload.",
                status_code=400,
            ) from exc

    raise KavachError(
        code=ErrorCode.PAYLOAD_DECOMPRESSION_ERROR,
        message=f"Unsupported Content-Encoding '{encoding}'. Allowed: zstd, gzip, identity.",
        status_code=415,
    )


def reject_if_user_jwt_presented(authorization_header: str | None) -> None:
    """Reject human user JWTs on /agent/v1/* endpoints immediately."""
    if not authorization_header:
        return
    parts = authorization_header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return
    token = parts[1].strip()
    if not token:
        return
    try:
        unverified_header = jwt.get_unverified_header(token)
        unverified_claims = jwt.decode(
            token,
            options={"verify_signature": False, "verify_exp": False, "verify_aud": False},
        )
    except Exception as exc:
        raise AuthenticationError(
            "User or malformed Bearer tokens are forbidden on agent endpoints.",
            code=ErrorCode.AGENT_CERT_INVALID,
        ) from exc

    typ = str(unverified_header.get("typ") or unverified_claims.get("type") or "").lower()
    if typ != "kavach-agent-pop+jwt":
        raise AuthenticationError(
            "User access JWTs are forbidden on agent endpoints; authenticate with agent mTLS or PoP credential.",
            code=ErrorCode.AGENT_CERT_INVALID,
        )


MAX_AGENT_POP_JWT_TTL_SECONDS: int = 300
MAX_AGENT_POP_CLOCK_SKEW_SECONDS: int = 60
_FORBIDDEN_JWK_PRIVATE_FIELDS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})
_ALLOWED_CSR_EC_CURVES = (ec.SECP256R1, ec.SECP384R1, ec.SECP521R1)


def validate_agent_pop_jwk(jwk: dict[str, Any] | None) -> dict[str, Any] | None:
    """Validate that an agent PoP JWK is a public-only Ed25519 OKP key."""
    if jwk is None:
        return None
    if not isinstance(jwk, dict):
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="pop_public_key_jwk must be a JSON object.",
            status_code=422,
        )
    if any(field in jwk for field in _FORBIDDEN_JWK_PRIVATE_FIELDS):
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="pop_public_key_jwk must contain public key parameters only.",
            status_code=422,
        )
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="pop_public_key_jwk must be an OKP Ed25519 public key.",
            status_code=422,
        )
    raw_x = jwk.get("x")
    if not isinstance(raw_x, str) or not raw_x.strip():
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="pop_public_key_jwk must include a base64url-encoded 'x' coordinate.",
            status_code=422,
        )
    padded = raw_x.strip() + ("=" * ((4 - len(raw_x.strip()) % 4) % 4))
    try:
        key_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="pop_public_key_jwk 'x' value is not valid base64url.",
            status_code=422,
        ) from exc
    if len(key_bytes) != 32:
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="pop_public_key_jwk Ed25519 public key must be exactly 32 bytes.",
            status_code=422,
        )
    normalized: dict[str, Any] = {"kty": "OKP", "crv": "Ed25519", "x": raw_x.strip()}
    if isinstance(jwk.get("kid"), str) and jwk["kid"].strip():
        normalized["kid"] = jwk["kid"].strip()[:64]
    return normalized


def verify_agent_pop_jwt_claims(
    *,
    authorization_header: str | None,
    pop_public_key_jwk: dict[str, Any] | None,
    expected_agent_id: UUID,
    expected_tenant_id: UUID,
    expected_method: str,
    expected_path: str,
    raw_body: bytes,
    max_ttl_seconds: int = MAX_AGENT_POP_JWT_TTL_SECONDS,
    clock_skew_seconds: int = MAX_AGENT_POP_CLOCK_SKEW_SECONDS,
) -> dict[str, Any] | None:
    """Verify Ed25519 key-bound PoP JWT with strict lifetime, method/path, and body-digest checks."""
    if not authorization_header or not pop_public_key_jwk:
        return None
    parts = authorization_header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    if not token:
        return None
    try:
        header = jwt.get_unverified_header(token)
        if str(header.get("typ", "")).lower() != "kavach-agent-pop+jwt":
            return None
        safe_jwk = validate_agent_pop_jwk(pop_public_key_jwk)
        pub_key = jwt.algorithms.OKPAlgorithm.from_jwk(json.dumps(safe_jwk))
        if not isinstance(pub_key, ed25519.Ed25519PublicKey):
            raise AuthenticationError(
                "Agent PoP-JWT public key must be an Ed25519 public key.",
                code=ErrorCode.AGENT_CERT_INVALID,
            )
        claims = jwt.decode(
            token,
            pub_key,
            algorithms=["EdDSA"],
            leeway=clock_skew_seconds,
            options={"require": ["sub", "tid", "jti", "exp", "iat", "ath", "htm", "htu"]},
        )
    except KavachError as exc:
        raise AuthenticationError(
            "Agent PoP-JWT public key configuration is invalid.",
            code=ErrorCode.AGENT_CERT_INVALID,
        ) from exc
    except Exception as exc:
        raise AuthenticationError(
            "Agent PoP-JWT verification failed.",
            code=ErrorCode.AGENT_CERT_INVALID,
        ) from exc

    if str(claims.get("sub")) != str(expected_agent_id) or str(claims.get("tid")) != str(
        expected_tenant_id
    ):
        raise AuthenticationError(
            "Agent PoP-JWT subject or tenant claim mismatch.",
            code=ErrorCode.AGENT_CERT_INVALID,
        )

    jti = str(claims.get("jti", "")).strip()
    if len(jti) < 16 or len(jti) > 128:
        raise AuthenticationError(
            "Agent PoP-JWT jti must be 16-128 characters.",
            code=ErrorCode.AGENT_CERT_INVALID,
        )

    try:
        iat_val = int(claims["iat"])
        exp_val = int(claims["exp"])
    except (TypeError, ValueError) as exc:
        raise AuthenticationError(
            "Agent PoP-JWT iat/exp claims must be integer timestamps.",
            code=ErrorCode.AGENT_CERT_INVALID,
        ) from exc
    now_ts = int(datetime.now(UTC).timestamp())
    if exp_val <= iat_val or (exp_val - iat_val) > max_ttl_seconds:
        raise AuthenticationError(
            f"Agent PoP-JWT lifetime exceeds maximum allowed {max_ttl_seconds}s.",
            code=ErrorCode.AGENT_CERT_INVALID,
        )
    if iat_val > now_ts + clock_skew_seconds:
        raise AuthenticationError(
            "Agent PoP-JWT iat claim is too far in the future.",
            code=ErrorCode.AGENT_CERT_INVALID,
        )

    if str(claims.get("htm", "")).upper() != expected_method.upper():
        raise AuthenticationError(
            "Agent PoP-JWT HTTP method mismatch.", code=ErrorCode.AGENT_CERT_INVALID
        )
    if str(claims.get("htu", "")) != expected_path:
        raise AuthenticationError(
            "Agent PoP-JWT target path mismatch.", code=ErrorCode.AGENT_CERT_INVALID
        )

    expected_ath = hashlib.sha256(raw_body).hexdigest()
    if not hmac.compare_digest(str(claims.get("ath", "")).lower(), expected_ath):
        raise AuthenticationError(
            "Agent PoP-JWT body digest mismatch.", code=ErrorCode.AGENT_CERT_INVALID
        )
    return dict(claims)


def verify_agent_pop_jwt(
    *,
    authorization_header: str | None,
    pop_public_key_jwk: dict[str, Any] | None,
    expected_agent_id: UUID,
    expected_tenant_id: UUID,
    expected_method: str,
    expected_path: str,
    raw_body: bytes,
) -> bool:
    """Boolean compatibility wrapper around ``verify_agent_pop_jwt_claims``."""
    return (
        verify_agent_pop_jwt_claims(
            authorization_header=authorization_header,
            pop_public_key_jwk=pop_public_key_jwk,
            expected_agent_id=expected_agent_id,
            expected_tenant_id=expected_tenant_id,
            expected_method=expected_method,
            expected_path=expected_path,
            raw_body=raw_body,
        )
        is not None
    )


def _derive_ed25519_signing_key(
    master_secret: str,
) -> tuple[ed25519.Ed25519PrivateKey, str, dict[str, str]]:
    seed = hashlib.sha256(f"kavach-agent-config-ed25519-v1:{master_secret}".encode()).digest()
    private_key = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    pub_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    x_b64 = base64.urlsafe_b64encode(pub_bytes).rstrip(b"=").decode("ascii")
    kid = "cfg-" + hashlib.sha256(pub_bytes).hexdigest()[:12]
    jwk_pub = {"kty": "OKP", "crv": "Ed25519", "x": x_b64, "kid": kid}
    return private_key, kid, jwk_pub


def get_agent_config_public_key_jwk(master_secret: str) -> dict[str, str]:
    _, _, jwk_pub = _derive_ed25519_signing_key(master_secret)
    return jwk_pub


def sign_agent_config_ed25519(
    *,
    master_secret: str,
    agent_id: UUID,
    tenant_id: UUID,
    owner_group_id: UUID,
    config_version: int,
    issued_at: datetime,
    expires_at: datetime,
    config: dict[str, Any],
) -> tuple[str, str]:
    """Produce Ed25519 signature over RFC 8785 canonical JSON config payload."""
    private_key, kid, _ = _derive_ed25519_signing_key(master_secret)
    canonical_body = {
        "schema_version": "1.0",
        "agent_id": str(agent_id),
        "tenant_id": str(tenant_id),
        "owner_group_id": str(owner_group_id),
        "config_version": int(config_version),
        "issued_at": issued_at.replace(microsecond=0).isoformat(),
        "expires_at": expires_at.replace(microsecond=0).isoformat(),
        "algorithm": "ed25519",
        "key_id": kid,
        "config": config,
    }
    raw = json.dumps(canonical_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_bytes = private_key.sign(raw)
    sig_b64 = base64.urlsafe_b64encode(sig_bytes).rstrip(b"=").decode("ascii")
    return sig_b64, kid


def sign_agent_scan_now_ed25519(
    *,
    master_secret: str,
    canonical_bytes: bytes,
) -> tuple[str, str]:
    """Sign a canonical scan_now directive payload with the agent config Ed25519 key."""
    private_key, kid, _ = _derive_ed25519_signing_key(master_secret)
    if not canonical_bytes:
        return "", kid
    sig_bytes = private_key.sign(canonical_bytes)
    sig_b64 = base64.urlsafe_b64encode(sig_bytes).rstrip(b"=").decode("ascii")
    return sig_b64, kid


def get_agent_config_key_id(master_secret: str) -> str:
    _, kid, _ = _derive_ed25519_signing_key(master_secret)
    return kid


def _derive_tenant_ca(
    master_secret: str, tenant_id: UUID
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    digest = hashlib.sha256(f"kavach-tenant-mtls-ca:{master_secret}:{tenant_id}".encode()).digest()
    scalar = int.from_bytes(digest, "big")
    ca_key = ec.derive_private_key(scalar, ec.SECP256R1())
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Kavach Security"),
            x509.NameAttribute(NameOID.COMMON_NAME, f"Kavach Tenant Agent CA {str(tenant_id)[:8]}"),
        ]
    )
    now = datetime.now(UTC)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(ca_key.public_key())
        .serial_number(int.from_bytes(hashlib.sha256(str(tenant_id).encode()).digest()[:16], "big"))
        .not_valid_before(now - timedelta(days=365))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    return ca_key, ca_cert


def issue_agent_mtls_certificate(
    *,
    master_secret: str,
    csr_pem: str,
    tenant_id: UUID,
    owner_group_id: UUID,
    agent_id: UUID,
    ttl_days: int,
) -> tuple[str, str, str, datetime]:
    """Validate agent PKCS#10 CSR and sign an mTLS client X.509 certificate."""
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode("utf-8"))
    except Exception as exc:
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="csr_pem must be a valid PEM-encoded PKCS#10 certificate signing request.",
            status_code=422,
        ) from exc

    if not csr.is_signature_valid:
        raise KavachError(
            code=ErrorCode.AGENT_CERT_INVALID,
            message="CSR proof-of-possession signature is invalid.",
            status_code=422,
        )

    csr_pub_key = csr.public_key()
    if isinstance(csr_pub_key, rsa.RSAPublicKey):
        if csr_pub_key.key_size < 2048:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message="CSR RSA public key must be at least 2048 bits.",
                status_code=422,
            )
    elif isinstance(csr_pub_key, ec.EllipticCurvePublicKey):
        if not isinstance(csr_pub_key.curve, _ALLOWED_CSR_EC_CURVES):
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message="CSR EC public key must use P-256, P-384, or P-521.",
                status_code=422,
            )
    elif not isinstance(csr_pub_key, ed25519.Ed25519PublicKey):
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="Unsupported CSR public key algorithm; use EC P-256+, Ed25519, or RSA-2048+.",
            status_code=422,
        )

    ca_key, ca_cert = _derive_tenant_ca(master_secret, tenant_id)
    now = datetime.now(UTC).replace(microsecond=0)
    expires_at = now + timedelta(days=ttl_days)
    spiffe_uri = (
        f"spiffe://kavach.internal/tenants/{tenant_id}/groups/{owner_group_id}/agents/{agent_id}"
    )

    cert = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Kavach Agent"),
                    x509.NameAttribute(NameOID.COMMON_NAME, f"agent:{agent_id}"),
                ]
            )
        )
        .issuer_name(ca_cert.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=2))
        .not_valid_after(expires_at)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(spiffe_uri)]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    cert_sha256 = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    return cert_pem, ca_pem, cert_sha256, expires_at
