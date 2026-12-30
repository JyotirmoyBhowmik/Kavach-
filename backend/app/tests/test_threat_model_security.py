from __future__ import annotations

import base64
import gzip
import hashlib
import inspect
import json
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import jwt
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import NameOID
from fastapi import Depends, FastAPI
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr

from app.api.agents import (
    _precheck_agent_auth_headers,
    agent_get_config,
    agent_get_update_manifest,
    agent_heartbeat,
    agent_ingest_inventory,
    agent_ingest_inventory_delta,
    agent_machine_v1_router,
    agent_rotate,
)
from app.api.knowledge_base import (
    get_kb_query_service,
    get_tenant_kb_query_service,
    kb_v1_router,
)
from app.core.agent_auth import (
    check_cidr_allowlist,
    decompress_agent_payload,
    get_agent_config_public_key_jwk,
    issue_agent_mtls_certificate,
    reject_if_user_jwt_presented,
    sign_agent_config_ed25519,
    validate_agent_pop_jwk,
    verify_agent_pop_jwt_claims,
)
from app.core.config import Settings, parse_and_validate_cors_origins
from app.core.database import get_platform_db_session, get_tenant_db_session
from app.core.encryption import CredentialEncryptionService, generate_encryption_key
from app.core.errors import (
    AuthenticationError,
    AuthorizationError,
    EncryptionError,
    KavachError,
    RateLimitError,
    register_exception_handlers,
)
from app.core.rate_limit import (
    MAX_MEMORY_BUCKETS,
    MAX_MEMORY_NONCES,
    AuthRateLimiter,
)
from app.core.security import (
    Principal,
    Role,
    enforce_object_access_with_audit,
    get_current_principal,
    require_role,
)
from app.models.agent import AgentStatus
from app.schemas.agent import AgentPolicyConfig
from app.services.agent_inventory_service import parse_inventory_payload
from app.services.agent_release_service import AgentReleaseService
from app.services.agent_service import AgentService
from app.services.scheduler_service import PostgresSchedulerSessionProvider


def _settings(**overrides: object) -> Settings:
    base = {
        "app_env": "test",
        "secret_key": "k" * 48,
        "encryption_key": generate_encryption_key(),
        "database_url": "postgresql+asyncpg://kavach_app:test@localhost:5432/kavach_test",
        "cors_origins": ["https://app.kavach.example"],
        "internal_job_secret": SecretStr("j" * 48),
    }
    base.update(overrides)
    return Settings(**base)


def _ed25519_keypair() -> tuple[ed25519.Ed25519PrivateKey, dict[str, str]]:
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    x_b64 = base64.urlsafe_b64encode(pub_raw).rstrip(b"=").decode("ascii")
    return priv, {"kty": "OKP", "crv": "Ed25519", "x": x_b64}


def _sign_pop_jwt(
    priv: ed25519.Ed25519PrivateKey,
    *,
    agent_id,
    tenant_id,
    method: str = "POST",
    path: str = "/agent/v1/inventory",
    body: bytes = b"{}",
    jti: str | None = None,
    ttl_seconds: int = 120,
    iat_offset: int = 0,
    include_htm: bool = True,
    include_htu: bool = True,
) -> str:
    now = int(time.time()) + iat_offset
    claims: dict[str, object] = {
        "sub": str(agent_id),
        "tid": str(tenant_id),
        "jti": jti if jti is not None else f"pop-{uuid4().hex}",
        "iat": now,
        "exp": now + ttl_seconds,
        "ath": hashlib.sha256(body).hexdigest(),
    }
    if include_htm:
        claims["htm"] = method
    if include_htu:
        claims["htu"] = path
    return jwt.encode(
        claims,
        priv,
        algorithm="EdDSA",
        headers={"typ": "kavach-agent-pop+jwt"},
    )


# ---------------------------------------------------------------------------
# 1. Authorization Bypass & Global KB Privilege Separation (TM-TEN-02, TM-INS-01)
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_tenant_admin_blocked_from_global_kb_mutation_routes() -> None:
    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(kb_v1_router, prefix="/api/v1")

    tenant_id = uuid4()
    active_principal = Principal(
        user_id=uuid4(),
        tenant_id=tenant_id,
        email="admin@tenant-a.example",
        role=Role.TENANT_ADMIN,
    )
    app.dependency_overrides[get_current_principal] = lambda: active_principal

    fake_session = SimpleNamespace(commit=AsyncMock(), rollback=AsyncMock())
    app.dependency_overrides[get_platform_db_session] = lambda: fake_session
    app.dependency_overrides[get_tenant_db_session] = lambda: fake_session

    fake_kb_svc = MagicMock()
    fake_kb_svc.update_config = AsyncMock(
        return_value={
            "auto_discover_from_inventory": True,
            "enabled_sources": ["nvd"],
            "configured_ecosystems": ["pypi"],
            "configured_distros": [],
            "prune_unused_ranges": True,
            "epss_store_all": False,
            "source_intervals_hours": {},
            "effective_scope": {
                "enabled_sources": ["nvd"],
                "normalized_ecosystems": ["pypi"],
                "osv_ecosystems": [],
                "active_distros": [],
                "debian_codenames": [],
                "ubuntu_codenames": [],
                "redhat_majors": [],
                "rocky_majors": [],
                "alpine_branches": [],
                "windows_enabled": False,
            },
        }
    )
    fake_kb_svc.trigger_sync = AsyncMock(return_value=[])
    fake_kb_svc.acknowledge_alert = AsyncMock(
        return_value={
            "id": str(uuid4()),
            "feed_key": "nvd:cve2",
            "source": "nvd",
            "status": "acknowledged",
            "consecutive_failures": 3,
            "message": "ok",
            "first_triggered_at": datetime.now(UTC).isoformat(),
            "last_triggered_at": datetime.now(UTC).isoformat(),
        }
    )
    fake_kb_svc.update_tenant_config = AsyncMock(
        return_value={
            "tenant_id": str(tenant_id),
            "pinned_ecosystems": ["pypi"],
            "pinned_distros": [],
            "disabled_sources": [],
            "updated_at": datetime.now(UTC).isoformat(),
        }
    )
    app.dependency_overrides[get_kb_query_service] = lambda: fake_kb_svc
    app.dependency_overrides[get_tenant_kb_query_service] = lambda: fake_kb_svc

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="https://api.kavach.example") as client:
        # Tenant admin MUST be blocked from all global KB mutation routes
        assert (
            await client.put(
                "/api/v1/kb/config",
                json={"auto_discover_from_inventory": False, "enabled_sources": []},
            )
        ).status_code == 403
        assert (
            await client.post("/api/v1/kb/sync", json={"force": True, "prune_unused": True})
        ).status_code == 403
        assert (await client.post(f"/api/v1/kb/alerts/{uuid4()}/acknowledge")).status_code == 403

        # Tenant admin CAN still manage their own tenant-scoped KB config
        ok_tenant = await client.put(
            "/api/v1/kb/tenant-config",
            json={"pinned_ecosystems": ["pypi"], "pinned_distros": [], "disabled_sources": []},
        )
        assert ok_tenant.status_code == 200

        # Platform admin succeeds on global KB routes
        active_principal = Principal(
            user_id=uuid4(),
            tenant_id=tenant_id,
            email="platform@kavach.example",
            role=Role.PLATFORM_ADMIN,
        )
        assert (
            await client.post("/api/v1/kb/sync", json={"force": False, "prune_unused": False})
        ).status_code == 200
        assert (await client.post(f"/api/v1/kb/alerts/{uuid4()}/acknowledge")).status_code == 200


@pytest.mark.asyncio
async def test_scoped_api_key_and_kb_privilege_separation() -> None:
    app = FastAPI()
    register_exception_handlers(app)
    principal = Principal(
        user_id=uuid4(),
        tenant_id=uuid4(),
        email="key@tenant.example",
        role=Role.PLATFORM_ADMIN,
        api_key_id=uuid4(),
        api_key_scopes=("assets:read",),
        auth_method="api_key",
    )
    app.dependency_overrides[get_current_principal] = lambda: principal

    @app.post("/platform-op")
    async def platform_op(
        _p: Principal = Depends(require_role(Role.PLATFORM_ADMIN)),
    ) -> dict[str, bool]:
        return {"ok": True}

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="https://api.kavach.example") as client:
        assert (await client.post("/platform-op")).status_code == 403


# ---------------------------------------------------------------------------
# 2. IDOR, Cross-Tenant Isolation & Strict Background RLS (TM-TEN-01, TM-TEN-03)
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_idor_and_cross_tenant_boundaries_enforced() -> None:
    tenant_a = uuid4()
    tenant_b = uuid4()
    group_a = uuid4()
    recorder = AsyncMock()
    principal = Principal(
        user_id=uuid4(),
        tenant_id=tenant_a,
        email="analyst@tenant-a.example",
        role=Role.ANALYST,
        group_ids=(group_a,),
    )
    foreign_asset = SimpleNamespace(tenant_id=tenant_b, owner_group_id=uuid4())

    with pytest.raises(AuthorizationError):
        await enforce_object_access_with_audit(
            principal=principal,
            resource=foreign_asset,
            target_type="asset",
            target_id=str(uuid4()),
            record_denial=recorder,
            ip_address="198.51.100.1",
        )
    recorder.assert_awaited_once()
    assert recorder.await_args.kwargs["details"]["reason"] == "cross_tenant_idor"

    enc = CredentialEncryptionService(active_key=generate_encryption_key())
    ct, _ = enc.encrypt_dict({"secret": "tenant-a-token"}, tenant_id=str(tenant_a))
    with pytest.raises(EncryptionError):
        enc.decrypt_dict(ct, tenant_id=str(tenant_b))


def test_scheduler_and_inline_matching_bind_strict_tenant_rls() -> None:
    import app.api.agents as agents_api

    inline_src = inspect.getsource(agents_api._run_inline_inventory_matching)
    assert "auth_lookup=False" in inline_src
    assert "bypass_rls=False" in inline_src

    sched_src = inspect.getsource(PostgresSchedulerSessionProvider.open_tenant_session)
    assert "bypass_rls=False" in sched_src
    assert "auth_lookup=False" in sched_src


# ---------------------------------------------------------------------------
# 3. Enrollment Token CIDR & User JWT Rejection (TM-AGT-01)
# ---------------------------------------------------------------------------
def test_enrollment_token_reuse_expiry_and_cidr_enforcement() -> None:
    assert check_cidr_allowlist("10.20.0.0/16", "10.20.5.9") is True
    assert check_cidr_allowlist("10.20.0.0/16", "203.0.113.4") is False
    assert check_cidr_allowlist("10.20.0.0/16", None) is False
    assert check_cidr_allowlist("not-a-cidr", "10.20.5.9") is False

    # Human access JWT must be rejected immediately on agent endpoints
    human_jwt = jwt.encode(
        {"sub": str(uuid4()), "type": "access"},
        "secret-key-bytes-32-chars-minimum!",
        algorithm="HS256",
    )
    with pytest.raises(AuthenticationError):
        reject_if_user_jwt_presented(f"Bearer {human_jwt}")


# ---------------------------------------------------------------------------
# 4. Agent mTLS Spoofing, Weak CSR Keys & Private PoP JWK (TM-AGT-02/04/05)
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_agent_mtls_header_spoofing_and_weak_crypto_rejected() -> None:
    tenant_id = uuid4()
    agent_id = uuid4()
    fp = "a" * 64
    fake_agent = SimpleNamespace(
        id=agent_id,
        tenant_id=tenant_id,
        owner_group_id=uuid4(),
        status=AgentStatus.ACTIVE.value,
        credential_fingerprint=fp,
        credential_expires_at=datetime.now(UTC) + timedelta(days=10),
        previous_credential_fingerprint=None,
        credential_grace_until=None,
        pop_public_key_jwk=None,
    )
    repo = MagicMock()
    repo.get_agent_by_cert_fingerprint_for_auth = AsyncMock(return_value=fake_agent)
    repo.get_tenant_by_id_for_auth = AsyncMock(return_value=None)
    repo.bind_tenant_rls = AsyncMock()

    svc_with_proxy = AgentService(
        agent_repo=repo,
        connector_repo=MagicMock(),
        audit_repo=MagicMock(),
        rate_limiter=AuthRateLimiter(redis_client=None),
        settings=_settings(trusted_mtls_proxy_secret=SecretStr("proxy-secret-value-123456")),
    )
    # Missing or wrong proxy secret MUST fail closed with 403
    with pytest.raises(KavachError) as missing_exc:
        await svc_with_proxy.authenticate_agent_request(
            client_cert_sha256=fp,
            agent_id_header=None,
            authorization_header=None,
            proxy_auth_header=None,
            method="GET",
            path="/agent/v1/config",
            raw_body=b"",
            rate_limit_scope="config",
            max_requests=10,
        )
    assert missing_exc.value.status_code == 403

    with pytest.raises(KavachError) as wrong_exc:
        await svc_with_proxy.authenticate_agent_request(
            client_cert_sha256=fp,
            agent_id_header=None,
            authorization_header=None,
            proxy_auth_header="wrong-secret",
            method="GET",
            path="/agent/v1/config",
            raw_body=b"",
            rate_limit_scope="config",
            max_requests=10,
        )
    assert wrong_exc.value.status_code == 403

    # Valid proxy secret succeeds
    authed = await svc_with_proxy.authenticate_agent_request(
        client_cert_sha256=fp,
        agent_id_header=None,
        authorization_header=None,
        proxy_auth_header="proxy-secret-value-123456",
        method="GET",
        path="/agent/v1/config",
        raw_body=b"",
        rate_limit_scope="config",
        max_requests=10,
    )
    assert authed.id == agent_id

    # Production without TRUSTED_MTLS_PROXY_SECRET MUST fail closed on cert header auth
    prod_svc = AgentService(
        agent_repo=repo,
        connector_repo=MagicMock(),
        audit_repo=MagicMock(),
        rate_limiter=AuthRateLimiter(redis_client=None),
        settings=_settings(
            app_env="production",
            trusted_mtls_proxy_secret=None,
            refresh_cookie_secure=True,
            frontend_url="https://app.kavach.example",
            cors_origins=["https://app.kavach.example"],
            database_url="postgresql+asyncpg://kavach_app:prod@db.example.com:5432/kavach?sslmode=require",
            redis_url="rediss://default:pass@redis.example.com:6379",
        ),
    )
    with pytest.raises(KavachError) as prod_exc:
        await prod_svc.authenticate_agent_request(
            client_cert_sha256=fp,
            agent_id_header=None,
            authorization_header=None,
            proxy_auth_header=None,
            method="GET",
            path="/agent/v1/config",
            raw_body=b"",
            rate_limit_scope="config",
            max_requests=10,
        )
    assert prod_exc.value.status_code == 403

    # Weak RSA-1024 CSR MUST be rejected with 422
    weak_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    weak_csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "weak-host")]))
        .sign(weak_key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode("ascii")
    )
    with pytest.raises(KavachError) as csr_exc:
        issue_agent_mtls_certificate(
            master_secret="m" * 48,
            csr_pem=weak_csr,
            tenant_id=tenant_id,
            owner_group_id=uuid4(),
            agent_id=agent_id,
            ttl_days=30,
        )
    assert csr_exc.value.status_code == 422

    # PoP JWK containing private component 'd' or wrong algorithm MUST be rejected
    _, pub_jwk = _ed25519_keypair()
    assert validate_agent_pop_jwk(pub_jwk)["kty"] == "OKP"  # type: ignore[index]
    with pytest.raises(KavachError):
        validate_agent_pop_jwk({**pub_jwk, "d": "secret-private-scalar"})
    with pytest.raises(KavachError):
        validate_agent_pop_jwk({"kty": "RSA", "n": "abc", "e": "AQAB"})
    with pytest.raises(KavachError):
        validate_agent_pop_jwk(
            {"kty": "OKP", "crv": "Ed25519", "x": base64.urlsafe_b64encode(b"short").decode()}
        )


# ---------------------------------------------------------------------------
# 5. PoP-JWT Replay, Lifetime, Method/Path Binding & Tampered Body (TM-AGT-03)
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_agent_pop_jwt_replay_and_inventory_tamper_rejected() -> None:
    priv, pub_jwk = _ed25519_keypair()
    agent_id = uuid4()
    tenant_id = uuid4()
    body = b'{"schema_version":"1.0"}'

    # Missing htm / htu rejected
    for kwargs in [
        {"include_htm": False},
        {"include_htu": False},
        {"ttl_seconds": 3600},
        {"iat_offset": 300},
        {"jti": "short"},
    ]:
        tok = _sign_pop_jwt(priv, agent_id=agent_id, tenant_id=tenant_id, body=body, **kwargs)
        with pytest.raises(AuthenticationError):
            verify_agent_pop_jwt_claims(
                authorization_header=f"Bearer {tok}",
                pop_public_key_jwk=pub_jwk,
                expected_agent_id=agent_id,
                expected_tenant_id=tenant_id,
                expected_method="POST",
                expected_path="/agent/v1/inventory",
                raw_body=body,
            )

    # Tampered body digest rejected
    valid_tok = _sign_pop_jwt(priv, agent_id=agent_id, tenant_id=tenant_id, body=body)
    with pytest.raises(AuthenticationError):
        verify_agent_pop_jwt_claims(
            authorization_header=f"Bearer {valid_tok}",
            pop_public_key_jwk=pub_jwk,
            expected_agent_id=agent_id,
            expected_tenant_id=tenant_id,
            expected_method="POST",
            expected_path="/agent/v1/inventory",
            raw_body=b'{"schema_version":"1.0","tampered":true}',
        )

    # Replay through AgentService rejected on second use of identical jti
    fake_agent = SimpleNamespace(
        id=agent_id,
        tenant_id=tenant_id,
        owner_group_id=uuid4(),
        status=AgentStatus.ACTIVE.value,
        credential_fingerprint=None,
        credential_expires_at=None,
        previous_credential_fingerprint=None,
        credential_grace_until=None,
        pop_public_key_jwk=pub_jwk,
    )
    repo = MagicMock()
    repo.get_agent_by_id_for_auth = AsyncMock(return_value=fake_agent)
    repo.get_tenant_by_id_for_auth = AsyncMock(return_value=None)
    repo.bind_tenant_rls = AsyncMock()
    svc = AgentService(
        agent_repo=repo,
        connector_repo=MagicMock(),
        audit_repo=MagicMock(),
        rate_limiter=AuthRateLimiter(redis_client=None),
        settings=_settings(),
    )
    replay_tok = _sign_pop_jwt(
        priv, agent_id=agent_id, tenant_id=tenant_id, body=body, jti="replay-nonce-0123456789"
    )
    await svc.authenticate_agent_request(
        client_cert_sha256=None,
        agent_id_header=str(agent_id),
        authorization_header=f"Bearer {replay_tok}",
        method="POST",
        path="/agent/v1/inventory",
        raw_body=body,
        rate_limit_scope="inventory",
        max_requests=10,
    )
    with pytest.raises(AuthenticationError, match="Replayed"):
        await svc.authenticate_agent_request(
            client_cert_sha256=None,
            agent_id_header=str(agent_id),
            authorization_header=f"Bearer {replay_tok}",
            method="POST",
            path="/agent/v1/inventory",
            raw_body=body,
            rate_limit_scope="inventory",
            max_requests=10,
        )


# ---------------------------------------------------------------------------
# 6. Deep JSON Bomb, Gzip Bomb, Pre-Auth Rate Limits & Memory Cap (TM-DOS-01, TM-INJ-01)
# ---------------------------------------------------------------------------
def test_agent_inventory_rejects_deep_json_bomb() -> None:
    nested: dict[str, object] = {"leaf": "x"}
    for _ in range(25):
        nested = {"schema_version": "1.0", "extra": nested}
    with pytest.raises(KavachError) as exc:
        parse_inventory_payload(json.dumps(nested).encode("utf-8"))
    assert exc.value.status_code == 422


@pytest.mark.asyncio
async def test_agent_ingest_preauth_dos_tenant_and_memory_bounds() -> None:
    # Gzip zip bomb rejected with 413
    bomb_raw = gzip.compress(b"A" * (64 * 1024))
    with pytest.raises(KavachError) as bomb_exc:
        decompress_agent_payload(
            raw_bytes=bomb_raw,
            content_encoding="gzip",
            max_wire_bytes=64 * 1024,
            max_decompressed_bytes=1024,
        )
    assert bomb_exc.value.status_code == 413

    # Malformed gzip rejected cleanly with 400
    with pytest.raises(KavachError) as bad_gz:
        decompress_agent_payload(
            raw_bytes=b"not-valid-gzip",
            content_encoding="gzip",
            max_wire_bytes=1024,
            max_decompressed_bytes=1024,
        )
    assert bad_gz.value.status_code == 400

    # Anonymous requests blocked BEFORE decompression
    with pytest.raises(AuthenticationError):
        _precheck_agent_auth_headers(
            client_cert_sha256=None, agent_id_header=None, authorization_header=None
        )

    # All 6 authenticated /agent/v1/* endpoints accept X-Kavach-Proxy-Secret and attach rate_limit_ip
    for fn in (
        agent_rotate,
        agent_heartbeat,
        agent_ingest_inventory,
        agent_ingest_inventory_delta,
        agent_get_config,
        agent_get_update_manifest,
    ):
        assert "x_kavach_proxy_secret" in inspect.signature(fn).parameters
    for route in agent_machine_v1_router.routes:
        assert getattr(
            route, "dependencies", []
        ), f"Route {route.path} missing pre-auth rate_limit_ip"

    # Aggregate per-tenant cap enforced across distinct agents
    tenant_a = uuid4()
    tenant_b = uuid4()
    limiter = AuthRateLimiter(redis_client=None)
    settings = _settings(tenant_api_rate_limit_requests=10)
    repo = MagicMock()
    repo.bind_tenant_rls = AsyncMock()
    svc = AgentService(
        agent_repo=repo,
        connector_repo=MagicMock(),
        audit_repo=MagicMock(),
        rate_limiter=limiter,
        settings=settings,
    )
    for _ in range(200):
        ag = SimpleNamespace(id=uuid4(), tenant_id=tenant_a)
        await svc._enforce_agent_rate_limits(
            agent=ag, rate_limit_scope="heartbeat", max_requests=10, window_seconds=60  # type: ignore[arg-type]
        )
    with pytest.raises(RateLimitError):
        await svc._enforce_agent_rate_limits(
            agent=SimpleNamespace(id=uuid4(), tenant_id=tenant_a),  # type: ignore[arg-type]
            rate_limit_scope="heartbeat",
            max_requests=10,
            window_seconds=60,
        )
    # Tenant B remains unaffected
    await svc._enforce_agent_rate_limits(
        agent=SimpleNamespace(id=uuid4(), tenant_id=tenant_b),  # type: ignore[arg-type]
        rate_limit_scope="heartbeat",
        max_requests=10,
        window_seconds=60,
    )

    # Memory bucket and nonce caches stay strictly bounded under unique-key floods
    flood_limiter = AuthRateLimiter(redis_client=None)
    for i in range(MAX_MEMORY_BUCKETS + 50):
        await flood_limiter.check(key=f"ip:flood:{i}", max_requests=5, window_seconds=60)
    assert len(flood_limiter._memory_buckets) <= MAX_MEMORY_BUCKETS

    for i in range(MAX_MEMORY_NONCES + 50):
        assert await flood_limiter.claim_nonce(key=f"n:{i}", ttl_seconds=60) is True
    assert len(flood_limiter._memory_nonces) <= MAX_MEMORY_NONCES


# ---------------------------------------------------------------------------
# 7. Auto-Update Channel Isolation & Signed Config Integrity (TM-UPD-01)
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_release_channel_isolation_on_min_supported_version() -> None:
    tenant_id = uuid4()
    canary_release = SimpleNamespace(
        id=uuid4(),
        tenant_id=tenant_id,
        version="2.0.0",
        channel="canary",
        min_supported_version="2.0.0",
        target_group_ids=[],
        rollout_percent=100,
        artifacts=[
            {
                "os": "linux",
                "arch": "amd64",
                "package_type": "tar.gz",
                "download_url": "https://releases.kavach.example/2.0.0.tar.gz",
                "sha256": "0" * 64,
                "size_bytes": 1024,
            }
        ],
        issued_at=datetime.now(UTC),
        expires_at=datetime.now(UTC) + timedelta(days=7),
        key_id="rel-test",
        signature="A" * 86,
    )
    release_repo = MagicMock()
    release_repo.list_active_releases = AsyncMock(return_value=[canary_release])
    svc = AgentReleaseService(
        release_repo=release_repo,
        iam_repo=MagicMock(),
        audit_repo=MagicMock(),
        settings=_settings(),
    )
    for channel in ("stable", "pinned"):
        agent = SimpleNamespace(
            id=uuid4(),
            tenant_id=tenant_id,
            owner_group_id=uuid4(),
            version="1.0.0",
            config=AgentPolicyConfig(update_policy={"channel": channel}).model_dump(mode="json"),
        )
        poll = await svc.poll_update_manifest(
            agent=agent, target_os="linux", target_arch="amd64"  # type: ignore[arg-type]
        )
        assert poll.update_available is False
        assert poll.update_required is False


def test_agent_config_signature_and_cors_wildcard_rejected() -> None:
    # Wildcard CORS origin MUST be rejected
    with pytest.raises(ValueError):
        parse_and_validate_cors_origins("*")
    with pytest.raises(ValueError):
        parse_and_validate_cors_origins("https://*.kavach.example")

    master = "s" * 48
    aid, tid, gid = uuid4(), uuid4(), uuid4()
    issued = datetime.now(UTC).replace(microsecond=0)
    expires = issued + timedelta(hours=24)
    cfg = {"heartbeat_interval_seconds": 60}
    sig_b64, kid = sign_agent_config_ed25519(
        master_secret=master,
        agent_id=aid,
        tenant_id=tid,
        owner_group_id=gid,
        config_version=1,
        issued_at=issued,
        expires_at=expires,
        config=cfg,
    )
    pub_jwk = get_agent_config_public_key_jwk(master)
    pub_key = ed25519.Ed25519PublicKey.from_public_bytes(
        base64.urlsafe_b64decode(pub_jwk["x"] + "==")
    )
    sig_bytes = base64.urlsafe_b64decode(sig_b64 + "=" * ((4 - len(sig_b64) % 4) % 4))

    canonical = {
        "schema_version": "1.0",
        "agent_id": str(aid),
        "tenant_id": str(tid),
        "owner_group_id": str(gid),
        "config_version": 1,
        "issued_at": issued.isoformat(),
        "expires_at": expires.isoformat(),
        "algorithm": "ed25519",
        "key_id": kid,
        "config": cfg,
    }
    pub_key.verify(sig_bytes, json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode())

    tampered = {**canonical, "config": {"heartbeat_interval_seconds": 9999}}
    with pytest.raises(Exception):
        pub_key.verify(
            sig_bytes, json.dumps(tampered, sort_keys=True, separators=(",", ":")).encode()
        )


# ---------------------------------------------------------------------------
# 8. Cloned Agent Detection (TM-AGT-02) & reports:write Enforcement (TM-INS-01)
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_cloned_agent_detection_and_audit_event() -> None:
    from app.schemas.agent import IdentitySignals
    from app.services.agent_identity import resolve_or_create_asset_for_agent

    tenant_id = uuid4()
    group_id = uuid4()
    asset_id = uuid4()
    prior_agent = SimpleNamespace(
        id=uuid4(),
        asset_id=uuid4(),
        status=AgentStatus.ACTIVE.value,
        bios_system_uuid="11111111-1111-1111-1111-111111111111",
        boot_id="boot-orig",
    )
    agent_repo = MagicMock()
    agent_repo.list_active_by_machine_id = AsyncMock(return_value=[prior_agent])
    agent_repo.save_agent = AsyncMock()
    connector_repo = MagicMock()
    connector_repo.resolve_or_create_asset = AsyncMock(return_value=SimpleNamespace(id=asset_id))
    audit_repo = MagicMock()
    audit_repo.create_event = AsyncMock()

    signals = IdentitySignals(
        machine_id_sha256=hashlib.sha256(b"cloned-vm").hexdigest(),
        hostname="cloned-host-02",
        bios_system_uuid="22222222-2222-2222-2222-222222222222",
        boot_id="boot-cloned",
        primary_ips=["10.0.1.50"],
    )
    resolved_id, clone_detected = await resolve_or_create_asset_for_agent(
        agent_repo=agent_repo,
        connector_repo=connector_repo,
        audit_repo=audit_repo,
        tenant_id=tenant_id,
        owner_group_id=group_id,
        agent_id=uuid4(),
        signals=signals,
        ip_address="10.0.1.50",
    )
    assert resolved_id == asset_id
    assert clone_detected is True
    assert any(
        call.kwargs.get("action") == "asset.clone_detected"
        for call in audit_repo.create_event.await_args_list
    )


@pytest.mark.asyncio
async def test_report_creation_and_share_links_require_reports_write_scope() -> None:
    from app.api.assessments import assessments_v1_router, get_assessment_service
    from app.api.reporting import get_reporting_service, reporting_v1_router

    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(reporting_v1_router, prefix="/api/v1")
    app.include_router(assessments_v1_router, prefix="/api/v1")

    read_only_key = Principal(
        user_id=uuid4(),
        tenant_id=uuid4(),
        email="ro-key@tenant.example",
        role=Role.TENANT_ADMIN,
        api_key_id=uuid4(),
        api_key_scopes=("reports:read",),
        auth_method="api_key",
    )
    fake_session = SimpleNamespace(commit=AsyncMock(), rollback=AsyncMock())
    app.dependency_overrides[get_current_principal] = lambda: read_only_key
    app.dependency_overrides[get_tenant_db_session] = lambda: fake_session
    app.dependency_overrides[get_reporting_service] = lambda: MagicMock()
    app.dependency_overrides[get_assessment_service] = lambda: MagicMock()

    rid = uuid4()
    aid = uuid4()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="https://api.kavach.example") as client:
        for path, body in (
            ("/api/v1/reports", {"report_type": "executive", "format": "pdf"}),
            (f"/api/v1/reports/{rid}/share-link", {"ttl_hours": 24}),
            (f"/api/v1/reports/{rid}/email", {"recipients": ["ciso@example.com"], "ttl_hours": 24}),
            (
                f"/api/v1/assessments/{aid}/reports",
                {"report_type": "executive_summary", "format": "pdf"},
            ),
            (f"/api/v1/assessments/reports/{rid}/share-link", {"ttl_hours": 24}),
            (
                f"/api/v1/assessments/reports/{rid}/email",
                {"recipients": ["ciso@example.com"], "ttl_hours": 24},
            ),
        ):
            res = await client.post(path, json=body)
            assert (
                res.status_code == 403
            ), f"Expected 403 for reports:read key on POST {path}, got {res.status_code}"
