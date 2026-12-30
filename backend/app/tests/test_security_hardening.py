from __future__ import annotations

import json
import time
from datetime import datetime
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import Depends, FastAPI, Request
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr

from app.api.auth import _verify_cookie_csrf
from app.connectors.http_client import validate_outbound_url
from app.core.config import Settings
from app.core.encoding import (
    build_content_disposition,
    encode_html_text,
    sanitize_csv_cell,
    sanitize_download_filename,
    sanitize_reference_url,
)
from app.core.encryption import CredentialEncryptionService, generate_encryption_key
from app.core.errors import (
    AuthenticationError,
    AuthorizationError,
    ConnectorHostNotAllowedError,
    EncryptionError,
    KavachError,
    RateLimitError,
)
from app.core.middleware import RequestBodyLimitMiddleware, SecurityHeadersMiddleware
from app.core.rate_limit import (
    AuthRateLimiter,
    extract_client_ip,
)
from app.core.security import Principal, Role, get_current_principal, require_role, require_scope
from app.main import create_app
from app.models.collector import Collector
from app.services.collector_service import CollectorService
from app.services.outbound_webhook_service import validate_webhook_target_url
from app.services.parsers.csv_parser import GenericCsvScanParser
from app.services.parsers.nessus_parser import NessusXmlScanParser
from app.services.parsers.nuclei_parser import NucleiJsonScanParser
from app.services.parsers.sarif_parser import SarifScanParser
from app.services.parsers.trivy_parser import TrivyJsonScanParser
from app.services.scheduler_service import (
    SchedulerService,
    compute_internal_job_signature,
)


def _test_settings(**overrides: object) -> Settings:
    base = {
        "app_env": "test",
        "secret_key": "t" * 48,
        "encryption_key": generate_encryption_key(),
        "database_url": "postgresql+asyncpg://kavach_app:test@localhost:5432/kavach_test",
        "cors_origins": ["https://app.kavach.example"],
        "internal_job_secret": SecretStr("s" * 48),
    }
    base.update(overrides)
    return Settings(**base)


# ---------------------------------------------------------------------------
# 1. Security Headers, Production Docs Hardening, Strict CORS & Input Size Limits
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_security_headers_strict_cors_and_prod_docs_disabled() -> None:
    prod_settings = _test_settings(
        app_env="production",
        enable_api_docs=False,
        refresh_cookie_secure=True,
        frontend_url="https://app.kavach.example",
        cors_origins=["https://app.kavach.example"],
        database_url="postgresql+asyncpg://kavach_app:prod@db.example.com:5432/kavach?sslmode=require",
        redis_url="rediss://default:pass@redis.example.com:6379",
    )
    app = create_app(prod_settings)
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="https://api.kavach.example") as client:
        # Interactive API docs must be disabled in production by default
        docs_res = await client.get("/api/v1/docs")
        assert docs_res.status_code == 404
        openapi_res = await client.get("/api/v1/openapi.json")
        assert openapi_res.status_code == 404

        # Security headers on health / API routes
        health_res = await client.get("/health", headers={"Origin": "https://evil.attacker"})
        assert health_res.status_code == 200
        assert "max-age=" in health_res.headers["strict-transport-security"]
        assert health_res.headers["x-content-type-options"] == "nosniff"
        assert health_res.headers["x-frame-options"] == "DENY"
        assert health_res.headers["cross-origin-opener-policy"] == "same-origin"
        assert health_res.headers["cross-origin-resource-policy"] == "same-site"
        assert "default-src 'none'" in health_res.headers["content-security-policy"]
        assert "frame-ancestors 'none'" in health_res.headers["content-security-policy"]
        # Untrusted origin must NEVER be echoed back in Access-Control-Allow-Origin
        assert "access-control-allow-origin" not in health_res.headers

        # Trusted origin IS reflected on preflight
        preflight = await client.options(
            "/api/v1/auth/refresh",
            headers={
                "Origin": "https://app.kavach.example",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "X-CSRF-Token, Content-Type",
            },
        )
        assert preflight.headers.get("access-control-allow-origin") == "https://app.kavach.example"
        assert "x-csrf-token" in preflight.headers.get("access-control-allow-headers", "").lower()


@pytest.mark.asyncio
async def test_request_body_limit_middleware_blocks_oversized_content_length_and_stream() -> None:
    app = FastAPI()
    app.add_middleware(RequestBodyLimitMiddleware, default_max_bytes=256, upload_max_bytes=512)
    app.add_middleware(SecurityHeadersMiddleware)

    @app.post("/api/v1/echo")
    async def echo(request: Request) -> dict[str, int]:
        body = await request.body()
        return {"size": len(body)}

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="https://api.kavach.example") as client:
        ok = await client.post("/api/v1/echo", content=b"a" * 100)
        assert ok.status_code == 200
        assert ok.json()["size"] == 100

        too_big = await client.post("/api/v1/echo", content=b"a" * 300)
        assert too_big.status_code == 413
        assert too_big.json()["code"] == "REQUEST_BODY_TOO_LARGE"
        assert too_big.headers["x-content-type-options"] == "nosniff"


# ---------------------------------------------------------------------------
# 2. Authz Bypass, API Key Scope Escalation & Cross-Tenant Isolation
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_scoped_api_key_cannot_escalate_to_require_role_or_write_endpoints() -> None:
    app = FastAPI()
    tenant_a = uuid4()
    read_only_api_key_principal = Principal(
        user_id=uuid4(),
        tenant_id=tenant_a,
        email="automation@tenant-a.example",
        role=Role.TENANT_ADMIN,  # Even if creator is tenant_admin!
        api_key_id=uuid4(),
        api_key_scopes=("findings:read",),
        auth_method="api_key",
    )

    app.dependency_overrides[get_current_principal] = lambda: read_only_api_key_principal

    @app.post("/admin-action")
    async def admin_action(
        principal: Principal = Depends(require_role(Role.TENANT_ADMIN)),
    ) -> dict[str, str]:
        return {"ok": str(principal.user_id)}

    @app.post("/write-findings")
    async def write_findings(
        principal: Principal = Depends(require_scope("findings:write")),
    ) -> dict[str, str]:
        return {"ok": str(principal.user_id)}

    @app.get("/read-findings")
    async def read_findings(
        principal: Principal = Depends(require_scope("findings:read")),
    ) -> dict[str, str]:
        return {"ok": str(principal.user_id)}

    from app.core.errors import register_exception_handlers

    register_exception_handlers(app)
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="https://api.kavach.example") as client:
        assert (await client.get("/read-findings")).status_code == 200
        assert (await client.post("/write-findings")).status_code == 403
        # Critical regression test: read-only API key with tenant_admin role MUST NOT access admin routes
        assert (await client.post("/admin-action")).status_code == 403


# ---------------------------------------------------------------------------
# 3. Field-Level Encryption with Tenant AAD Isolation & Key Rotation
# ---------------------------------------------------------------------------
def test_field_level_encryption_prevents_cross_tenant_replay_and_rotates_keys() -> None:
    key_v1 = generate_encryption_key()
    key_v2 = generate_encryption_key()
    tenant_a = str(uuid4())
    tenant_b = str(uuid4())

    svc_v1 = CredentialEncryptionService(active_key=key_v1)
    ciphertext, kid_v1 = svc_v1.encrypt_dict(
        {"api_token": "super-secret-value"}, tenant_id=tenant_a
    )

    # Plaintext never appears in ciphertext envelope
    assert "super-secret-value" not in ciphertext

    # Cross-tenant AAD replay MUST fail with EncryptionError
    with pytest.raises(EncryptionError):
        svc_v1.decrypt_dict(ciphertext, tenant_id=tenant_b)

    # Rotate under new active key_v2 while keeping key_v1 in previous_keys
    svc_v2 = CredentialEncryptionService(active_key=key_v2, previous_keys=[key_v1])
    assert svc_v2.decrypt_dict(ciphertext, tenant_id=tenant_a) == {
        "api_token": "super-secret-value"
    }

    rotated_ct, kid_v2, did_rotate = svc_v2.rotate_ciphertext(ciphertext, tenant_id=tenant_a)
    assert did_rotate is True
    assert kid_v2 != kid_v1
    assert svc_v2.decrypt_dict(rotated_ct, tenant_id=tenant_a) == {
        "api_token": "super-secret-value"
    }

    # After dropping key_v1, rotated ciphertext still decrypts with key_v2 only
    svc_v2_only = CredentialEncryptionService(active_key=key_v2)
    assert svc_v2_only.decrypt_dict(rotated_ct, tenant_id=tenant_a) == {
        "api_token": "super-secret-value"
    }
    with pytest.raises(EncryptionError):
        svc_v2_only.decrypt_dict(ciphertext, tenant_id=tenant_a)


# ---------------------------------------------------------------------------
# 4. SSRF Allowlist Hardening (Fail-Closed DNS, Ports, Metadata, CGNAT, IPv6-Mapped)
# ---------------------------------------------------------------------------
def test_ssrf_allowlist_and_webhook_validation_blocks_all_bypass_vectors() -> None:
    public_dns = lambda _host: ["93.184.216.34"]  # noqa: E731
    private_dns = lambda _host: ["10.0.0.15"]  # noqa: E731
    metadata_dns = lambda _host: ["169.254.169.254"]  # noqa: E731
    cgnat_dns = lambda _host: ["100.100.100.200"]  # noqa: E731
    ipv6_mapped_dns = lambda _host: ["::ffff:127.0.0.1"]  # noqa: E731
    failing_dns = lambda _host: (_ for _ in ()).throw(OSError("DNS failure"))  # noqa: E731
    empty_dns = lambda _host: []  # noqa: E731

    # Valid public HTTPS on standard port passes
    assert (
        validate_outbound_url(
            "https://cloud.tenable.com/scans",
            allowed_hosts=["cloud.tenable.com"],
            dns_resolver=public_dns,
        )
        == "https://cloud.tenable.com/scans"
    )
    assert (
        validate_webhook_target_url(
            "https://hooks.customer.example/events", dns_resolver=public_dns
        )
        == "https://hooks.customer.example/events"
    )

    # Blocked SSRF attempts on outbound connectors
    for bad_url, resolver in [
        ("http://cloud.tenable.com/scans", public_dns),
        ("https://user:pass@cloud.tenable.com/scans", public_dns),
        ("https://cloud.tenable.com:8080/scans", public_dns),
        ("https://169.254.169.254/latest/meta-data/", public_dns),
        ("https://metadata.google.internal/computeMetadata/v1/", public_dns),
        ("https://cloud.tenable.com/scans", private_dns),
        ("https://cloud.tenable.com/scans", metadata_dns),
        ("https://cloud.tenable.com/scans", cgnat_dns),
        ("https://cloud.tenable.com/scans", ipv6_mapped_dns),
    ]:
        with pytest.raises(ConnectorHostNotAllowedError):
            validate_outbound_url(
                bad_url,
                allowed_hosts=["cloud.tenable.com", "metadata.google.internal"],
                dns_resolver=resolver,
            )

    # Outbound webhook validator MUST fail-closed on DNS errors and empty resolution
    for bad_hook, resolver in [
        ("https://hooks.customer.example/events", failing_dns),
        ("https://hooks.customer.example/events", empty_dns),
        ("https://hooks.customer.example:8443/events", public_dns),
        ("https://metadata.google.internal/hook", public_dns),
        ("https://hooks.customer.example/events", cgnat_dns),
        ("https://hooks.customer.example/events", ipv6_mapped_dns),
    ]:
        with pytest.raises(ConnectorHostNotAllowedError):
            validate_webhook_target_url(bad_hook, dns_resolver=resolver)


# ---------------------------------------------------------------------------
# 5. File Upload Parsing Bombs (XXE, Billion Laughs, Deep Nesting, Oversized CSV)
# ---------------------------------------------------------------------------
def test_parsers_block_xml_bombs_deep_json_and_malicious_references() -> None:
    # Billion Laughs / DTD entity expansion bomb
    xml_bomb = b"""<?xml version="1.0"?>
    <!DOCTYPE lolz [
      <!ENTITY lol "lol">
      <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
    ]>
    <NessusClientData_v2><Report><ReportHost name="h"><ReportItem pluginID="1" pluginName="&lol2;"/></ReportHost></Report></NessusClientData_v2>
    """
    with pytest.raises(KavachError) as exc_info:
        NessusXmlScanParser().parse(xml_bomb)
    assert exc_info.value.status_code == 422

    # Structural XML depth bomb (no DTD)
    deep_xml = (
        b"<NessusClientData_v2>" + (b"<a>" * 40) + b"x" + (b"</a>" * 40) + b"</NessusClientData_v2>"
    )
    with pytest.raises(KavachError) as depth_exc:
        NessusXmlScanParser().parse(deep_xml)
    assert depth_exc.value.status_code == 422

    # Nessus malicious javascript: reference stripped while https:// preserved
    safe_nessus = b"""<NessusClientData_v2><Report><ReportHost name="web-01">
      <ReportItem pluginID="100" pluginName="Test" severity="3">
        <see_also>javascript:alert(1)
https://nvd.nist.gov/vuln/detail/CVE-2025-0001
data:text/html,&lt;script&gt;alert(1)&lt;/script&gt;</see_also>
      </ReportItem>
    </ReportHost></Report></NessusClientData_v2>"""
    parsed_nessus = NessusXmlScanParser().parse(safe_nessus)
    assert parsed_nessus.findings[0].references == (
        "https://nvd.nist.gov/vuln/detail/CVE-2025-0001",
    )

    # Deeply nested JSON bomb rejected across SARIF, Trivy, Nuclei
    nested: dict[str, object] = {"leaf": 1}
    for _ in range(40):
        nested = {"child": nested}
    sarif_bomb = json.dumps(
        {"runs": [{"tool": {"driver": {"name": "s"}}, "results": [nested]}]}
    ).encode()
    with pytest.raises(KavachError):
        SarifScanParser().parse(sarif_bomb)

    trivy_bomb = json.dumps({"ArtifactName": "img:1", "Results": [nested]}).encode()
    with pytest.raises(KavachError):
        TrivyJsonScanParser().parse(trivy_bomb)

    nuclei_bomb = json.dumps(
        [{"template-id": "t", "host": "https://a.test", "extra": nested}]
    ).encode()
    with pytest.raises(KavachError):
        NucleiJsonScanParser().parse(nuclei_bomb)

    # CSV invalid UTF-8 and NUL bytes return 422 cleanly (not 500)
    with pytest.raises(KavachError) as utf8_exc:
        GenericCsvScanParser().parse(b"\xff\xfe\x00invalid")
    assert utf8_exc.value.status_code == 422


# ---------------------------------------------------------------------------
# 6. Output Encoding (CSV Formula Injection, Header Injection, HTML & URL Encoding)
# ---------------------------------------------------------------------------
def test_output_encoding_neutralizes_injection_payloads() -> None:
    assert sanitize_csv_cell("=CMD|' /C calc'!A0").startswith("'")
    assert sanitize_csv_cell("  +1+1").startswith("'")
    assert sanitize_csv_cell("@SUM(A1:A2)").startswith("'")
    assert sanitize_csv_cell("safe-value") == "safe-value"

    disposition = build_content_disposition('../../evil"\r\nX-Injected: pwn.pdf')
    assert "\r" not in disposition and "\n" not in disposition
    assert ".." not in disposition
    assert disposition.startswith('attachment; filename="')
    assert sanitize_download_filename('a/b/c"d.txt') == "c_d.txt"

    assert sanitize_reference_url("javascript:alert(1)") is None
    assert sanitize_reference_url("data:text/html,hi") is None
    assert sanitize_reference_url("https://example.com/advisory") == "https://example.com/advisory"
    assert (
        encode_html_text('<script>alert("x")</script>')
        == "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;"
    )


# ---------------------------------------------------------------------------
# 7. CSRF Cookie Verification
# ---------------------------------------------------------------------------
def test_cookie_csrf_verification_blocks_cross_site_and_mismatched_tokens() -> None:
    settings = _test_settings(cors_origins=["https://app.kavach.example"])

    def _make_req(headers: dict[str, str], cookies: dict[str, str] | None = None) -> Request:
        raw_headers = [(k.lower().encode(), v.encode()) for k, v in headers.items()]
        if cookies:
            cookie_hdr = "; ".join(f"{k}={v}" for k, v in cookies.items())
            raw_headers.append((b"cookie", cookie_hdr.encode()))
        return Request(
            {
                "type": "http",
                "method": "POST",
                "path": "/api/v1/auth/refresh",
                "headers": raw_headers,
            }
        )

    # Missing Origin, Referer, CSRF token, and X-Requested-With -> 403
    with pytest.raises(AuthorizationError):
        _verify_cookie_csrf(_make_req({}), settings)

    # Untrusted Origin -> 403
    with pytest.raises(AuthorizationError):
        _verify_cookie_csrf(_make_req({"Origin": "https://evil.example"}), settings)

    # Untrusted Referer when Origin absent -> 403
    with pytest.raises(AuthorizationError):
        _verify_cookie_csrf(_make_req({"Referer": "https://evil.example/page"}), settings)

    # Double-submit CSRF cookie present with mismatched header -> 403 even on trusted Origin
    with pytest.raises(AuthorizationError):
        _verify_cookie_csrf(
            _make_req(
                {"Origin": "https://app.kavach.example", "X-CSRF-Token": "wrong"},
                cookies={"kavach_csrf_token": "real-token"},
            ),
            settings,
        )

    # Trusted Origin + matching double-submit CSRF cookie/header -> passes
    _verify_cookie_csrf(
        _make_req(
            {"Origin": "https://app.kavach.example", "X-CSRF-Token": "real-token"},
            cookies={"kavach_csrf_token": "real-token"},
        ),
        settings,
    )


# ---------------------------------------------------------------------------
# 8. Internal Job Endpoint SecretStr Unwrapping & Replay Protection
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_internal_job_secret_str_verification_and_replay_rejection() -> None:
    secret_val = "x" * 48
    settings = _test_settings(internal_job_secret=SecretStr(secret_val))

    seen_nonces: set[str] = set()

    from contextlib import asynccontextmanager
    from types import SimpleNamespace

    class _FakeSchedulerRepo:
        async def record_nonce_if_unused(
            self,
            *,
            nonce: str,
            endpoint: str,
            now: datetime,
            expires_at: datetime,
        ) -> bool:
            if nonce in seen_nonces:
                return False
            seen_nonces.add(nonce)
            return True

    class _FakeSessionProvider:
        @asynccontextmanager
        async def open_system_session(self):  # type: ignore[no-untyped-def]
            yield SimpleNamespace(
                scheduler_repo=_FakeSchedulerRepo(),
                commit=AsyncMock(),
                rollback=AsyncMock(),
            )

    svc = SchedulerService(settings=settings, session_provider=_FakeSessionProvider())  # type: ignore[arg-type]
    raw_body = b'{"max_connectors": 1}'
    ts = str(int(time.time()))
    nonce = "nonce_" + "a" * 24
    sig = compute_internal_job_signature(
        secret=secret_val, timestamp=ts, nonce=nonce, raw_body=raw_body
    )

    # Valid signature succeeds (previously crashed with AttributeError on SecretStr.strip())
    await svc.verify_internal_request(
        raw_body=raw_body,
        timestamp_header=ts,
        nonce_header=nonce,
        signature_header=sig,
    )

    # Replaying the exact same nonce MUST fail with 401
    with pytest.raises(AuthenticationError):
        await svc.verify_internal_request(
            raw_body=raw_body,
            timestamp_header=ts,
            nonce_header=nonce,
            signature_header=sig,
        )

    # Tampered body MUST fail HMAC verification
    with pytest.raises(AuthenticationError):
        await svc.verify_internal_request(
            raw_body=b'{"max_connectors": 99}',
            timestamp_header=ts,
            nonce_header="nonce_" + "b" * 24,
            signature_header=sig,
        )


# ---------------------------------------------------------------------------
# 9. Collector Tenant-Bound AAD Encryption & Trusted mTLS Proxy Secret
# ---------------------------------------------------------------------------
def test_collector_mtls_requires_trusted_proxy_secret_when_configured() -> None:
    settings = _test_settings(trusted_mtls_proxy_secret=SecretStr("edge-proxy-shared-secret"))
    from app.core.rate_limit import AuthRateLimiter

    svc = CollectorService(
        collector_repo=MagicMock(),
        connector_repo=MagicMock(),
        iam_repo=MagicMock(),
        audit_repo=MagicMock(),
        encryption_service=CredentialEncryptionService.from_settings(settings),
        rate_limiter=AuthRateLimiter(redis_client=None),
        settings=settings,
    )
    collector = Collector(
        id=uuid4(),
        tenant_id=uuid4(),
        owner_group_id=uuid4(),
        name="prod-collector",
        mtls_cert_sha256="a" * 64,
    )

    # Client spoofing X-Client-Cert-SHA256 without trusted proxy secret MUST be blocked
    with pytest.raises(KavachError) as exc_info:
        svc._verify_optional_mtls(collector, "a" * 64, proxy_auth_header=None)
    assert exc_info.value.status_code == 403

    # Valid proxy secret + matching fingerprint passes
    svc._verify_optional_mtls(collector, "a" * 64, proxy_auth_header="edge-proxy-shared-secret")

    # Machine service methods accept proxy_auth_header so FastAPI routes enforce edge proxy trust end-to-end
    import inspect

    assert "proxy_auth_header" in inspect.signature(svc.enroll).parameters
    assert "proxy_auth_header" in inspect.signature(svc._authenticate_signed_request).parameters
    assert "proxy_auth_header" in inspect.signature(svc.ingest_signed_batch).parameters
    assert "proxy_auth_header" in inspect.signature(svc.ingest_signed_scan).parameters


# ---------------------------------------------------------------------------
# 10. Dual Per-Tenant & Per-IP Rate Limiting + Untrusted X-Forwarded-For Ignored
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_rate_limit_isolates_tenants_and_ignores_spoofed_xff() -> None:
    settings = _test_settings(trust_proxy_headers=False)
    req = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/api/v1/findings",
            "client": ("203.0.113.10", 12345),
            "headers": [(b"x-forwarded-for", b"198.51.100.99")],
        }
    )
    # Spoofed X-Forwarded-For MUST be ignored when trust_proxy_headers=False
    assert extract_client_ip(req, settings) == "203.0.113.10"

    limiter = AuthRateLimiter(redis_client=None)
    tenant_a = uuid4()
    tenant_b = uuid4()

    # Exhaust Tenant A's bucket (limit=2)
    await limiter.check(
        key="scope:findings_read", tenant_id=tenant_a, max_requests=2, window_seconds=60
    )
    await limiter.check(
        key="scope:findings_read", tenant_id=tenant_a, max_requests=2, window_seconds=60
    )
    with pytest.raises(RateLimitError):
        await limiter.check(
            key="scope:findings_read", tenant_id=tenant_a, max_requests=2, window_seconds=60
        )

    # Tenant B MUST NOT be starved by Tenant A
    await limiter.check(
        key="scope:findings_read", tenant_id=tenant_b, max_requests=2, window_seconds=60
    )
