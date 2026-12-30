from __future__ import annotations

import json
from collections.abc import AsyncIterator
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import ValidationError

from app.api.auth import get_auth_service, get_tenant_auth_service
from app.core.config import (
    ConfigurationError,
    Settings,
    parse_and_validate_cors_origins,
    validate_production_env,
)
from app.core.crypto import hash_password
from app.core.database import get_auth_db_session, get_tenant_db_session
from app.core.rate_limit import AuthRateLimiter, get_auth_rate_limiter
from app.core.security import Role, get_denial_audit_recorder
from app.main import create_app
from app.services.auth_service import AuthService
from app.tests.conftest import (
    FakeAuditRepository,
    FakeAuthRepository,
    FakeDomainMembership,
    FakeGroupMembership,
    FakeNotificationRepository,
    FakeSessionRepository,
    FakeUser,
    InMemoryStore,
)

PROD_FRONTEND_ORIGIN = "https://kavach.jyotirmoyb.com"
PROD_API_ORIGIN = "https://api.kavach.jyotirmoyb.com"
DISALLOWED_ORIGIN = "https://evil.example.com"


class _NoOpSession:
    async def commit(self) -> None:
        return None


def _build_trust_app() -> tuple[Any, Settings, InMemoryStore, FakeUser]:
    """Create a production-trust-configured FastAPI app backed by in-memory test repos."""
    store = InMemoryStore()
    tenant_id = uuid4()
    tenant = store.ensure_tenant(tenant_id, name="Kavach Prod Tenant", slug="kavach-prod")
    domain = store.ensure_default_domain(tenant.id)
    group_id = uuid4()

    user = FakeUser(
        id=uuid4(),
        tenant_id=tenant.id,
        role_record=store.roles[Role.ANALYST.value],
        email="trust.analyst@kavach.jyotirmoyb.com",
        full_name="Trust Analyst",
        password_hash=hash_password("KavachTrustPass#2026!"),
        domain_memberships=[
            FakeDomainMembership(
                tenant_id=tenant.id,
                domain_id=domain.id,
                user_id=uuid4(),
                role=Role.ANALYST.value,
            )
        ],
        group_memberships=[
            FakeGroupMembership(
                tenant_id=tenant.id,
                group_id=group_id,
                user_id=uuid4(),
                role=Role.REMEDIATOR.value,
            )
        ],
    )
    user.domain_memberships[0].user_id = user.id
    user.group_memberships[0].user_id = user.id
    store.users[user.id] = user

    settings = Settings(
        app_env="test",
        secret_key="prod-trust-test-secret-key-at-least-32-chars!!",
        database_url="postgresql+asyncpg://kavach_app:test@localhost:5432/kavach_test",
        redis_url="rediss://default:secret@example.upstash.io:6379",
        cors_origins=f"{PROD_FRONTEND_ORIGIN}/",
        frontend_url=f"{PROD_FRONTEND_ORIGIN}/",
        refresh_cookie_secure=True,
        refresh_cookie_samesite="lax",
        refresh_cookie_path="/api/v1/auth",
        auth_rate_limit_requests=100,
        tenant_api_rate_limit_requests=500,
    )

    app = create_app(settings=settings)
    auth_repo = FakeAuthRepository(store)
    audit_repo = FakeAuditRepository(store)
    session_repo = FakeSessionRepository(store)
    notif_repo = FakeNotificationRepository(store)
    limiter = AuthRateLimiter(redis_client=None)

    async def _override_db() -> AsyncIterator[_NoOpSession]:
        yield _NoOpSession()

    def _override_auth_service() -> AuthService:
        return AuthService(
            auth_repo=auth_repo,  # type: ignore[arg-type]
            audit_repo=audit_repo,  # type: ignore[arg-type]
            settings=settings,
            session_repo=session_repo,  # type: ignore[arg-type]
            notification_repo=notif_repo,  # type: ignore[arg-type]
        )

    async def _noop_denial_recorder(**_kwargs: Any) -> None:
        return None

    app.dependency_overrides[get_auth_db_session] = _override_db
    app.dependency_overrides[get_tenant_db_session] = _override_db
    app.dependency_overrides[get_auth_service] = _override_auth_service
    app.dependency_overrides[get_tenant_auth_service] = _override_auth_service
    app.dependency_overrides[get_auth_rate_limiter] = lambda: limiter
    app.dependency_overrides[get_denial_audit_recorder] = lambda: _noop_denial_recorder

    from app.core.config import get_settings

    app.dependency_overrides[get_settings] = lambda: settings
    return app, settings, store, user


def _parse_set_cookie_header(headers: Any, cookie_name: str) -> tuple[str, dict[str, str]]:
    """Extract raw Set-Cookie header line and lowercased attribute map for a cookie."""
    set_cookie_values = headers.get_list("set-cookie")
    matching = [raw for raw in set_cookie_values if raw.startswith(f"{cookie_name}=")]
    assert matching, f"Expected Set-Cookie for '{cookie_name}', found: {set_cookie_values}"
    raw_header = matching[-1]

    parts = [part.strip() for part in raw_header.split(";")]
    attrs: dict[str, str] = {}
    for segment in parts[1:]:
        if "=" in segment:
            k, v = segment.split("=", 1)
            attrs[k.strip().lower()] = v.strip()
        else:
            attrs[segment.lower()] = ""
    return raw_header, attrs


# ---------------------------------------------------------------------------
# 1. CORS preflight & disallowed origin enforcement
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cors_preflight_allows_production_frontend_origin_explicitly() -> None:
    app, _settings, _store, _user = _build_trust_app()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url=PROD_API_ORIGIN) as client:
        resp = await client.options(
            "/api/v1/auth/session",
            headers={
                "Origin": PROD_FRONTEND_ORIGIN,
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "Authorization, X-Request-ID, If-None-Match",
            },
        )

    assert resp.status_code == 200
    assert resp.headers.get("access-control-allow-origin") == PROD_FRONTEND_ORIGIN
    assert resp.headers.get("access-control-allow-origin") != "*"
    assert resp.headers.get("access-control-allow-credentials") == "true"

    allowed_methods = {
        m.strip().upper()
        for m in (resp.headers.get("access-control-allow-methods") or "").split(",")
        if m.strip()
    }
    assert "*" not in allowed_methods
    assert {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}.issubset(allowed_methods)

    allowed_headers = {
        h.strip().lower()
        for h in (resp.headers.get("access-control-allow-headers") or "").split(",")
        if h.strip()
    }
    assert "*" not in allowed_headers
    assert {"authorization", "x-request-id", "if-none-match"}.issubset(allowed_headers)

    # Security headers must also be present on preflight responses
    assert "max-age=" in (resp.headers.get("strict-transport-security") or "")
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("referrer-policy") == "strict-origin-when-cross-origin"


@pytest.mark.asyncio
async def test_cors_rejects_disallowed_origin_on_preflight_and_requests() -> None:
    app, _settings, _store, _user = _build_trust_app()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url=PROD_API_ORIGIN) as client:
        preflight = await client.options(
            "/api/v1/auth/refresh",
            headers={
                "Origin": DISALLOWED_ORIGIN,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type, X-Requested-With",
            },
        )
        assert preflight.status_code == 400
        assert "access-control-allow-origin" not in preflight.headers

        get_resp = await client.get(
            "/api/v1/auth/session",
            headers={"Origin": DISALLOWED_ORIGIN},
        )
        assert get_resp.status_code == 401
        assert "access-control-allow-origin" not in get_resp.headers


# ---------------------------------------------------------------------------
# 2. Refresh cookie attributes & rotation with reuse detection
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_refresh_cookie_attributes_are_host_only_secure_httponly_samesite_lax_auth_scoped() -> (
    None
):
    app, settings, _store, user = _build_trust_app()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url=PROD_API_ORIGIN) as client:
        login_resp = await client.post(
            "/api/v1/auth/login",
            headers={"Origin": PROD_FRONTEND_ORIGIN},
            json={
                "email": user.email,
                "password": "KavachTrustPass#2026!",
                "client_type": "web",
            },
        )

    assert login_resp.status_code == 200
    body = login_resp.json()
    assert body["access_token"]
    # Web login must NEVER leak the refresh token in the JSON response body
    assert body["refresh_token"] is None
    assert login_resp.headers.get("access-control-allow-origin") == PROD_FRONTEND_ORIGIN
    assert login_resp.headers.get("access-control-allow-credentials") == "true"

    raw_cookie, attrs = _parse_set_cookie_header(login_resp.headers, settings.refresh_cookie_name)
    assert "httponly" in attrs, f"Missing HttpOnly attribute: {raw_cookie}"
    assert "secure" in attrs, f"Missing Secure attribute: {raw_cookie}"
    assert attrs.get("samesite", "").lower() == "lax", f"Expected SameSite=Lax: {raw_cookie}"
    assert attrs.get("path") == "/api/v1/auth", f"Cookie path must be /api/v1/auth: {raw_cookie}"
    assert "domain" not in attrs, f"Refresh cookie must be host-only (no Domain): {raw_cookie}"
    assert int(attrs.get("max-age", "0")) > 0


@pytest.mark.asyncio
async def test_refresh_rotates_cookie_every_use_and_revokes_family_on_reuse() -> None:
    app, settings, _store, user = _build_trust_app()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url=PROD_API_ORIGIN) as client:
        login_resp = await client.post(
            "/api/v1/auth/login",
            headers={"Origin": PROD_FRONTEND_ORIGIN},
            json={
                "email": user.email,
                "password": "KavachTrustPass#2026!",
                "client_type": "web",
            },
        )
        assert login_resp.status_code == 200
        cookie_jar = SimpleCookie()
        raw_login_cookie, _ = _parse_set_cookie_header(
            login_resp.headers, settings.refresh_cookie_name
        )
        cookie_jar.load(raw_login_cookie)
        token_1 = cookie_jar[settings.refresh_cookie_name].value

        # Untrusted Origin must be rejected with 403 even if X-Requested-With is supplied
        evil_refresh = await client.post(
            "/api/v1/auth/refresh",
            headers={
                "Origin": DISALLOWED_ORIGIN,
                "X-Requested-With": "XMLHttpRequest",
            },
            cookies={settings.refresh_cookie_name: token_1},
        )
        assert evil_refresh.status_code == 403

        # Legitimate rotation from production frontend origin
        rot1 = await client.post(
            "/api/v1/auth/refresh",
            headers={
                "Origin": PROD_FRONTEND_ORIGIN,
                "X-Requested-With": "XMLHttpRequest",
            },
            cookies={settings.refresh_cookie_name: token_1},
        )
        assert rot1.status_code == 200
        rot1_body = rot1.json()
        assert rot1_body["access_token"]
        assert rot1_body["refresh_token"] is None

        raw_rot1_cookie, rot1_attrs = _parse_set_cookie_header(
            rot1.headers, settings.refresh_cookie_name
        )
        assert "httponly" in rot1_attrs
        assert "secure" in rot1_attrs
        assert rot1_attrs.get("samesite", "").lower() == "lax"
        assert rot1_attrs.get("path") == "/api/v1/auth"
        assert "domain" not in rot1_attrs

        cookie_jar_2 = SimpleCookie()
        cookie_jar_2.load(raw_rot1_cookie)
        token_2 = cookie_jar_2[settings.refresh_cookie_name].value
        assert token_2 != token_1

        # Replaying old token_1 triggers reuse detection and revokes the entire token family
        replay = await client.post(
            "/api/v1/auth/refresh",
            headers={
                "Origin": PROD_FRONTEND_ORIGIN,
                "X-Requested-With": "XMLHttpRequest",
            },
            cookies={settings.refresh_cookie_name: token_1},
        )
        assert replay.status_code == 401
        assert replay.json()["code"] == "TOKEN_REUSE_DETECTED"

        # Because the entire family was revoked on replay, token_2 must now fail as well
        after_reuse = await client.post(
            "/api/v1/auth/refresh",
            headers={
                "Origin": PROD_FRONTEND_ORIGIN,
                "X-Requested-With": "XMLHttpRequest",
            },
            cookies={settings.refresh_cookie_name: token_2},
        )
        assert after_reuse.status_code == 401


# ---------------------------------------------------------------------------
# 3. GET /api/v1/auth/session endpoint & API security headers
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_auth_session_returns_user_tenant_roles_etag_and_security_headers() -> None:
    app, _settings, _store, user = _build_trust_app()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url=PROD_API_ORIGIN) as client:
        unauth = await client.get(
            "/api/v1/auth/session",
            headers={"Origin": PROD_FRONTEND_ORIGIN},
        )
        assert unauth.status_code == 401
        assert "max-age=" in (unauth.headers.get("strict-transport-security") or "")
        assert unauth.headers.get("x-content-type-options") == "nosniff"
        assert unauth.headers.get("referrer-policy") == "strict-origin-when-cross-origin"

        login_resp = await client.post(
            "/api/v1/auth/login",
            headers={"Origin": PROD_FRONTEND_ORIGIN},
            json={
                "email": user.email,
                "password": "KavachTrustPass#2026!",
                "client_type": "web",
            },
        )
        access_token = login_resp.json()["access_token"]

        session_resp = await client.get(
            "/api/v1/auth/session",
            headers={
                "Origin": PROD_FRONTEND_ORIGIN,
                "Authorization": f"Bearer {access_token}",
            },
        )
        assert session_resp.status_code == 200
        assert session_resp.headers.get("access-control-allow-origin") == PROD_FRONTEND_ORIGIN
        assert session_resp.headers.get("strict-transport-security") == (
            "max-age=63072000; includeSubDomains; preload"
        )
        assert session_resp.headers.get("x-content-type-options") == "nosniff"
        assert session_resp.headers.get("referrer-policy") == "strict-origin-when-cross-origin"

        data = session_resp.json()
        assert data["authenticated"] is True
        assert data["user"]["email"] == user.email
        assert data["tenant"]["id"] == str(user.tenant_id)
        assert data["tenant"]["slug"] == "kavach-prod"
        assert data["tenant"]["name"] == "Kavach Prod Tenant"
        assert data["tenant"]["is_active"] is True
        assert data["role"] == "analyst"
        assert set(data["roles"]) == {"analyst", "remediator"}

        etag = session_resp.headers.get("etag")
        assert etag
        not_modified = await client.get(
            "/api/v1/auth/session",
            headers={
                "Origin": PROD_FRONTEND_ORIGIN,
                "Authorization": f"Bearer {access_token}",
                "If-None-Match": etag,
            },
        )
        assert not_modified.status_code == 304


# ---------------------------------------------------------------------------
# 4. Production configuration & frontend vercel.json verification
# ---------------------------------------------------------------------------


def test_cors_and_frontend_url_validation_rejects_wildcards_and_insecure_production_config() -> (
    None
):
    assert parse_and_validate_cors_origins(
        "https://kavach.jyotirmoyb.com/ , https://admin.kavach.jyotirmoyb.com/"
    ) == ["https://kavach.jyotirmoyb.com", "https://admin.kavach.jyotirmoyb.com"]

    with pytest.raises(ValueError, match="Wildcard"):
        parse_and_validate_cors_origins("*")

    with pytest.raises(ValueError, match="Wildcard"):
        parse_and_validate_cors_origins("https://*.jyotirmoyb.com")

    with pytest.raises(ValidationError):
        Settings(
            app_env="test",
            secret_key="prod-trust-test-secret-key-at-least-32-chars!!",
            database_url="postgresql+asyncpg://kavach_app:test@localhost:5432/kavach_test",
            cors_origins="*",
        )

    with pytest.raises(ConfigurationError) as exc_info:
        validate_production_env(
            {
                "APP_ENV": "production",
                "SECRET_KEY": "a" * 48,
                "ENCRYPTION_KEY": "k1:" + "b" * 48,
                "DATABASE_URL": "postgresql://kavach_app:secret@ep.neon.tech/neondb?sslmode=require",
                "REDIS_URL": "rediss://default:secret@example.upstash.io:6379",
                "CORS_ORIGINS": "http://kavach.jyotirmoyb.com",
                "FRONTEND_URL": "http://kavach.jyotirmoyb.com",
                "REFRESH_COOKIE_SECURE": "false",
                "REFRESH_COOKIE_SAMESITE": "none",
                "REFRESH_COOKIE_PATH": "/",
            }
        )
    err_text = str(exc_info.value)
    assert "CORS_ORIGINS" in err_text
    assert "FRONTEND_URL" in err_text
    assert "REFRESH_COOKIE_SECURE" in err_text
    assert "REFRESH_COOKIE_SAMESITE" in err_text
    assert "REFRESH_COOKIE_PATH" in err_text


def test_frontend_vercel_json_defines_strict_csp_security_headers_and_spa_rewrite() -> None:
    vercel_path = Path(__file__).resolve().parents[3] / "frontend" / "vercel.json"
    assert vercel_path.exists(), f"Missing {vercel_path}"
    config = json.loads(vercel_path.read_text(encoding="utf-8"))

    rewrites = config.get("rewrites", [])
    assert {"source": "/(.*)", "destination": "/index.html"} in rewrites

    header_rules = {rule["source"]: rule["headers"] for rule in config.get("headers", [])}
    root_headers = {h["key"].lower(): h["value"] for h in header_rules["/(.*)"]}

    csp = root_headers["content-security-policy"]
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "'unsafe-eval'" not in csp
    assert "connect-src 'self' https://api.kavach.jyotirmoyb.com" in csp
    assert "frame-ancestors 'none'" in csp
    assert "object-src 'none'" in csp
    assert "max-age=" in root_headers["strict-transport-security"]
    assert root_headers["x-content-type-options"] == "nosniff"
    assert root_headers["referrer-policy"] == "strict-origin-when-cross-origin"


def test_unhandled_exception_middleware_wraps_acting_audit_inside_cors() -> None:
    app, _settings, _store, _user = _build_trust_app()
    names = [m.cls.__name__ for m in app.user_middleware]
    # Starlette stores middleware outermost-first (index 0 runs last on add_middleware, outermost on request)
    assert names.index("CORSMiddleware") < names.index("UnhandledExceptionMiddleware")
    assert names.index("UnhandledExceptionMiddleware") < names.index("RequestBodyLimitMiddleware")
    assert names.index("UnhandledExceptionMiddleware") < names.index("ApiVersionMiddleware")
    assert names.index("UnhandledExceptionMiddleware") < names.index("ActingAuditMiddleware")
