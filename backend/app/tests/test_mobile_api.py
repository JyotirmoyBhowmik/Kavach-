from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from uuid import UUID

import pytest
from fastapi import FastAPI
from httpx import AsyncClient

from app.api.auth import get_oidc_pkce_service
from app.core.config import Settings
from app.core.crypto import compute_pkce_s256_challenge, validate_external_https_url
from app.core.errors import ErrorCode, KavachError
from app.core.middleware import API_VERSION_HEADER
from app.core.security import Role
from app.services.auth_service import AuthService
from app.services.oidc_pkce_service import OidcPkceService
from app.tests.conftest import (
    FakeAuditRepository,
    FakeAuthRepository,
    FakeNotificationRepository,
    FakeOidcIdTokenVerifier,
    FakeOidcTokenExchanger,
    FakeSessionRepository,
    InMemoryStore,
    auth_headers_for,
    seed_asset,
    seed_group,
    seed_user,
)


def _configure_oidc_pkce_override(
    app: FastAPI,
    *,
    store: InMemoryStore,
    base_settings: Settings,
    id_claims: dict[str, object],
) -> tuple[FakeOidcTokenExchanger, Settings]:
    oidc_settings = base_settings.model_copy(
        update={
            "oidc_issuer_url": "https://idp.kavach.example.com",
            "oidc_client_id": "kavach-mobile-client",
            "oidc_jwks_url": "https://idp.kavach.example.com/.well-known/jwks.json",
            "oidc_authorize_url": "https://idp.kavach.example.com/oauth2/authorize",
            "oidc_token_url": "https://idp.kavach.example.com/oauth2/token",
            "oidc_redirect_uris": [
                "kavach://auth/callback",
                "https://kavach.jyotirmoyb.com/auth/callback",
            ],
        }
    )
    auth_repo = FakeAuthRepository(store)
    audit_repo = FakeAuditRepository(store)
    session_repo = FakeSessionRepository(store)
    notification_repo = FakeNotificationRepository(store)
    auth_svc = AuthService(
        auth_repo=auth_repo,  # type: ignore[arg-type]
        audit_repo=audit_repo,  # type: ignore[arg-type]
        settings=oidc_settings,
        session_repo=session_repo,  # type: ignore[arg-type]
        notification_repo=notification_repo,  # type: ignore[arg-type]
    )
    exchanger = FakeOidcTokenExchanger()
    verifier = FakeOidcIdTokenVerifier(claims=id_claims)
    pkce_svc = OidcPkceService(
        auth_repo=auth_repo,  # type: ignore[arg-type]
        audit_repo=audit_repo,  # type: ignore[arg-type]
        auth_service=auth_svc,
        settings=oidc_settings,
        token_exchanger=exchanger,
        id_token_verifier=verifier,
    )
    app.dependency_overrides[get_oidc_pkce_service] = lambda: pkce_svc
    return exchanger, oidc_settings


# ---------------------------------------------------------------------------
# 1. Dual Web (httpOnly cookie) & Mobile (response body) Auth + Reuse Detection
# ---------------------------------------------------------------------------
@pytest.mark.anyio
async def test_web_vs_mobile_login_refresh_and_reuse_detection(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
) -> None:
    user = seed_user(
        store,
        tenant_id=org_id,
        role=Role.ANALYST,
        email="mobile.analyst@alpha.example.com",
        password="KavachStrong!2026",
    )

    # Web login sets HttpOnly cookie and NEVER leaks refresh_token in the JSON body
    web_resp = await client.post(
        "/api/v1/auth/login",
        json={
            "email": user.email,
            "password": "KavachStrong!2026",
            "tenant_slug": "tenant-alpha",
            "client_type": "web",
        },
    )
    assert web_resp.status_code == 200
    assert web_resp.headers[API_VERSION_HEADER] == test_settings.api_version
    web_body = web_resp.json()
    assert web_body["access_token"]
    assert web_body["refresh_token"] is None
    assert web_body["session_id"] is not None
    assert test_settings.refresh_cookie_name in web_resp.cookies

    # Web cookie refresh without Origin / X-Requested-With is rejected by CSRF protection
    csrf_fail = await client.post("/api/v1/auth/refresh")
    assert csrf_fail.status_code == 403
    assert csrf_fail.json()["code"] == ErrorCode.FORBIDDEN

    # Mobile login returns refresh_token in JSON body and sets NO refresh cookie
    client.cookies.clear()
    mobile_resp = await client.post(
        "/api/v1/auth/login",
        json={
            "email": user.email,
            "password": "KavachStrong!2026",
            "tenant_slug": "tenant-alpha",
            "client_type": "mobile",
            "device_name": "iPhone 16 Pro",
            "device_os": "iOS 19.2",
            "app_version": "1.0.0",
        },
    )
    assert mobile_resp.status_code == 200
    assert "set-cookie" not in {k.lower() for k in mobile_resp.headers}
    mobile_body = mobile_resp.json()
    refresh_v1 = mobile_body["refresh_token"]
    mobile_session_id = mobile_body["session_id"]
    assert refresh_v1
    assert mobile_session_id

    # Register a push token bound to this mobile device session
    mobile_headers = {"Authorization": f"Bearer {mobile_body['access_token']}"}
    push_resp = await client.post(
        "/api/v1/notifications/push-tokens",
        headers=mobile_headers,
        json={
            "platform": "ios",
            "provider": "apns",
            "token": "apns-device-token-abcdef1234567890",
            "device_session_id": mobile_session_id,
            "device_name": "iPhone 16 Pro",
        },
    )
    assert push_resp.status_code == 201

    # Mobile refresh works via JSON body without browser CSRF headers and rotates token
    rot_resp = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_v1, "app_version": "1.0.1"},
    )
    assert rot_resp.status_code == 200
    assert "set-cookie" not in {k.lower() for k in rot_resp.headers}
    rot_body = rot_resp.json()
    refresh_v2 = rot_body["refresh_token"]
    assert refresh_v2 and refresh_v2 != refresh_v1
    assert rot_body["session_id"] == mobile_session_id

    # Replaying refresh_v1 triggers reuse detection -> 401 TOKEN_REUSE_DETECTED, revokes family + session + push tokens
    replay_resp = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_v1},
    )
    assert replay_resp.status_code == 401
    assert replay_resp.json()["code"] == ErrorCode.TOKEN_REUSE_DETECTED

    # Even the newer rotated token refresh_v2 is now revoked
    after_replay = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_v2},
    )
    assert after_replay.status_code == 401

    # Device session is revoked and linked push token was deactivated
    sess_record = store.device_sessions[UUID(mobile_session_id)]
    assert sess_record.revoked_at is not None
    assert sess_record.revoked_reason == "token_reuse_detected"
    active_tokens = await client.get("/api/v1/notifications/push-tokens", headers=mobile_headers)
    assert active_tokens.status_code == 200
    assert active_tokens.json()["total"] == 0


@pytest.mark.anyio
async def test_mobile_logout_revokes_session_without_cookies(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
) -> None:
    user = seed_user(
        store, tenant_id=org_id, role=Role.REMEDIATOR, email="mob.logout@alpha.example.com"
    )
    login_resp = await client.post(
        "/api/v1/auth/login",
        headers={"X-Client-Type": "mobile", "X-Device-Name": "Pixel 9"},
        json={"email": user.email, "password": "KavachStrong!2026"},
    )
    assert login_resp.status_code == 200
    refresh_token = login_resp.json()["refresh_token"]
    assert refresh_token

    logout_resp = await client.post(
        "/api/v1/auth/logout",
        json={"refresh_token": refresh_token},
    )
    assert logout_resp.status_code == 200
    assert logout_resp.json()["revoked"] is True
    assert "set-cookie" not in {k.lower() for k in logout_resp.headers}

    # Refresh after logout fails
    refresh_after = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_token},
    )
    assert refresh_after.status_code == 401


# ---------------------------------------------------------------------------
# 2. OIDC Authorization Code Flow with PKCE (S256)
# ---------------------------------------------------------------------------
@pytest.mark.anyio
async def test_oidc_pkce_unconfigured_returns_503(client: AsyncClient) -> None:
    verifier = "a" * 64
    challenge = compute_pkce_s256_challenge(verifier)
    resp = await client.post(
        "/api/v1/auth/oidc/pkce/start",
        json={
            "tenant_slug": "tenant-alpha",
            "redirect_uri": "kavach://auth/callback",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "client_type": "mobile",
        },
    )
    assert resp.status_code == 503
    assert resp.json()["code"] == ErrorCode.OIDC_NOT_CONFIGURED


@pytest.mark.anyio
async def test_oidc_pkce_s256_happy_path_and_validation_failures(
    app: FastAPI,
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
) -> None:
    user = seed_user(
        store,
        tenant_id=org_id,
        role=Role.ANALYST,
        email="sso.mobile@alpha.example.com",
    )
    exchanger, _ = _configure_oidc_pkce_override(
        app,
        store=store,
        base_settings=test_settings,
        id_claims={
            "sub": "idp-sub-42",
            "email": user.email,
            "email_verified": True,
            "amr": ["mfa"],
        },
    )

    verifier = "kavach_pkce_verifier_with_high_entropy_0123456789abcdef_XYZ"
    challenge = compute_pkce_s256_challenge(verifier)

    # Unallowlisted redirect_uri is rejected
    bad_redirect = await client.post(
        "/api/v1/auth/oidc/pkce/start",
        json={
            "tenant_slug": "tenant-alpha",
            "redirect_uri": "https://evil.attacker.example/callback",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "client_type": "mobile",
        },
    )
    assert bad_redirect.status_code == 400
    assert bad_redirect.json()["code"] == ErrorCode.OIDC_REDIRECT_URI_INVALID

    # Start PKCE flow
    start_resp = await client.post(
        "/api/v1/auth/oidc/pkce/start",
        json={
            "tenant_slug": "tenant-alpha",
            "redirect_uri": "kavach://auth/callback",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "client_type": "mobile",
        },
    )
    assert start_resp.status_code == 200
    start_data = start_resp.json()
    parsed = urlparse(start_data["authorization_url"])
    qs = parse_qs(parsed.query)
    assert qs["code_challenge_method"] == ["S256"]
    assert qs["code_challenge"] == [challenge]
    assert qs["state"] == [start_data["state"]]
    assert qs["nonce"] == [start_data["nonce"]]

    # Wrong code_verifier is rejected BEFORE calling upstream token exchanger
    bad_verifier = await client.post(
        "/api/v1/auth/oidc/pkce/exchange",
        json={
            "code": "auth-code-123",
            "state": start_data["state"],
            "code_verifier": "wrong_verifier_with_valid_length_0123456789abcdef_0000",
            "redirect_uri": "kavach://auth/callback",
        },
    )
    assert bad_verifier.status_code == 400
    assert bad_verifier.json()["code"] == ErrorCode.OIDC_PKCE_INVALID
    assert len(exchanger.calls) == 0

    # Tampered state is rejected
    bad_state = await client.post(
        "/api/v1/auth/oidc/pkce/exchange",
        json={
            "code": "auth-code-123",
            "state": f"{start_data['state']}tampered",
            "code_verifier": verifier,
            "redirect_uri": "kavach://auth/callback",
        },
    )
    assert bad_state.status_code == 401
    assert bad_state.json()["code"] == ErrorCode.OIDC_PKCE_INVALID

    # Valid PKCE exchange issues Kavach access + mobile refresh token + device session
    exchange_resp = await client.post(
        "/api/v1/auth/oidc/pkce/exchange",
        json={
            "code": "auth-code-123",
            "state": start_data["state"],
            "code_verifier": verifier,
            "redirect_uri": "kavach://auth/callback",
            "device_name": "iPad Pro",
            "device_os": "iPadOS 19",
            "app_version": "1.2.0",
        },
    )
    assert exchange_resp.status_code == 200
    body = exchange_resp.json()
    assert body["access_token"]
    assert body["refresh_token"]
    assert body["session_id"]
    assert body["user"]["email"] == user.email
    assert body["user"]["auth_provider"] == "oidc"
    assert len(exchanger.calls) == 1


def test_ssrf_protection_blocks_private_and_http_oidc_urls() -> None:
    assert (
        validate_external_https_url("https://idp.example.com/token")
        == "https://idp.example.com/token"
    )
    for unsafe_url in (
        "http://idp.example.com/token",
        "https://localhost/token",
        "https://127.0.0.1/token",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.5/token",
        "https://keycloak.internal/token",
    ):
        with pytest.raises(KavachError):
            validate_external_https_url(unsafe_url)


# ---------------------------------------------------------------------------
# 3. Device Sessions List, Revoke, Revoke-Others & Cross-Tenant Isolation
# ---------------------------------------------------------------------------
@pytest.mark.anyio
async def test_device_sessions_list_revoke_and_isolation(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    other_org_id: UUID,
    test_settings: Settings,
) -> None:
    alice = seed_user(store, tenant_id=org_id, role=Role.ANALYST, email="alice@alpha.example.com")
    bob = seed_user(store, tenant_id=org_id, role=Role.ANALYST, email="bob@alpha.example.com")
    tenant_b_admin = seed_user(
        store, tenant_id=other_org_id, role=Role.TENANT_ADMIN, email="admin@beta.example.com"
    )

    # Create 3 mobile sessions for Alice with staggered timestamps
    sessions: list[tuple[str, str]] = []
    for idx in range(3):
        resp = await client.post(
            "/api/v1/auth/login",
            json={
                "email": alice.email,
                "password": "KavachStrong!2026",
                "client_type": "mobile",
                "device_name": f"Device-{idx}",
            },
        )
        assert resp.status_code == 200
        sid = resp.json()["session_id"]
        rt = resp.json()["refresh_token"]
        store.device_sessions[UUID(sid)].last_seen_at = datetime.now(UTC) + timedelta(
            seconds=idx * 5
        )
        sessions.append((sid, rt))

    alice_headers = auth_headers_for(alice, test_settings, store=store)
    bob_headers = auth_headers_for(bob, test_settings, store=store)
    beta_headers = auth_headers_for(tenant_b_admin, test_settings, store=store)

    # Cursor-paginated listing of Alice's sessions (limit=2 -> 2 pages, no duplicates)
    page1 = await client.get("/api/v1/sessions", params={"limit": 2}, headers=alice_headers)
    assert page1.status_code == 200
    assert page1.headers.get("etag")
    p1_data = page1.json()
    assert p1_data["total"] == 3
    assert len(p1_data["items"]) == 2
    assert p1_data["has_more"] is True
    assert p1_data["next_cursor"]

    page2 = await client.get(
        "/api/v1/sessions",
        params={"limit": 2, "cursor": p1_data["next_cursor"]},
        headers=alice_headers,
    )
    assert page2.status_code == 200
    p2_data = page2.json()
    assert len(p2_data["items"]) == 1
    assert p2_data["has_more"] is False
    assert p2_data["next_cursor"] is None
    seen_ids = {i["id"] for i in p1_data["items"]} | {i["id"] for i in p2_data["items"]}
    assert seen_ids == {s[0] for s in sessions}

    # Same-tenant other non-admin user cannot list or revoke Alice's sessions (403)
    bob_list = await client.get(
        "/api/v1/sessions", params={"user_id": str(alice.id)}, headers=bob_headers
    )
    assert bob_list.status_code == 403
    bob_del = await client.delete(f"/api/v1/sessions/{sessions[0][0]}", headers=bob_headers)
    assert bob_del.status_code == 403

    # Cross-tenant admin cannot see or revoke Tenant A sessions (404, no existence leak)
    beta_del = await client.delete(f"/api/v1/sessions/{sessions[0][0]}", headers=beta_headers)
    assert beta_del.status_code == 404

    # Alice revokes session 0 -> its refresh token immediately fails
    del_resp = await client.delete(f"/api/v1/sessions/{sessions[0][0]}", headers=alice_headers)
    assert del_resp.status_code == 200
    assert del_resp.json()["revoked"] is True
    ref_revoked = await client.post("/api/v1/auth/refresh", json={"refresh_token": sessions[0][1]})
    assert ref_revoked.status_code == 401

    # Alice revokes all other sessions while keeping session 2
    rev_others = await client.post(
        "/api/v1/sessions/revoke-others",
        headers=alice_headers,
        json={"keep_session_id": sessions[2][0]},
    )
    assert rev_others.status_code == 200
    assert rev_others.json()["revoked_count"] == 1
    assert rev_others.json()["revoked_session_ids"] == [sessions[1][0]]

    # Session 2 still refreshes cleanly
    ref_kept = await client.post("/api/v1/auth/refresh", json={"refresh_token": sessions[2][1]})
    assert ref_kept.status_code == 200


# ---------------------------------------------------------------------------
# 4. Push Tokens & Notification Preferences + Tenant Isolation
# ---------------------------------------------------------------------------
@pytest.mark.anyio
async def test_push_tokens_and_notification_preferences_lifecycle(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    other_org_id: UUID,
    test_settings: Settings,
) -> None:
    user_a = seed_user(store, tenant_id=org_id, role=Role.REMEDIATOR, email="rem@alpha.example.com")
    peer_a = seed_user(
        store, tenant_id=org_id, role=Role.REMEDIATOR, email="peer@alpha.example.com"
    )
    admin_b = seed_user(
        store, tenant_id=other_org_id, role=Role.TENANT_ADMIN, email="adm@beta.example.com"
    )

    headers_a = auth_headers_for(user_a, test_settings, store=store)
    headers_peer = auth_headers_for(peer_a, test_settings, store=store)
    headers_b = auth_headers_for(admin_b, test_settings, store=store)

    # Mismatched platform/provider fails validation (422)
    bad_pair = await client.post(
        "/api/v1/notifications/push-tokens",
        headers=headers_a,
        json={
            "platform": "ios",
            "provider": "web_push",
            "token": "invalid-pair-token-1234567890",
        },
    )
    assert bad_pair.status_code == 422

    # Register and upsert push token (raw token never echoed back)
    raw_token = "fcm-token-super-secret-value-9876543210"
    reg1 = await client.post(
        "/api/v1/notifications/push-tokens",
        headers=headers_a,
        json={
            "platform": "android",
            "provider": "fcm",
            "token": raw_token,
            "device_name": "Pixel 9 Pro",
            "app_version": "1.0.0",
        },
    )
    assert reg1.status_code == 201
    t1 = reg1.json()
    assert raw_token not in json.dumps(t1)
    assert t1["token_preview"].startswith("fcm-to")
    assert t1["token_preview"].endswith("3210")

    reg2 = await client.post(
        "/api/v1/notifications/push-tokens",
        headers=headers_a,
        json={
            "platform": "android",
            "provider": "fcm",
            "token": raw_token,
            "app_version": "1.1.0",
        },
    )
    assert reg2.status_code == 201
    assert reg2.json()["id"] == t1["id"]
    assert reg2.json()["app_version"] == "1.1.0"

    # Peer in same tenant gets 403; admin in tenant B gets 404
    assert (
        await client.delete(f"/api/v1/notifications/push-tokens/{t1['id']}", headers=headers_peer)
    ).status_code == 403
    assert (
        await client.delete(f"/api/v1/notifications/push-tokens/{t1['id']}", headers=headers_b)
    ).status_code == 404

    # Owner deletes push token
    deleted = await client.delete(
        f"/api/v1/notifications/push-tokens/{t1['id']}", headers=headers_a
    )
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True

    # Notification preferences default + ETag/304 + PATCH validation + cache invalidation
    pref1 = await client.get("/api/v1/notifications/preferences", headers=headers_a)
    assert pref1.status_code == 200
    pref_etag = pref1.headers["etag"]
    assert pref1.json()["digest_frequency"] == "realtime"

    pref_304 = await client.get(
        "/api/v1/notifications/preferences",
        headers={**headers_a, "If-None-Match": pref_etag},
    )
    assert pref_304.status_code == 304
    assert pref_304.headers["etag"] == pref_etag
    assert pref_304.headers["cache-control"] == "private, no-cache"
    assert pref_304.headers[API_VERSION_HEADER] == test_settings.api_version

    # Invalid timezone & half-set quiet hours fail with 422
    assert (
        await client.patch(
            "/api/v1/notifications/preferences",
            headers=headers_a,
            json={"timezone": "Mars/Olympus_Mons"},
        )
    ).status_code == 422
    assert (
        await client.patch(
            "/api/v1/notifications/preferences",
            headers=headers_a,
            json={"quiet_hours_start": "22:00"},
        )
    ).status_code == 422

    # Valid update changes ETag so old If-None-Match returns 200 OK
    updated = await client.patch(
        "/api/v1/notifications/preferences",
        headers=headers_a,
        json={
            "digest_frequency": "daily",
            "quiet_hours_start": "22:00",
            "quiet_hours_end": "07:00",
            "timezone": "Asia/Kolkata",
        },
    )
    assert updated.status_code == 200
    assert updated.json()["digest_frequency"] == "daily"
    assert updated.json()["timezone"] == "Asia/Kolkata"

    pref_after = await client.get(
        "/api/v1/notifications/preferences",
        headers={**headers_a, "If-None-Match": pref_etag},
    )
    assert pref_after.status_code == 200
    assert pref_after.headers["etag"] != pref_etag


# ---------------------------------------------------------------------------
# 5. Cursor Pagination, ETag/If-None-Match on Core Resources, & OpenAPI Spec
# ---------------------------------------------------------------------------
@pytest.mark.anyio
async def test_assets_cursor_pagination_etag_and_invalid_cursor(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
) -> None:
    grp = seed_group(store, tenant_id=org_id, name="Core", slug="core")
    admin = seed_user(
        store,
        tenant_id=org_id,
        role=Role.TENANT_ADMIN,
        email="admin@alpha.example.com",
        group_ids=(grp.id,),
    )
    headers = auth_headers_for(admin, test_settings, store=store)

    created_names = ["asset-a", "asset-b", "asset-c", "asset-d", "asset-e"]
    for idx, name in enumerate(created_names):
        asset = seed_asset(store, tenant_id=org_id, owner_group_id=grp.id, name=name)
        asset.updated_at = datetime.now(UTC) + timedelta(seconds=idx * 10)

    # Walk all pages via cursor with page_size=2
    collected: list[str] = []
    cursor: str | None = None
    first_etag: str | None = None
    for page_idx in range(5):
        params: dict[str, object] = {"page_size": 2, "sort_by": "updated_at", "sort_dir": "desc"}
        if cursor:
            params["cursor"] = cursor
        resp = await client.get("/api/v1/assets", params=params, headers=headers)
        assert resp.status_code == 200
        if page_idx == 0:
            first_etag = resp.headers["etag"]
        data = resp.json()
        collected.extend(item["name"] for item in data["items"])
        cursor = data["next_cursor"]
        if not data["has_more"]:
            assert cursor is None
            break
    assert collected == list(reversed(created_names))

    # ETag hit returns 304 Not Modified on /assets and /auth/me
    assert first_etag is not None
    assets_304 = await client.get(
        "/api/v1/assets",
        params={"page_size": 2, "sort_by": "updated_at", "sort_dir": "desc"},
        headers={**headers, "If-None-Match": first_etag},
    )
    assert assets_304.status_code == 304

    me1 = await client.get("/api/v1/auth/me", headers=headers)
    assert me1.status_code == 200
    me_304 = await client.get(
        "/api/v1/auth/me",
        headers={**headers, "If-None-Match": me1.headers["etag"]},
    )
    assert me_304.status_code == 304

    # Malformed cursor returns 400 INVALID_CURSOR
    bad_cursor = await client.get(
        "/api/v1/assets",
        params={"cursor": "!!!not-base64!!!"},
        headers=headers,
    )
    assert bad_cursor.status_code == 400
    assert bad_cursor.json()["code"] == ErrorCode.INVALID_CURSOR


def test_openapi_spec_is_deterministic_and_sdk_ready(app: FastAPI) -> None:
    schema_a = app.openapi()
    schema_b = app.openapi()
    assert json.dumps(schema_a, sort_keys=True) == json.dumps(schema_b, sort_keys=True)

    # Every route has a unique, clean camelCase operationId
    op_ids: list[str] = []
    for path_item in schema_a["paths"].values():
        for method, operation in path_item.items():
            if method in {"get", "post", "put", "patch", "delete"}:
                op_ids.append(operation["operationId"])
    assert len(op_ids) == len(set(op_ids))
    assert "listSessions" in op_ids
    assert "revokeSession" in op_ids
    assert "startOidcPkce" in op_ids
    assert "exchangeOidcPkce" in op_ids
    assert "registerPushToken" in op_ids
    assert "getNotificationPreferences" in op_ids

    # Canonical ErrorCode enum, ErrorEnvelope, and BearerAuth security scheme exist
    schemas = schema_a["components"]["schemas"]
    assert "ErrorCode" in schemas
    assert "TOKEN_REUSE_DETECTED" in schemas["ErrorCode"]["enum"]
    assert "INVALID_CURSOR" in schemas["ErrorCode"]["enum"]
    assert "ProblemDetails" in schemas
    assert "BearerAuth" in schema_a["components"]["securitySchemes"]


def test_mobile_migration_enables_forced_rls_and_app_role_grants() -> None:
    migration_path = (
        Path(__file__).resolve().parents[2]
        / "alembic"
        / "versions"
        / "0008_mobile_api_readiness.py"
    )
    source = migration_path.read_text(encoding="utf-8")
    assert 'revision = "0008_mobile_api_readiness"' in source
    assert 'down_revision = "0007_multi_tenancy_rls"' in source
    for table in ("device_sessions", "push_tokens", "notification_preferences"):
        assert f'"{table}"' in source
    assert "ENABLE ROW LEVEL SECURITY" in source
    assert "FORCE ROW LEVEL SECURITY" in source
    assert "kavach_app" in source
