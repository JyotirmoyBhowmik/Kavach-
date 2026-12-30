from __future__ import annotations

from uuid import UUID

import pyotp
import pytest
from httpx import AsyncClient

from app.core.config import Settings
from app.core.rate_limit import AuthRateLimiter
from app.core.security import Role
from app.tests.conftest import InMemoryStore, auth_headers_for, seed_user


@pytest.mark.asyncio
async def test_login_issues_jwt_and_httponly_refresh_cookie_and_logs_audit(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
) -> None:
    user = seed_user(store, organization_id=org_id, role=Role.ANALYST, email="analyst@acme.sec")

    resp = await client.post(
        "/api/v1/auth/login",
        json={"email": user.email, "password": "KavachStrong!2026"},
    )

    assert resp.status_code == 200
    body = resp.json()
    assert body["mfa_required"] is False
    assert body["access_token"]
    assert body["expires_in"] == test_settings.access_token_expire_minutes * 60
    assert body["user"]["role"] == "analyst"

    set_cookie = resp.headers.get("set-cookie", "")
    assert "kavach_refresh_token=" in set_cookie
    assert "HttpOnly" in set_cookie

    assert any(
        ev.action == "auth.login.succeeded" and ev.actor_user_id == user.id
        for ev in store.audit_logs
    )


@pytest.mark.asyncio
async def test_refresh_token_rotation_and_reuse_detection_revokes_family(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
) -> None:
    user = seed_user(store, organization_id=org_id, role=Role.ADMIN, email="admin@acme.sec")
    login_resp = await client.post(
        "/api/v1/auth/login",
        json={"email": user.email, "password": "KavachStrong!2026"},
    )
    assert login_resp.status_code == 200
    first_cookie = login_resp.cookies["kavach_refresh_token"]
    csrf_cookie = login_resp.cookies.get("kavach_csrf_token")
    csrf_headers = {"X-Requested-With": "XMLHttpRequest"}
    if csrf_cookie:
        csrf_headers["X-CSRF-Token"] = csrf_cookie

    # Missing CSRF header/origin must be rejected with 403
    csrf_resp = await client.post(
        "/api/v1/auth/refresh",
        cookies={"kavach_refresh_token": first_cookie},
    )
    assert csrf_resp.status_code == 403

    # Valid refresh rotates the cookie
    rot_resp = await client.post(
        "/api/v1/auth/refresh",
        cookies=dict(login_resp.cookies),
        headers=csrf_headers,
    )
    assert rot_resp.status_code == 200
    second_cookie = rot_resp.cookies["kavach_refresh_token"]
    assert second_cookie != first_cookie

    # Replaying the rotated first cookie must fail (401) and revoke the entire token family
    replay_cookies = {"kavach_refresh_token": first_cookie}
    if csrf_cookie:
        replay_cookies["kavach_csrf_token"] = csrf_cookie
    replay_resp = await client.post(
        "/api/v1/auth/refresh",
        cookies=replay_cookies,
        headers=csrf_headers,
    )
    assert replay_resp.status_code == 401
    assert any(ev.action == "auth.refresh.reuse_detected" for ev in store.audit_logs)

    # Even the previously valid second cookie is now revoked
    after_revoke = await client.post(
        "/api/v1/auth/refresh",
        cookies={"kavach_refresh_token": second_cookie},
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    assert after_revoke.status_code == 401


@pytest.mark.asyncio
async def test_totp_mfa_enrollment_verify_and_single_use_recovery_code(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
) -> None:
    user = seed_user(store, organization_id=org_id, role=Role.REMEDIATOR, email="mfa@acme.sec")
    headers = auth_headers_for(user, test_settings)

    # 1. Start enrollment
    enroll_resp = await client.post("/api/v1/auth/mfa/enroll", headers=headers)
    assert enroll_resp.status_code == 200
    enroll_data = enroll_resp.json()
    secret = enroll_data["secret"]
    recovery_codes: list[str] = enroll_data["recovery_codes"]
    assert enroll_data["provisioning_uri"].startswith("otpauth://totp/")
    assert len(recovery_codes) == 8

    # 2. Confirm with invalid code fails
    bad_confirm = await client.post(
        "/api/v1/auth/mfa/confirm",
        headers=headers,
        json={"code": "000000"},
    )
    assert bad_confirm.status_code == 401

    # 3. Confirm with valid TOTP activates MFA
    valid_code = pyotp.TOTP(secret).now()
    confirm_resp = await client.post(
        "/api/v1/auth/mfa/confirm",
        headers=headers,
        json={"code": valid_code},
    )
    assert confirm_resp.status_code == 200
    assert confirm_resp.json()["mfa_enabled"] is True

    # 4. Subsequent login returns MFA challenge instead of access token
    challenge_resp = await client.post(
        "/api/v1/auth/login",
        json={"email": user.email, "password": "KavachStrong!2026"},
    )
    assert challenge_resp.status_code == 200
    challenge_data = challenge_resp.json()
    assert challenge_data["mfa_required"] is True
    assert challenge_data["access_token"] is None
    challenge_token = challenge_data["mfa_challenge_token"]

    # 5. Complete MFA step with a valid TOTP code
    totp_verify = await client.post(
        "/api/v1/auth/mfa/verify",
        json={"mfa_challenge_token": challenge_token, "code": pyotp.TOTP(secret).now()},
    )
    assert totp_verify.status_code == 200
    assert totp_verify.json()["access_token"]

    # 6. Complete a second login using a single-use recovery code
    challenge_resp_2 = await client.post(
        "/api/v1/auth/login",
        json={"email": user.email, "password": "KavachStrong!2026"},
    )
    challenge_token_2 = challenge_resp_2.json()["mfa_challenge_token"]
    recovery_verify = await client.post(
        "/api/v1/auth/mfa/verify",
        json={"mfa_challenge_token": challenge_token_2, "code": recovery_codes[0]},
    )
    assert recovery_verify.status_code == 200
    assert recovery_verify.json()["access_token"]

    # 7. Reusing the burned recovery code must be rejected
    replay_recovery = await client.post(
        "/api/v1/auth/mfa/verify",
        json={"mfa_challenge_token": challenge_token_2, "code": recovery_codes[0]},
    )
    assert replay_recovery.status_code == 401


@pytest.mark.asyncio
async def test_account_lockout_after_repeated_failed_logins(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
) -> None:
    user = seed_user(store, organization_id=org_id, role=Role.ANALYST, email="lock@acme.sec")

    for attempt in range(test_settings.max_failed_login_attempts - 1):
        resp = await client.post(
            "/api/v1/auth/login",
            json={"email": user.email, "password": f"WrongPass!{attempt}"},
        )
        assert resp.status_code == 401

    locked_resp = await client.post(
        "/api/v1/auth/login",
        json={"email": user.email, "password": "WrongPass!Final"},
    )
    assert locked_resp.status_code == 423
    assert locked_resp.json()["code"] == "ACCOUNT_LOCKED"
    assert "retry-after" in locked_resp.headers

    # Even the correct password is blocked while locked
    still_locked = await client.post(
        "/api/v1/auth/login",
        json={"email": user.email, "password": "KavachStrong!2026"},
    )
    assert still_locked.status_code == 423
    assert any(ev.action == "auth.login.locked" for ev in store.audit_logs)


@pytest.mark.asyncio
async def test_auth_endpoint_rate_limiting_returns_429(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
    rate_limiter: AuthRateLimiter,
) -> None:
    seed_user(store, organization_id=org_id, role=Role.AUDITOR, email="rl@acme.sec")
    original_limit = test_settings.auth_rate_limit_requests
    test_settings.auth_rate_limit_requests = 2
    rate_limiter.reset_memory()
    try:
        r1 = await client.post(
            "/api/v1/auth/login",
            json={"email": "rl@acme.sec", "password": "WrongPassword!1"},
        )
        r2 = await client.post(
            "/api/v1/auth/login",
            json={"email": "rl@acme.sec", "password": "WrongPassword!2"},
        )
        r3 = await client.post(
            "/api/v1/auth/login",
            json={"email": "rl@acme.sec", "password": "WrongPassword!3"},
        )
        assert r1.status_code == 401
        assert r2.status_code == 401
        assert r3.status_code == 429
        assert r3.json()["code"] == "RATE_LIMIT_EXCEEDED"
        assert "retry-after" in r3.headers
    finally:
        test_settings.auth_rate_limit_requests = original_limit
        rate_limiter.reset_memory()
