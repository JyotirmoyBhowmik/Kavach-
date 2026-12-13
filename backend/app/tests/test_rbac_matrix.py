from __future__ import annotations

from uuid import UUID

import pytest
from httpx import AsyncClient

from app.core.config import Settings
from app.core.security import Role
from app.tests.conftest import InMemoryStore, auth_headers_for, seed_team, seed_user


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("role", "expected_status"),
    [
        (Role.ADMIN, 200),
        (Role.ANALYST, 200),
        (Role.REMEDIATOR, 200),
        (Role.AUDITOR, 200),
        (Role.EXECUTIVE, 403),
    ],
)
async def test_list_users_rbac_matrix(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
    role: Role,
    expected_status: int,
) -> None:
    team_a = seed_team(store, organization_id=org_id, name="Platform", slug="platform")
    caller = seed_user(
        store,
        organization_id=org_id,
        role=role,
        email=f"{role.value}@acme.sec",
        team_ids=(team_a.id,),
    )

    resp = await client.get("/api/v1/users", headers=auth_headers_for(caller, test_settings))
    assert resp.status_code == expected_status
    if expected_status == 403:
        assert any(
            ev.action == "permission.denied" and ev.actor_user_id == caller.id
            for ev in store.audit_logs
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("role", "expected_status"),
    [
        (Role.ADMIN, 201),
        (Role.ANALYST, 403),
        (Role.REMEDIATOR, 403),
        (Role.AUDITOR, 403),
        (Role.EXECUTIVE, 403),
    ],
)
async def test_create_user_rbac_matrix(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
    role: Role,
    expected_status: int,
) -> None:
    caller = seed_user(store, organization_id=org_id, role=role, email=f"{role.value}@acme.sec")

    resp = await client.post(
        "/api/v1/users",
        headers=auth_headers_for(caller, test_settings),
        json={
            "email": "new.member@acme.sec",
            "full_name": "New Member",
            "password": "StrongPassword!2026",
            "role": "remediator",
            "team_ids": [],
        },
    )
    assert resp.status_code == expected_status
    if expected_status == 403:
        assert any(ev.action == "permission.denied" for ev in store.audit_logs)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("role", "expected_status"),
    [
        (Role.ADMIN, 200),
        (Role.ANALYST, 403),
        (Role.REMEDIATOR, 403),
        (Role.AUDITOR, 403),
        (Role.EXECUTIVE, 403),
    ],
)
async def test_update_user_role_rbac_and_audit(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
    role: Role,
    expected_status: int,
) -> None:
    caller = seed_user(store, organization_id=org_id, role=role, email=f"{role.value}@acme.sec")
    target = seed_user(store, organization_id=org_id, role=Role.REMEDIATOR, email="target@acme.sec")

    resp = await client.patch(
        f"/api/v1/users/{target.id}/role",
        headers=auth_headers_for(caller, test_settings),
        json={"role": "analyst"},
    )
    assert resp.status_code == expected_status
    if expected_status == 200:
        assert resp.json()["role"] == "analyst"
        assert any(
            ev.action == "user.role.changed"
            and ev.details.get("previous_role") == "remediator"
            and ev.details.get("new_role") == "analyst"
            for ev in store.audit_logs
        )
    else:
        assert any(ev.action == "permission.denied" for ev in store.audit_logs)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("role", "expected_status"),
    [
        (Role.ADMIN, 200),
        (Role.ANALYST, 403),
        (Role.REMEDIATOR, 403),
        (Role.AUDITOR, 200),
        (Role.EXECUTIVE, 403),
    ],
)
async def test_audit_logs_rbac_matrix(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
    role: Role,
    expected_status: int,
) -> None:
    caller = seed_user(store, organization_id=org_id, role=role, email=f"{role.value}@acme.sec")

    resp = await client.get("/api/v1/audit-logs", headers=auth_headers_for(caller, test_settings))
    assert resp.status_code == expected_status


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("role", "expected_status"),
    [
        (Role.ADMIN, 200),
        (Role.AUDITOR, 200),
        (Role.ANALYST, 403),
        (Role.REMEDIATOR, 403),
        (Role.EXECUTIVE, 403),
    ],
)
async def test_team_object_level_authorization_prevents_cross_team_idor(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
    role: Role,
    expected_status: int,
) -> None:
    team_own = seed_team(store, organization_id=org_id, name="Platform", slug="platform")
    team_other = seed_team(store, organization_id=org_id, name="Payments", slug="payments")
    caller = seed_user(
        store,
        organization_id=org_id,
        role=role,
        email=f"{role.value}@acme.sec",
        team_ids=(team_own.id,),
    )

    resp = await client.get(
        f"/api/v1/teams/{team_other.id}",
        headers=auth_headers_for(caller, test_settings),
    )
    assert resp.status_code == expected_status
    if expected_status == 403:
        assert any(ev.action == "permission.denied" for ev in store.audit_logs)


@pytest.mark.asyncio
async def test_cross_organization_idor_blocked_even_for_admin(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    other_org_id: UUID,
    test_settings: Settings,
) -> None:
    admin = seed_user(store, organization_id=org_id, role=Role.ADMIN, email="admin@org-a.sec")
    foreign_user = seed_user(
        store,
        organization_id=other_org_id,
        role=Role.REMEDIATOR,
        email="victim@org-b.sec",
    )

    resp = await client.patch(
        f"/api/v1/users/{foreign_user.id}/role",
        headers=auth_headers_for(admin, test_settings),
        json={"role": "admin"},
    )
    assert resp.status_code == 403
    assert any(
        ev.action == "permission.denied"
        and ev.details.get("reason") == "cross_organization_idor"
        for ev in store.audit_logs
    )


@pytest.mark.asyncio
async def test_create_user_validation_rejects_weak_password(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
) -> None:
    admin = seed_user(store, organization_id=org_id, role=Role.ADMIN, email="admin@acme.sec")

    resp = await client.post(
        "/api/v1/users",
        headers=auth_headers_for(admin, test_settings),
        json={
            "email": "weak@acme.sec",
            "full_name": "Weak Pass",
            "password": "password123",
            "role": "analyst",
        },
    )
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "VALIDATION_ERROR"


@pytest.mark.asyncio
async def test_unauthenticated_requests_return_401(client: AsyncClient) -> None:
    for method, path in (
        ("GET", "/api/v1/auth/me"),
        ("GET", "/api/v1/users"),
        ("GET", "/api/v1/teams"),
        ("GET", "/api/v1/audit-logs"),
    ):
        resp = await client.request(method, path)
        assert resp.status_code == 401
        assert resp.json()["error"]["code"] == "AUTHENTICATION_REQUIRED"
