from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse
from uuid import UUID, uuid4

import pytest
from httpx import AsyncClient

from app.core.config import Settings
from app.core.crypto import decode_jwt_token
from app.core.database import set_rls_context
from app.core.rate_limit import AuthRateLimiter
from app.core.security import Role
from app.tests.conftest import (
    InMemoryStore,
    auth_headers_for,
    seed_asset,
    seed_domain,
    seed_group,
    seed_user,
)

BACKEND_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = Path(__file__).parent / "fixtures" / "scans"
MIGRATION_0007_PATH = BACKEND_ROOT / "alembic" / "versions" / "0007_multi_tenancy_rls.py"


def _load_scan_fixture(name: str) -> bytes:
    return (FIXTURES_DIR / name).read_bytes()


# ---------------------------------------------------------------------------
# 1. Exhaustive Cross-Tenant Isolation Across Every Endpoint (Zero Enumeration)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_tenant_a_cannot_read_write_or_enumerate_tenant_b_via_every_endpoint(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    other_org_id: UUID,
    test_settings: Settings,
) -> None:
    # Seed Tenant A hierarchy & actors
    domain_a = seed_domain(store, tenant_id=org_id, name="Alpha BU", slug="alpha-bu")
    group_a = seed_group(
        store, tenant_id=org_id, domain_id=domain_a.id, name="Alpha Platform", slug="alpha-platform"
    )
    admin_a = seed_user(
        store,
        tenant_id=org_id,
        role=Role.TENANT_ADMIN,
        email="admin@alpha.sec",
        group_ids=(group_a.id,),
    )
    analyst_a = seed_user(
        store,
        tenant_id=org_id,
        role=Role.ANALYST,
        email="analyst@alpha.sec",
        group_ids=(group_a.id,),
    )
    remediator_a = seed_user(
        store,
        tenant_id=org_id,
        role=Role.REMEDIATOR,
        email="remediator@alpha.sec",
        group_ids=(group_a.id,),
    )
    auditor_a = seed_user(
        store,
        tenant_id=org_id,
        role=Role.AUDITOR,
        email="auditor@alpha.sec",
    )
    asset_a = seed_asset(
        store,
        tenant_id=org_id,
        owner_group_id=group_a.id,
        name="alpha-edge-gw",
        hostname="edge.alpha.internal",
        ip="10.10.1.10",
        tags={"env": "alpha"},
    )

    # Seed Tenant B hierarchy, users, assets, scans & findings
    domain_b = seed_domain(store, tenant_id=other_org_id, name="Beta Secret BU", slug="beta-bu")
    group_b = seed_group(
        store, tenant_id=other_org_id, domain_id=domain_b.id, name="Beta Core", slug="beta-core"
    )
    admin_b = seed_user(
        store,
        tenant_id=other_org_id,
        role=Role.TENANT_ADMIN,
        email="admin@beta.sec",
        group_ids=(group_b.id,),
    )
    victim_b = seed_user(
        store,
        tenant_id=other_org_id,
        role=Role.REMEDIATOR,
        email="victim@beta.sec",
        group_ids=(group_b.id,),
    )
    asset_b = seed_asset(
        store,
        tenant_id=other_org_id,
        owner_group_id=group_b.id,
        name="beta-vault-secret-01",
        hostname="vault.beta.secret.internal",
        ip="10.99.99.99",
        tags={"classification": "top-secret-beta"},
    )
    store.tenants[other_org_id].settings = {"sla_critical_days": 3, "mfa_required_all": True}

    # Tenant B uploads a scan (which also generates tenant-B audit logs and findings)
    headers_b = auth_headers_for(admin_b, test_settings, store=store)
    scan_b_resp = await client.post(
        "/api/v1/scans/upload",
        headers=headers_b,
        data={"scanner": "sarif", "owner_group_id": str(group_b.id)},
        files={
            "file": ("beta.sarif", _load_scan_fixture("sample_sarif.sarif"), "application/json")
        },
    )
    assert scan_b_resp.status_code == 202
    scan_b_id = scan_b_resp.json()["id"]

    # Every Tenant A role must see ZERO Tenant B records in all collection endpoints
    for actor in (admin_a, analyst_a, remediator_a, auditor_a):
        headers_a = auth_headers_for(actor, test_settings, store=store)

        users_resp = await client.get("/api/v1/users", headers=headers_a)
        assert users_resp.status_code == 200
        assert all(u["tenant_id"] == str(org_id) for u in users_resp.json()["items"])
        assert all(u["id"] != str(victim_b.id) for u in users_resp.json()["items"])

        domains_resp = await client.get("/api/v1/domains", headers=headers_a)
        assert domains_resp.status_code == 200
        assert all(d["tenant_id"] == str(org_id) for d in domains_resp.json()["items"])
        assert all(d["id"] != str(domain_b.id) for d in domains_resp.json()["items"])

        groups_resp = await client.get("/api/v1/groups", headers=headers_a)
        assert groups_resp.status_code == 200
        assert all(g["tenant_id"] == str(org_id) for g in groups_resp.json()["items"])
        assert all(g["id"] != str(group_b.id) for g in groups_resp.json()["items"])

        teams_resp = await client.get("/api/v1/teams", headers=headers_a)
        assert teams_resp.status_code == 200
        assert all(t["id"] != str(group_b.id) for t in teams_resp.json()["items"])

        assets_resp = await client.get("/api/v1/assets", headers=headers_a)
        assert assets_resp.status_code == 200
        assert all(a["tenant_id"] == str(org_id) for a in assets_resp.json()["items"])
        assert all(a["id"] != str(asset_b.id) for a in assets_resp.json()["items"])

        scans_resp = await client.get("/api/v1/scans", headers=headers_a)
        assert scans_resp.status_code == 200
        assert all(s["tenant_id"] == str(org_id) for s in scans_resp.json()["items"])
        assert all(s["id"] != scan_b_id for s in scans_resp.json()["items"])

    headers_admin_a = auth_headers_for(admin_a, test_settings, store=store)

    # Tenant A audit logs and settings never leak Tenant B entries
    audit_resp = await client.get("/api/v1/audit-logs", headers=headers_admin_a)
    assert audit_resp.status_code == 200
    assert all(ev["tenant_id"] == str(org_id) for ev in audit_resp.json()["items"])
    assert all(ev["actor_email"] != admin_b.email for ev in audit_resp.json()["items"])

    settings_resp = await client.get("/api/v1/tenants/current/settings", headers=headers_admin_a)
    assert settings_resp.status_code == 200
    assert settings_resp.json()["id"] == str(org_id)
    assert settings_resp.json()["settings"] != store.tenants[other_org_id].settings

    # Guessed Tenant B UUIDs MUST return identical 404 NOT_FOUND to random nonexistent UUIDs
    ghost_id = uuid4()
    cross_tenant_probes: list[tuple[str, str, str, dict[str, Any] | None]] = [
        (
            "PATCH",
            f"/api/v1/users/{victim_b.id}/role",
            f"/api/v1/users/{ghost_id}/role",
            {"role": "analyst"},
        ),
        (
            "PATCH",
            f"/api/v1/users/{victim_b.id}/status",
            f"/api/v1/users/{ghost_id}/status",
            {"is_active": False},
        ),
        ("GET", f"/api/v1/domains/{domain_b.id}", f"/api/v1/domains/{ghost_id}", None),
        (
            "POST",
            f"/api/v1/domains/{domain_b.id}/members",
            f"/api/v1/domains/{ghost_id}/members",
            {"user_id": str(analyst_a.id), "role": "analyst"},
        ),
        (
            "POST",
            f"/api/v1/domains/{domain_a.id}/members",
            f"/api/v1/domains/{domain_a.id}/members",
            {"user_id": str(victim_b.id), "role": "analyst"},
        ),
        ("GET", f"/api/v1/groups/{group_b.id}", f"/api/v1/groups/{ghost_id}", None),
        (
            "POST",
            f"/api/v1/groups/{group_b.id}/members",
            f"/api/v1/groups/{ghost_id}/members",
            {"user_id": str(analyst_a.id), "role": "analyst"},
        ),
        (
            "POST",
            f"/api/v1/groups/{group_a.id}/members",
            f"/api/v1/groups/{group_a.id}/members",
            {"user_id": str(victim_b.id), "role": "analyst"},
        ),
        ("GET", f"/api/v1/teams/{group_b.id}", f"/api/v1/teams/{ghost_id}", None),
        (
            "POST",
            f"/api/v1/teams/{group_b.id}/members",
            f"/api/v1/teams/{ghost_id}/members",
            {"user_id": str(analyst_a.id), "role": "analyst"},
        ),
        ("GET", f"/api/v1/assets/{asset_b.id}", f"/api/v1/assets/{ghost_id}", None),
        ("PATCH", f"/api/v1/assets/{asset_b.id}", f"/api/v1/assets/{ghost_id}", {"criticality": 1}),
        ("DELETE", f"/api/v1/assets/{asset_b.id}", f"/api/v1/assets/{ghost_id}", None),
        ("GET", f"/api/v1/scans/{scan_b_id}", f"/api/v1/scans/{ghost_id}", None),
        ("GET", f"/api/v1/scans/{scan_b_id}/findings", f"/api/v1/scans/{ghost_id}/findings", None),
    ]
    for method, foreign_path, ghost_path, body in cross_tenant_probes:
        foreign_resp = await client.request(
            method, foreign_path, headers=headers_admin_a, json=body
        )
        assert (
            foreign_resp.status_code == 404
        ), f"Expected 404 on {method} {foreign_path}, got {foreign_resp.status_code}"
        assert foreign_resp.json()["code"] == "NOT_FOUND"
        if foreign_path != ghost_path:
            ghost_resp = await client.request(
                method, ghost_path, headers=headers_admin_a, json=body
            )
            assert ghost_resp.status_code == foreign_resp.status_code
            assert ghost_resp.json()["code"] == foreign_resp.json()["code"]

    # Creating resources referencing Tenant B domain or group IDs must return 404 (not link across tenants)
    create_group_in_b = await client.post(
        "/api/v1/groups",
        headers=headers_admin_a,
        json={"name": "Cross", "slug": "cross", "domain_id": str(domain_b.id)},
    )
    assert create_group_in_b.status_code == 404

    create_asset_in_b = await client.post(
        "/api/v1/assets",
        headers=headers_admin_a,
        json={
            "name": "cross-tenant-asset",
            "type": "host",
            "environment": "prod",
            "criticality": 3,
            "owner_group_id": str(group_b.id),
        },
    )
    assert create_asset_in_b.status_code == 404

    upload_scan_in_b = await client.post(
        "/api/v1/scans/upload",
        headers=headers_admin_a,
        data={"scanner": "sarif", "owner_group_id": str(group_b.id)},
        files={"file": ("x.sarif", _load_scan_fixture("sample_sarif.sarif"), "application/json")},
    )
    assert upload_scan_in_b.status_code == 404

    # System status endpoint blocks cross-tenant tenant_id path parameter
    sys_status = await client.get(
        f"/api/v1/system/organizations/{other_org_id}/status",
        headers=headers_admin_a,
    )
    assert sys_status.status_code == 403

    # Verify Tenant B state is 100% untouched
    assert victim_b.is_active is True
    assert victim_b.role_name == Role.REMEDIATOR.value
    assert asset_b.deleted_at is None
    assert asset_b.criticality == 4
    assert asset_a.deleted_at is None


# ---------------------------------------------------------------------------
# 2. Search, Filters & Bulk Endpoints Cannot Leak or Mutate Tenant B Data
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_search_filters_and_bulk_delete_never_leak_or_touch_tenant_b(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    other_org_id: UUID,
    test_settings: Settings,
) -> None:
    group_a = seed_group(store, tenant_id=org_id, name="Alpha Ops", slug="alpha-ops")
    group_b = seed_group(store, tenant_id=other_org_id, name="Beta Ops", slug="beta-ops")
    admin_a = seed_user(store, tenant_id=org_id, role=Role.TENANT_ADMIN, email="admin@alpha.sec")
    headers_a = auth_headers_for(admin_a, test_settings, store=store)

    asset_a = seed_asset(
        store,
        tenant_id=org_id,
        owner_group_id=group_a.id,
        name="alpha-web-01",
        hostname="web.alpha.internal",
        ip="10.1.1.10",
        tags={"tier": "web"},
    )
    asset_b = seed_asset(
        store,
        tenant_id=other_org_id,
        owner_group_id=group_b.id,
        name="ultra-secret-beta-db",
        hostname="secret-db.beta.internal",
        ip="10.88.88.88",
        tags={"secret_tag_b": "classified"},
    )

    # Search by Tenant B's name, hostname, IP, group ID, and tag MUST all return 0 items
    for params in (
        {"search": "ultra-secret-beta"},
        {"search": "secret-db.beta.internal"},
        {"search": "10.88.88.88"},
        {"owner_group_id": str(group_b.id)},
        {"tag_key": "secret_tag_b"},
        {"tag_key": "secret_tag_b", "tag_value": "classified"},
    ):
        resp = await client.get("/api/v1/assets", headers=headers_a, params=params)
        assert resp.status_code == 200
        assert resp.json()["total"] == 0, f"Leaked Tenant B data with params={params}"

    # Bulk soft-delete with mixed Tenant A + Tenant B + nonexistent UUIDs
    ghost_id = uuid4()
    bulk_resp = await client.post(
        "/api/v1/assets/bulk-delete",
        headers=headers_a,
        json={"asset_ids": [str(asset_a.id), str(asset_b.id), str(ghost_id)]},
    )
    assert bulk_resp.status_code == 200
    body = bulk_resp.json()
    assert body["deleted_count"] == 1
    assert body["deleted_ids"] == [str(asset_a.id)]
    # Tenant B's UUID is indistinguishable from a nonexistent UUID in not_found_ids
    assert set(body["not_found_ids"]) == {str(asset_b.id), str(ghost_id)}

    assert asset_a.deleted_at is not None
    assert asset_b.deleted_at is None


# ---------------------------------------------------------------------------
# 3. CSV Import Cannot Reference or Enumerate Tenant B Groups
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_csv_import_cannot_reference_or_enumerate_tenant_b_groups(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    other_org_id: UUID,
    test_settings: Settings,
) -> None:
    group_a = seed_group(store, tenant_id=org_id, name="Alpha App", slug="alpha-app")
    group_b = seed_group(store, tenant_id=other_org_id, name="Beta Vault", slug="beta-vault")
    admin_a = seed_user(store, tenant_id=org_id, role=Role.TENANT_ADMIN, email="admin@alpha.sec")
    headers_a = auth_headers_for(admin_a, test_settings, store=store)

    csv_payload = "\n".join(
        [
            "name,type,hostname,ip,environment,criticality,internet_exposed,owner_group_id,owner_group_slug",
            f"alpha-valid,host,ok.alpha.internal,10.1.0.5,prod,3,false,{group_a.id},",
            f"steal-by-id,host,x.beta.internal,10.9.0.1,prod,5,false,{group_b.id},",
            f"steal-by-slug,host,y.beta.internal,10.9.0.2,prod,5,false,,{group_b.slug}",
        ]
    ).encode("utf-8")

    resp = await client.post(
        "/api/v1/assets/import",
        headers=headers_a,
        files={"file": ("import.csv", csv_payload, "text/csv")},
    )
    assert resp.status_code == 200
    report = resp.json()
    assert report["total_rows"] == 3
    assert report["created_count"] == 1
    assert report["failed_count"] == 2
    assert {err["row_number"] for err in report["errors"]} == {3, 4}

    # Zero assets were created in Tenant B
    tenant_b_assets = [a for a in store.assets.values() if a.tenant_id == other_org_id]
    assert tenant_b_assets == []


# ---------------------------------------------------------------------------
# 4. Client-Supplied tenant_id Headers & Body Fields Are Ignored / Rejected
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_client_supplied_tenant_id_headers_and_body_fields_rejected_or_ignored(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    other_org_id: UUID,
    test_settings: Settings,
) -> None:
    group_a = seed_group(store, tenant_id=org_id, name="Alpha", slug="alpha")
    group_b = seed_group(store, tenant_id=other_org_id, name="Beta", slug="beta")
    admin_a = seed_user(store, tenant_id=org_id, role=Role.TENANT_ADMIN, email="admin@alpha.sec")
    seed_asset(store, tenant_id=org_id, owner_group_id=group_a.id, name="alpha-only")
    seed_asset(store, tenant_id=other_org_id, owner_group_id=group_b.id, name="beta-only")

    # Forged X-Tenant-ID / X-Organization-ID headers are ignored — JWT tenant_id wins
    forged_headers = {
        **auth_headers_for(admin_a, test_settings, store=store),
        "X-Tenant-ID": str(other_org_id),
        "X-Organization-ID": str(other_org_id),
    }
    resp = await client.get("/api/v1/assets", headers=forged_headers)
    assert resp.status_code == 200
    items = resp.json()["items"]
    assert len(items) == 1
    assert items[0]["name"] == "alpha-only"
    assert items[0]["tenant_id"] == str(org_id)

    # Client-supplied tenant_id in request payloads is rejected with 422 VALIDATION_ERROR (extra='forbid')
    for path, payload in (
        (
            "/api/v1/assets",
            {
                "tenant_id": str(other_org_id),
                "name": "spoofed-asset",
                "type": "host",
                "environment": "prod",
                "criticality": 3,
                "owner_group_id": str(group_a.id),
            },
        ),
        (
            "/api/v1/domains",
            {"tenant_id": str(other_org_id), "name": "Spoof", "slug": "spoof"},
        ),
        (
            "/api/v1/groups",
            {
                "tenant_id": str(other_org_id),
                "domain_id": str(group_a.domain_id),
                "name": "Spoof",
                "slug": "spoof",
            },
        ),
        (
            "/api/v1/users",
            {
                "tenant_id": str(other_org_id),
                "email": "spoof@alpha.sec",
                "full_name": "Spoof",
                "password": "KavachStrong!2026",
                "role": "analyst",
            },
        ),
    ):
        bad_resp = await client.post(path, headers=forged_headers, json=payload)
        assert bad_resp.status_code == 422, f"Expected 422 on {path}, got {bad_resp.status_code}"
        assert bad_resp.json()["code"] == "VALIDATION_ERROR"


# ---------------------------------------------------------------------------
# 5. Within-Tenant Domain -> Group Hierarchy & Per-Membership Roles
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_within_tenant_domain_group_hierarchy_and_per_membership_roles(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
) -> None:
    bu_payments = seed_domain(store, tenant_id=org_id, name="Payments BU", slug="payments-bu")
    bu_hr = seed_domain(store, tenant_id=org_id, name="HR BU", slug="hr-bu")

    grp_pay_api = seed_group(
        store, tenant_id=org_id, domain_id=bu_payments.id, name="Pay API", slug="pay-api"
    )
    grp_pay_ledger = seed_group(
        store, tenant_id=org_id, domain_id=bu_payments.id, name="Pay Ledger", slug="pay-ledger"
    )
    grp_hr_portal = seed_group(
        store, tenant_id=org_id, domain_id=bu_hr.id, name="HR Portal", slug="hr-portal"
    )

    asset_pay_api = seed_asset(
        store, tenant_id=org_id, owner_group_id=grp_pay_api.id, name="pay-api-01"
    )
    asset_pay_ledger = seed_asset(
        store, tenant_id=org_id, owner_group_id=grp_pay_ledger.id, name="pay-ledger-01"
    )
    asset_hr = seed_asset(
        store, tenant_id=org_id, owner_group_id=grp_hr_portal.id, name="hr-portal-01"
    )

    # User belongs to Payments BU domain with role=analyst, and directly to HR Portal with role=remediator
    multi_role_user = seed_user(
        store,
        tenant_id=org_id,
        role=Role.ANALYST,
        email="multi@alpha.sec",
        domain_ids=(bu_payments.id,),
        domain_roles={bu_payments.id: Role.ANALYST},
        group_ids=(grp_hr_portal.id,),
        group_roles={grp_hr_portal.id: Role.REMEDIATOR},
    )

    # Login issues a server-signed JWT expanding domain memberships into effective group_ids + role maps
    login_resp = await client.post(
        "/api/v1/auth/login",
        json={"email": multi_role_user.email, "password": "KavachStrong!2026"},
    )
    assert login_resp.status_code == 200
    token = login_resp.json()["access_token"]
    claims = decode_jwt_token(token, settings=test_settings, expected_type="access")
    assert claims["tenant_id"] == str(org_id)
    assert set(claims["group_ids"]) == {
        str(grp_pay_api.id),
        str(grp_pay_ledger.id),
        str(grp_hr_portal.id),
    }
    assert claims["domain_roles"][str(bu_payments.id)] == "analyst"
    assert claims["group_roles"][str(grp_hr_portal.id)] == "remediator"

    headers = {"Authorization": f"Bearer {token}"}

    # Visible assets include both Payments BU groups (via domain membership) AND HR Portal (direct group)
    list_resp = await client.get("/api/v1/assets", headers=headers)
    assert list_resp.status_code == 200
    assert {a["id"] for a in list_resp.json()["items"]} == {
        str(asset_pay_api.id),
        str(asset_pay_ledger.id),
        str(asset_hr.id),
    }

    # Per-membership role: analyst in Payments BU CAN create/patch in Pay API
    create_in_pay = await client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "name": "pay-worker-02",
            "type": "host",
            "environment": "prod",
            "criticality": 4,
            "owner_group_id": str(grp_pay_api.id),
        },
    )
    assert create_in_pay.status_code == 201

    # Per-membership role: remediator in HR Portal CANNOT create or modify assets in HR Portal (403)
    create_in_hr = await client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "name": "hr-unauthorized",
            "type": "host",
            "environment": "prod",
            "criticality": 2,
            "owner_group_id": str(grp_hr_portal.id),
        },
    )
    assert create_in_hr.status_code == 403

    patch_in_hr = await client.patch(
        f"/api/v1/assets/{asset_hr.id}",
        headers=headers,
        json={"criticality": 1},
    )
    assert patch_in_hr.status_code == 403

    # Tenant admin cannot self-escalate or create a platform_admin user
    t_admin = seed_user(store, tenant_id=org_id, role=Role.TENANT_ADMIN, email="tadmin@alpha.sec")
    escalate_resp = await client.post(
        "/api/v1/users",
        headers=auth_headers_for(t_admin, test_settings, store=store),
        json={
            "email": "super@alpha.sec",
            "full_name": "Attempted Platform Admin",
            "password": "KavachStrong!2026",
            "role": "platform_admin",
        },
    )
    assert escalate_resp.status_code == 403


# ---------------------------------------------------------------------------
# 6. Platform-Admin Tenant Onboarding, Invite Link (FRONTEND_URL) & Settings
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_platform_admin_tenant_onboarding_invite_link_and_redemption(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
) -> None:
    tenant_admin_a = seed_user(
        store, tenant_id=org_id, role=Role.TENANT_ADMIN, email="tadmin@alpha.sec"
    )
    platform_admin = seed_user(
        store, tenant_id=org_id, role=Role.PLATFORM_ADMIN, email="ops@kavach.platform"
    )

    # Regular tenant_admin cannot onboard or list tenants
    denied_onboard = await client.post(
        "/api/v1/tenants",
        headers=auth_headers_for(tenant_admin_a, test_settings, store=store),
        json={
            "name": "Unauthorized Corp",
            "slug": "unauth-corp",
            "admin_email": "ceo@unauth.sec",
            "admin_full_name": "CEO",
        },
    )
    assert denied_onboard.status_code == 403
    assert (
        await client.get(
            "/api/v1/tenants", headers=auth_headers_for(tenant_admin_a, test_settings, store=store)
        )
    ).status_code == 403

    # Platform admin onboards a brand-new tenant
    onboard_resp = await client.post(
        "/api/v1/tenants",
        headers=auth_headers_for(platform_admin, test_settings, store=store),
        json={
            "name": "Globex Security",
            "slug": "globex",
            "admin_email": "ciso@globex.io",
            "admin_full_name": "Globex CISO",
            "settings": {"mfa_required_for_admins": True, "session_timeout_minutes": 15},
        },
    )
    assert onboard_resp.status_code == 201
    onboarded = onboard_resp.json()
    new_tenant_id = UUID(onboarded["tenant"]["id"])
    invite_url = onboarded["initial_invite"]["invite_url"]
    assert invite_url.startswith(f"{test_settings.frontend_url.rstrip('/')}/accept-invite?token=")
    token = parse_qs(urlparse(invite_url).query)["token"][0]
    assert len(token) >= 24

    # Invite redemption creates the initial tenant_admin user bound strictly to the new tenant
    accept_resp = await client.post(
        "/api/v1/auth/invites/accept",
        json={"token": token, "password": "GlobexStrong!2026"},
    )
    assert accept_resp.status_code == 201
    accepted_user = accept_resp.json()
    assert accepted_user["email"] == "ciso@globex.io"
    assert accepted_user["role"] == "tenant_admin"
    assert accepted_user["tenant_id"] == str(new_tenant_id)

    # Reusing the same invite link fails with 409
    replay_resp = await client.post(
        "/api/v1/auth/invites/accept",
        json={"token": token, "password": "AnotherStrong!2026"},
    )
    assert replay_resp.status_code == 409

    # New tenant_admin logs in -> server-signed JWT carries new_tenant_id
    login_resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "ciso@globex.io", "password": "GlobexStrong!2026", "tenant_slug": "globex"},
    )
    assert login_resp.status_code == 200
    globex_headers = {"Authorization": f"Bearer {login_resp.json()['access_token']}"}

    # Tenant-scoped settings read/write affects ONLY Globex
    patch_settings = await client.patch(
        "/api/v1/tenants/current/settings",
        headers=globex_headers,
        json={"sla_critical_days": 2, "sla_high_days": 14, "mfa_required_all": True},
    )
    assert patch_settings.status_code == 200
    assert patch_settings.json()["settings"]["sla_critical_days"] == 2
    assert store.tenants[org_id].settings.get("sla_critical_days") != 2


# ---------------------------------------------------------------------------
# 7. Tenant-Scoped Rate Limiting (Noisy Neighbor Isolation)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_tenant_scoped_rate_limiting_isolates_noisy_neighbor(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    other_org_id: UUID,
    test_settings: Settings,
    rate_limiter: AuthRateLimiter,
) -> None:
    admin_a = seed_user(store, tenant_id=org_id, role=Role.TENANT_ADMIN, email="rl-a@alpha.sec")
    admin_b = seed_user(
        store, tenant_id=other_org_id, role=Role.TENANT_ADMIN, email="rl-b@beta.sec"
    )
    headers_a = auth_headers_for(admin_a, test_settings, store=store)
    headers_b = auth_headers_for(admin_b, test_settings, store=store)

    original_limit = test_settings.tenant_api_rate_limit_requests
    test_settings.tenant_api_rate_limit_requests = 2
    rate_limiter.reset_memory()
    try:
        assert (await client.get("/api/v1/assets", headers=headers_a)).status_code == 200
        assert (await client.get("/api/v1/assets", headers=headers_a)).status_code == 200
        # Third request in Tenant A hits Tenant A's rate limit
        blocked_a = await client.get("/api/v1/assets", headers=headers_a)
        assert blocked_a.status_code == 429
        assert blocked_a.json()["code"] == "RATE_LIMIT_EXCEEDED"

        # Tenant B on the SAME client IP & endpoint is completely unaffected
        ok_b = await client.get("/api/v1/assets", headers=headers_b)
        assert ok_b.status_code == 200
    finally:
        test_settings.tenant_api_rate_limit_requests = original_limit
        rate_limiter.reset_memory()


# ---------------------------------------------------------------------------
# 8. PostgreSQL RLS Transaction Context (Neon PgBouncer Compatible) & Migration Invariants
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_rls_session_context_and_migration_0007_invariants() -> None:
    executed: list[tuple[str, dict[str, Any]]] = []

    class _RecordingSession:
        async def execute(self, statement: Any, params: dict[str, Any] | None = None) -> None:
            executed.append((str(statement), dict(params or {})))

    tid = uuid4()
    session = _RecordingSession()
    await set_rls_context(session, tenant_id=tid)  # type: ignore[arg-type]

    assert len(executed) == 1
    sql_text, params = executed[0]
    assert "set_config('app.tenant_id', :tenant_id, true)" in sql_text
    assert "set_config('app.bypass_rls', :bypass_rls, true)" in sql_text
    assert "set_config('app.auth_lookup', :auth_lookup, true)" in sql_text
    assert params == {"tenant_id": str(tid), "bypass_rls": "off", "auth_lookup": "off"}

    # Missing tenant without bypass binds empty tenant_id & bypass_rls=off so NULLIF(..., '')::uuid fails closed
    executed.clear()
    await set_rls_context(session, tenant_id=None, bypass_rls=False)  # type: ignore[arg-type]
    assert len(executed) == 1
    assert executed[0][1] == {"tenant_id": "", "bypass_rls": "off", "auth_lookup": "off"}

    # Verify migration 0007 enforces ENABLE + FORCE ROW LEVEL SECURITY on all 13 tenant tables
    # and grants least-privilege access to non-owner NOBYPASSRLS role kavach_app
    migration_src = MIGRATION_0007_PATH.read_text(encoding="utf-8")
    expected_rls_tables = (
        "domains",
        "groups",
        "users",
        "domain_memberships",
        "group_memberships",
        "mfa_recovery_codes",
        "refresh_tokens",
        "audit_logs",
        "assets",
        "vulnerabilities",
        "scans",
        "findings",
        "tenant_invites",
    )
    for table_name in expected_rls_tables:
        assert f'"{table_name}"' in migration_src
    assert "ENABLE ROW LEVEL SECURITY" in migration_src
    assert "FORCE ROW LEVEL SECURITY" in migration_src
    assert "NOBYPASSRLS" in migration_src
    assert "kavach_app" in migration_src
    assert "GRANT SELECT, INSERT ON audit_logs TO kavach_app" in migration_src
