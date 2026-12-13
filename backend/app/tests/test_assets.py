from __future__ import annotations

from uuid import UUID

import pytest
from httpx import AsyncClient

from app.core.config import Settings
from app.core.security import Role
from app.tests.conftest import (
    InMemoryStore,
    auth_headers_for,
    seed_asset,
    seed_team,
    seed_user,
)


@pytest.mark.asyncio
async def test_asset_crud_lifecycle_and_audit_logging(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
) -> None:
    team = seed_team(store, organization_id=org_id, name="Platform", slug="platform")
    admin = seed_user(
        store,
        organization_id=org_id,
        role=Role.ADMIN,
        email="admin@acme.sec",
        team_ids=(team.id,),
    )
    headers = auth_headers_for(admin, test_settings)

    # Create
    create_resp = await client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "name": "edge-gateway-01",
            "type": "host",
            "hostname": "edge-01.acme.sec",
            "ip": "203.0.113.10",
            "environment": "prod",
            "criticality": 5,
            "internet_exposed": True,
            "owner_team_id": str(team.id),
            "tags": {"tier": "edge", "pci": "true"},
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    asset_id = created["id"]
    assert created["name"] == "edge-gateway-01"
    assert created["tags"] == {"tier": "edge", "pci": "true"}

    # Read
    get_resp = await client.get(f"/api/v1/assets/{asset_id}", headers=headers)
    assert get_resp.status_code == 200
    assert get_resp.json()["hostname"] == "edge-01.acme.sec"

    # Update with diff audit
    patch_resp = await client.patch(
        f"/api/v1/assets/{asset_id}",
        headers=headers,
        json={"criticality": 4, "internet_exposed": False},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["criticality"] == 4
    assert patch_resp.json()["internet_exposed"] is False

    # Soft Delete
    del_resp = await client.delete(f"/api/v1/assets/{asset_id}", headers=headers)
    assert del_resp.status_code == 200
    assert del_resp.json()["deleted"] is True

    # Soft-deleted asset is hidden from GET and list
    after_get = await client.get(f"/api/v1/assets/{asset_id}", headers=headers)
    assert after_get.status_code == 404
    after_list = await client.get("/api/v1/assets", headers=headers)
    assert after_list.status_code == 200
    assert after_list.json()["total"] == 0

    # Verify audit entries for create, update, and soft delete
    actions = [ev.action for ev in store.audit_logs]
    assert "asset.created" in actions
    assert "asset.updated" in actions
    assert "asset.deleted" in actions
    update_event = next(ev for ev in store.audit_logs if ev.action == "asset.updated")
    assert update_event.details["changes"]["criticality"] == {"from": 5, "to": 4}


@pytest.mark.asyncio
async def test_assets_pagination_filtering_sorting_and_search(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
) -> None:
    team_a = seed_team(store, organization_id=org_id, name="Platform", slug="platform")
    team_b = seed_team(store, organization_id=org_id, name="Payments", slug="payments")
    admin = seed_user(store, organization_id=org_id, role=Role.ADMIN, email="admin@acme.sec")
    headers = auth_headers_for(admin, test_settings)

    seed_asset(
        store,
        organization_id=org_id,
        owner_team_id=team_a.id,
        name="alpha-api",
        asset_type="application",
        hostname="alpha.acme.sec",
        ip="198.51.100.1",
        environment="prod",
        criticality=5,
        internet_exposed=True,
        tags={"compliance": "soc2"},
    )
    seed_asset(
        store,
        organization_id=org_id,
        owner_team_id=team_b.id,
        name="beta-worker",
        asset_type="container",
        hostname="beta.internal",
        ip="10.20.2.20",
        environment="staging",
        criticality=2,
        internet_exposed=False,
        tags={"compliance": "pci"},
    )
    seed_asset(
        store,
        organization_id=org_id,
        owner_team_id=team_a.id,
        name="gamma-rds",
        asset_type="cloud_resource",
        hostname="gamma-db.internal",
        ip="10.20.3.30",
        environment="prod",
        criticality=4,
        internet_exposed=False,
        tags={"compliance": "soc2"},
    )

    # Filter by environment + tag_key + tag_value + sort ascending by name
    filtered = await client.get(
        "/api/v1/assets",
        headers=headers,
        params={
            "environment": "prod",
            "tag_key": "compliance",
            "tag_value": "soc2",
            "sort_by": "name",
            "sort_dir": "asc",
        },
    )
    assert filtered.status_code == 200
    body = filtered.json()
    assert body["total"] == 2
    assert [item["name"] for item in body["items"]] == ["alpha-api", "gamma-rds"]

    # Search by IP substring
    by_ip = await client.get("/api/v1/assets", headers=headers, params={"search": "10.20.2.20"})
    assert by_ip.status_code == 200
    assert by_ip.json()["total"] == 1
    assert by_ip.json()["items"][0]["name"] == "beta-worker"

    # Pagination
    page1 = await client.get(
        "/api/v1/assets",
        headers=headers,
        params={"page": 1, "page_size": 2, "sort_by": "name", "sort_dir": "asc"},
    )
    assert page1.status_code == 200
    assert page1.json()["total"] == 3
    assert page1.json()["total_pages"] == 2
    assert len(page1.json()["items"]) == 2


@pytest.mark.asyncio
async def test_bulk_csv_import_row_validation_and_error_report(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
) -> None:
    team_plat = seed_team(store, organization_id=org_id, name="Platform", slug="platform")
    team_pay = seed_team(store, organization_id=org_id, name="Payments", slug="payments")
    analyst = seed_user(
        store,
        organization_id=org_id,
        role=Role.ANALYST,
        email="analyst@acme.sec",
        team_ids=(team_plat.id,),
    )
    headers = auth_headers_for(analyst, test_settings)

    csv_payload = "\n".join(
        [
            "name,type,hostname,ip,environment,criticality,internet_exposed,owner_team_slug,tags",
            "ingress-proxy,host,proxy.acme.sec,203.0.113.44,prod,5,true,platform,tier=edge;region=us-east",
            "bad-ip-box,host,box.acme.sec,999.999.1.1,prod,3,false,platform,",
            "bad-crit-app,application,app.acme.sec,10.0.0.5,staging,9,false,platform,",
            f"other-team-asset,container,pay.internal,10.0.0.8,prod,4,false,{team_pay.slug},",
            "ingress-proxy,host,dup.acme.sec,10.0.0.9,prod,3,false,platform,",
            "auth-container,container,auth.internal,10.0.0.12,dev,2,false,platform,{\"service\":\"iam\"}",
        ]
    ).encode("utf-8")

    resp = await client.post(
        "/api/v1/assets/import",
        headers=headers,
        files={"file": ("assets.csv", csv_payload, "text/csv")},
    )
    assert resp.status_code == 200
    report = resp.json()
    assert report["total_rows"] == 6
    assert report["created_count"] == 2
    assert report["failed_count"] == 4
    assert len(report["errors"]) == 4

    error_by_row = {err["row_number"]: err for err in report["errors"]}
    assert error_by_row[3]["field"] == "ip"
    assert error_by_row[4]["field"] == "criticality"
    assert error_by_row[5]["field"] == "owner_team_id"  # cross-team blocked for analyst
    assert error_by_row[6]["field"] == "name"  # duplicate inside batch

    assert any(
        ev.action == "asset.bulk_imported" and ev.details["created_count"] == 2
        for ev in store.audit_logs
    )


@pytest.mark.asyncio
async def test_csv_import_rejects_missing_required_headers(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
) -> None:
    admin = seed_user(store, organization_id=org_id, role=Role.ADMIN, email="admin@acme.sec")
    resp = await client.post(
        "/api/v1/assets/import",
        headers=auth_headers_for(admin, test_settings),
        files={"file": ("bad.csv", b"name,hostname\nweb-01,web.acme.sec\n", "text/csv")},
    )
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "MISSING_CSV_HEADERS"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("role", "list_status", "create_status", "delete_status", "import_status"),
    [
        (Role.ADMIN, 200, 201, 200, 200),
        (Role.ANALYST, 200, 201, 200, 200),
        (Role.REMEDIATOR, 200, 403, 403, 403),
        (Role.AUDITOR, 200, 403, 403, 403),
        (Role.EXECUTIVE, 403, 403, 403, 403),
    ],
)
async def test_assets_rbac_matrix_all_roles(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
    role: Role,
    list_status: int,
    create_status: int,
    delete_status: int,
    import_status: int,
) -> None:
    team = seed_team(store, organization_id=org_id, name="Platform", slug="platform")
    caller = seed_user(
        store,
        organization_id=org_id,
        role=role,
        email=f"{role.value}@acme.sec",
        team_ids=(team.id,),
    )
    existing = seed_asset(
        store,
        organization_id=org_id,
        owner_team_id=team.id,
        name=f"existing-{role.value}",
    )
    headers = auth_headers_for(caller, test_settings)

    assert (await client.get("/api/v1/assets", headers=headers)).status_code == list_status

    create_resp = await client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "name": f"created-{role.value}",
            "type": "host",
            "environment": "prod",
            "criticality": 3,
            "owner_team_id": str(team.id),
        },
    )
    assert create_resp.status_code == create_status

    del_resp = await client.delete(f"/api/v1/assets/{existing.id}", headers=headers)
    assert del_resp.status_code == delete_status

    csv_bytes = f"name,type,environment,owner_team_slug\ncsv-{role.value},host,dev,platform\n".encode()
    imp_resp = await client.post(
        "/api/v1/assets/import",
        headers=headers,
        files={"file": ("imp.csv", csv_bytes, "text/csv")},
    )
    assert imp_resp.status_code == import_status


@pytest.mark.asyncio
async def test_assets_team_and_org_idor_prevention(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    other_org_id: UUID,
    test_settings: Settings,
) -> None:
    team_a = seed_team(store, organization_id=org_id, name="Platform", slug="platform")
    team_b = seed_team(store, organization_id=org_id, name="Payments", slug="payments")
    foreign_team = seed_team(store, organization_id=other_org_id, name="Foreign", slug="foreign")

    remediator_a = seed_user(
        store,
        organization_id=org_id,
        role=Role.REMEDIATOR,
        email="rem-a@acme.sec",
        team_ids=(team_a.id,),
    )
    analyst_a = seed_user(
        store,
        organization_id=org_id,
        role=Role.ANALYST,
        email="analyst-a@acme.sec",
        team_ids=(team_a.id,),
    )
    admin_a = seed_user(store, organization_id=org_id, role=Role.ADMIN, email="admin-a@acme.sec")

    asset_b = seed_asset(store, organization_id=org_id, owner_team_id=team_b.id, name="pay-core")
    foreign_asset = seed_asset(
        store, organization_id=other_org_id, owner_team_id=foreign_team.id, name="globex-db"
    )

    # Remediator in team A cannot view team B asset
    rem_resp = await client.get(
        f"/api/v1/assets/{asset_b.id}",
        headers=auth_headers_for(remediator_a, test_settings),
    )
    assert rem_resp.status_code == 403

    # Analyst in team A cannot update team B asset or create asset in team B
    patch_resp = await client.patch(
        f"/api/v1/assets/{asset_b.id}",
        headers=auth_headers_for(analyst_a, test_settings),
        json={"criticality": 1},
    )
    assert patch_resp.status_code == 403

    create_other_team = await client.post(
        "/api/v1/assets",
        headers=auth_headers_for(analyst_a, test_settings),
        json={
            "name": "sneaky-asset",
            "type": "host",
            "environment": "prod",
            "criticality": 3,
            "owner_team_id": str(team_b.id),
        },
    )
    assert create_other_team.status_code == 403

    # Admin in org A cannot access foreign org asset
    admin_foreign = await client.get(
        f"/api/v1/assets/{foreign_asset.id}",
        headers=auth_headers_for(admin_a, test_settings),
    )
    assert admin_foreign.status_code == 403
    assert any(
        ev.action == "permission.denied" and ev.details.get("reason") == "cross_organization_idor"
        for ev in store.audit_logs
    )


@pytest.mark.asyncio
async def test_assets_validation_and_unauthenticated_errors(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
) -> None:
    assert (await client.get("/api/v1/assets")).status_code == 401

    team = seed_team(store, organization_id=org_id, name="Platform", slug="platform")
    admin = seed_user(store, organization_id=org_id, role=Role.ADMIN, email="admin@acme.sec")

    bad_payload = await client.post(
        "/api/v1/assets",
        headers=auth_headers_for(admin, test_settings),
        json={
            "name": "invalid-asset",
            "type": "host",
            "hostname": "bad host name!!",
            "ip": "not-an-ip",
            "environment": "prod",
            "criticality": 9,
            "owner_team_id": str(team.id),
        },
    )
    assert bad_payload.status_code == 422
    assert bad_payload.json()["error"]["code"] == "VALIDATION_ERROR"
