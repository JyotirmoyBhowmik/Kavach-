from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from httpx import AsyncClient

from app.connectors.base import (
    NormalizedAsset,
    NormalizedAssetIdentifier,
    NormalizedFinding,
)
from app.core.config import Settings
from app.core.security import Role
from app.models.asset import AssetType, Environment
from app.models.connector import (
    AssetIdentifierKind,
    AssetMatchCandidateStatus,
    FindingSourceState,
    MatchConfidenceTier,
)
from app.models.scan import FindingStatus, Severity
from app.services.identity_engine import (
    CONFIDENCE_SCORES,
    DEFAULT_SOURCE_PRIORITY,
    ExistingAssetProfile,
    IncomingAssetProfile,
    SourceObservation,
    evaluate_asset_match,
    format_seen_by_label,
    reconcile_finding_sources,
)
from app.tests.conftest import (
    FakeConnectorRepository,
    FakeScanRepository,
    InMemoryStore,
    auth_headers_for,
    seed_group,
    seed_user,
)


def _norm_asset(
    *,
    name: str,
    hostname: str | None = None,
    ip: str | None = None,
    identifiers: tuple[tuple[AssetIdentifierKind, str], ...] = (),
    tags: tuple[tuple[str, str], ...] = (),
) -> NormalizedAsset:
    return NormalizedAsset(
        name=name,
        asset_type=AssetType.HOST,
        environment=Environment.PROD,
        hostname=hostname,
        ip_address=ip,
        criticality=4,
        identifiers=tuple(
            NormalizedAssetIdentifier(kind=kind, value=val) for kind, val in identifiers
        ),
        tags=tags,
    )


def _norm_finding(
    *,
    source_finding_id: str,
    cve_id: str,
    asset: NormalizedAsset | None = None,
    title: str = "OpenSSL Remote Code Execution",
    severity: Severity = Severity.CRITICAL,
    state: FindingSourceState = FindingSourceState.OPEN,
    first_seen: datetime,
    last_seen: datetime,
    plugin_id: str | None = None,
    cvss_score: float = 9.8,
) -> NormalizedFinding:
    resolved_asset = asset or _norm_asset(name="default-asset")
    return NormalizedFinding(
        source_finding_id=source_finding_id,
        asset=resolved_asset,
        title=title,
        severity=severity,
        source_severity=severity.value,
        state=state,
        first_seen=first_seen,
        last_seen=last_seen,
        cve_id=cve_id,
        cve_list=(cve_id,),
        plugin_id=plugin_id,
        cvss_score=cvss_score,
        remediation="Upgrade openssl to 3.0.14 or later.",
        payload_sha256=f"sha-{source_finding_id}-{state.value}",
    )


# ---------------------------------------------------------------------------
# 1. Pure Identity Engine Unit Tests: Confidence Tiers, Cloud IP Reuse, Dedup
# ---------------------------------------------------------------------------


def test_asset_match_confidence_order_and_auto_merge_tiers() -> None:
    """Verify strict confidence hierarchy: cloud_id > agent_id > fqdn > hostname+ip > ip_only (flagged)."""
    assert (
        CONFIDENCE_SCORES[MatchConfidenceTier.CLOUD_ID]
        > CONFIDENCE_SCORES[MatchConfidenceTier.AGENT_ID]
        > CONFIDENCE_SCORES[MatchConfidenceTier.FQDN]
        > CONFIDENCE_SCORES[MatchConfidenceTier.HOSTNAME_IP]
        > CONFIDENCE_SCORES[MatchConfidenceTier.HOSTNAME_ONLY]
        > CONFIDENCE_SCORES[MatchConfidenceTier.IP_ONLY]
    )

    cloud_asset_id = uuid4()
    agent_asset_id = uuid4()
    fqdn_asset_id = uuid4()
    host_ip_asset_id = uuid4()

    candidates = [
        ExistingAssetProfile(
            asset_id=host_ip_asset_id,
            name="web-04",
            hostname="web-04",
            ip="10.10.4.4",
            identifiers=(("hostname", "web-04"), ("ip", "10.10.4.4")),
            sources=frozenset({"nessus"}),
        ),
        ExistingAssetProfile(
            asset_id=fqdn_asset_id,
            name="api-03.prod.internal",
            hostname="api-03.prod.internal",
            ip="10.10.3.3",
            identifiers=(("fqdn", "api-03.prod.internal"), ("ip", "10.10.3.3")),
            sources=frozenset({"tenable"}),
        ),
        ExistingAssetProfile(
            asset_id=agent_asset_id,
            name="worker-02",
            hostname="worker-02.prod.internal",
            ip="10.10.2.2",
            identifiers=(("crowdstrike_aid", "aid-worker-02"), ("ip", "10.10.2.2")),
            sources=frozenset({"crowdstrike"}),
        ),
        ExistingAssetProfile(
            asset_id=cloud_asset_id,
            name="payments-01",
            hostname="payments-01.prod.internal",
            ip="10.10.1.1",
            identifiers=(
                ("cloud_instance_id", "i-0abc111222333"),
                ("tenable_asset_uuid", "ten-uuid-01"),
                ("fqdn", "payments-01.prod.internal"),
                ("ip", "10.10.1.1"),
            ),
            sources=frozenset({"aws_inspector", "tenable"}),
        ),
    ]

    # Cloud ID beats agent/FQDN/IP and auto-merges with score 100
    d_cloud = evaluate_asset_match(
        IncomingAssetProfile(
            name="payments-ec2",
            source="aws_inspector",
            ip="10.10.1.1",
            identifiers=(("cloud_instance_id", "i-0abc111222333"),),
        ),
        candidates,
    )
    assert d_cloud.auto_merge is True
    assert d_cloud.matched_asset_id == cloud_asset_id
    assert d_cloud.confidence_tier == MatchConfidenceTier.CLOUD_ID
    assert d_cloud.confidence_score == 100

    # Agent UUID (CrowdStrike AID) auto-merges at score 90
    d_agent = evaluate_asset_match(
        IncomingAssetProfile(
            name="worker-02-falcon",
            source="crowdstrike",
            ip="10.10.99.99",  # IP changed, AID stayed the same
            identifiers=(("crowdstrike_aid", "aid-worker-02"),),
        ),
        candidates,
    )
    assert d_agent.auto_merge is True
    assert d_agent.matched_asset_id == agent_asset_id
    assert d_agent.confidence_tier == MatchConfidenceTier.AGENT_ID
    assert d_agent.confidence_score == 90

    # FQDN auto-merges at score 80
    d_fqdn = evaluate_asset_match(
        IncomingAssetProfile(
            name="api-03",
            source="microsoft_defender",
            hostname="api-03.prod.internal",
            identifiers=(("fqdn", "API-03.PROD.INTERNAL."),),
        ),
        candidates,
    )
    assert d_fqdn.auto_merge is True
    assert d_fqdn.matched_asset_id == fqdn_asset_id
    assert d_fqdn.confidence_tier == MatchConfidenceTier.FQDN
    assert d_fqdn.confidence_score == 80

    # Hostname + IP together auto-merges at score 70
    d_host_ip = evaluate_asset_match(
        IncomingAssetProfile(
            name="web-04",
            source="trivy",
            hostname="web-04",
            ip="10.10.4.4",
            identifiers=(("hostname", "web-04"), ("ip", "10.10.4.4")),
        ),
        candidates,
    )
    assert d_host_ip.auto_merge is True
    assert d_host_ip.matched_asset_id == host_ip_asset_id
    assert d_host_ip.confidence_tier == MatchConfidenceTier.HOSTNAME_IP
    assert d_host_ip.confidence_score == 70

    # IP alone NEVER auto-merges -> flags low-confidence candidate (score 35)
    d_ip_only = evaluate_asset_match(
        IncomingAssetProfile(
            name="unknown-10.10.4.4",
            source="nuclei",
            hostname=None,
            ip="10.10.4.4",
            identifiers=(("ip", "10.10.4.4"),),
        ),
        candidates,
    )
    assert d_ip_only.auto_merge is False
    assert d_ip_only.matched_asset_id is None
    assert d_ip_only.confidence_tier == MatchConfidenceTier.IP_ONLY
    assert d_ip_only.confidence_score == 35
    assert d_ip_only.flagged_candidate_asset_id == host_ip_asset_id
    assert d_ip_only.flagged_reason is not None


def test_finding_reconciliation_conflicts_newer_verified_fix_and_priority_tie() -> None:
    """Verify conflict detection, newer verified fix precedence, and tenant source priority tie-breaking."""
    t1 = datetime(2026, 4, 1, 10, 0, tzinfo=UTC)
    t2 = datetime(2026, 4, 1, 12, 0, tzinfo=UTC)
    t3 = datetime(2026, 4, 1, 14, 0, tzinfo=UTC)

    # Case A: CrowdStrike fixed at t1, Tenable still sees it open at t2 -> stays OPEN with conflict
    res_open_newer = reconcile_finding_sources(
        [
            SourceObservation(
                source="crowdstrike",
                source_finding_id="cs-1",
                state=FindingSourceState.FIXED.value,
                severity="high",
                first_seen=t1,
                last_seen=t1,
                verified_fix_at=t1,
            ),
            SourceObservation(
                source="tenable",
                source_finding_id="ten-1",
                state=FindingSourceState.OPEN.value,
                severity="critical",
                first_seen=t1,
                last_seen=t2,
            ),
        ],
        source_priority=DEFAULT_SOURCE_PRIORITY,
    )
    assert res_open_newer.status == FindingStatus.OPEN.value
    assert res_open_newer.has_source_conflict is True
    assert res_open_newer.conflict_summary is not None
    assert "CrowdStrike" in res_open_newer.conflict_summary
    assert "Tenable" in res_open_newer.conflict_summary
    assert res_open_newer.seen_by_label == "Seen by CrowdStrike, Tenable"

    # Case B: Tenable saw open at t2, CrowdStrike verified fix at t3 -> transitions to FIXED with conflict flagged
    res_fix_newer = reconcile_finding_sources(
        [
            SourceObservation(
                source="tenable",
                source_finding_id="ten-1",
                state=FindingSourceState.OPEN.value,
                severity="critical",
                first_seen=t1,
                last_seen=t2,
            ),
            SourceObservation(
                source="crowdstrike",
                source_finding_id="cs-1",
                state=FindingSourceState.FIXED.value,
                severity="high",
                first_seen=t1,
                last_seen=t3,
                verified_fix_at=t3,
            ),
        ],
        source_priority=DEFAULT_SOURCE_PRIORITY,
    )
    assert res_fix_newer.status == FindingStatus.FIXED.value
    assert res_fix_newer.has_source_conflict is True
    assert "resolved as fixed" in (res_fix_newer.conflict_summary or "")

    # Case C: Exact timestamp tie at t2 -> broken by tenant source_priority
    tied_obs = [
        SourceObservation(
            source="crowdstrike",
            source_finding_id="cs-1",
            state=FindingSourceState.FIXED.value,
            severity="high",
            first_seen=t1,
            last_seen=t2,
            verified_fix_at=t2,
        ),
        SourceObservation(
            source="tenable",
            source_finding_id="ten-1",
            state=FindingSourceState.OPEN.value,
            severity="critical",
            first_seen=t1,
            last_seen=t2,
        ),
    ]
    # CrowdStrike prioritized over Tenable -> fixed wins
    res_cs_first = reconcile_finding_sources(tied_obs, source_priority=("crowdstrike", "tenable"))
    assert res_cs_first.status == FindingStatus.FIXED.value
    assert res_cs_first.winning_source == "crowdstrike"

    # Tenable prioritized over CrowdStrike -> open wins
    res_ten_first = reconcile_finding_sources(tied_obs, source_priority=("tenable", "crowdstrike"))
    assert res_ten_first.status == FindingStatus.OPEN.value
    assert res_ten_first.winning_source == "tenable"


def test_stale_sources_never_close_findings_by_themselves() -> None:
    """CrowdStrike 'expired' (STALE) never marks a finding as fixed on its own."""
    t1 = datetime(2026, 4, 1, 9, 0, tzinfo=UTC)
    t2 = datetime(2026, 4, 2, 9, 0, tzinfo=UTC)

    # Stale alone -> status is STALE, NEVER FIXED
    stale_only = reconcile_finding_sources(
        [
            SourceObservation(
                source="crowdstrike",
                source_finding_id="cs-expired-1",
                state=FindingSourceState.STALE.value,
                severity="high",
                first_seen=t1,
                last_seen=t2,
            )
        ]
    )
    assert stale_only.status == FindingStatus.STALE.value
    assert stale_only.status != FindingStatus.FIXED.value
    assert stale_only.has_source_conflict is False

    # Open (Tenable) + newer Stale (CrowdStrike expired) -> stays OPEN
    open_plus_stale = reconcile_finding_sources(
        [
            SourceObservation(
                source="tenable",
                source_finding_id="ten-open-1",
                state=FindingSourceState.OPEN.value,
                severity="critical",
                first_seen=t1,
                last_seen=t1,
            ),
            SourceObservation(
                source="crowdstrike",
                source_finding_id="cs-expired-1",
                state=FindingSourceState.STALE.value,
                severity="high",
                first_seen=t1,
                last_seen=t2,
            ),
        ]
    )
    assert open_plus_stale.status == FindingStatus.OPEN.value
    assert open_plus_stale.seen_by_label == "Seen by CrowdStrike, Tenable"

    # Verified Fix (Tenable) + Stale (CrowdStrike expired) -> FIXED because a verified fix exists
    fixed_plus_stale = reconcile_finding_sources(
        [
            SourceObservation(
                source="tenable",
                source_finding_id="ten-fix-1",
                state=FindingSourceState.FIXED.value,
                severity="critical",
                first_seen=t1,
                last_seen=t2,
                verified_fix_at=t2,
            ),
            SourceObservation(
                source="crowdstrike",
                source_finding_id="cs-expired-1",
                state=FindingSourceState.STALE.value,
                severity="high",
                first_seen=t1,
                last_seen=t1,
            ),
        ]
    )
    assert fixed_plus_stale.status == FindingStatus.FIXED.value


# ---------------------------------------------------------------------------
# 2. End-to-End Integration Tests (Cloud IP Reuse, Merge, Split, Conflicts, RBAC)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cloud_ip_reuse_and_ip_only_review_queue_workflow(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    org_id: UUID,
) -> None:
    """Two EC2 instances reusing 10.0.1.50 never auto-merge; an IP-only scan flags a review candidate."""
    group = seed_group(store, tenant_id=org_id, name="Cloud Infra")
    admin = seed_user(
        store,
        tenant_id=org_id,
        role=Role.TENANT_ADMIN,
        email="admin-cloud@kavach.local",
        group_ids=(group.id,),
    )
    headers = auth_headers_for(admin, test_settings, store=store)
    conn_repo = FakeConnectorRepository(store)

    # Instance A gets private IP 10.0.1.50
    asset_a = await conn_repo.resolve_or_create_asset(
        tenant_id=org_id,
        owner_group_id=group.id,
        source="aws_inspector",
        normalized_asset=_norm_asset(
            name="checkout-asg-node",
            hostname="ip-10-0-1-50.ec2.internal",
            ip="10.0.1.50",
            identifiers=((AssetIdentifierKind.CLOUD_INSTANCE_ID, "i-0old1111111111111"),),
        ),
    )

    # Instance A terminated; Autoscaling launches Instance B with recycled IP 10.0.1.50
    asset_b = await conn_repo.resolve_or_create_asset(
        tenant_id=org_id,
        owner_group_id=group.id,
        source="aws_inspector",
        normalized_asset=_norm_asset(
            name="checkout-asg-node",
            hostname="ip-10-0-1-50.ec2.internal",
            ip="10.0.1.50",
            identifiers=((AssetIdentifierKind.CLOUD_INSTANCE_ID, "i-0new2222222222222"),),
        ),
    )

    # MUST remain two distinct assets (no auto-merge across conflicting cloud_instance_id)
    assert asset_a.id != asset_b.id
    assert asset_a.deleted_at is None
    assert asset_b.deleted_at is None

    # A network scanner with IP-only telemetry on 10.0.1.50 creates a distinct asset and flags review
    asset_ip_only = await conn_repo.resolve_or_create_asset(
        tenant_id=org_id,
        owner_group_id=group.id,
        source="generic",
        normalized_asset=_norm_asset(
            name="scanner-10-0-1-50",
            hostname=None,
            ip="10.0.1.50",
            identifiers=((AssetIdentifierKind.IP, "10.0.1.50"),),
        ),
    )
    assert asset_ip_only.id not in (asset_a.id, asset_b.id)

    # Review queue surfaces the pending low-confidence IP-only match candidate
    resp_list = await client.get(
        "/api/v1/identity/match-candidates?status=pending", headers=headers
    )
    assert resp_list.status_code == 200
    body = resp_list.json()
    assert body["pending_count"] == 1
    candidate = body["items"][0]
    assert candidate["confidence_tier"] == "ip_only"
    assert candidate["confidence_score"] == 35
    assert candidate["source_asset_id"] == str(asset_ip_only.id)

    # Dismissing marks it separate and writes an audit log entry
    resp_dismiss = await client.post(
        f"/api/v1/identity/match-candidates/{candidate['id']}/resolve",
        headers=headers,
        json={"action": "dismiss", "reason": "Recycled autoscaling IP across separate EC2 nodes"},
    )
    assert resp_dismiss.status_code == 200
    assert resp_dismiss.json()["status"] == AssetMatchCandidateStatus.DISMISSED.value
    assert store.assets[asset_ip_only.id].deleted_at is None
    assert any(log.action == "asset.match_candidate_resolved" for log in store.audit_logs)


@pytest.mark.asyncio
async def test_manual_merge_and_split_assets_with_finding_consolidation_and_audit(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    org_id: UUID,
    other_org_id: UUID,
) -> None:
    """Manual merge consolidates duplicate findings & identifiers; split cleanly separates them with audit trails."""
    group = seed_group(store, tenant_id=org_id, name="Platform")
    other_group = seed_group(store, tenant_id=org_id, name="Finance")
    other_tenant_group = seed_group(store, tenant_id=other_org_id, name="Beta Group")

    admin = seed_user(
        store,
        tenant_id=org_id,
        role=Role.TENANT_ADMIN,
        email="admin-merge@kavach.local",
        group_ids=(group.id,),
    )
    analyst_platform = seed_user(
        store,
        tenant_id=org_id,
        role=Role.ANALYST,
        email="analyst-merge@kavach.local",
        group_ids=(group.id,),
    )
    admin_headers = auth_headers_for(admin, test_settings, store=store)
    analyst_headers = auth_headers_for(analyst_platform, test_settings, store=store)

    conn_repo = FakeConnectorRepository(store)
    now = datetime.now(UTC)

    # Create two unmerged assets (Tenable & CrowdStrike with different hostnames / no overlapping strong ID)
    asset_ten = await conn_repo.resolve_or_create_asset(
        tenant_id=org_id,
        owner_group_id=group.id,
        source="tenable",
        normalized_asset=_norm_asset(
            name="billing-prod-tenable",
            hostname="billing-prod.internal",
            ip="10.40.0.10",
            identifiers=((AssetIdentifierKind.TENABLE_ASSET_UUID, "ten-uuid-billing"),),
        ),
    )
    asset_cs = await conn_repo.resolve_or_create_asset(
        tenant_id=org_id,
        owner_group_id=group.id,
        source="crowdstrike",
        normalized_asset=_norm_asset(
            name="billing-prod-falcon",
            hostname="ip-10-40-0-10",
            ip="10.40.0.10",
            identifiers=((AssetIdentifierKind.CROWDSTRIKE_AID, "cs-aid-billing"),),
        ),
    )
    assert asset_ten.id != asset_cs.id

    # Both report CVE-2024-3094, with conflicting states (Tenable OPEN newer vs CrowdStrike FIXED older)
    await conn_repo.upsert_normalized_finding(
        tenant_id=org_id,
        connector_id=None,
        source="tenable",
        asset=asset_ten,
        normalized=_norm_finding(
            source_finding_id="ten-f-3094",
            cve_id="CVE-2024-3094",
            state=FindingSourceState.OPEN,
            first_seen=now - timedelta(hours=3),
            last_seen=now,
            plugin_id="192729",
        ),
    )
    await conn_repo.upsert_normalized_finding(
        tenant_id=org_id,
        connector_id=None,
        source="crowdstrike",
        asset=asset_cs,
        normalized=_norm_finding(
            source_finding_id="cs-f-3094",
            cve_id="CVE-2024-3094",
            state=FindingSourceState.FIXED,
            first_seen=now - timedelta(hours=4),
            last_seen=now - timedelta(hours=1),
        ),
    )

    # Also seed an asset in Finance group and another tenant to verify RBAC/tenant isolation
    finance_asset = await conn_repo.resolve_or_create_asset(
        tenant_id=org_id,
        owner_group_id=other_group.id,
        source="tenable",
        normalized_asset=_norm_asset(
            name="finance-ledger-01",
            hostname="finance-ledger-01.internal",
            ip="10.50.0.10",
            identifiers=((AssetIdentifierKind.TENABLE_ASSET_UUID, "ten-uuid-finance"),),
        ),
    )
    other_tenant_asset = await conn_repo.resolve_or_create_asset(
        tenant_id=other_org_id,
        owner_group_id=other_tenant_group.id,
        source="tenable",
        normalized_asset=_norm_asset(
            name="beta-host-01",
            hostname="beta-host-01.internal",
            ip="10.60.0.10",
            identifiers=((AssetIdentifierKind.TENABLE_ASSET_UUID, "ten-uuid-beta"),),
        ),
    )

    # Platform analyst cannot merge a Finance group asset (403)
    resp_forbidden = await client.post(
        "/api/v1/identity/assets/merge",
        headers=analyst_headers,
        json={
            "source_asset_ids": [str(finance_asset.id)],
            "target_asset_id": str(asset_ten.id),
            "reason": "Cross-group attempt",
        },
    )
    assert resp_forbidden.status_code == 403

    # Admin cannot merge a cross-tenant asset (404)
    resp_cross_tenant = await client.post(
        "/api/v1/identity/assets/merge",
        headers=admin_headers,
        json={
            "source_asset_ids": [str(other_tenant_asset.id)],
            "target_asset_id": str(asset_ten.id),
            "reason": "Cross-tenant attempt",
        },
    )
    assert resp_cross_tenant.status_code == 404

    # Valid manual merge: asset_cs -> asset_ten
    resp_merge = await client.post(
        "/api/v1/identity/assets/merge",
        headers=admin_headers,
        json={
            "source_asset_ids": [str(asset_cs.id)],
            "target_asset_id": str(asset_ten.id),
            "reason": "Confirmed same billing host via CMDB tag",
        },
    )
    assert resp_merge.status_code == 200
    merge_data = resp_merge.json()
    assert merge_data["target_asset_id"] == str(asset_ten.id)
    assert merge_data["findings_consolidated"] == 1
    assert merge_data["finding_sources_relinked"] == 1
    assert merge_data["conflicts_detected"] == 1
    assert store.assets[asset_cs.id].deleted_at is not None

    # Deduplicated findings view shows ONE canonical finding with both sources & conflict summary
    resp_findings = await client.get(
        f"/api/v1/identity/findings?asset_id={asset_ten.id}&only_conflicts=true",
        headers=admin_headers,
    )
    assert resp_findings.status_code == 200
    f_body = resp_findings.json()
    assert f_body["total"] == 1
    assert f_body["conflict_count"] == 1
    item = f_body["items"][0]
    assert item["vulnerability_external_id"] == "CVE-2024-3094"
    assert item["status"] == "open"
    assert item["has_source_conflict"] is True
    assert item["seen_by_label"] == "Seen by CrowdStrike, Tenable"
    assert len(item["sources"]) == 2

    # Split CrowdStrike back off into a new asset
    cs_ident_ids = [
        str(ident.id)
        for ident in store.asset_identifiers.values()
        if ident.asset_id == asset_ten.id and ident.source == "crowdstrike"
    ]
    resp_split = await client.post(
        f"/api/v1/identity/assets/{asset_ten.id}/split",
        headers=admin_headers,
        json={
            "new_asset_name": "billing-prod-standby",
            "identifier_ids": cs_ident_ids,
            "sources_to_move": ["crowdstrike"],
            "reason": "Standby node had separate CrowdStrike sensor",
        },
    )
    assert resp_split.status_code == 200
    split_data = resp_split.json()
    assert split_data["identifiers_moved"] >= 1
    assert split_data["finding_sources_moved"] == 1
    new_asset_id = split_data["new_asset_id"]

    # After split: original asset has Tenable OPEN (no conflict); new asset has CrowdStrike FIXED (no conflict)
    resp_orig = await client.get(
        f"/api/v1/identity/findings?asset_id={asset_ten.id}",
        headers=admin_headers,
    )
    assert resp_orig.status_code == 200
    orig_item = resp_orig.json()["items"][0]
    assert orig_item["status"] == "open"
    assert orig_item["has_source_conflict"] is False
    assert orig_item["seen_sources"] == ["tenable"]

    resp_new = await client.get(
        f"/api/v1/identity/findings?asset_id={new_asset_id}",
        headers=admin_headers,
    )
    assert resp_new.status_code == 200
    new_item = resp_new.json()["items"][0]
    assert new_item["status"] == "fixed"
    assert new_item["has_source_conflict"] is False
    assert new_item["seen_sources"] == ["crowdstrike"]

    # Merge & Split events + audit logs are recorded
    resp_events = await client.get("/api/v1/identity/merge-events", headers=admin_headers)
    assert resp_events.status_code == 200
    actions = [ev["action"] for ev in resp_events.json()]
    assert "merge" in actions and "split" in actions
    audit_actions = {log.action for log in store.audit_logs}
    assert "asset.merged" in audit_actions
    assert "asset.split" in audit_actions


@pytest.mark.asyncio
async def test_cross_source_dedup_and_tenant_source_priority_re_reconciliation(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    org_id: UUID,
) -> None:
    """Tenable + CrowdStrike + Trivy upload converge on 1 canonical finding; updating priority re-reconciles ties."""
    group = seed_group(store, tenant_id=org_id, name="AppSec")
    admin = seed_user(
        store,
        tenant_id=org_id,
        role=Role.TENANT_ADMIN,
        email="admin-prio@kavach.local",
        group_ids=(group.id,),
    )
    analyst = seed_user(
        store,
        tenant_id=org_id,
        role=Role.ANALYST,
        email="analyst-prio@kavach.local",
        group_ids=(group.id,),
    )
    admin_headers = auth_headers_for(admin, test_settings, store=store)
    analyst_headers = auth_headers_for(analyst, test_settings, store=store)

    conn_repo = FakeConnectorRepository(store)
    scan_repo = FakeScanRepository(store)
    tied_ts = datetime(2026, 4, 10, 15, 0, tzinfo=UTC)

    # 1. Tenable ingests api-gateway.prod.internal with CVE-2024-9999 OPEN at tied_ts
    asset_1 = await conn_repo.resolve_or_create_asset(
        tenant_id=org_id,
        owner_group_id=group.id,
        source="tenable",
        normalized_asset=_norm_asset(
            name="api-gateway.prod.internal",
            hostname="api-gateway.prod.internal",
            ip="10.88.1.5",
            identifiers=(
                (AssetIdentifierKind.CLOUD_INSTANCE_ID, "i-0gateway999"),
                (AssetIdentifierKind.TENABLE_ASSET_UUID, "ten-gw-999"),
            ),
        ),
    )
    await conn_repo.upsert_normalized_finding(
        tenant_id=org_id,
        connector_id=None,
        source="tenable",
        asset=asset_1,
        normalized=_norm_finding(
            source_finding_id="ten-gw-999-cve",
            cve_id="CVE-2024-9999",
            severity=Severity.CRITICAL,
            state=FindingSourceState.OPEN,
            first_seen=tied_ts - timedelta(hours=2),
            last_seen=tied_ts,
            plugin_id="200999",
        ),
    )

    # 2. CrowdStrike matches the SAME asset via FQDN and reports CVE-2024-9999 FIXED at the exact same timestamp
    asset_2 = await conn_repo.resolve_or_create_asset(
        tenant_id=org_id,
        owner_group_id=group.id,
        source="crowdstrike",
        normalized_asset=_norm_asset(
            name="api-gateway",
            hostname="api-gateway.prod.internal",
            ip="10.88.1.5",
            identifiers=((AssetIdentifierKind.CROWDSTRIKE_AID, "aid-gw-999"),),
        ),
    )
    assert asset_2.id == asset_1.id
    await conn_repo.upsert_normalized_finding(
        tenant_id=org_id,
        connector_id=None,
        source="crowdstrike",
        asset=asset_2,
        normalized=_norm_finding(
            source_finding_id="cs-gw-999-cve",
            cve_id="CVE-2024-9999",
            severity=Severity.HIGH,
            state=FindingSourceState.FIXED,
            first_seen=tied_ts - timedelta(hours=2),
            last_seen=tied_ts,
        ),
    )

    # 3. Trivy upload matches the SAME asset via FQDN and links a 3rd finding_source (STALE/historical)
    asset_3, _created = await scan_repo.resolve_or_create_upload_asset(
        tenant_id=org_id,
        owner_group_id=group.id,
        source="trivy",
        name="api-gateway.prod.internal",
        hostname="api-gateway.prod.internal",
        ip="10.88.1.5",
        asset_type=AssetType.HOST.value,
        environment=Environment.PROD.value,
        tags={},
    )
    assert asset_3.id == asset_1.id
    vuln = next(v for v in store.vulnerabilities.values() if v.external_id == "CVE-2024-9999")
    finding = next(f for f in store.findings.values() if f.asset_id == asset_1.id)
    await scan_repo.upsert_upload_finding_source_and_reconcile(
        tenant_id=org_id,
        finding=finding,
        source="trivy",
        source_finding_id=f"trivy:{asset_3.id}:{vuln.external_id}",
        source_severity="medium",
        source_score=6.5,
        state=FindingSourceState.STALE.value,
        seen_at=tied_ts - timedelta(hours=1),
        source_asset_id=asset_3.id,
        payload_hash="trivy-sha-1",
    )

    # Strictly ONE finding on this asset, with 3 finding_sources; default priority puts CrowdStrike > Tenable
    resp_before = await client.get(
        f"/api/v1/identity/findings?asset_id={asset_1.id}",
        headers=admin_headers,
    )
    assert resp_before.status_code == 200
    items_before = resp_before.json()["items"]
    assert len(items_before) == 1
    assert items_before[0]["status"] == "fixed"
    assert items_before[0]["winning_source"] == "crowdstrike"
    assert items_before[0]["seen_by_label"] == format_seen_by_label(
        ["crowdstrike", "tenable", "trivy"]
    )
    assert len(items_before[0]["sources"]) == 3

    # Analyst cannot mutate tenant source priority (403)
    resp_analyst_put = await client.put(
        "/api/v1/identity/source-priority",
        headers=analyst_headers,
        json={"source_order": ["tenable", "crowdstrike", "trivy"]},
    )
    assert resp_analyst_put.status_code == 403

    # Tenant admin reorders priority to Tenable > CrowdStrike -> tied finding re-reconciles to OPEN
    resp_admin_put = await client.put(
        "/api/v1/identity/source-priority",
        headers=admin_headers,
        json={"source_order": ["tenable", "crowdstrike", "trivy"]},
    )
    assert resp_admin_put.status_code == 200
    assert resp_admin_put.json()["is_custom"] is True
    assert resp_admin_put.json()["source_order"][0] == "tenable"

    resp_after = await client.get(
        f"/api/v1/identity/findings?asset_id={asset_1.id}",
        headers=admin_headers,
    )
    assert resp_after.status_code == 200
    item_after = resp_after.json()["items"][0]
    assert item_after["status"] == "open"
    assert item_after["winning_source"] == "tenable"
    assert item_after["seen_by_label"] == "Seen by Tenable, CrowdStrike, Trivy"
    assert any(log.action == "identity.source_priority_updated" for log in store.audit_logs)
