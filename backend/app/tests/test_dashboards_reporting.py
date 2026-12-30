from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

from httpx import AsyncClient

from app.core.config import Settings
from app.core.security import Role
from app.services.dashboard_metrics import (
    DashboardMetricSnapshotInput,
    MetricAgentRecord,
    MetricAssetRecord,
    MetricCollectorRecord,
    MetricConnectorRecord,
    MetricFindingRecord,
    MetricGroupRecord,
    MetricSourceLinkRecord,
    compute_dashboard_metrics,
)
from app.services.report_generator import build_compact_security_pdf, build_dashboard_csv_bytes
from app.tests.conftest import (
    FakeCollectorRecord,
    FakeConnectorAlertRecord,
    FakeConnectorRecord,
    FakeFinding,
    FakeFindingSourceRecord,
    FakeVulnerability,
    InMemoryStore,
    auth_headers_for,
    seed_asset,
    seed_group,
    seed_tenant,
    seed_user,
)


def _seed_known_dashboard_fixture(store: InMemoryStore, now: datetime) -> dict[str, object]:
    tenant = seed_tenant(store, name="DashCorp", slug="dashcorp")
    grp_alpha = seed_group(store, tenant_id=tenant.id, name="Platform Core", slug="platform-core")
    grp_beta = seed_group(store, tenant_id=tenant.id, name="Payments API", slug="payments-api")

    admin = seed_user(
        store,
        tenant_id=tenant.id,
        role=Role.TENANT_ADMIN,
        email="admin@dashcorp.io",
        full_name="Dash Admin",
    )
    executive = seed_user(
        store,
        tenant_id=tenant.id,
        role=Role.EXECUTIVE,
        email="exec@dashcorp.io",
        full_name="Dash Executive",
    )
    analyst_alpha = seed_user(
        store,
        tenant_id=tenant.id,
        role=Role.ANALYST,
        email="analyst@dashcorp.io",
        full_name="Alpha Analyst",
        group_ids=(grp_alpha.id,),
    )

    asset_1 = seed_asset(
        store,
        tenant_id=tenant.id,
        owner_group_id=grp_alpha.id,
        name="prod-edge-gw-01",
        environment="prod",
        criticality=5,
        internet_exposed=True,
    )
    asset_2 = seed_asset(
        store,
        tenant_id=tenant.id,
        owner_group_id=grp_beta.id,
        name="payments-db-01",
        environment="prod",
        criticality=5,
        internet_exposed=False,
    )
    asset_3 = seed_asset(
        store,
        tenant_id=tenant.id,
        owner_group_id=grp_alpha.id,
        name="staging-worker-01",
        environment="staging",
        criticality=2,
        internet_exposed=False,
    )

    v_crit_kev = FakeVulnerability(
        id=uuid4(),
        tenant_id=tenant.id,
        external_id="CVE-2024-0001",
        cve_id="CVE-2024-0001",
        title="RCE in Edge Gateway",
        severity="critical",
        is_kev=True,
    )
    v_high = FakeVulnerability(
        id=uuid4(),
        tenant_id=tenant.id,
        external_id="CVE-2024-0002",
        cve_id="CVE-2024-0002",
        title="SQL Injection in Payments DB",
        severity="high",
        is_kev=False,
    )
    v_med = FakeVulnerability(
        id=uuid4(),
        tenant_id=tenant.id,
        external_id="CVE-2024-0003",
        cve_id="CVE-2024-0003",
        title="TLS Weak Cipher",
        severity="medium",
        is_kev=False,
    )
    for vuln in (v_crit_kev, v_high, v_med):
        store.vulnerabilities[vuln.id] = vuln

    # Open finding 1: Critical KEV, OVERDUE on asset_1 (risk=95)
    f1 = FakeFinding(
        id=uuid4(),
        tenant_id=tenant.id,
        asset_id=asset_1.id,
        vulnerability_id=v_crit_kev.id,
        scanner="tenable",
        status="open",
        severity="critical",
        port=None,
        protocol=None,
        location=None,
        evidence=None,
        risk_score=95.0,
        sla_due=now - timedelta(days=2),
        first_seen_at=now - timedelta(days=10),
        last_seen_at=now - timedelta(hours=1),
        seen_sources=["tenable", "crowdstrike"],
    )
    # Open finding 2: Critical KEV, ON_TRACK (approaching in 24h) on asset_2 (risk=90)
    f2 = FakeFinding(
        id=uuid4(),
        tenant_id=tenant.id,
        asset_id=asset_2.id,
        vulnerability_id=v_crit_kev.id,
        scanner="tenable",
        status="in_progress",
        severity="critical",
        port=None,
        protocol=None,
        location=None,
        evidence=None,
        risk_score=90.0,
        sla_due=now + timedelta(hours=24),
        first_seen_at=now - timedelta(days=5),
        last_seen_at=now - timedelta(hours=1),
        seen_sources=["tenable"],
    )
    # Open finding 3: High, ON_TRACK on asset_1 (risk=70)
    f3 = FakeFinding(
        id=uuid4(),
        tenant_id=tenant.id,
        asset_id=asset_1.id,
        vulnerability_id=v_high.id,
        scanner="aws_inspector",
        status="assigned",
        severity="high",
        port=None,
        protocol=None,
        location=None,
        evidence=None,
        risk_score=70.0,
        sla_due=now + timedelta(days=10),
        first_seen_at=now - timedelta(days=3),
        last_seen_at=now - timedelta(hours=2),
        seen_sources=["aws_inspector"],
    )
    # Open finding 4: Medium, ON_TRACK on asset_3 (risk=40)
    f4 = FakeFinding(
        id=uuid4(),
        tenant_id=tenant.id,
        asset_id=asset_3.id,
        vulnerability_id=v_med.id,
        scanner="trivy",
        status="open",
        severity="medium",
        port=None,
        protocol=None,
        location=None,
        evidence=None,
        risk_score=40.0,
        sla_due=now + timedelta(days=30),
        first_seen_at=now - timedelta(days=1),
        last_seen_at=now - timedelta(hours=1),
        seen_sources=["trivy"],
    )
    # Fixed finding 5: Critical KEV fixed in 24 hours, compliant with SLA
    f5 = FakeFinding(
        id=uuid4(),
        tenant_id=tenant.id,
        asset_id=asset_2.id,
        vulnerability_id=v_high.id,
        scanner="tenable",
        status="fixed",
        severity="critical",
        port=None,
        protocol=None,
        location=None,
        evidence=None,
        risk_score=85.0,
        sla_due=now + timedelta(days=2),
        first_seen_at=now - timedelta(days=4),
        last_seen_at=now - timedelta(days=3),
        fixed_at=now - timedelta(days=3),  # 24h MTTR
        seen_sources=["tenable"],
    )
    # Verified finding 6: High fixed in 12 hours, compliant with SLA
    f6 = FakeFinding(
        id=uuid4(),
        tenant_id=tenant.id,
        asset_id=asset_3.id,
        vulnerability_id=v_med.id,
        scanner="crowdstrike",
        status="verified",
        severity="high",
        port=None,
        protocol=None,
        location=None,
        evidence=None,
        risk_score=65.0,
        sla_due=now + timedelta(days=5),
        first_seen_at=now - timedelta(days=2),
        last_seen_at=now - timedelta(days=1, hours=12),
        fixed_at=now - timedelta(days=1, hours=12),  # 12h MTTR
        verified_at=now - timedelta(days=1),
        seen_sources=["crowdstrike"],
    )
    for finding in (f1, f2, f3, f4, f5, f6):
        store.findings[finding.id] = finding

    # Source provenance links
    for fid, src in [
        (f1.id, "tenable"),
        (f1.id, "crowdstrike"),
        (f2.id, "tenable"),
        (f3.id, "aws_inspector"),
        (f4.id, "trivy"),
        (f5.id, "tenable"),
        (f6.id, "crowdstrike"),
    ]:
        fs = FakeFindingSourceRecord(
            id=uuid4(),
            tenant_id=tenant.id,
            finding_id=fid,
            connector_id=None,
            source=src,
            source_finding_id=f"{src}-{fid}",
            source_severity="high",
            source_score=None,
            first_seen=now - timedelta(days=5),
            last_seen=now - timedelta(hours=1),
            state="open",
            payload_sha256="a" * 64,
        )
        store.finding_sources[fs.id] = fs

    c_healthy = FakeConnectorRecord(
        id=uuid4(),
        tenant_id=tenant.id,
        owner_group_id=grp_alpha.id,
        type="tenable",
        name="Tenable Cloud US",
        config={},
        credentials_encrypted="enc",
        credentials_key_id="k1",
        status="active",
        schedule="hourly",
        last_success_at=now - timedelta(minutes=20),
        consecutive_failures=0,
    )
    c_failing = FakeConnectorRecord(
        id=uuid4(),
        tenant_id=tenant.id,
        owner_group_id=grp_beta.id,
        type="aws_inspector",
        name="AWS Inspector Prod",
        config={},
        credentials_encrypted="enc",
        credentials_key_id="k1",
        status="error",
        schedule="hourly",
        consecutive_failures=3,
        last_error="STS AssumeRole failed",
    )
    store.connectors[c_healthy.id] = c_healthy
    store.connectors[c_failing.id] = c_failing

    alert = FakeConnectorAlertRecord(
        id=uuid4(),
        tenant_id=tenant.id,
        connector_id=c_failing.id,
        owner_group_id=grp_beta.id,
        alert_type="repeated_failure",
        severity="critical",
        status="open",
        consecutive_failures=3,
        message="Repeated failure",
    )
    store.connector_alerts[alert.id] = alert

    coll_online = FakeCollectorRecord(
        id=uuid4(),
        tenant_id=tenant.id,
        owner_group_id=grp_alpha.id,
        name="corp-dc-collector-01",
        status="active",
        last_heartbeat=now - timedelta(seconds=30),
        queue_depth=2,
    )
    coll_offline = FakeCollectorRecord(
        id=uuid4(),
        tenant_id=tenant.id,
        owner_group_id=grp_beta.id,
        name="payments-collector-02",
        status="offline",
        last_heartbeat=now - timedelta(minutes=15),
        queue_depth=7,
    )
    store.collectors[coll_online.id] = coll_online
    store.collectors[coll_offline.id] = coll_offline

    return {
        "tenant": tenant,
        "grp_alpha": grp_alpha,
        "grp_beta": grp_beta,
        "admin": admin,
        "executive": executive,
        "analyst_alpha": analyst_alpha,
        "asset_1": asset_1,
        "asset_2": asset_2,
        "asset_3": asset_3,
    }


def test_pure_dashboard_metrics_fixture_calculations() -> None:
    now = datetime(2026, 12, 14, 18, 0, 0, tzinfo=UTC)
    tenant_id = uuid4()
    g1 = MetricGroupRecord(id=uuid4(), name="Platform Core")
    g2 = MetricGroupRecord(id=uuid4(), name="Payments API")

    a1 = MetricAssetRecord(
        id=uuid4(),
        name="edge-gw-01",
        environment="prod",
        criticality=5,
        internet_exposed=True,
        owner_group_id=g1.id,
    )
    a2 = MetricAssetRecord(
        id=uuid4(),
        name="payments-db-01",
        environment="prod",
        criticality=5,
        internet_exposed=False,
        owner_group_id=g2.id,
    )

    f_crit_open = MetricFindingRecord(
        id=uuid4(),
        asset_id=a1.id,
        vulnerability_id=uuid4(),
        severity="critical",
        status="open",
        risk_score=95.0,
        first_seen_at=now - timedelta(days=10),
        last_seen_at=now,
        updated_at=now,
        sla_due=now - timedelta(hours=6),  # overdue
        cve_id="CVE-2024-0001",
        title="Edge RCE",
        is_kev=True,
        scanner="tenable",
    )
    f_high_open = MetricFindingRecord(
        id=uuid4(),
        asset_id=a1.id,
        vulnerability_id=uuid4(),
        severity="high",
        status="in_progress",
        risk_score=70.0,
        first_seen_at=now - timedelta(days=4),
        last_seen_at=now,
        updated_at=now,
        sla_due=now + timedelta(hours=12),  # compliant & approaching
        cve_id="CVE-2024-0002",
        title="Privilege Escalation",
        is_kev=False,
        scanner="aws_inspector",
    )
    f_crit_fixed = MetricFindingRecord(
        id=uuid4(),
        asset_id=a2.id,
        vulnerability_id=uuid4(),
        severity="critical",
        status="fixed",
        risk_score=90.0,
        first_seen_at=now - timedelta(hours=24),
        last_seen_at=now,
        updated_at=now,
        sla_due=now + timedelta(days=2),
        fixed_at=now,  # exactly 24.0h MTTR
        cve_id="CVE-2024-0003",
        title="DB Auth Bypass",
        is_kev=True,
        scanner="tenable",
    )
    f_high_verified = MetricFindingRecord(
        id=uuid4(),
        asset_id=a2.id,
        vulnerability_id=uuid4(),
        severity="high",
        status="verified",
        risk_score=60.0,
        first_seen_at=now - timedelta(hours=12),
        last_seen_at=now,
        updated_at=now,
        sla_due=now + timedelta(days=5),
        fixed_at=now,  # exactly 12.0h MTTR
        verified_at=now,
        cve_id="CVE-2024-0004",
        title="TLS Weak Config",
        is_kev=False,
        scanner="crowdstrike",
    )

    snapshot = DashboardMetricSnapshotInput(
        tenant_id=tenant_id,
        scope_key="tenant",
        groups=[g1, g2],
        assets=[a1, a2],
        findings=[f_crit_open, f_high_open, f_crit_fixed, f_high_verified],
        source_links=[
            MetricSourceLinkRecord(
                finding_id=f_crit_open.id, asset_id=a1.id, source="tenable", state="open"
            ),
            MetricSourceLinkRecord(
                finding_id=f_crit_open.id, asset_id=a1.id, source="crowdstrike", state="open"
            ),
            MetricSourceLinkRecord(
                finding_id=f_high_open.id, asset_id=a1.id, source="aws_inspector", state="open"
            ),
            MetricSourceLinkRecord(
                finding_id=f_crit_fixed.id, asset_id=a2.id, source="tenable", state="fixed"
            ),
            MetricSourceLinkRecord(
                finding_id=f_high_verified.id, asset_id=a2.id, source="crowdstrike", state="fixed"
            ),
        ],
        connectors=[
            MetricConnectorRecord(
                id=uuid4(),
                name="Tenable",
                type="tenable",
                status="active",
                schedule="hourly",
                consecutive_failures=0,
                last_success_at=now,
                last_error=None,
                open_alerts_count=0,
            ),
            MetricConnectorRecord(
                id=uuid4(),
                name="Inspector",
                type="aws_inspector",
                status="error",
                schedule="hourly",
                consecutive_failures=2,
                last_success_at=None,
                last_error="AccessDenied",
                open_alerts_count=1,
            ),
        ],
        collectors=[
            MetricCollectorRecord(
                id=uuid4(),
                name="dc-01",
                status="active",
                last_heartbeat=now,
                queue_depth=0,
            ),
        ],
        agents=[
            MetricAgentRecord(
                id=uuid4(),
                asset_id=a1.id,
                status="active",
            ),
        ],
    )

    metrics = compute_dashboard_metrics(snapshot, now=now)

    # 1. Open findings by severity
    assert metrics.open_findings_by_severity.total_open == 2
    sev_map = {item.severity: item.count for item in metrics.open_findings_by_severity.items}
    assert sev_map == {"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0}

    # 2. MTTR by severity
    assert metrics.mttr_by_severity.overall_resolved_count == 2
    assert metrics.mttr_by_severity.overall_avg_mttr_hours == 18.0
    mttr_map = {item.severity: item for item in metrics.mttr_by_severity.items}
    assert mttr_map["critical"].avg_mttr_hours == 24.0
    assert mttr_map["high"].avg_mttr_hours == 12.0

    # 3. SLA compliance & overdue
    assert metrics.sla_compliance.total_evaluated == 4
    assert metrics.sla_compliance.compliant_count == 3
    assert metrics.sla_compliance.overdue_count == 1
    assert metrics.sla_compliance.approaching_count == 1
    assert metrics.sla_compliance.compliance_pct == 75.0

    # 4. Top risky assets (only a1 has open findings)
    assert len(metrics.top_risky_assets) == 1
    assert metrics.top_risky_assets[0].asset_name == "edge-gw-01"
    assert metrics.top_risky_assets[0].aggregate_risk_score == 165.0
    assert metrics.top_risky_assets[0].max_risk_score == 95.0
    assert metrics.top_risky_assets[0].kev_count == 1

    # 5. 90-day trend
    assert metrics.trend_90d.days == 90
    assert len(metrics.trend_90d.items) == 90
    assert metrics.trend_90d.total_new == 4
    assert metrics.trend_90d.total_closed == 2

    # 6. Open KEV
    assert metrics.open_kev_findings.total_open_kev == 1
    assert metrics.open_kev_findings.overdue_kev_count == 1
    assert metrics.open_kev_findings.items[0].cve_id == "CVE-2024-0001"

    # 7. Findings by group
    grp_map = {g.group_name: g for g in metrics.findings_by_group}
    assert grp_map["Platform Core"].open_count == 2
    assert grp_map["Platform Core"].overdue_count == 1
    assert grp_map["Payments API"].open_count == 0

    # 8. Source coverage
    src_map = {s.source: s for s in metrics.coverage_by_source.items}
    assert src_map["tenable"].assets_count == 2
    assert src_map["tenable"].open_count == 1
    assert src_map["crowdstrike"].assets_count == 2
    assert src_map["aws_inspector"].findings_count == 1

    # 9. Connector & collector health
    assert metrics.connector_health.connectors_total == 2
    assert metrics.connector_health.healthy_count == 1
    assert metrics.connector_health.error_count == 1
    assert metrics.connector_health.open_alerts_count == 1
    assert metrics.connector_health.collectors_online == 1

    # 10. Reopen rate & agent coverage
    assert metrics.reopen_metrics.ever_resolved_count == 2
    assert metrics.reopen_metrics.reopened_findings_count == 0
    assert metrics.reopen_metrics.reopen_rate_pct == 0.0
    assert metrics.agent_coverage.total_assets == 2
    assert metrics.agent_coverage.assets_with_agent == 1
    assert metrics.agent_coverage.assets_without_agent == 1
    assert metrics.agent_coverage.coverage_pct == 50.0

    # Compact PDF + CSV output checks
    from app.services.pdf_writer import extract_pdf_pages_text

    pdf_bytes = build_compact_security_pdf(metrics, report_type="executive")
    assert pdf_bytes.startswith(b"%PDF-1.4")
    assert b"%%EOF" in pdf_bytes
    extracted_pdf = "\n".join(extract_pdf_pages_text(pdf_bytes))
    assert "Top 10 Risky Assets" in extracted_pdf
    assert "SLA Status" in extracted_pdf
    assert len(pdf_bytes) < 50_000

    csv_bytes = build_dashboard_csv_bytes(metrics, report_type="executive")
    csv_text = csv_bytes.decode("utf-8")
    assert "edge-gw-01" in csv_text
    assert "sla_compliance_pct=75.0" in csv_text
    assert "reopen_rate" in csv_text
    assert "agent_coverage" in csv_text


async def test_dashboard_redis_cache_tenant_isolation_and_sub_endpoints(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
) -> None:
    now = datetime.now(UTC)
    seeded = _seed_known_dashboard_fixture(store, now)
    exec_user = seeded["executive"]
    analyst_user = seeded["analyst_alpha"]

    tenant_b = seed_tenant(store, name="OtherCorp", slug="othercorp")
    exec_b = seed_user(
        store,
        tenant_id=tenant_b.id,
        role=Role.EXECUTIVE,
        email="exec@othercorp.io",
        full_name="Other Exec",
    )

    exec_headers = auth_headers_for(exec_user, test_settings, store=store)  # type: ignore[arg-type]

    # Unauthenticated rejected
    unauth = await client.get("/api/v1/dashboards/metrics")
    assert unauth.status_code == 401

    # Cache miss populates tenant-keyed cache
    r1 = await client.get("/api/v1/dashboards/metrics", headers=exec_headers)
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["cache_hit"] is False
    assert d1["open_findings_by_severity"]["total_open"] == 4
    assert d1["sla_compliance"]["overdue_count"] == 1
    assert store.dashboard_snapshot_loads == 1

    # Second call hits Redis cache without reloading DB snapshot
    r2 = await client.get("/api/v1/dashboards/metrics", headers=exec_headers)
    assert r2.status_code == 200
    assert r2.json()["cache_hit"] is True
    assert store.dashboard_snapshot_loads == 1

    # Explicit refresh=true bypasses cache
    r3 = await client.get("/api/v1/dashboards/metrics?refresh=true", headers=exec_headers)
    assert r3.status_code == 200
    assert r3.json()["cache_hit"] is False
    assert store.dashboard_snapshot_loads == 2

    # All individual cached endpoints succeed
    for path in (
        "/api/v1/dashboards/open-by-severity",
        "/api/v1/dashboards/mttr",
        "/api/v1/dashboards/sla",
        "/api/v1/dashboards/top-risky-assets",
        "/api/v1/dashboards/trend-90d",
        "/api/v1/dashboards/open-kev",
        "/api/v1/dashboards/by-group",
        "/api/v1/dashboards/source-coverage",
        "/api/v1/dashboards/connector-health",
        "/api/v1/dashboards/reopen-rate",
        "/api/v1/dashboards/agent-coverage",
    ):
        sub_res = await client.get(path, headers=exec_headers)
        assert sub_res.status_code == 200, path
        assert sub_res.json()["cache_hit"] is True

    # Group-scoped analyst uses a distinct cache key and only sees Platform Core (3 open findings)
    analyst_headers = auth_headers_for(analyst_user, test_settings, store=store)  # type: ignore[arg-type]
    r_analyst = await client.get("/api/v1/dashboards/metrics", headers=analyst_headers)
    assert r_analyst.status_code == 200
    analyst_data = r_analyst.json()
    assert analyst_data["cache_hit"] is False
    assert analyst_data["scope_key"].startswith("groups:")
    assert analyst_data["open_findings_by_severity"]["total_open"] == 3  # excludes Payments API f2

    # Tenant B executive gets empty Tenant B data and never hits Tenant A cache
    exec_b_headers = auth_headers_for(exec_b, test_settings, store=store)  # type: ignore[arg-type]
    r_b = await client.get("/api/v1/dashboards/metrics", headers=exec_b_headers)
    assert r_b.status_code == 200
    assert r_b.json()["cache_hit"] is False
    assert r_b.json()["open_findings_by_severity"]["total_open"] == 0


async def test_report_export_streaming_pdf_and_requester_only_download(
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
) -> None:
    now = datetime.now(UTC)
    seeded = _seed_known_dashboard_fixture(store, now)
    admin = seeded["admin"]
    executive = seeded["executive"]

    tenant_b = seed_tenant(store, name="TenantB", slug="tenantb")
    admin_b = seed_user(
        store,
        tenant_id=tenant_b.id,
        role=Role.TENANT_ADMIN,
        email="admin@tenantb.io",
        full_name="Admin B",
    )

    exec_headers = auth_headers_for(executive, test_settings, store=store)  # type: ignore[arg-type]
    admin_headers = auth_headers_for(admin, test_settings, store=store)  # type: ignore[arg-type]
    admin_b_headers = auth_headers_for(admin_b, test_settings, store=store)  # type: ignore[arg-type]

    # Executive generates a PDF report
    create_pdf = await client.post(
        "/api/v1/reports",
        headers=exec_headers,
        json={"report_type": "executive", "format": "pdf"},
    )
    assert create_pdf.status_code == 201
    pdf_meta = create_pdf.json()
    report_id = pdf_meta["id"]
    assert pdf_meta["format"] == "pdf"
    assert pdf_meta["size_bytes"] > 500

    # Requester downloads successfully
    dl_ok = await client.get(f"/api/v1/reports/{report_id}/download", headers=exec_headers)
    assert dl_ok.status_code == 200
    assert dl_ok.headers["content-type"] == "application/pdf"
    assert dl_ok.content.startswith(b"%PDF-1.4")

    # Even a tenant_admin in the SAME tenant cannot download another requester's report (403)
    dl_forbidden = await client.get(f"/api/v1/reports/{report_id}/download", headers=admin_headers)
    assert dl_forbidden.status_code == 403

    # Tenant B admin gets 404 (tenant isolation)
    dl_cross_tenant = await client.get(
        f"/api/v1/reports/{report_id}/download", headers=admin_b_headers
    )
    assert dl_cross_tenant.status_code == 404

    # Listing reports shows only requester's own exports
    list_exec = await client.get("/api/v1/reports", headers=exec_headers)
    assert list_exec.status_code == 200
    assert list_exec.json()["total"] == 1
    list_admin = await client.get("/api/v1/reports", headers=admin_headers)
    assert list_admin.status_code == 200
    assert list_admin.json()["total"] == 0

    # Streaming CSV export (executive role requesting analyst type is safely coerced to executive)
    stream_csv = await client.get(
        "/api/v1/reports/stream.csv?report_type=analyst", headers=exec_headers
    )
    assert stream_csv.status_code == 200
    assert stream_csv.headers["content-type"].startswith("text/csv")
    assert stream_csv.headers["x-content-type-options"] == "nosniff"
    assert "kavach-executive-report-" in stream_csv.headers["content-disposition"]
    csv_body = stream_csv.text
    assert "prod-edge-gw-01" in csv_body
    assert "Platform Core" in csv_body
    assert "connector_health" in csv_body
    assert "trend_90d" in csv_body
