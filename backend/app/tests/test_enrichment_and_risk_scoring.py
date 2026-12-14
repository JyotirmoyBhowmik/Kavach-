from __future__ import annotations

import json
import secrets
from datetime import UTC, date, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import FastAPI
from httpx import AsyncClient

from app.api.internal_jobs import get_scheduler_service
from app.api.vulnerabilities import get_vulnerability_risk_service
from app.core.config import Settings
from app.core.security import Role
from app.models.scan import EnrichmentFeed, EnrichmentSyncStatus, FindingStatus, Severity
from app.repositories.enrichment_repository import enrichment_advisory_lock_key
from app.services.enrichment_clients import (
    CisaKevClient,
    EnrichmentClientError,
    EpssClient,
    NvdClient,
    parse_nvd_cve_item,
    sanitize_reference_urls,
    validate_enrichment_url,
)
from app.services.enrichment_service import EnrichmentSyncService, VulnerabilityRiskService
from app.services.risk_scoring import (
    RiskScoreInputs,
    RiskScoringWeights,
    SlaPolicy,
    VendorScoreInput,
    compute_finding_risk_score,
    compute_sla_due,
    extract_vendor_scores,
)
from app.services.scheduler_service import (
    SchedulerService,
    compute_internal_job_signature,
)
from app.tests.conftest import (
    FakeAuditRepository,
    FakeEnrichmentRepository,
    FakeFinding,
    FakeFindingSourceRecord,
    FakeIamRepository,
    FakeSchedulerSessionProvider,
    FakeVulnerability,
    InMemoryStore,
    auth_headers_for,
    seed_asset,
    seed_group,
    seed_user,
)


def _signed_headers(
    body: bytes,
    *,
    settings: Settings,
    timestamp: int | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    ts = str(int(datetime.now(UTC).timestamp()) if timestamp is None else timestamp)
    nonce_val = nonce or f"nonce-{secrets.token_urlsafe(18)}"
    secret = settings.internal_job_secret.get_secret_value()  # type: ignore[union-attr]
    sig = compute_internal_job_signature(
        secret=secret,
        timestamp=ts,
        nonce=nonce_val,
        raw_body=body,
    )
    return {
        "Content-Type": "application/json",
        "X-Kavach-Timestamp": ts,
        "X-Kavach-Nonce": nonce_val,
        "X-Kavach-Signature": sig,
    }


def _seed_vuln_and_finding(
    store: InMemoryStore,
    *,
    tenant_id: UUID,
    asset_id: UUID,
    cve_id: str,
    title: str | None = None,
    cvss_score: float | None = 9.0,
    severity: str = Severity.CRITICAL.value,
    status: str = FindingStatus.OPEN.value,
    source: str = "tenable",
    source_score: float | None = 8.9,
    references: list[str] | None = None,
    first_seen_at: datetime | None = None,
) -> tuple[FakeVulnerability, FakeFinding]:
    now = first_seen_at or datetime.now(UTC)
    vuln = FakeVulnerability(
        id=uuid4(),
        tenant_id=tenant_id,
        external_id=cve_id,
        cve_id=cve_id,
        title=title or cve_id,
        severity=severity,
        cvss_score=cvss_score,
        references=list(references or []),
    )
    store.vulnerabilities[vuln.id] = vuln

    finding = FakeFinding(
        id=uuid4(),
        tenant_id=tenant_id,
        asset_id=asset_id,
        vulnerability_id=vuln.id,
        scanner=source,
        winning_source=source,
        seen_sources=[source],
        status=status,
        severity=severity,
        port=443,
        protocol="tcp",
        location="/",
        evidence="Matched package version",
        first_seen_at=now,
        last_seen_at=now,
    )
    store.findings[finding.id] = finding

    fs = FakeFindingSourceRecord(
        id=uuid4(),
        tenant_id=tenant_id,
        finding_id=finding.id,
        connector_id=None,
        source=source,
        source_finding_id=f"{source}-{cve_id}",
        source_severity=severity,
        source_score=source_score,
        first_seen=now,
        last_seen=now,
        state=status,
        payload_sha256="sha-test",
        source_asset_id=asset_id,
    )
    store.finding_sources[fs.id] = fs
    return vuln, finding


def _mock_feed_clients() -> tuple[NvdClient, CisaKevClient, EpssClient]:
    async def _noop_sleep(_seconds: float) -> None:
        return None

    nvd_transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={
                "resultsPerPage": 1,
                "startIndex": 0,
                "totalResults": 1,
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2024-3094",
                            "published": "2024-03-29T17:15:00.000",
                            "lastModified": "2024-04-02T14:00:00.000",
                            "descriptions": [
                                {
                                    "lang": "en",
                                    "value": "Malicious code discovered in XZ Utils upstream tarballs leading to SSH pre-auth RCE.",
                                }
                            ],
                            "metrics": {
                                "cvssMetricV31": [
                                    {
                                        "type": "Primary",
                                        "cvssData": {
                                            "baseScore": 10.0,
                                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                                            "baseSeverity": "CRITICAL",
                                        },
                                    }
                                ]
                            },
                            "weaknesses": [
                                {
                                    "description": [
                                        {"lang": "en", "value": "CWE-506"}
                                    ]
                                }
                            ],
                            "references": [
                                {"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-3094"},
                                {"url": "javascript:alert(1)"},
                            ],
                        }
                    }
                ],
            },
        )
    )
    kev_transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            headers={"ETag": '"kev-v2026-04-01"'},
            json={
                "catalogVersion": "2026.04.01",
                "dateReleased": "2026-04-01T12:00:00Z",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2024-3094",
                        "vulnerabilityName": "XZ Utils Embedded Malicious Code",
                        "shortDescription": "XZ Utils backdoor affecting liblzma.",
                        "dateAdded": "2024-04-01",
                        "dueDate": "2024-04-22",
                        "knownRansomwareCampaignUse": "Unknown",
                        "requiredAction": "Downgrade xz-utils and rebuild affected images immediately.",
                        "cwes": ["CWE-506"],
                    }
                ],
            },
        )
    )
    epss_transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={
                "status": "OK",
                "data": [
                    {
                        "cve": "CVE-2024-3094",
                        "epss": "0.94500",
                        "percentile": "0.99850",
                        "date": "2026-04-01",
                    }
                ],
            },
        )
    )
    nvd = NvdClient(
        api_key="test-nvd-key",
        http_client=httpx.AsyncClient(transport=nvd_transport),
        min_request_interval_seconds=0.0,
        sleep_fn=_noop_sleep,
    )
    kev = CisaKevClient(
        http_client=httpx.AsyncClient(transport=kev_transport),
        sleep_fn=_noop_sleep,
    )
    epss = EpssClient(
        http_client=httpx.AsyncClient(transport=epss_transport),
        sleep_fn=_noop_sleep,
    )
    return nvd, kev, epss


# --- 1. Pure Risk Scoring & SLA Unit Tests ---


def test_pure_risk_scoring_all_six_factors_and_sum_invariant() -> None:
    inputs = RiskScoreInputs(
        cvss_score=9.8,
        epss_score=0.912,
        epss_percentile=0.994,
        is_kev=True,
        kev_due_date=date(2026, 4, 20),
        vendor_scores=(
            VendorScoreInput(source="tenable", label="Tenable VPR", raw_value=9.2),
            VendorScoreInput(source="crowdstrike", label="CrowdStrike ExPRT", raw_value="CRITICAL"),
        ),
        asset_criticality=5,
        internet_exposed=True,
    )
    result = compute_finding_risk_score(inputs)

    assert len(result.factors) == 6
    assert 90.0 <= result.score <= 100.0
    assert result.tier == "critical"

    # Contributions sum transparently to the 0-100 score; effective weights sum to 100%
    sum_contrib = round(sum(f.contribution for f in result.factors), 1)
    assert abs(sum_contrib - result.score) <= 0.2
    assert abs(sum(f.effective_weight_pct for f in result.factors) - 100.0) <= 0.5

    # CrowdStrike ExPRT CRITICAL normalizes to 95.0 (> Tenable VPR 9.2 -> 92.0)
    vendor_factor = next(f for f in result.factors if f.factor == "vendor_score")
    assert vendor_factor.normalized_score == 95.0
    assert "Tenable VPR 9.2/10" in vendor_factor.raw_value
    assert "CrowdStrike ExPRT CRITICAL" in vendor_factor.raw_value


def test_pure_risk_scoring_monotonicity_and_custom_weights() -> None:
    base = RiskScoreInputs(
        cvss_score=7.5,
        epss_score=0.20,
        is_kev=False,
        vendor_scores=(VendorScoreInput(source="aws_inspector", label="AWS Inspector", raw_value=6.5),),
        asset_criticality=2,
        internet_exposed=False,
    )
    base_res = compute_finding_risk_score(base)

    # Flip KEV -> True, increase EPSS, raise criticality, expose to internet
    with_kev = compute_finding_risk_score(RiskScoreInputs(**{**base.__dict__, "is_kev": True}))
    higher_epss = compute_finding_risk_score(RiskScoreInputs(**{**base.__dict__, "epss_score": 0.85}))
    higher_crit = compute_finding_risk_score(RiskScoreInputs(**{**base.__dict__, "asset_criticality": 5}))
    exposed = compute_finding_risk_score(RiskScoreInputs(**{**base.__dict__, "internet_exposed": True}))

    assert with_kev.score > base_res.score
    assert higher_epss.score > base_res.score
    assert higher_crit.score > base_res.score
    assert exposed.score > base_res.score

    # Custom weights emphasizing EPSS & KEV proportionally increase their contributions
    custom = RiskScoringWeights(
        cvss=10.0,
        epss=40.0,
        kev=30.0,
        vendor_score=5.0,
        asset_criticality=10.0,
        internet_exposure=5.0,
    )
    custom_res = compute_finding_risk_score(
        RiskScoreInputs(
            cvss_score=5.0,
            epss_score=0.90,
            is_kev=True,
            asset_criticality=3,
            internet_exposed=False,
        ),
        weights=custom,
    )
    epss_factor = next(f for f in custom_res.factors if f.factor == "epss")
    assert epss_factor.effective_weight_pct == 40.0
    assert epss_factor.contribution == 36.0


def test_extract_vendor_scores_reads_references_and_finding_sources() -> None:
    fs_row = FakeFindingSourceRecord(
        id=uuid4(),
        tenant_id=uuid4(),
        finding_id=uuid4(),
        connector_id=None,
        source="aws_inspector",
        source_finding_id="insp-1",
        source_severity="high",
        source_score=8.4,
        first_seen=datetime.now(UTC),
        last_seen=datetime.now(UTC),
        state="open",
        payload_sha256="abc",
    )
    extracted = extract_vendor_scores(
        references=("vpr:9.1", "exprt:HIGH", "https://nvd.nist.gov"),
        finding_sources=[fs_row],
    )
    assert [(v.source, v.raw_value) for v in extracted] == [
        ("tenable", 9.1),
        ("crowdstrike", "HIGH"),
        ("aws_inspector", 8.4),
    ]


def test_compute_sla_due_applies_tier_days_kev_cap_and_closed_none() -> None:
    first_seen = datetime(2026, 4, 1, 10, 0, 0, tzinfo=UTC)
    policy = SlaPolicy(critical_days=7, high_days=14, medium_days=30, low_days=90, kev_sla_override=True)

    # Critical score -> 7 days
    crit_due = compute_sla_due(
        risk_score=86.0,
        first_seen_at=first_seen,
        status=FindingStatus.OPEN.value,
        sla_policy=policy,
    )
    assert crit_due == first_seen + timedelta(days=7)

    # KEV due date earlier than tier deadline caps sla_due when kev_sla_override=True
    earlier_kev = date(2026, 4, 3)
    kev_due = compute_sla_due(
        risk_score=65.0,
        first_seen_at=first_seen,
        status=FindingStatus.OPEN.value,
        is_kev=True,
        kev_due_date=earlier_kev,
        sla_policy=policy,
    )
    assert kev_due == datetime(2026, 4, 3, 23, 59, 59, tzinfo=UTC)

    # Closed findings return None
    for closed_status in (
        FindingStatus.FIXED.value,
        FindingStatus.FALSE_POSITIVE.value,
        FindingStatus.ACCEPTED_RISK.value,
    ):
        assert (
            compute_sla_due(
                risk_score=95.0,
                first_seen_at=first_seen,
                status=closed_status,
                is_kev=True,
                kev_due_date=earlier_kev,
                sla_policy=policy,
            )
            is None
        )


# --- 2. Enrichment Feed Clients & SSRF/XSS Safety Unit Tests ---


@pytest.mark.asyncio
async def test_nvd_client_parses_cve2_sanitizes_urls_and_retries_429() -> None:
    calls = 0
    sleeps: list[float] = []

    async def _record_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(429, headers={"Retry-After": "1.5"})
        assert request.headers.get("apiKey") == "secret-nvd-key"
        return httpx.Response(
            200,
            json={
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2023-44487",
                            "published": "2023-10-10T14:15:00.000",
                            "lastModified": "2024-02-01T12:00:00.000",
                            "descriptions": [
                                {"lang": "en", "value": "HTTP/2 Rapid Reset denial of service."}
                            ],
                            "metrics": {
                                "cvssMetricV31": [
                                    {
                                        "type": "Primary",
                                        "cvssData": {
                                            "baseScore": 7.5,
                                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                                            "baseSeverity": "HIGH",
                                        },
                                    }
                                ]
                            },
                            "weaknesses": [{"description": [{"value": "CWE-400"}]}],
                            "references": [
                                {"url": "https://httpd.apache.org/security/"},
                                {"url": "javascript:alert(document.domain)"},
                                {"url": "data:text/html,<script>alert(1)</script>"},
                            ],
                        }
                    }
                ]
            },
        )

    client = NvdClient(
        api_key="secret-nvd-key",
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(_handler)),
        min_request_interval_seconds=0.0,
        sleep_fn=_record_sleep,
    )
    records = await client.fetch_cves(["cve-2023-44487"])
    assert calls == 2
    assert sleeps == [1.5]
    assert len(records) == 1
    rec = records[0]
    assert rec.cve_id == "CVE-2023-44487"
    assert rec.cvss_score == 7.5
    assert rec.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
    assert rec.cwe == "CWE-400"
    assert rec.references == ("https://httpd.apache.org/security/",)


@pytest.mark.asyncio
async def test_cisa_kev_client_etag_304_idempotency_and_epss_batching() -> None:
    async def _noop_sleep(_s: float) -> None:
        return None

    kev_transport = httpx.MockTransport(
        lambda req: httpx.Response(304, headers={"ETag": '"kev-etag-1"'})
        if req.headers.get("If-None-Match") == '"kev-etag-1"'
        else httpx.Response(
            200,
            headers={"ETag": '"kev-etag-1"'},
            json={
                "catalogVersion": "2026.04.01",
                "vulnerabilities": [
                    {"cveID": "CVE-2021-44228", "vulnerabilityName": "Log4Shell", "dueDate": "2021-12-24"}
                ],
            },
        )
    )
    kev = CisaKevClient(
        http_client=httpx.AsyncClient(transport=kev_transport),
        sleep_fn=_noop_sleep,
    )
    first = await kev.fetch_catalog()
    assert first.not_modified is False
    assert first.etag == '"kev-etag-1"'
    assert len(first.entries) == 1

    second = await kev.fetch_catalog(etag=first.etag)
    assert second.not_modified is True
    assert second.entries == ()

    # EPSS batching across >1 batch (batch_size=2 for 3 CVEs) + 429 retry
    epss_requests: list[str] = []

    def _epss_handler(req: httpx.Request) -> httpx.Response:
        cves_param = req.url.params.get("cve", "")
        epss_requests.append(cves_param)
        if len(epss_requests) == 1:
            return httpx.Response(429, headers={"Retry-After": "0.2"})
        rows = [
            {"cve": cid, "epss": "0.550", "percentile": "0.910", "date": "2026-04-01"}
            for cid in cves_param.split(",")
            if cid
        ]
        return httpx.Response(200, json={"data": rows})

    epss = EpssClient(
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(_epss_handler)),
        batch_size=2,
        sleep_fn=_noop_sleep,
    )
    entries = await epss.fetch_scores(["CVE-2021-44228", "CVE-2024-3094", "CVE-2023-44487"])
    assert len(entries) == 3
    assert len(epss_requests) == 3  # 1 failed 429 + 2 successful batches


def test_enrichment_url_allowlist_and_reference_sanitization() -> None:
    with pytest.raises(EnrichmentClientError):
        validate_enrichment_url("http://services.nvd.nist.gov/rest/json/cves/2.0")
    with pytest.raises(EnrichmentClientError):
        validate_enrichment_url("https://169.254.169.254/latest/meta-data/")
    with pytest.raises(EnrichmentClientError):
        validate_enrichment_url("https://evil.attacker.example/feed.json")

    assert (
        sanitize_reference_urls(
            [
                "https://www.cisa.gov/kev",
                "javascript:alert(1)",
                "vbscript:msgbox(1)",
                "data:text/html,hi",
                "http://example.com/advisory",
            ]
        )
        == ["https://www.cisa.gov/kev", "http://example.com/advisory"]
    )
    assert parse_nvd_cve_item({"cve": {"id": "NOT-A-CVE"}}) is None


# --- 3. B8 Scheduler Integration Tests (Enrichment Feeds + Recompute + Idempotency + Locking) ---


@pytest.mark.asyncio
async def test_scheduler_enrichment_feeds_enrich_cves_recompute_risk_and_enforce_locks(
    app: FastAPI,
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    org_id: UUID,
) -> None:
    group = seed_group(store, tenant_id=org_id, name="Platform", slug="platform")
    asset = seed_asset(
        store,
        tenant_id=org_id,
        owner_group_id=group.id,
        name="bastion-prod-01",
        criticality=5,
        internet_exposed=True,
    )
    vuln, finding = _seed_vuln_and_finding(
        store,
        tenant_id=org_id,
        asset_id=asset.id,
        cve_id="CVE-2024-3094",
        cvss_score=None,
        source="tenable",
        source_score=9.4,
    )

    nvd, kev, epss = _mock_feed_clients()
    iam_repo = FakeIamRepository(store)
    audit_repo = FakeAuditRepository(store)

    app.dependency_overrides[get_scheduler_service] = lambda: SchedulerService(
        settings=test_settings,
        session_provider=FakeSchedulerSessionProvider(
            store=store,
            iam_repo=iam_repo,
            audit_repo=audit_repo,
            settings=test_settings,
        ),
        nvd_client=nvd,
        kev_client=kev,
        epss_client=epss,
    )

    # First signed B8 scheduler run triggers CISA KEV, EPSS, and NVD feeds
    body = json.dumps({"include_enrichment": True, "max_connectors": 5}).encode("utf-8")
    resp = await client.post(
        "/internal/jobs/run",
        content=body,
        headers=_signed_headers(body, settings=test_settings),
    )
    assert resp.status_code == 200
    payload = resp.json()
    statuses_by_feed = {row["feed_name"]: row for row in payload["enrichment"]}
    assert statuses_by_feed["cisa_kev"]["status"] == "completed"
    assert statuses_by_feed["epss"]["status"] == "completed"
    assert statuses_by_feed["nvd"]["status"] == "completed"
    assert statuses_by_feed["nvd"]["findings_recomputed"] == 1

    # Vulnerability is now enriched with NVD + KEV + EPSS fields
    assert vuln.cvss_score == 10.0
    assert vuln.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    assert vuln.cwe == "CWE-506"
    assert vuln.is_kev is True
    assert vuln.kev_due_date == date(2024, 4, 22)
    assert vuln.epss_score == 0.945
    assert vuln.epss_percentile == 0.9985
    assert vuln.references == ["https://nvd.nist.gov/vuln/detail/CVE-2024-3094"]

    # Finding risk score, breakdown, and KEV-capped SLA were automatically recomputed
    assert finding.risk_score >= 95.0
    assert finding.risk_breakdown is not None
    assert len(finding.risk_breakdown["factors"]) == 6
    assert finding.sla_due == datetime(2024, 4, 22, 23, 59, 59, tzinfo=UTC)

    # Last-sync cursor & state persisted
    assert store.enrichment_sync_states["cisa_kev"].cursor["etag"] == '"kev-v2026-04-01"'
    assert store.enrichment_sync_states["epss"].cursor["last_score_date"] == "2026-04-01"
    assert store.enrichment_sync_states["nvd"].last_success_at is not None

    # Immediate re-run is idempotent: feeds are not_due
    body2 = json.dumps({"include_enrichment": True, "max_connectors": 5}).encode("utf-8")
    resp2 = await client.post(
        "/internal/jobs/run",
        content=body2,
        headers=_signed_headers(body2, settings=test_settings),
    )
    assert resp2.status_code == 200
    for row in resp2.json()["enrichment"]:
        assert row["status"] == "not_due"

    # Holding the advisory lock causes that feed to return skipped_locked
    lock_key = enrichment_advisory_lock_key(EnrichmentFeed.CISA_KEV.value)
    store.held_advisory_locks.add(lock_key)
    try:
        sync_svc = EnrichmentSyncService(
            enrichment_repo=FakeEnrichmentRepository(store),  # type: ignore[arg-type]
            settings=test_settings,
            nvd_client=nvd,
            kev_client=kev,
            epss_client=epss,
        )
        locked_res = await sync_svc.sync_feed(feed=EnrichmentFeed.CISA_KEV, force=True)
        assert locked_res.skipped_locked is True
        assert locked_res.status == "skipped_locked"
    finally:
        store.held_advisory_locks.discard(lock_key)


# --- 4. API RBAC, Tenant/Group Isolation, Asset Criticality & Scoring Config Recomputation ---


@pytest.mark.asyncio
async def test_vulnerability_detail_rbac_asset_change_recomputation_and_admin_weights(
    app: FastAPI,
    client: AsyncClient,
    store: InMemoryStore,
    test_settings: Settings,
    org_id: UUID,
    other_org_id: UUID,
) -> None:
    group_a = seed_group(store, tenant_id=org_id, name="Core App", slug="core-app")
    group_b = seed_group(store, tenant_id=org_id, name="Finance Ops", slug="finance-ops")

    admin_a = seed_user(
        store, tenant_id=org_id, role=Role.TENANT_ADMIN, email="admin-a@kavach.test"
    )
    analyst_group_a = seed_user(
        store,
        tenant_id=org_id,
        role=Role.ANALYST,
        email="analyst-a@kavach.test",
        group_ids=(group_a.id,),
    )
    admin_b = seed_user(
        store, tenant_id=other_org_id, role=Role.TENANT_ADMIN, email="admin-b@kavach.test"
    )

    asset_a = seed_asset(
        store,
        tenant_id=org_id,
        owner_group_id=group_a.id,
        name="api-gateway-01",
        criticality=2,
        internet_exposed=False,
    )
    asset_b = seed_asset(
        store,
        tenant_id=org_id,
        owner_group_id=group_b.id,
        name="erp-internal-01",
        criticality=4,
        internet_exposed=False,
    )

    vuln, finding_a = _seed_vuln_and_finding(
        store,
        tenant_id=org_id,
        asset_id=asset_a.id,
        cve_id="CVE-2024-3094",
        cvss_score=8.8,
        source="tenable",
        source_score=8.5,
    )
    # Initial recompute
    enrich_repo = FakeEnrichmentRepository(store)
    await enrich_repo.recompute_findings_risk(tenant_id=org_id)
    initial_score = finding_a.risk_score

    # Also attach a finding on group_b asset
    finding_b = FakeFinding(
        id=uuid4(),
        tenant_id=org_id,
        asset_id=asset_b.id,
        vulnerability_id=vuln.id,
        scanner="aws_inspector",
        winning_source="aws_inspector",
        seen_sources=["aws_inspector"],
        status=FindingStatus.OPEN.value,
        severity=Severity.HIGH.value,
        port=8080,
        protocol="tcp",
        location="/",
        evidence="liblzma package",
        first_seen_at=datetime.now(UTC),
        last_seen_at=datetime.now(UTC),
    )
    store.findings[finding_b.id] = finding_b
    await enrich_repo.recompute_findings_risk(tenant_id=org_id)

    # 1. Cross-tenant isolation returns 404
    cross_resp = await client.get(
        f"/api/v1/vulnerabilities/{vuln.id}",
        headers=auth_headers_for(admin_b, test_settings, store=store),
    )
    assert cross_resp.status_code == 404

    # 2. Group-scoped analyst only sees group_a affected finding, NOT group_b
    analyst_detail = await client.get(
        f"/api/v1/vulnerabilities/{vuln.id}",
        headers=auth_headers_for(analyst_group_a, test_settings, store=store),
    )
    assert analyst_detail.status_code == 200
    assert [f["asset_id"] for f in analyst_detail.json()["affected_findings"]] == [str(asset_a.id)]

    # 3. Updating asset criticality (2 -> 5) & internet_exposed (False -> True) recomputes risk & SLA
    patch_asset = await client.patch(
        f"/api/v1/assets/{asset_a.id}",
        headers=auth_headers_for(admin_a, test_settings, store=store),
        json={"criticality": 5, "internet_exposed": True},
    )
    assert patch_asset.status_code == 200
    assert finding_a.risk_score > initial_score

    admin_detail = await client.get(
        f"/api/v1/vulnerabilities/{vuln.id}",
        headers=auth_headers_for(admin_a, test_settings, store=store),
    )
    assert admin_detail.status_code == 200
    detail_json = admin_detail.json()
    assert len(detail_json["affected_findings"]) == 2
    recomputed_a = next(
        f for f in detail_json["affected_findings"] if f["asset_id"] == str(asset_a.id)
    )
    assert recomputed_a["risk_score"] == finding_a.risk_score
    assert len(recomputed_a["risk_breakdown"]["factors"]) == 6

    # 4. Non-admin (analyst) cannot update scoring config or trigger enrichment sync (403)
    forbidden_cfg = await client.put(
        "/api/v1/vulnerabilities/risk-scoring/config",
        headers=auth_headers_for(analyst_group_a, test_settings, store=store),
        json={
            "cvss_weight": 40,
            "epss_weight": 20,
            "kev_weight": 10,
            "vendor_score_weight": 10,
            "asset_criticality_weight": 10,
            "internet_exposure_weight": 10,
            "sla_critical_days": 5,
            "sla_high_days": 14,
            "sla_medium_days": 30,
            "sla_low_days": 90,
            "kev_sla_override": True,
        },
    )
    assert forbidden_cfg.status_code == 403

    forbidden_sync = await client.post(
        "/api/v1/vulnerabilities/enrichment/sync",
        headers=auth_headers_for(analyst_group_a, test_settings, store=store),
        json={"force": True},
    )
    assert forbidden_sync.status_code == 403

    # 5. Tenant admin updates weights & SLA -> recomputes all findings & records audit log
    score_before_weight_change = finding_a.risk_score
    update_cfg = await client.put(
        "/api/v1/vulnerabilities/risk-scoring/config",
        headers=auth_headers_for(admin_a, test_settings, store=store),
        json={
            "cvss_weight": 50,
            "epss_weight": 10,
            "kev_weight": 10,
            "vendor_score_weight": 10,
            "asset_criticality_weight": 10,
            "internet_exposure_weight": 10,
            "sla_critical_days": 3,
            "sla_high_days": 10,
            "sla_medium_days": 21,
            "sla_low_days": 60,
            "kev_sla_override": True,
        },
    )
    assert update_cfg.status_code == 200
    cfg_json = update_cfg.json()
    assert cfg_json["is_custom"] is True
    assert cfg_json["recomputed_findings_count"] == 2
    assert finding_a.risk_score != score_before_weight_change
    assert any(log.action == "risk_scoring.config_updated" for log in store.audit_logs)

    # 6. Tenant admin can trigger on-demand enrichment sync and inspect feed statuses
    nvd, kev, epss = _mock_feed_clients()
    audit_repo = FakeAuditRepository(store)
    app.dependency_overrides[get_vulnerability_risk_service] = lambda: VulnerabilityRiskService(
        enrichment_repo=FakeEnrichmentRepository(store),  # type: ignore[arg-type]
        audit_repo=audit_repo,  # type: ignore[arg-type]
        settings=test_settings,
        sync_service=EnrichmentSyncService(
            enrichment_repo=FakeEnrichmentRepository(store),  # type: ignore[arg-type]
            settings=test_settings,
            nvd_client=nvd,
            kev_client=kev,
            epss_client=epss,
        ),
    )

    sync_resp = await client.post(
        "/api/v1/vulnerabilities/enrichment/sync",
        headers=auth_headers_for(admin_a, test_settings, store=store),
        json={"feeds": ["cisa_kev", "epss", "nvd"], "force": True},
    )
    assert sync_resp.status_code == 200
    assert any(log.action == "enrichment.sync_triggered" for log in store.audit_logs)

    status_resp = await client.get(
        "/api/v1/vulnerabilities/enrichment/status",
        headers=auth_headers_for(analyst_group_a, test_settings, store=store),
    )
    assert status_resp.status_code == 200
    assert len(status_resp.json()) == 3
    assert any(
        item["status"] == EnrichmentSyncStatus.COMPLETED.value for item in status_resp.json()
    )

    # 7. Catalog search & KEV filter returns enriched vulnerability
    list_resp = await client.get(
        "/api/v1/vulnerabilities?is_kev=true&search=CVE-2024-3094",
        headers=auth_headers_for(admin_a, test_settings, store=store),
    )
    assert list_resp.status_code == 200
    list_json = list_resp.json()
    assert list_json["total"] == 1
    assert list_json["kev_count"] == 1
    assert list_json["items"][0]["is_kev"] is True
