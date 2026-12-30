from __future__ import annotations

import hashlib
import secrets
from datetime import UTC, date, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from httpx import AsyncClient

from app.core.config import Settings
from app.core.security import Role
from app.models.remediation import ExceptionStatus, NotificationEventType
from app.models.scan import FindingStatus
from app.services.finding_workflow import (
    ALLOWED_STATUS_TRANSITIONS,
    SeveritySlaPolicy,
    can_role_perform_transition,
    compute_severity_sla_due,
    evaluate_sla_state,
    is_valid_transition,
)
from app.services.scheduler_service import compute_internal_job_signature
from app.tests.conftest import (
    FakeAsset,
    FakeFinding,
    FakeFindingSourceRecord,
    FakeVulnerability,
    InMemoryStore,
    auth_headers_for,
    seed_asset,
    seed_group,
    seed_user,
)


def _signed_internal_headers(
    body: bytes,
    *,
    secret: str,
    timestamp: int | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    ts = str(int(datetime.now(UTC).timestamp()) if timestamp is None else timestamp)
    nonce_val = nonce or f"nonce-{secrets.token_urlsafe(16)}"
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


def _seed_finding_fixture(
    store: InMemoryStore,
    *,
    tenant_id: UUID,
    asset: FakeAsset,
    title: str = "OpenSSL Remote Code Execution",
    cve_id: str | None = "CVE-2024-3094",
    severity: str = "critical",
    status: str = FindingStatus.OPEN.value,
    is_kev: bool = False,
    kev_due_date: date | None = None,
    first_seen_at: datetime | None = None,
    sla_due: datetime | None = None,
    scanner: str = "tenable",
    seen_sources: list[str] | None = None,
    risk_score: float = 86.0,
) -> tuple[FakeVulnerability, FakeFinding]:
    now = datetime.now(UTC)
    first_seen = first_seen_at or (now - timedelta(days=2))
    vuln = FakeVulnerability(
        id=uuid4(),
        tenant_id=tenant_id,
        external_id=cve_id or f"PLUGIN-{uuid4().hex[:8]}",
        cve_id=cve_id,
        title=title,
        severity=severity,
        description="Remote attacker could trigger memory corruption.",
        cvss_score=9.8 if severity == "critical" else 7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe="CWE-787",
        epss_score=0.91,
        epss_percentile=0.99,
        is_kev=is_kev,
        kev_due_date=kev_due_date,
        references=["https://nvd.nist.gov/vuln/detail/CVE-2024-3094"],
    )
    store.vulnerabilities[vuln.id] = vuln

    sources_list = list(seen_sources or [scanner])
    finding = FakeFinding(
        id=uuid4(),
        tenant_id=tenant_id,
        asset_id=asset.id,
        vulnerability_id=vuln.id,
        scanner=scanner,
        winning_source=scanner,
        seen_sources=sources_list,
        status=status,
        severity=severity,
        port=443,
        protocol="tcp",
        location="libssl.so.3",
        evidence="Banner matched vulnerable OpenSSL 3.0.x",
        first_seen_at=first_seen,
        last_seen_at=now,
        risk_score=risk_score,
        sla_due=(
            sla_due
            if sla_due is not None
            else compute_severity_sla_due(
                severity=severity,
                first_seen_at=first_seen,
                status=status,
                is_kev=is_kev,
                kev_due_date=kev_due_date,
            )
        ),
    )
    store.findings[finding.id] = finding

    for src in sources_list:
        src_rec = FakeFindingSourceRecord(
            id=uuid4(),
            tenant_id=tenant_id,
            finding_id=finding.id,
            connector_id=None,
            source_asset_id=asset.id,
            source=src,
            source_finding_id=f"{src}-{finding.id.hex[:8]}",
            source_severity=severity,
            scanner_status="ACTIVE",
            source_score=9.1 if src == "tenable" else None,
            first_seen=first_seen,
            last_seen=now,
            state="open",
            payload_sha256="a" * 64,
        )
        store.finding_sources[src_rec.id] = src_rec

    return vuln, finding


def test_workflow_state_machine_exhaustively_validates_every_transition_and_role_rule() -> None:
    all_statuses = [s.value for s in FindingStatus]

    # Exhaustive check of every (from_status, to_status) pair in the graph
    for src in all_statuses:
        expected_targets = ALLOWED_STATUS_TRANSITIONS.get(src, frozenset())
        for dst in all_statuses:
            if src == dst:
                assert is_valid_transition(src, dst) is False
                continue
            assert is_valid_transition(src, dst) is (dst in expected_targets)

            # Read-only roles must always be denied on any edge
            for ro_role in (Role.AUDITOR, Role.EXECUTIVE):
                ok_ro, reason_ro = can_role_perform_transition(ro_role, src, dst)
                assert ok_ro is False
                assert reason_ro is not None

            # Analyst and admins can traverse every valid edge
            for priv_role in (Role.ANALYST, Role.TENANT_ADMIN, Role.PLATFORM_ADMIN):
                ok_priv, _ = can_role_perform_transition(priv_role, src, dst)
                assert ok_priv is (dst in expected_targets)

            # Remediator restrictions
            ok_rem, _ = can_role_perform_transition(Role.REMEDIATOR, src, dst)
            if (
                dst not in expected_targets
                or dst
                in (
                    FindingStatus.VERIFIED.value,
                    FindingStatus.RISK_ACCEPTED.value,
                    FindingStatus.ACCEPTED_RISK.value,
                    FindingStatus.FALSE_POSITIVE.value,
                )
                or src
                in (
                    FindingStatus.VERIFIED.value,
                    FindingStatus.RISK_ACCEPTED.value,
                    FindingStatus.ACCEPTED_RISK.value,
                    FindingStatus.FALSE_POSITIVE.value,
                )
            ):
                assert ok_rem is False

    # Remediator specific allowed chain
    assert can_role_perform_transition(Role.REMEDIATOR, "open", "assigned")[0] is True
    assert can_role_perform_transition(Role.REMEDIATOR, "assigned", "in_progress")[0] is True
    assert can_role_perform_transition(Role.REMEDIATOR, "in_progress", "fixed")[0] is True
    assert can_role_perform_transition(Role.REMEDIATOR, "in_progress", "assigned")[0] is True
    assert can_role_perform_transition(Role.REMEDIATOR, "assigned", "open")[0] is True

    # Invalid shortcut transitions blocked
    assert is_valid_transition("open", "fixed") is False
    assert is_valid_transition("open", "verified") is False
    assert is_valid_transition("assigned", "fixed") is False
    assert is_valid_transition("fixed", "false_positive") is False
    assert is_valid_transition("verified", "fixed") is False

    # Exception approval flag restricts transitions to analyst/admin -> risk_accepted/false_positive
    assert (
        can_role_perform_transition(
            Role.ANALYST, "open", "risk_accepted", via_exception_approval=True
        )[0]
        is True
    )
    assert (
        can_role_perform_transition(
            Role.REMEDIATOR, "open", "risk_accepted", via_exception_approval=True
        )[0]
        is False
    )
    assert (
        can_role_perform_transition(
            Role.ANALYST, "open", "in_progress", via_exception_approval=True
        )[0]
        is False
    )


def test_sla_calculation_and_overdue_evaluation() -> None:
    anchor = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    policy = SeveritySlaPolicy(
        critical_days=7,
        high_days=30,
        medium_days=90,
        low_days=180,
        info_days=365,
        approaching_threshold_hours=48,
        kev_sla_override=True,
    )

    crit_due = compute_severity_sla_due(
        severity="critical", first_seen_at=anchor, status="open", policy=policy
    )
    assert crit_due == anchor + timedelta(days=7)

    # KEV due date earlier than severity SLA overrides deadline
    kev_due = compute_severity_sla_due(
        severity="high",
        first_seen_at=anchor,
        status="open",
        policy=policy,
        is_kev=True,
        kev_due_date=date(2026, 6, 3),
    )
    assert kev_due == datetime(2026, 6, 3, 23, 59, 59, tzinfo=UTC)

    # Closed states clear SLA
    assert (
        compute_severity_sla_due(
            severity="critical", first_seen_at=anchor, status="verified", policy=policy
        )
        is None
    )
    assert (
        compute_severity_sla_due(
            severity="critical", first_seen_at=anchor, status="risk_accepted", policy=policy
        )
        is None
    )

    state_ok, overdue_ok, _ = evaluate_sla_state(
        sla_due=crit_due,
        status="open",
        approaching_threshold_hours=48,
        now=anchor + timedelta(days=2),
    )
    assert state_ok == "ok" and overdue_ok is False

    state_app, overdue_app, hrs_app = evaluate_sla_state(
        sla_due=crit_due,
        status="in_progress",
        approaching_threshold_hours=48,
        now=crit_due - timedelta(hours=12),
    )
    assert state_app == "approaching" and overdue_app is False and hrs_app == 12.0

    state_breach, overdue_breach, _ = evaluate_sla_state(
        sla_due=crit_due,
        status="assigned",
        approaching_threshold_hours=48,
        now=crit_due + timedelta(hours=4),
    )
    assert state_breach == "overdue" and overdue_breach is True


@pytest.mark.asyncio
async def test_transition_api_lifecycle_invalid_edges_role_rbac_and_tenant_isolation(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    other_org_id: UUID,
    test_settings: Settings,
) -> None:
    grp_a = seed_group(store, tenant_id=org_id, name="Platform", slug="platform")
    grp_other = seed_group(store, tenant_id=org_id, name="FinanceOps", slug="finance-ops")
    grp_beta = seed_group(store, tenant_id=other_org_id, name="BetaSec", slug="beta-sec")

    admin = seed_user(
        store,
        tenant_id=org_id,
        role=Role.TENANT_ADMIN,
        email="admin@alpha.test",
        group_ids=(grp_a.id,),
    )
    analyst = seed_user(
        store,
        tenant_id=org_id,
        role=Role.ANALYST,
        email="analyst@alpha.test",
        group_ids=(grp_a.id,),
    )
    remediator = seed_user(
        store, tenant_id=org_id, role=Role.REMEDIATOR, email="rem@alpha.test", group_ids=(grp_a.id,)
    )
    auditor = seed_user(
        store,
        tenant_id=org_id,
        role=Role.AUDITOR,
        email="auditor@alpha.test",
        group_ids=(grp_a.id,),
    )
    exec_user = seed_user(
        store, tenant_id=org_id, role=Role.EXECUTIVE, email="exec@alpha.test", group_ids=(grp_a.id,)
    )
    beta_admin = seed_user(
        store,
        tenant_id=other_org_id,
        role=Role.TENANT_ADMIN,
        email="admin@beta.test",
        group_ids=(grp_beta.id,),
    )

    asset_a = seed_asset(store, tenant_id=org_id, owner_group_id=grp_a.id, name="api-edge-01")
    asset_other_grp = seed_asset(
        store, tenant_id=org_id, owner_group_id=grp_other.id, name="erp-db-01"
    )
    asset_beta = seed_asset(
        store, tenant_id=other_org_id, owner_group_id=grp_beta.id, name="beta-api-01"
    )

    _, finding_a = _seed_finding_fixture(
        store,
        tenant_id=org_id,
        asset=asset_a,
        seen_sources=["tenable", "crowdstrike"],
        is_kev=True,
    )
    _, finding_other_grp = _seed_finding_fixture(store, tenant_id=org_id, asset=asset_other_grp)
    _, finding_beta = _seed_finding_fixture(store, tenant_id=other_org_id, asset=asset_beta)

    # Cross-tenant isolation -> 404
    cross_resp = await client.get(
        f"/api/v1/findings/{finding_beta.id}",
        headers=auth_headers_for(admin, test_settings, store=store),
    )
    assert cross_resp.status_code == 404

    # Cross-group scope isolation -> 403 for group-scoped analyst/remediator
    grp_denied = await client.get(
        f"/api/v1/findings/{finding_other_grp.id}",
        headers=auth_headers_for(analyst, test_settings, store=store),
    )
    assert grp_denied.status_code == 403

    # Detail includes provenance "Seen by Tenable, CrowdStrike"
    detail_resp = await client.get(
        f"/api/v1/findings/{finding_a.id}",
        headers=auth_headers_for(remediator, test_settings, store=store),
    )
    assert detail_resp.status_code == 200
    assert detail_resp.json()["seen_by_label"] == "Seen by Tenable, CrowdStrike"

    # ETag 304 check
    etag = detail_resp.headers["etag"]
    cached_resp = await client.get(
        f"/api/v1/findings/{finding_a.id}",
        headers={**auth_headers_for(remediator, test_settings, store=store), "If-None-Match": etag},
    )
    assert cached_resp.status_code == 304

    # Read-only auditor & executive cannot transition
    for ro in (auditor, exec_user):
        r_ro = await client.post(
            f"/api/v1/findings/{finding_a.id}/transition",
            json={"status": "in_progress"},
            headers=auth_headers_for(ro, test_settings, store=store),
        )
        assert r_ro.status_code == 403

    # Self-transition -> 409
    r_self = await client.post(
        f"/api/v1/findings/{finding_a.id}/transition",
        json={"status": "open"},
        headers=auth_headers_for(remediator, test_settings, store=store),
    )
    assert r_self.status_code == 409

    # Invalid graph edge open -> fixed / open -> verified -> 422
    r_bad_edge = await client.post(
        f"/api/v1/findings/{finding_a.id}/transition",
        json={"status": "fixed"},
        headers=auth_headers_for(analyst, test_settings, store=store),
    )
    assert r_bad_edge.status_code == 422

    # Remediator cannot close directly as risk_accepted -> 403
    r_rem_exc = await client.post(
        f"/api/v1/findings/{finding_a.id}/transition",
        json={"status": "risk_accepted"},
        headers=auth_headers_for(remediator, test_settings, store=store),
    )
    assert r_rem_exc.status_code == 403

    # Remediator executes open -> assigned -> in_progress -> fixed
    for next_status in ("assigned", "in_progress", "fixed"):
        step = await client.post(
            f"/api/v1/findings/{finding_a.id}/transition",
            json={"status": next_status, "note": f"Moved to {next_status}"},
            headers=auth_headers_for(remediator, test_settings, store=store),
        )
        assert step.status_code == 200
        assert step.json()["status"] == next_status

    # Remediator CANNOT verify fixed -> verified -> 403
    r_rem_verify = await client.post(
        f"/api/v1/findings/{finding_a.id}/transition",
        json={"status": "verified"},
        headers=auth_headers_for(remediator, test_settings, store=store),
    )
    assert r_rem_verify.status_code == 403

    # Analyst CAN verify fixed -> verified -> 200 (clears sla_due)
    r_verify = await client.post(
        f"/api/v1/findings/{finding_a.id}/transition",
        json={"status": "verified", "note": "Rescan confirmed patched"},
        headers=auth_headers_for(analyst, test_settings, store=store),
    )
    assert r_verify.status_code == 200
    body_v = r_verify.json()
    assert body_v["status"] == "verified"
    assert body_v["sla_due"] is None
    assert body_v["sla_status"] == "closed"
    assert body_v["verified_at"] is not None

    # Remediator CANNOT reopen verified finding -> 403
    r_rem_reopen = await client.post(
        f"/api/v1/findings/{finding_a.id}/transition",
        json={"status": "reopened"},
        headers=auth_headers_for(remediator, test_settings, store=store),
    )
    assert r_rem_reopen.status_code == 403

    # Analyst CAN reopen verified -> reopened -> increments reopened_count & restores sla_due
    r_reopen = await client.post(
        f"/api/v1/findings/{finding_a.id}/transition",
        json={"status": "reopened", "note": "Regression observed"},
        headers=auth_headers_for(analyst, test_settings, store=store),
    )
    assert r_reopen.status_code == 200
    assert r_reopen.json()["status"] == "reopened"
    assert r_reopen.json()["reopened_count"] == 1
    assert r_reopen.json()["sla_due"] is not None

    # Beta admin unaffected
    beta_list = await client.get(
        "/api/v1/findings",
        headers=auth_headers_for(beta_admin, test_settings, store=store),
    )
    assert beta_list.status_code == 200
    assert beta_list.json()["total"] == 1
    assert beta_list.json()["items"][0]["id"] == str(finding_beta.id)


@pytest.mark.asyncio
async def test_assignment_comments_attachments_limits_and_safe_download_headers(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    other_org_id: UUID,
    test_settings: Settings,
) -> None:
    grp = seed_group(store, tenant_id=org_id, name="AppSec", slug="appsec")
    grp_beta = seed_group(store, tenant_id=other_org_id, name="Beta", slug="beta")
    admin = seed_user(
        store,
        tenant_id=org_id,
        role=Role.TENANT_ADMIN,
        email="admin@alpha.test",
        group_ids=(grp.id,),
    )
    rem1 = seed_user(
        store, tenant_id=org_id, role=Role.REMEDIATOR, email="rem1@alpha.test", group_ids=(grp.id,)
    )
    rem2 = seed_user(
        store, tenant_id=org_id, role=Role.REMEDIATOR, email="rem2@alpha.test", group_ids=(grp.id,)
    )
    auditor = seed_user(
        store, tenant_id=org_id, role=Role.AUDITOR, email="auditor@alpha.test", group_ids=(grp.id,)
    )
    beta_user = seed_user(
        store,
        tenant_id=other_org_id,
        role=Role.REMEDIATOR,
        email="rem@beta.test",
        group_ids=(grp_beta.id,),
    )

    asset = seed_asset(store, tenant_id=org_id, owner_group_id=grp.id, name="checkout-svc")
    _, finding = _seed_finding_fixture(store, tenant_id=org_id, asset=asset)

    # Configure Slack webhook so assignment triggers all 3 channels (in-app + email + Slack)
    slack_resp = await client.put(
        "/api/v1/notifications/channels",
        json={
            "in_app_enabled": True,
            "email_enabled": True,
            "slack_enabled": True,
            "slack_webhook_url": "https://hooks.slack.com/services/T0001/B0002/secretToken99",
            "slack_channel_label": "#sec-triage",
        },
        headers=auth_headers_for(admin, test_settings, store=store),
    )
    assert slack_resp.status_code == 200
    assert slack_resp.json()["slack_webhook_configured"] is True
    assert "secretToken99" not in (slack_resp.json()["slack_webhook_masked"] or "")

    # Auditor cannot assign -> 403
    r_aud_assign = await client.post(
        f"/api/v1/findings/{finding.id}/assign",
        json={"assigned_to_user_id": str(rem1.id)},
        headers=auth_headers_for(auditor, test_settings, store=store),
    )
    assert r_aud_assign.status_code == 403

    # Cross-tenant assignee rejected -> 404
    r_cross_user = await client.post(
        f"/api/v1/findings/{finding.id}/assign",
        json={"assigned_to_user_id": str(beta_user.id)},
        headers=auth_headers_for(admin, test_settings, store=store),
    )
    assert r_cross_user.status_code == 404

    # Assign to rem2 + grp -> transitions open -> assigned and notifies via in-app, email, Slack
    r_assign = await client.post(
        f"/api/v1/findings/{finding.id}/assign",
        json={
            "assigned_to_user_id": str(rem2.id),
            "assigned_to_group_id": str(grp.id),
            "note": "Take ownership",
        },
        headers=auth_headers_for(admin, test_settings, store=store),
    )
    assert r_assign.status_code == 200
    assert r_assign.json()["status"] == "assigned"
    assert r_assign.json()["assigned_to_email"] == rem2.email
    assert r_assign.json()["assigned_to_group_name"] == grp.name

    assert any(
        n.user_id == rem2.id and n.event_type == NotificationEventType.FINDING_ASSIGNED.value
        for n in store.in_app_notifications.values()
    )
    assert any(e["to_email"] == rem2.email for e in store.sent_emails)
    assert len(store.sent_slack_webhooks) == 1
    assert (
        store.sent_slack_webhooks[0]["url"]
        == "https://hooks.slack.com/services/T0001/B0002/secretToken99"
    )

    # Comments: auditor forbidden, remediator allowed
    r_aud_cmt = await client.post(
        f"/api/v1/findings/{finding.id}/comments",
        json={"body": "Attempted comment"},
        headers=auth_headers_for(auditor, test_settings, store=store),
    )
    assert r_aud_cmt.status_code == 403

    r_cmt = await client.post(
        f"/api/v1/findings/{finding.id}/comments",
        json={"body": "Applied OpenSSL 3.0.14 package upgrade in staging."},
        headers=auth_headers_for(rem2, test_settings, store=store),
    )
    assert r_cmt.status_code == 201
    assert r_cmt.json()["author_email"] == rem2.email

    # Attachments: auditor forbidden, bad extension 422, empty 422, > 2MiB 413, valid upload + safe download
    r_aud_att = await client.post(
        f"/api/v1/findings/{finding.id}/attachments",
        files={"file": ("proof.txt", b"ok", "text/plain")},
        headers=auth_headers_for(auditor, test_settings, store=store),
    )
    assert r_aud_att.status_code == 403

    r_bad_ext = await client.post(
        f"/api/v1/findings/{finding.id}/attachments",
        files={"file": ("payload.exe", b"MZ...", "application/octet-stream")},
        headers=auth_headers_for(rem2, test_settings, store=store),
    )
    assert r_bad_ext.status_code == 422

    r_bad_mime = await client.post(
        f"/api/v1/findings/{finding.id}/attachments",
        files={"file": ("report.txt", b"hello", "text/html")},
        headers=auth_headers_for(rem2, test_settings, store=store),
    )
    assert r_bad_mime.status_code == 422

    r_empty = await client.post(
        f"/api/v1/findings/{finding.id}/attachments",
        files={"file": ("empty.log", b"", "text/plain")},
        headers=auth_headers_for(rem2, test_settings, store=store),
    )
    assert r_empty.status_code == 422

    oversized = b"A" * (int(test_settings.remediation_attachment_max_bytes) + 64)
    r_huge = await client.post(
        f"/api/v1/findings/{finding.id}/attachments",
        files={"file": ("huge.log", oversized, "text/plain")},
        headers=auth_headers_for(rem2, test_settings, store=store),
    )
    assert r_huge.status_code == 413

    payload_bytes = b"apt-cache policy openssl -> 3.0.14-1~deb12u1\n"
    r_upload = await client.post(
        f"/api/v1/findings/{finding.id}/attachments",
        files={"file": ("../../patch_proof.log", payload_bytes, "text/plain")},
        headers=auth_headers_for(rem2, test_settings, store=store),
    )
    assert r_upload.status_code == 201
    att_meta = r_upload.json()
    assert att_meta["filename"] == "patch_proof.log"
    assert att_meta["size_bytes"] == len(payload_bytes)
    assert att_meta["sha256"] == hashlib.sha256(payload_bytes).hexdigest()

    r_dl = await client.get(
        att_meta["download_url"],
        headers=auth_headers_for(rem1, test_settings, store=store),
    )
    assert r_dl.status_code == 200
    assert r_dl.content == payload_bytes
    assert r_dl.headers["content-disposition"] == 'attachment; filename="patch_proof.log"'
    assert r_dl.headers["x-content-type-options"] == "nosniff"

    # Cross-tenant cannot download attachment -> 404
    r_dl_beta = await client.get(
        att_meta["download_url"],
        headers=auth_headers_for(beta_user, test_settings, store=store),
    )
    assert r_dl_beta.status_code == 404


@pytest.mark.asyncio
async def test_exception_four_eyes_approval_rejection_and_expiry_auto_reopen(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
) -> None:
    grp = seed_group(store, tenant_id=org_id, name="CloudSec", slug="cloudsec")
    admin = seed_user(
        store,
        tenant_id=org_id,
        role=Role.TENANT_ADMIN,
        email="admin@alpha.test",
        group_ids=(grp.id,),
    )
    analyst = seed_user(
        store, tenant_id=org_id, role=Role.ANALYST, email="analyst@alpha.test", group_ids=(grp.id,)
    )
    rem = seed_user(
        store, tenant_id=org_id, role=Role.REMEDIATOR, email="rem@alpha.test", group_ids=(grp.id,)
    )
    auditor = seed_user(
        store, tenant_id=org_id, role=Role.AUDITOR, email="auditor@alpha.test", group_ids=(grp.id,)
    )

    asset = seed_asset(store, tenant_id=org_id, owner_group_id=grp.id, name="worker-01")
    _, finding_1 = _seed_finding_fixture(store, tenant_id=org_id, asset=asset)
    _, finding_2 = _seed_finding_fixture(
        store, tenant_id=org_id, asset=asset, cve_id="CVE-2025-1111", title="Kernel issue"
    )

    future_exp = (datetime.now(UTC) + timedelta(days=14)).isoformat()
    past_exp = (datetime.now(UTC) - timedelta(days=1)).isoformat()

    # Auditor cannot request exception -> 403
    r_aud = await client.post(
        f"/api/v1/findings/{finding_1.id}/exceptions",
        json={
            "exception_type": "risk_accepted",
            "reason": "Compensating WAF control",
            "expires_at": future_exp,
        },
        headers=auth_headers_for(auditor, test_settings, store=store),
    )
    assert r_aud.status_code == 403

    # Past expiry date rejected -> 422
    r_past = await client.post(
        f"/api/v1/findings/{finding_1.id}/exceptions",
        json={
            "exception_type": "risk_accepted",
            "reason": "Compensating WAF control",
            "expires_at": past_exp,
        },
        headers=auth_headers_for(rem, test_settings, store=store),
    )
    assert r_past.status_code == 422

    # Admin requests exception -> cannot approve their OWN request (4-eyes 403!)
    r_admin_req = await client.post(
        f"/api/v1/findings/{finding_1.id}/exceptions",
        json={
            "exception_type": "risk_accepted",
            "reason": "Isolated VPC + mTLS enforced",
            "expires_at": future_exp,
        },
        headers=auth_headers_for(admin, test_settings, store=store),
    )
    assert r_admin_req.status_code == 201
    exc_1_id = r_admin_req.json()["id"]

    # Self-approval blocked for requester (even tenant_admin)
    r_self_approve = await client.post(
        f"/api/v1/findings/{finding_1.id}/exceptions/{exc_1_id}/decide",
        json={"decision": "approve", "note": "Rubber-stamp self"},
        headers=auth_headers_for(admin, test_settings, store=store),
    )
    assert r_self_approve.status_code == 403
    assert "Four-eyes" in r_self_approve.json()["detail"]

    # Remediator cannot approve exceptions either -> 403
    r_rem_approve = await client.post(
        f"/api/v1/findings/{finding_1.id}/exceptions/{exc_1_id}/decide",
        json={"decision": "approve"},
        headers=auth_headers_for(rem, test_settings, store=store),
    )
    assert r_rem_approve.status_code == 403

    # Different analyst approves -> succeeds, transitions finding to risk_accepted, clears sla_due
    r_peer_approve = await client.post(
        f"/api/v1/findings/{finding_1.id}/exceptions/{exc_1_id}/decide",
        json={"decision": "approve", "note": "Verified compensating WAF rule"},
        headers=auth_headers_for(analyst, test_settings, store=store),
    )
    assert r_peer_approve.status_code == 200
    assert r_peer_approve.json()["status"] == "approved"
    assert store.findings[finding_1.id].status == "risk_accepted"
    assert store.findings[finding_1.id].sla_due is None

    # Double decision blocked -> 409
    r_redecide = await client.post(
        f"/api/v1/findings/{finding_1.id}/exceptions/{exc_1_id}/decide",
        json={"decision": "reject"},
        headers=auth_headers_for(analyst, test_settings, store=store),
    )
    assert r_redecide.status_code == 409

    # Reject path leaves finding open
    r_exc_2 = await client.post(
        f"/api/v1/findings/{finding_2.id}/exceptions",
        json={
            "exception_type": "false_positive",
            "reason": "Scanner version mismatch",
            "expires_at": future_exp,
        },
        headers=auth_headers_for(rem, test_settings, store=store),
    )
    assert r_exc_2.status_code == 201
    exc_2_id = r_exc_2.json()["id"]
    r_rej = await client.post(
        f"/api/v1/findings/{finding_2.id}/exceptions/{exc_2_id}/decide",
        json={"decision": "reject", "note": "Exploitable package version confirmed"},
        headers=auth_headers_for(analyst, test_settings, store=store),
    )
    assert r_rej.status_code == 200
    assert r_rej.json()["status"] == "rejected"
    assert store.findings[finding_2.id].status == "open"

    # Simulate expiry of approved exception #1 and verify /internal/jobs/run Phase 5 auto-reopens it
    store.finding_exceptions[UUID(exc_1_id)].expires_at = datetime.now(UTC) - timedelta(hours=2)
    store.sent_emails.clear()
    store.in_app_notifications.clear()

    # Non-admin denied on manual sweep endpoint -> 403
    r_sweep_denied = await client.post(
        "/api/v1/findings/sweep-sla-exceptions",
        headers=auth_headers_for(analyst, test_settings, store=store),
    )
    assert r_sweep_denied.status_code == 403

    # Trigger via /internal/jobs/run (scheduler Phase 5 sweep)
    body = b"{}"
    r_cron = await client.post(
        "/internal/jobs/run",
        content=body,
        headers=_signed_internal_headers(
            body, secret=test_settings.internal_job_secret.get_secret_value()
        ),
    )
    assert r_cron.status_code == 200
    cron_data = r_cron.json()
    assert cron_data["remediation_sweep"]["expired_exceptions_reopened"] == 1

    assert store.finding_exceptions[UUID(exc_1_id)].status == ExceptionStatus.EXPIRED.value
    assert store.findings[finding_1.id].status == FindingStatus.REOPENED.value
    assert store.findings[finding_1.id].reopened_count == 1
    assert store.findings[finding_1.id].sla_due is not None
    assert any(
        n.event_type == NotificationEventType.EXCEPTION_EXPIRED.value
        for n in store.in_app_notifications.values()
    )
    assert any("Exception expired" in e["subject"] for e in store.sent_emails)


@pytest.mark.asyncio
async def test_sla_policy_update_sla_notifications_dedup_slack_ssrf_saved_filters_and_bulk(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
) -> None:
    grp = seed_group(store, tenant_id=org_id, name="CoreInfra", slug="core-infra")
    admin = seed_user(
        store,
        tenant_id=org_id,
        role=Role.TENANT_ADMIN,
        email="admin@alpha.test",
        group_ids=(grp.id,),
    )
    analyst = seed_user(
        store, tenant_id=org_id, role=Role.ANALYST, email="analyst@alpha.test", group_ids=(grp.id,)
    )
    rem = seed_user(
        store, tenant_id=org_id, role=Role.REMEDIATOR, email="rem@alpha.test", group_ids=(grp.id,)
    )

    asset = seed_asset(store, tenant_id=org_id, owner_group_id=grp.id, name="edge-gw-01")
    now = datetime.now(UTC)

    # One approaching SLA finding (~10h left) and one overdue SLA finding (-5h)
    _, approaching_finding = _seed_finding_fixture(
        store,
        tenant_id=org_id,
        asset=asset,
        severity="high",
        cve_id="CVE-2024-9001",
        first_seen_at=now - timedelta(days=29, hours=14),
        sla_due=now + timedelta(hours=10),
    )
    approaching_finding.assigned_to_user_id = rem.id

    _, breached_finding = _seed_finding_fixture(
        store,
        tenant_id=org_id,
        asset=asset,
        severity="critical",
        cve_id="CVE-2024-9002",
        first_seen_at=now - timedelta(days=10),
        sla_due=now - timedelta(hours=5),
    )
    breached_finding.assigned_to_user_id = rem.id

    # Slack SSRF protection: reject internal, plain HTTP, evil domain, query strings
    for unsafe_url in (
        "http://hooks.slack.com/services/T1/B1/abc",
        "https://169.254.169.254/latest/meta-data/",
        "https://evil.example.com/services/T1/B1/abc",
        "https://hooks.slack.com/services/T1/B1/abc?token=leak",
        "https://user:pass@hooks.slack.com/services/T1/B1/abc",
    ):
        r_ssrf = await client.put(
            "/api/v1/notifications/channels",
            json={
                "in_app_enabled": True,
                "email_enabled": True,
                "slack_enabled": True,
                "slack_webhook_url": unsafe_url,
            },
            headers=auth_headers_for(admin, test_settings, store=store),
        )
        assert r_ssrf.status_code == 422

    # Non-admin blocked from Slack channel update and SLA policy update -> 403
    r_ch_denied = await client.put(
        "/api/v1/notifications/channels",
        json={"in_app_enabled": True, "email_enabled": True, "slack_enabled": False},
        headers=auth_headers_for(analyst, test_settings, store=store),
    )
    assert r_ch_denied.status_code == 403

    r_sla_denied = await client.put(
        "/api/v1/findings/sla-policy",
        json={
            "critical_days": 3,
            "high_days": 14,
            "medium_days": 60,
            "low_days": 120,
            "info_days": 365,
            "approaching_threshold_hours": 24,
            "kev_sla_override": True,
        },
        headers=auth_headers_for(analyst, test_settings, store=store),
    )
    assert r_sla_denied.status_code == 403

    # Configure valid Slack channel and test webhook delivery
    r_ch_ok = await client.put(
        "/api/v1/notifications/channels",
        json={
            "in_app_enabled": True,
            "email_enabled": True,
            "slack_enabled": True,
            "slack_webhook_url": "https://hooks.slack.com/services/T999/B888/xyzToken",
            "slack_channel_label": "#kavach-alerts",
        },
        headers=auth_headers_for(admin, test_settings, store=store),
    )
    assert r_ch_ok.status_code == 200

    r_test_slack = await client.post(
        "/api/v1/notifications/channels/test-slack",
        headers=auth_headers_for(admin, test_settings, store=store),
    )
    assert r_test_slack.status_code == 200
    assert r_test_slack.json()["delivered"] is True

    # Run remediation sweep -> sends approaching + breached alerts once, deduplicated on second sweep
    store.sent_slack_webhooks.clear()
    r_sweep1 = await client.post(
        "/api/v1/findings/sweep-sla-exceptions",
        headers=auth_headers_for(admin, test_settings, store=store),
    )
    assert r_sweep1.status_code == 200
    s1 = r_sweep1.json()
    assert s1["sla_approaching_notified"] == 1
    assert s1["sla_breached_notified"] == 1
    assert len(store.sent_slack_webhooks) == 2

    r_sweep2 = await client.post(
        "/api/v1/findings/sweep-sla-exceptions",
        headers=auth_headers_for(admin, test_settings, store=store),
    )
    assert r_sweep2.status_code == 200
    assert r_sweep2.json()["sla_approaching_notified"] == 0
    assert r_sweep2.json()["sla_breached_notified"] == 0

    # In-app inbox read & read-all for remediator
    r_inbox = await client.get(
        "/api/v1/notifications/in-app",
        headers=auth_headers_for(rem, test_settings, store=store),
    )
    assert r_inbox.status_code == 200
    inbox_data = r_inbox.json()
    assert inbox_data["unread_count"] >= 2
    first_notif_id = inbox_data["items"][0]["id"]

    r_mark_one = await client.post(
        f"/api/v1/notifications/in-app/{first_notif_id}/read",
        headers=auth_headers_for(rem, test_settings, store=store),
    )
    assert r_mark_one.status_code == 200
    assert r_mark_one.json()["updated_count"] == 1

    r_mark_all = await client.post(
        "/api/v1/notifications/in-app/read-all",
        headers=auth_headers_for(rem, test_settings, store=store),
    )
    assert r_mark_all.status_code == 200

    # Admin updates SLA policy -> recomputes finding sla_due dynamically
    r_sla_update = await client.put(
        "/api/v1/findings/sla-policy",
        json={
            "critical_days": 5,
            "high_days": 15,
            "medium_days": 45,
            "low_days": 120,
            "info_days": 365,
            "approaching_threshold_hours": 36,
            "kev_sla_override": True,
        },
        headers=auth_headers_for(admin, test_settings, store=store),
    )
    assert r_sla_update.status_code == 200
    assert r_sla_update.json()["critical_days"] == 5
    expected_crit_due = breached_finding.first_seen_at + timedelta(days=5)
    assert store.findings[breached_finding.id].sla_due == expected_crit_due

    # Saved filters RBAC: remediator blocked from shared filters -> 403; personal filter works
    r_shared_denied = await client.post(
        "/api/v1/findings/saved-filters",
        json={"name": "Shared Breach Queue", "is_shared": True, "filters": {"overdue_only": True}},
        headers=auth_headers_for(rem, test_settings, store=store),
    )
    assert r_shared_denied.status_code == 403

    r_personal = await client.post(
        "/api/v1/findings/saved-filters",
        json={"name": "My Overdue", "is_shared": False, "filters": {"overdue_only": True}},
        headers=auth_headers_for(rem, test_settings, store=store),
    )
    assert r_personal.status_code == 201
    personal_id = r_personal.json()["id"]

    # Analyst cannot delete remediator's personal saved filter -> 403
    r_del_other = await client.delete(
        f"/api/v1/findings/saved-filters/{personal_id}",
        headers=auth_headers_for(analyst, test_settings, store=store),
    )
    assert r_del_other.status_code == 403

    # Remediator can delete own filter -> 204
    r_del_own = await client.delete(
        f"/api/v1/findings/saved-filters/{personal_id}",
        headers=auth_headers_for(rem, test_settings, store=store),
    )
    assert r_del_own.status_code == 204

    # Bulk action: partial success (one invalid edge, one valid)
    breached_finding.status = "in_progress"
    r_bulk = await client.post(
        "/api/v1/findings/bulk",
        json={
            "finding_ids": [str(approaching_finding.id), str(breached_finding.id)],
            "action": "transition",
            "status": "fixed",
            "note": "Bulk remediated",
        },
        headers=auth_headers_for(rem, test_settings, store=store),
    )
    assert r_bulk.status_code == 200
    bulk_data = r_bulk.json()
    assert bulk_data["requested_count"] == 2
    assert bulk_data["succeeded_count"] == 1
    assert bulk_data["failed_count"] == 1
    assert store.findings[breached_finding.id].status == "fixed"
    assert store.findings[approaching_finding.id].status == "open"


@pytest.mark.asyncio
async def test_fixed_schedules_targeted_verification_auto_verifies_and_reopens_on_regression(
    client: AsyncClient,
    store: InMemoryStore,
    org_id: UUID,
    test_settings: Settings,
) -> None:
    from types import SimpleNamespace

    from app.tests.conftest import FakeFindingRepository

    grp = seed_group(store, tenant_id=org_id, name="SecOps", slug="secops")
    admin = seed_user(
        store,
        tenant_id=org_id,
        role=Role.TENANT_ADMIN,
        email="admin@loop.test",
        group_ids=(grp.id,),
    )
    rem = seed_user(
        store, tenant_id=org_id, role=Role.REMEDIATOR, email="rem@loop.test", group_ids=(grp.id,)
    )

    asset_agent = seed_asset(
        store,
        tenant_id=org_id,
        owner_group_id=grp.id,
        name="web-agent-01",
        hostname="web-agent-01.internal",
        ip="10.40.1.10",
    )
    agent_id = uuid4()
    store.agents[agent_id] = SimpleNamespace(
        id=agent_id,
        tenant_id=org_id,
        asset_id=asset_agent.id,
        status="active",
        hostname="web-agent-01.internal",
        version="1.2.0",
        last_seen=datetime.now(UTC),
    )

    _, f_agent = _seed_finding_fixture(
        store,
        tenant_id=org_id,
        asset=asset_agent,
        cve_id="CVE-2024-5001",
        status="in_progress",
        scanner="trivy",
    )

    # Remediator marks finding fixed -> auto-schedules agent_inventory verification
    r_fix = await client.post(
        f"/api/v1/findings/{f_agent.id}/transition",
        json={"status": "fixed", "note": "Upgraded package"},
        headers=auth_headers_for(rem, test_settings, store=store),
    )
    assert r_fix.status_code == 200
    body_fixed = r_fix.json()
    assert body_fixed["status"] == "fixed"
    assert body_fixed["verification_status"] == "scheduled"
    assert body_fixed["verification_method"] == "agent_inventory"
    assert len(body_fixed["verifications"]) == 1
    assert any(
        act["event_type"] == "verification_scheduled" and act["details"]
        for act in body_fixed["activities"]
    )

    # Manual verify-check endpoint re-schedules / refreshes targeted check
    r_recheck = await client.post(
        f"/api/v1/findings/{f_agent.id}/verify-check",
        headers=auth_headers_for(admin, test_settings, store=store),
    )
    assert r_recheck.status_code == 200
    assert r_recheck.json()["verification_status"] == "scheduled"

    # When clean inventory/scan shows finding gone -> auto-verified with evidence
    repo = FakeFindingRepository(store)
    verified_cnt = await repo.reconcile_fixed_findings_after_scan(
        tenant_id=org_id,
        asset_ids={asset_agent.id},
        scanner="trivy",
        seen_finding_ids=set(),
        scan_id=uuid4(),
    )
    assert verified_cnt == 1
    assert store.findings[f_agent.id].status == "verified"
    assert store.findings[f_agent.id].verification_status == "verified"
    assert store.findings[f_agent.id].sla_due is None

    # Regression observed on later scan -> auto-reopens, increments reopened_count, restores sla_due
    await repo.upsert_upload_finding_source_and_reconcile(
        tenant_id=org_id,
        finding=store.findings[f_agent.id],
        source="trivy",
        source_finding_id=f"trivy-{f_agent.id.hex[:8]}",
        severity="critical",
        seen_at=datetime.now(UTC),
        state="open",
    )
    assert store.findings[f_agent.id].status == "reopened"
    assert store.findings[f_agent.id].reopened_count == 1
    assert store.findings[f_agent.id].verification_status == "regressed"
    assert store.findings[f_agent.id].sla_due is not None
    assert any(
        act.finding_id == f_agent.id
        and act.event_type == "regression_reopened"
        and act.details.get("regression_detected")
        for act in store.finding_activities.values()
    )
