"""Real PostgreSQL 16 E2E workflow tests using real repositories (no Fake* classes)."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import Settings
from app.core.crypto import hash_password
from app.core.database import build_async_engine, set_rls_context
from app.core.rate_limit import AuthRateLimiter
from app.core.security import Principal, Role
from app.models.agent import Agent
from app.models.agent_inventory import InventorySnapshot
from app.models.asset import Asset, AssetType, Environment
from app.models.iam import Domain, Group, GroupMembership, RoleModel, Tenant, User
from app.models.scan import Scan, ScannerType, ScanType
from app.repositories.agent_inventory_repository import AgentInventoryRepository
from app.repositories.agent_repository import AgentRepository
from app.repositories.agent_snapshot_repository import AgentSnapshotRepository
from app.repositories.asset_repository import AssetRepository
from app.repositories.audit_repository import AuditRepository
from app.repositories.auth_repository import AuthRepository
from app.repositories.connector_repository import ConnectorRepository
from app.repositories.iam_repository import IamRepository
from app.repositories.scan_repository import ScanRepository
from app.repositories.session_repository import SessionRepository
from app.schemas.agent import AgentEnrollRequest, EnrollmentTokenCreateRequest
from app.schemas.asset import AssetCreateRequest
from app.services.agent_admin_service import AgentAdminService
from app.services.agent_inventory_service import AgentInventoryService
from app.services.agent_service import AgentService
from app.services.asset_service import AssetService
from app.services.auth_service import AuthService
from app.services.scan_service import ScanService

pytestmark = [
    pytest.mark.pg,
    pytest.mark.skipif(
        os.environ.get("RUN_PG_TESTS") != "1",
        reason="Requires live PostgreSQL 16 (set RUN_PG_TESTS=1).",
    ),
]

FIXTURE_CSV = Path(__file__).resolve().parent / "fixtures" / "scans" / "sample_generic.csv"


def _generate_csr_pem(common_name: str) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")


async def _seed_tenant_admin(
    session: AsyncSession,
    *,
    tag: str,
    password: str,
) -> tuple[UUID, UUID, UUID, UUID, str]:
    now = datetime.now(UTC)
    tenant_id, domain_id, group_id, user_id = uuid4(), uuid4(), uuid4(), uuid4()
    hx = tenant_id.hex[:8]
    role_id = (
        await session.execute(select(RoleModel.id).where(RoleModel.name == Role.TENANT_ADMIN.value))
    ).scalar_one()
    email = f"admin-{tag}-{hx}@pg-e2e.example.com"
    session.add_all(
        [
            Tenant(
                id=tenant_id,
                name=f"E2E Tenant {tag}",
                slug=f"e2e-{tag}-{hx}",
                is_active=True,
                settings={"mfa_required_for_admins": False},
                created_at=now,
                updated_at=now,
            ),
            Domain(
                id=domain_id,
                tenant_id=tenant_id,
                name=f"Domain {tag}",
                slug=f"dom-{tag}-{hx}",
                created_at=now,
                updated_at=now,
            ),
            Group(
                id=group_id,
                tenant_id=tenant_id,
                domain_id=domain_id,
                name=f"Group {tag}",
                slug=f"grp-{tag}-{hx}",
                created_at=now,
                updated_at=now,
            ),
            User(
                id=user_id,
                tenant_id=tenant_id,
                role_id=role_id,
                email=email,
                full_name=f"Admin {tag}",
                password_hash=hash_password(password),
                is_active=True,
                mfa_enabled=False,
                created_at=now,
                updated_at=now,
            ),
            GroupMembership(
                tenant_id=tenant_id,
                group_id=group_id,
                user_id=user_id,
                role=Role.TENANT_ADMIN.value,
            ),
        ]
    )
    await session.flush()
    return tenant_id, domain_id, group_id, user_id, email


@pytest.mark.asyncio
async def test_pg_e2e_login_asset_scan_agent_and_tenant_isolation() -> None:
    """Exercise real repositories end to end against PostgreSQL 16 with RLS isolation."""
    settings = Settings()
    admin_url = os.environ.get("MIGRATION_DATABASE_URL") or settings.database_url
    admin_engine = build_async_engine(settings.model_copy(update={"database_url": admin_url}))
    app_url = os.environ.get("KAVACH_APP_DATABASE_URL") or admin_url
    app_engine = build_async_engine(settings.model_copy(update={"database_url": app_url}))
    admin_sf = async_sessionmaker(bind=admin_engine, class_=AsyncSession, expire_on_commit=False)
    app_sf = async_sessionmaker(bind=app_engine, class_=AsyncSession, expire_on_commit=False)

    password = "CorrectHorse!BatteryStaple99"
    tid_a: UUID | None = None
    tid_b: UUID | None = None
    try:
        async with admin_sf() as session:
            async with session.begin():
                await set_rls_context(session, tenant_id=None, bypass_rls=True)
                tid_a, dom_a, grp_a, usr_a, email_a = await _seed_tenant_admin(
                    session, tag="a", password=password
                )
                tid_b, _, _, _, _ = await _seed_tenant_admin(session, tag="b", password=password)

        # 1. Real AuthService login
        async with app_sf() as session:
            async with session.begin():
                await set_rls_context(session, tenant_id=tid_a, bypass_rls=False, auth_lookup=True)
                auth_svc = AuthService(
                    auth_repo=AuthRepository(session),
                    audit_repo=AuditRepository(session),
                    settings=settings,
                    session_repo=SessionRepository(session),
                )
                issued = await auth_svc.login(email=email_a, password=password)
                assert issued.refresh_token is not None

        principal_a = Principal(
            user_id=usr_a,
            tenant_id=tid_a,
            email=email_a,
            role=Role.TENANT_ADMIN,
            domain_ids=(dom_a,),
            group_ids=(grp_a,),
        )

        # 2. Real AssetService create_asset + 3. Real ScanService upload_scan
        async with app_sf() as session:
            async with session.begin():
                await set_rls_context(session, tenant_id=tid_a, bypass_rls=False)
                asset_svc = AssetService(
                    asset_repo=AssetRepository(session),
                    iam_repo=IamRepository(session),
                    audit_repo=AuditRepository(session),
                )
                created_asset = await asset_svc.create_asset(
                    payload=AssetCreateRequest(
                        name=f"pg-asset-{tid_a.hex[:8]}",
                        type=AssetType.HOST,
                        hostname="pg-host-01.internal",
                        ip="10.42.0.10",
                        environment=Environment.PROD,
                        owner_group_id=grp_a,
                    ),
                    principal=principal_a,
                )
                scan_svc = ScanService(
                    scan_repo=ScanRepository(session),
                    asset_repo=AssetRepository(session),
                    iam_repo=IamRepository(session),
                    audit_repo=AuditRepository(session),
                    max_upload_bytes=settings.scan_max_upload_bytes,
                )
                scan = await scan_svc.upload_scan(
                    filename="sample_generic.csv",
                    raw_bytes=FIXTURE_CSV.read_bytes(),
                    scanner=ScannerType.CSV,
                    owner_team_id=grp_a,
                    scan_type=ScanType.FULL,
                    default_environment=Environment.PROD,
                    principal=principal_a,
                )
                assert scan.new_count >= 1

        # 4. Real Agent enrollment + inventory snapshot ingest
        async with app_sf() as session:
            async with session.begin():
                await set_rls_context(session, tenant_id=tid_a, bypass_rls=False, auth_lookup=True)
                agent_repo = AgentRepository(session)
                audit_repo = AuditRepository(session)
                token_resp = await AgentAdminService(
                    agent_repo=agent_repo,
                    iam_repo=IamRepository(session),
                    audit_repo=audit_repo,
                    settings=settings,
                ).create_enrollment_token(
                    payload=EnrollmentTokenCreateRequest(
                        owner_group_id=grp_a,
                        label="pg-e2e-token",
                    ),
                    principal=principal_a,
                )
                enroll_resp = await AgentService(
                    agent_repo=agent_repo,
                    connector_repo=ConnectorRepository(session),
                    audit_repo=audit_repo,
                    rate_limiter=AuthRateLimiter(),
                    settings=settings,
                ).enroll(
                    payload=AgentEnrollRequest(
                        schema_version="1.0",
                        enrollment_token=token_resp.enrollment_token,
                        csr_pem=_generate_csr_pem("pg-agent-01.internal"),
                        agent_version="1.0.0",
                        os={
                            "family": "linux",
                            "name": "ubuntu",
                            "version": "24.04",
                            "arch": "amd64",
                        },
                        identity_signals={
                            "hostname": "pg-agent-01.internal",
                            "fqdn": "pg-agent-01.internal",
                            "machine_id_sha256": "a" * 64,
                            "bios_system_uuid": "11111111-2222-3333-4444-555555555555",
                            "boot_id": "boot-pg-001",
                            "primary_ips": ["10.42.0.15"],
                        },
                    )
                )
                agent_row = (
                    await session.execute(select(Agent).where(Agent.id == enroll_resp.agent_id))
                ).scalar_one()
                snap_id = uuid4()
                digest = hashlib.sha256(b"pg-e2e-openssl-3.0.13").hexdigest()
                payload_bytes = json.dumps(
                    {
                        "schema_version": "1.0",
                        "mode": "full",
                        "snapshot_id": str(snap_id),
                        "sequence": 1,
                        "collected_at": datetime.now(UTC).isoformat(),
                        "identity_signals": {
                            "hostname": "pg-agent-01.internal",
                            "machine_id_sha256": "a" * 64,
                            "boot_id": "boot-pg-001",
                            "primary_ips": ["10.42.0.15"],
                        },
                        "os": {
                            "family": "linux",
                            "name": "ubuntu",
                            "version": "24.04",
                            "arch": "amd64",
                        },
                        "kernel_build": {"release": "6.8.0-45-generic"},
                        "packages": [
                            {
                                "ecosystem": "deb",
                                "name": "openssl",
                                "version": "3.0.13-1ubuntu3.4",
                                "architecture": "amd64",
                                "source": "apt",
                            }
                        ],
                        "listening_ports": [],
                        "services": [],
                        "configuration_checks": [],
                        "state_digest_sha256": digest,
                    }
                ).encode("utf-8")
                inv_resp = await AgentInventoryService(
                    agent_repo=agent_repo,
                    inventory_repo=AgentInventoryRepository(session),
                    snapshot_repo=AgentSnapshotRepository(session),
                    audit_repo=audit_repo,
                    settings=settings,
                ).ingest_inventory(
                    agent=agent_row,
                    idempotency_key_header=f"pg-e2e-{snap_id.hex}",
                    raw_bytes=payload_bytes,
                )
                assert inv_resp.snapshot_id == snap_id

        # 5. Tenant B isolation check under real PostgreSQL RLS
        async with app_sf() as session:
            async with session.begin():
                await set_rls_context(session, tenant_id=tid_b, bypass_rls=False)
                assert (
                    await session.execute(select(Asset).where(Asset.id == created_asset.id))
                ).scalar_one_or_none() is None
                assert (
                    await session.execute(select(Scan).where(Scan.id == scan.id))
                ).scalar_one_or_none() is None
                assert (
                    await session.execute(select(Agent).where(Agent.id == enroll_resp.agent_id))
                ).scalar_one_or_none() is None
                assert (
                    await session.execute(
                        select(InventorySnapshot).where(InventorySnapshot.snapshot_id == snap_id)
                    )
                ).scalar_one_or_none() is None
    finally:
        if tid_a is not None or tid_b is not None:
            async with admin_sf() as session:
                async with session.begin():
                    await set_rls_context(session, tenant_id=None, bypass_rls=True)
                    await session.execute(
                        text("ALTER TABLE audit_logs DISABLE TRIGGER trg_audit_logs_append_only")
                    )
                    try:
                        for tid in (tid_a, tid_b):
                            if tid is None:
                                continue
                            for stmt in (
                                "DELETE FROM agent_ingest_records WHERE tenant_id = :tid",
                                "DELETE FROM inventory_snapshots WHERE tenant_id = :tid",
                                "DELETE FROM asset_packages WHERE tenant_id = :tid",
                                "DELETE FROM agents WHERE tenant_id = :tid",
                                "DELETE FROM enrollment_tokens WHERE tenant_id = :tid",
                                "DELETE FROM findings WHERE tenant_id = :tid",
                                "DELETE FROM vulnerabilities WHERE tenant_id = :tid",
                                "DELETE FROM scans WHERE tenant_id = :tid",
                                "DELETE FROM assets WHERE tenant_id = :tid",
                                "DELETE FROM refresh_tokens WHERE tenant_id = :tid",
                                "DELETE FROM device_sessions WHERE tenant_id = :tid",
                                "DELETE FROM group_memberships WHERE tenant_id = :tid",
                                "DELETE FROM groups WHERE tenant_id = :tid",
                                "DELETE FROM domains WHERE tenant_id = :tid",
                                "DELETE FROM audit_logs WHERE tenant_id = :tid",
                                "DELETE FROM users WHERE tenant_id = :tid",
                                "DELETE FROM tenants WHERE id = :tid",
                            ):
                                await session.execute(text(stmt), {"tid": tid})
                    finally:
                        await session.execute(
                            text("ALTER TABLE audit_logs ENABLE TRIGGER trg_audit_logs_append_only")
                        )
        await app_engine.dispose()
        await admin_engine.dispose()
