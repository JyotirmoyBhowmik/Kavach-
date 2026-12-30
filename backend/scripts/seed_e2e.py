#!/usr/bin/env python3
"""Deterministic E2E database seeder for local Docker Compose and CI Playwright runs.

Never runs in APP_ENV=production.
"""

from __future__ import annotations

import asyncio
import os
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from sqlalchemy import select  # noqa: E402
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker  # noqa: E402

from app.core.config import get_settings  # noqa: E402
from app.core.crypto import encrypt_totp_secret, hash_password  # noqa: E402
from app.core.database import build_async_engine, dispose_engine, set_rls_context  # noqa: E402
from app.models.asset import Asset  # noqa: E402
from app.models.iam import (  # noqa: E402
    Domain,
    DomainMembership,
    Group,
    GroupMembership,
    RoleModel,
    Tenant,
    User,
)
from app.models.scan import Finding, Vulnerability  # noqa: E402

NAMESPACE_E2E = uuid.UUID("a3f01b2c-98de-4012-90ab-112233445566")

CANONICAL_ROLES: tuple[tuple[str, str, bool], ...] = (
    ("platform_admin", "Platform operator across tenants", False),
    ("tenant_admin", "Full tenant administrator", False),
    ("analyst", "Vulnerability triage and scan ingestion", False),
    ("remediator", "Assigned asset and finding remediation", False),
    ("auditor", "Read-only compliance and audit log access", True),
    ("executive", "Tenant-wide posture and reporting access", True),
)


def _det_id(key: str) -> uuid.UUID:
    return uuid.uuid5(NAMESPACE_E2E, key)


async def _ensure_roles(session: AsyncSession) -> dict[str, RoleModel]:
    existing = {row.name: row for row in (await session.execute(select(RoleModel))).scalars().all()}
    now = datetime.now(UTC)
    for name, desc, is_ro in CANONICAL_ROLES:
        if name not in existing:
            role = RoleModel(
                id=_det_id(f"role:{name}"),
                name=name,
                description=desc,
                is_read_only=is_ro,
                created_at=now,
                updated_at=now,
            )
            session.add(role)
            existing[name] = role
    await session.flush()
    return existing


async def _ensure_tenant_tree(
    session: AsyncSession,
    *,
    slug: str,
    name: str,
) -> tuple[Tenant, Domain, Group]:
    now = datetime.now(UTC)
    tenant = (await session.execute(select(Tenant).where(Tenant.slug == slug))).scalar_one_or_none()
    if tenant is None:
        tenant = Tenant(
            id=_det_id(f"tenant:{slug}"),
            name=name,
            slug=slug,
            is_active=True,
            settings={},
            created_at=now,
            updated_at=now,
        )
        session.add(tenant)
        await session.flush()

    domain = (
        await session.execute(
            select(Domain).where(Domain.tenant_id == tenant.id, Domain.slug == "core")
        )
    ).scalar_one_or_none()
    if domain is None:
        domain = Domain(
            id=_det_id(f"domain:{slug}:core"),
            tenant_id=tenant.id,
            name="Core Engineering",
            slug="core",
            created_at=now,
            updated_at=now,
        )
        session.add(domain)
        await session.flush()

    group = (
        await session.execute(
            select(Group).where(Group.tenant_id == tenant.id, Group.slug == "platform")
        )
    ).scalar_one_or_none()
    if group is None:
        group = Group(
            id=_det_id(f"group:{slug}:platform"),
            tenant_id=tenant.id,
            domain_id=domain.id,
            name="Platform Security",
            slug="platform",
            created_at=now,
            updated_at=now,
        )
        session.add(group)
        await session.flush()

    return tenant, domain, group


async def _ensure_user(
    session: AsyncSession,
    *,
    tenant: Tenant,
    domain: Domain,
    group: Group,
    role: RoleModel,
    email: str,
    full_name: str,
    plain_password: str,
    totp_secret: str,
    secret_key: str,
) -> User:
    now = datetime.now(UTC)
    user = (
        await session.execute(select(User).where(User.tenant_id == tenant.id, User.email == email))
    ).scalar_one_or_none()
    if user is None:
        user = User(
            id=_det_id(f"user:{tenant.slug}:{email}"),
            tenant_id=tenant.id,
            role_id=role.id,
            email=email,
            full_name=full_name,
            password_hash=hash_password(plain_password),
            auth_provider="local",
            mfa_enabled=True,
            mfa_enrollment_required=False,
            mfa_secret_encrypted=encrypt_totp_secret(totp_secret, secret_key=secret_key),
            must_change_password=False,
            is_active=True,
            created_at=now,
            updated_at=now,
        )
        session.add(user)
        await session.flush()
        session.add(
            DomainMembership(
                id=_det_id(f"dm:{tenant.slug}:{email}"),
                tenant_id=tenant.id,
                domain_id=domain.id,
                user_id=user.id,
                role=role.name,
                created_at=now,
                updated_at=now,
            )
        )
        session.add(
            GroupMembership(
                id=_det_id(f"gm:{tenant.slug}:{email}"),
                tenant_id=tenant.id,
                group_id=group.id,
                user_id=user.id,
                role=role.name,
                created_at=now,
                updated_at=now,
            )
        )
    return user


async def _ensure_sample_finding(
    session: AsyncSession,
    *,
    tenant: Tenant,
    group: Group,
    asset_name: str,
    cve_id: str,
) -> None:
    now = datetime.now(UTC)
    asset = (
        await session.execute(
            select(Asset).where(Asset.tenant_id == tenant.id, Asset.name == asset_name)
        )
    ).scalar_one_or_none()
    if asset is None:
        asset = Asset(
            id=_det_id(f"asset:{tenant.slug}:{asset_name}"),
            tenant_id=tenant.id,
            owner_group_id=group.id,
            name=asset_name,
            type="host",
            hostname=f"{asset_name}.{tenant.slug}.internal",
            ip="10.20.30.40",
            environment="prod",
            criticality=5,
            internet_exposed=True,
            tags={"env": "prod"},
            created_at=now,
            updated_at=now,
        )
        session.add(asset)
        await session.flush()

    vuln = (
        await session.execute(
            select(Vulnerability).where(
                Vulnerability.tenant_id == tenant.id, Vulnerability.external_id == cve_id
            )
        )
    ).scalar_one_or_none()
    if vuln is None:
        vuln = Vulnerability(
            id=_det_id(f"vuln:{tenant.slug}:{cve_id}"),
            tenant_id=tenant.id,
            external_id=cve_id,
            cve_id=cve_id,
            title=f"Sample E2E Vulnerability {cve_id}",
            description="Deterministic E2E finding seeded for local verification.",
            severity="critical",
            cvss_score=9.8,
            epss_score=0.92,
            is_kev=True,
            remediation="Apply vendor security patch immediately.",
            references=[f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
            created_at=now,
            updated_at=now,
        )
        session.add(vuln)
        await session.flush()

    finding = (
        await session.execute(
            select(Finding).where(
                Finding.tenant_id == tenant.id,
                Finding.asset_id == asset.id,
                Finding.vulnerability_id == vuln.id,
            )
        )
    ).scalar_one_or_none()
    if finding is None:
        session.add(
            Finding(
                id=_det_id(f"finding:{tenant.slug}:{asset_name}:{cve_id}"),
                tenant_id=tenant.id,
                asset_id=asset.id,
                vulnerability_id=vuln.id,
                scanner="trivy",
                status="open",
                severity="critical",
                port=443,
                protocol="tcp",
                location="/usr/bin/openssl",
                evidence="Detected during E2E baseline seed.",
                first_seen_at=now - timedelta(days=1),
                last_seen_at=now,
                winning_source="trivy",
                seen_sources=["trivy"],
                risk_score=92.5,
                sla_due=now + timedelta(days=7),
                risk_scored_at=now,
                created_at=now,
                updated_at=now,
            )
        )


async def seed_e2e_data() -> None:
    settings = get_settings()
    if settings.app_env.lower() == "production":
        raise SystemExit("Refusing to seed E2E fixtures when APP_ENV=production.")

    engine = build_async_engine(settings)
    factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    tenant_a_admin_pw = os.environ.get("E2E_TENANT_A_ADMIN_PASSWORD", "KavachE2E!Admin#2026")
    tenant_a_admin_totp = os.environ.get("E2E_TENANT_A_ADMIN_TOTP", "JBSWY3DPEHPK3PXP")
    tenant_a_analyst_pw = os.environ.get("E2E_TENANT_A_ANALYST_PASSWORD", "KavachE2E!Analyst#2026")
    tenant_a_analyst_totp = os.environ.get("E2E_TENANT_A_ANALYST_TOTP", "KRSXG5CTMVRXEZLU")
    tenant_b_admin_pw = os.environ.get("E2E_TENANT_B_ADMIN_PASSWORD", "KavachE2E!TenantB#2026")
    tenant_b_admin_totp = os.environ.get("E2E_TENANT_B_ADMIN_TOTP", "MFRGGZDFMZTWQ2LK")

    try:
        async with factory() as session:
            await set_rls_context(session, bypass_rls=True)
            roles = await _ensure_roles(session)
            t_a, d_a, g_a = await _ensure_tenant_tree(
                session, slug="acme-fintech", name="Acme Fintech"
            )
            t_b, d_b, g_b = await _ensure_tenant_tree(
                session, slug="meridian-health", name="Meridian Health"
            )

            await _ensure_user(
                session,
                tenant=t_a,
                domain=d_a,
                group=g_a,
                role=roles["tenant_admin"],
                email="admin@acme-fintech.kavach.example.com",
                full_name="Acme Fintech Admin",
                plain_password=tenant_a_admin_pw,
                totp_secret=tenant_a_admin_totp,
                secret_key=settings.secret_key.get_secret_value(),
            )
            await _ensure_user(
                session,
                tenant=t_a,
                domain=d_a,
                group=g_a,
                role=roles["analyst"],
                email="analyst@acme-fintech.kavach.example.com",
                full_name="Acme Fintech Analyst",
                plain_password=tenant_a_analyst_pw,
                totp_secret=tenant_a_analyst_totp,
                secret_key=settings.secret_key.get_secret_value(),
            )
            await _ensure_user(
                session,
                tenant=t_b,
                domain=d_b,
                group=g_b,
                role=roles["tenant_admin"],
                email="admin@meridian-health.kavach.example.com",
                full_name="Meridian Health Admin",
                plain_password=tenant_b_admin_pw,
                totp_secret=tenant_b_admin_totp,
                secret_key=settings.secret_key.get_secret_value(),
            )

            await _ensure_sample_finding(
                session,
                tenant=t_a,
                group=g_a,
                asset_name="acme-edge-gw-01",
                cve_id="CVE-2024-6387",
            )
            await _ensure_sample_finding(
                session,
                tenant=t_a,
                group=g_a,
                asset_name="acme-edge-gw-01",
                cve_id="CVE-2024-4577",
            )
            await _ensure_sample_finding(
                session,
                tenant=t_b,
                group=g_b,
                asset_name="meridian-ehr-01",
                cve_id="CVE-2024-21626",
            )
            await session.commit()
    finally:
        await dispose_engine()


def main() -> None:
    asyncio.run(seed_e2e_data())
    sys.stdout.write("E2E database seed complete.\n")


if __name__ == "__main__":
    main()
