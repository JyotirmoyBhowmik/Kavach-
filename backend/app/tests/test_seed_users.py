from __future__ import annotations

import importlib.util
import io
import json
import logging
import re
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pyotp
import pytest
from httpx import AsyncClient

from app.core.crypto import verify_password
from app.core.security import Role
from app.services.seed_users_service import (
    DEFAULT_ORG_NAME,
    DEFAULT_ORG_SLUG,
    DEMO_EMAIL_DOMAIN,
    ProductionConfirmationRequiredError,
    SeedUserNotFoundError,
    SeedUsersService,
    SeedValidationError,
    check_production_guard,
    generate_temporary_password,
    load_seed_users_file,
)
from app.tests.conftest import (
    FakeAuditRepository,
    FakeRefreshToken,
    FakeRoleRecord,
    FakeUser,
    InMemoryStore,
)

BACKEND_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = BACKEND_ROOT / "scripts"
USERS_MANIFEST_PATH = SCRIPTS_DIR / "users.production.json"
SEED_SCRIPT_PATH = SCRIPTS_DIR / "seed_users.py"


def _load_seed_cli_module() -> Any:
    spec = importlib.util.spec_from_file_location("kavach_seed_users_cli", SEED_SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@dataclass
class FakeOrganization:
    id: UUID
    name: str
    slug: str
    is_active: bool = True
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


class FakeSeedRepository:
    """In-memory implementation of SeedRepositoryProtocol backed by InMemoryStore."""

    def __init__(self, store: InMemoryStore, *, empty_roles: bool = False) -> None:
        self._store = store
        self.organizations: dict[UUID, FakeOrganization] = {}
        if empty_roles:
            self._store.roles.clear()

    async def get_organization_by_slug(self, slug: str) -> FakeOrganization | None:
        target = slug.strip().lower()
        return next((org for org in self.organizations.values() if org.slug == target), None)

    async def get_organization_by_name(self, name: str) -> FakeOrganization | None:
        target = name.strip().lower()
        return next(
            (org for org in self.organizations.values() if org.name.lower() == target),
            None,
        )

    async def create_organization(self, *, name: str, slug: str) -> FakeOrganization:
        org = FakeOrganization(id=uuid4(), name=name.strip(), slug=slug.strip().lower())
        self.organizations[org.id] = org
        self._store.tenants[org.id] = org  # type: ignore[assignment]
        return org

    async def get_role_by_name(self, name: str) -> FakeRoleRecord | None:
        return self._store.roles.get(name.strip().lower())

    async def create_role(
        self,
        *,
        role_id: UUID,
        name: str,
        description: str,
        is_read_only: bool,
    ) -> FakeRoleRecord:
        role = FakeRoleRecord(
            id=role_id,
            name=name.strip().lower(),
            description=description,
            is_read_only=is_read_only,
        )
        self._store.roles[role.name] = role
        return role

    async def get_user_by_email_in_org(
        self, *, organization_id: UUID, email: str
    ) -> FakeUser | None:
        target = email.strip().lower()
        return next(
            (
                u
                for u in self._store.users.values()
                if u.organization_id == organization_id and u.email == target
            ),
            None,
        )

    async def get_user_by_email(self, email: str) -> FakeUser | None:
        target = email.strip().lower()
        return next((u for u in self._store.users.values() if u.email == target), None)

    async def create_seeded_user(
        self,
        *,
        organization_id: UUID,
        role: FakeRoleRecord,
        email: str,
        full_name: str,
        password_hash: str,
        must_change_password: bool,
        mfa_enrollment_required: bool,
    ) -> FakeUser:
        user = FakeUser(
            id=uuid4(),
            tenant_id=organization_id,
            role_record=role,
            email=email.strip().lower(),
            full_name=full_name.strip(),
            password_hash=password_hash,
            mfa_enabled=False,
            mfa_enrollment_required=mfa_enrollment_required,
            must_change_password=must_change_password,
            is_active=True,
        )
        self._store.users[user.id] = user
        return user

    async def update_user_temporary_password(
        self,
        user: FakeUser,
        *,
        password_hash: str,
        must_change_password: bool,
        mfa_enrollment_required: bool,
    ) -> FakeUser:
        user.password_hash = password_hash
        user.must_change_password = must_change_password
        user.mfa_enrollment_required = mfa_enrollment_required
        user.failed_login_attempts = 0
        user.locked_until = None
        return user

    async def revoke_all_user_tokens(self, user_id: UUID) -> None:
        now = datetime.now(UTC)
        for token in self._store.refresh_tokens.values():
            if token.user_id == user_id and token.revoked_at is None:
                token.revoked_at = now

    async def list_users_by_email_domain(self, domain: str) -> list[FakeUser]:
        suffix = f"@{domain.strip().lower().lstrip('@')}"
        return sorted(
            (u for u in self._store.users.values() if u.email.lower().endswith(suffix)),
            key=lambda u: u.email,
        )

    async def delete_user(self, user: FakeUser) -> None:
        self._store.users.pop(user.id, None)


def test_production_users_manifest_contains_expected_users_and_no_passwords() -> None:
    raw = json.loads(USERS_MANIFEST_PATH.read_text(encoding="utf-8"))
    assert isinstance(raw, list)
    for entry in raw:
        assert set(entry.keys()) == {"email", "full_name", "role"}
        assert "password" not in entry
        assert "password_hash" not in entry

    specs = load_seed_users_file(USERS_MANIFEST_PATH)
    assert [(s.normalized_email, s.role) for s in specs] == [
        ("admin@jyotirmoyb.com", Role.PLATFORM_ADMIN),
        ("jyotu@jyotirmoyb.com", Role.ANALYST),
        ("me@jyotirmoyb.com", Role.REMEDIATOR),
    ]


def test_load_seed_users_file_rejects_passwords_and_duplicates(tmp_path: Path) -> None:
    with_password = tmp_path / "bad_pw.json"
    with_password.write_text(
        json.dumps(
            [
                {
                    "email": "admin@jyotirmoyb.com",
                    "full_name": "Admin",
                    "role": "admin",
                    "password": "NeverAllowedInManifest!1",
                }
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(SeedValidationError):
        load_seed_users_file(with_password)

    with_duplicates = tmp_path / "dup.json"
    with_duplicates.write_text(
        json.dumps(
            [
                {"email": "admin@jyotirmoyb.com", "full_name": "Admin 1", "role": "admin"},
                {"email": "ADMIN@jyotirmoyb.com", "full_name": "Admin 2", "role": "admin"},
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(SeedValidationError, match="Duplicate email"):
        load_seed_users_file(with_duplicates)


def test_generate_temporary_password_meets_length_and_complexity() -> None:
    generated = {generate_temporary_password() for _ in range(50)}
    assert len(generated) == 50
    for pwd in generated:
        assert len(pwd) == 20
        assert any(c.isupper() for c in pwd)
        assert any(c.islower() for c in pwd)
        assert any(c.isdigit() for c in pwd)
        assert any(not c.isalnum() for c in pwd)


async def test_seed_creates_org_roles_and_users_with_argon2_flags_and_audit_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    store = InMemoryStore()
    seed_repo = FakeSeedRepository(store, empty_roles=True)
    audit_repo = FakeAuditRepository(store)
    service = SeedUsersService(seed_repo=seed_repo, audit_repo=audit_repo)
    cli = _load_seed_cli_module()

    stdout = io.StringIO()
    stderr = io.StringIO()
    args = cli.build_parser().parse_args(["--users-file", str(USERS_MANIFEST_PATH)])

    exit_code = await cli.execute_seed_cli(
        args,
        service=service,
        stdout=stdout,
        stderr=stderr,
        app_env="development",
    )
    assert exit_code == 0
    assert stderr.getvalue() == ""

    org = await seed_repo.get_organization_by_slug(DEFAULT_ORG_SLUG)
    assert org is not None
    assert org.name == DEFAULT_ORG_NAME
    assert set(store.roles.keys()) == {
        "platform_admin",
        "tenant_admin",
        "analyst",
        "remediator",
        "auditor",
        "executive",
    }
    assert len(store.users) == 3

    out_text = stdout.getvalue()
    extracted_passwords: dict[str, str] = {}
    for line in out_text.splitlines():
        match = re.search(
            r"^\s*([^\s]+@[^\s]+)\s+\([^)]+\)\s+\|\s+TEMP PASSWORD \(shown once\):\s+(\S+)\s+\|",
            line,
        )
        if match:
            extracted_passwords[match.group(1)] = match.group(2)

    assert set(extracted_passwords.keys()) == {
        "admin@jyotirmoyb.com",
        "jyotu@jyotirmoyb.com",
        "me@jyotirmoyb.com",
    }

    for email, temp_password in extracted_passwords.items():
        assert len(temp_password) == 20
        assert out_text.count(temp_password) == 1
        assert temp_password not in caplog.text

        user = await seed_repo.get_user_by_email(email)
        assert user is not None
        assert user.password_hash is not None
        assert user.password_hash.startswith("$argon2id$")
        assert verify_password(temp_password, user.password_hash) is True
        assert user.must_change_password is True
        assert user.mfa_enabled is False
        assert user.mfa_enrollment_required is (email == "admin@jyotirmoyb.com")

    # Verify audit logs record every action and never contain any password or hash.
    actions = [entry.action for entry in store.audit_logs]
    assert "seed.organization.created" in actions
    assert actions.count("seed.role.created") == 6
    assert actions.count("seed.user.created") == 3

    serialized_audits = json.dumps([entry.details for entry in store.audit_logs])
    for temp_password in extracted_passwords.values():
        assert temp_password not in serialized_audits
    assert "$argon2id$" not in serialized_audits


async def test_seed_is_idempotent_and_skips_existing_users() -> None:
    store = InMemoryStore()
    seed_repo = FakeSeedRepository(store)
    audit_repo = FakeAuditRepository(store)
    service = SeedUsersService(seed_repo=seed_repo, audit_repo=audit_repo)
    cli = _load_seed_cli_module()

    args = cli.build_parser().parse_args(["--users-file", str(USERS_MANIFEST_PATH)])
    first_out = io.StringIO()
    assert (
        await cli.execute_seed_cli(
            args,
            service=service,
            stdout=first_out,
            stderr=io.StringIO(),
            app_env="development",
        )
        == 0
    )

    hashes_after_first = {u.email: u.password_hash for u in store.users.values()}

    second_out = io.StringIO()
    assert (
        await cli.execute_seed_cli(
            args,
            service=service,
            stdout=second_out,
            stderr=io.StringIO(),
            app_env="development",
        )
        == 0
    )

    assert len(store.users) == 3
    assert {u.email: u.password_hash for u in store.users.values()} == hashes_after_first
    assert "TEMP PASSWORD" not in second_out.getvalue()
    assert "Skipped 3 existing user(s)" in second_out.getvalue()
    assert sum(1 for a in store.audit_logs if a.action == "seed.user.skipped") == 3


async def test_reset_password_rotates_hash_revokes_tokens_and_audits(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    store = InMemoryStore()
    seed_repo = FakeSeedRepository(store)
    audit_repo = FakeAuditRepository(store)
    service = SeedUsersService(seed_repo=seed_repo, audit_repo=audit_repo)
    cli = _load_seed_cli_module()

    specs = load_seed_users_file(USERS_MANIFEST_PATH)
    seeded = await service.seed_organization_and_users(users=specs)
    analyst_cred = next(c for c in seeded.created_credentials if c.email == "jyotu@jyotirmoyb.com")
    analyst = await seed_repo.get_user_by_email("jyotu@jyotirmoyb.com")
    assert analyst is not None

    analyst.must_change_password = False
    analyst.failed_login_attempts = 5
    analyst.locked_until = datetime.now(UTC) + timedelta(minutes=15)
    active_token = FakeRefreshToken(
        id=uuid4(),
        tenant_id=analyst.tenant_id,
        user_id=analyst.id,
        family_id=uuid4(),
        token_hash="tok-hash-1",
        expires_at=datetime.now(UTC) + timedelta(days=7),
    )
    store.refresh_tokens[active_token.token_hash] = active_token

    out = io.StringIO()
    args = cli.build_parser().parse_args(["--reset-password", "JYOTU@jyotirmoyb.com"])
    exit_code = await cli.execute_seed_cli(
        args,
        service=service,
        stdout=out,
        stderr=io.StringIO(),
        app_env="development",
    )
    assert exit_code == 0

    match = re.search(r"TEMP PASSWORD \(shown once\):\s+(\S+)\s+\|", out.getvalue())
    assert match is not None
    new_password = match.group(1)

    assert len(new_password) == 20
    assert new_password != analyst_cred.temporary_password
    assert out.getvalue().count(new_password) == 1
    assert verify_password(new_password, analyst.password_hash) is True
    assert verify_password(analyst_cred.temporary_password, analyst.password_hash) is False
    assert analyst.must_change_password is True
    assert analyst.failed_login_attempts == 0
    assert analyst.locked_until is None
    assert active_token.revoked_at is not None
    assert new_password not in caplog.text

    reset_events = [a for a in store.audit_logs if a.action == "seed.password.reset"]
    assert len(reset_events) == 1
    assert new_password not in json.dumps(reset_events[0].details)

    with pytest.raises(SeedUserNotFoundError):
        await service.reset_user_password(email="nobody@jyotirmoyb.com")
    assert any(a.action == "seed.password.reset_failed" for a in store.audit_logs)


async def test_purge_demo_deletes_only_acme_sec_users_and_audits() -> None:
    store = InMemoryStore()
    seed_repo = FakeSeedRepository(store)
    audit_repo = FakeAuditRepository(store)
    service = SeedUsersService(seed_repo=seed_repo, audit_repo=audit_repo)
    cli = _load_seed_cli_module()

    specs = load_seed_users_file(USERS_MANIFEST_PATH)
    seeded = await service.seed_organization_and_users(users=specs)

    demo_admin = await seed_repo.create_seeded_user(
        organization_id=seeded.organization_id,
        role=store.roles["tenant_admin"],
        email="admin@acme.sec",
        full_name="Demo Admin",
        password_hash="$argon2id$dummy",
        must_change_password=False,
        mfa_enrollment_required=False,
    )
    await seed_repo.create_seeded_user(
        organization_id=seeded.organization_id,
        role=store.roles["analyst"],
        email="analyst@acme.sec",
        full_name="Demo Analyst",
        password_hash="$argon2id$dummy",
        must_change_password=False,
        mfa_enrollment_required=False,
    )
    await seed_repo.create_seeded_user(
        organization_id=seeded.organization_id,
        role=store.roles["auditor"],
        email="keep@notacme.sec",
        full_name="Lookalike Domain User",
        password_hash="$argon2id$dummy",
        must_change_password=False,
        mfa_enrollment_required=False,
    )

    demo_token = FakeRefreshToken(
        id=uuid4(),
        tenant_id=demo_admin.tenant_id,
        user_id=demo_admin.id,
        family_id=uuid4(),
        token_hash="demo-tok-1",
        expires_at=datetime.now(UTC) + timedelta(days=7),
    )
    store.refresh_tokens[demo_token.token_hash] = demo_token

    out = io.StringIO()
    args = cli.build_parser().parse_args(["--purge-demo"])
    assert (
        await cli.execute_seed_cli(
            args,
            service=service,
            stdout=out,
            stderr=io.StringIO(),
            app_env="development",
        )
        == 0
    )

    remaining_emails = {u.email for u in store.users.values()}
    assert remaining_emails == {
        "admin@jyotirmoyb.com",
        "jyotu@jyotirmoyb.com",
        "me@jyotirmoyb.com",
        "keep@notacme.sec",
    }
    assert demo_token.revoked_at is not None
    assert f"@{DEMO_EMAIL_DOMAIN}" in out.getvalue()
    assert sum(1 for a in store.audit_logs if a.action == "seed.demo_user.purged") == 2

    # Second purge records a no-op audit event
    second_out = io.StringIO()
    assert (
        await cli.execute_seed_cli(
            args,
            service=service,
            stdout=second_out,
            stderr=io.StringIO(),
            app_env="development",
        )
        == 0
    )
    assert any(a.action == "seed.demo_user.purge_noop" for a in store.audit_logs)


def test_production_guard_refuses_without_confirm_and_permits_with_confirm() -> None:
    with pytest.raises(ProductionConfirmationRequiredError):
        check_production_guard(app_env="production", confirm=False)

    check_production_guard(app_env="production", confirm=True)
    check_production_guard(app_env="development", confirm=False)

    cli = _load_seed_cli_module()
    runner_called = False

    async def _guarded_runner(
        parsed_args: Any,
        resolved_env: str,
        out_stream: Any,
        err_stream: Any,
    ) -> int:
        nonlocal runner_called
        check_production_guard(app_env=resolved_env, confirm=bool(parsed_args.confirm))
        runner_called = True
        return 0

    err = io.StringIO()
    rc_blocked = cli.run_cli(
        [],
        env={"APP_ENV": "production"},
        stdout=io.StringIO(),
        stderr=err,
        runner=_guarded_runner,
    )
    assert rc_blocked == 2
    assert runner_called is False
    assert "--confirm" in err.getvalue()

    rc_allowed = cli.run_cli(
        ["--confirm"],
        env={"APP_ENV": "production"},
        stdout=io.StringIO(),
        stderr=io.StringIO(),
        runner=_guarded_runner,
    )
    assert rc_allowed == 0
    assert runner_called is True


async def test_seeded_admin_login_enforces_password_change_and_mfa_enrollment_flags(
    client: AsyncClient,
    store: InMemoryStore,
) -> None:
    seed_repo = FakeSeedRepository(store)
    audit_repo = FakeAuditRepository(store)
    service = SeedUsersService(seed_repo=seed_repo, audit_repo=audit_repo)

    seeded = await service.seed_organization_and_users(
        users=load_seed_users_file(USERS_MANIFEST_PATH)
    )
    admin_cred = next(c for c in seeded.created_credentials if c.email == "admin@jyotirmoyb.com")

    login_res = await client.post(
        "/api/v1/auth/login",
        json={"email": admin_cred.email, "password": admin_cred.temporary_password},
    )
    assert login_res.status_code == 200
    body = login_res.json()
    assert body["must_change_password"] is True
    assert body["mfa_enrollment_required"] is True
    assert body["user"]["must_change_password"] is True
    assert body["user"]["mfa_enrollment_required"] is True

    headers = {"Authorization": f"Bearer {body['access_token']}"}

    # Change temporary password -> clears must_change_password
    pw_res = await client.post(
        "/api/v1/auth/change-password",
        headers=headers,
        json={
            "current_password": admin_cred.temporary_password,
            "new_password": "RotatedAdminPass!2026",
        },
    )
    assert pw_res.status_code == 200
    assert pw_res.json()["must_change_password"] is False

    # Enroll + confirm MFA -> clears mfa_enrollment_required
    enroll_res = await client.post("/api/v1/auth/mfa/enroll", headers=headers)
    assert enroll_res.status_code == 200
    secret = enroll_res.json()["secret"]

    confirm_res = await client.post(
        "/api/v1/auth/mfa/confirm",
        headers=headers,
        json={"code": pyotp.TOTP(secret).now()},
    )
    assert confirm_res.status_code == 200
    assert confirm_res.json()["mfa_enabled"] is True

    me_res = await client.get("/api/v1/auth/me", headers=headers)
    assert me_res.status_code == 200
    assert me_res.json()["must_change_password"] is False
    assert me_res.json()["mfa_enrollment_required"] is False
    assert me_res.json()["mfa_enabled"] is True
