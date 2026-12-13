from __future__ import annotations

import os
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("SECRET_KEY", "test-only-secret-key-with-at-least-32-chars!!")
os.environ.setdefault(
    "DATABASE_URL",
    "postgresql+asyncpg://kavach:test@localhost:5432/kavach_test",
)
os.environ.setdefault("REDIS_URL", "redis://localhost:6379/0")
os.environ.setdefault("CELERY_BROKER_URL", "redis://localhost:6379/1")
os.environ.setdefault("CELERY_RESULT_BACKEND", "redis://localhost:6379/2")
os.environ.setdefault("CORS_ORIGINS", "http://localhost:5173")
os.environ.setdefault("REFRESH_COOKIE_SECURE", "false")
os.environ.setdefault("MAX_FAILED_LOGIN_ATTEMPTS", "5")
os.environ.setdefault("AUTH_RATE_LIMIT_REQUESTS", "100")

from app.api.assets import get_asset_service
from app.api.auth import get_auth_service
from app.api.health import get_health_service
from app.api.iam import get_iam_service
from app.core.config import Settings, get_settings
from app.core.crypto import create_access_token, hash_password
from app.core.database import get_db_session
from app.core.rate_limit import AuthRateLimiter, get_auth_rate_limiter
from app.core.security import Principal, Role, get_current_principal, get_denial_audit_recorder
from app.main import create_app
from app.repositories.health_repository import ProbeResult
from app.schemas.asset import AssetSortField, SortDirection
from app.services.asset_service import AssetService
from app.services.auth_service import AuthService
from app.services.health_service import HealthService
from app.services.iam_service import IamService


class FakeHealthRepository:
    def __init__(self, *, pg_ok: bool = True, redis_ok: bool = True) -> None:
        self.pg_ok = pg_ok
        self.redis_ok = redis_ok

    async def check_postgres(self) -> ProbeResult:
        if self.pg_ok:
            return ProbeResult(ok=True, latency_ms=1.4)
        return ProbeResult(ok=False, latency_ms=25.0, detail="Database connectivity check failed.")

    async def check_redis(self) -> ProbeResult:
        if self.redis_ok:
            return ProbeResult(ok=True, latency_ms=0.8)
        return ProbeResult(
            ok=False,
            latency_ms=18.2,
            detail="Cache broker connectivity check failed.",
        )


@dataclass
class FakeRoleRecord:
    id: UUID
    name: str
    description: str
    is_read_only: bool


@dataclass
class FakeTeamMembership:
    organization_id: UUID
    team_id: UUID
    user_id: UUID


@dataclass
class FakeTeam:
    id: UUID
    organization_id: UUID
    name: str
    slug: str
    description: str | None = None
    memberships: list[FakeTeamMembership] = field(default_factory=list)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def owner_team_id(self) -> UUID:
        return self.id


@dataclass
class FakeUser:
    id: UUID
    organization_id: UUID
    role_record: FakeRoleRecord
    email: str
    full_name: str
    password_hash: str | None
    auth_provider: str = "local"
    external_subject: str | None = None
    mfa_enabled: bool = False
    mfa_secret_encrypted: str | None = None
    is_active: bool = True
    failed_login_attempts: int = 0
    locked_until: datetime | None = None
    last_login_at: datetime | None = None
    team_memberships: list[FakeTeamMembership] = field(default_factory=list)

    @property
    def role_id(self) -> UUID:
        return self.role_record.id

    @role_id.setter
    def role_id(self, _value: UUID) -> None:
        return None

    @property
    def role_name(self) -> str:
        return self.role_record.name

    @property
    def team_ids(self) -> tuple[UUID, ...]:
        return tuple(m.team_id for m in self.team_memberships)

    @property
    def owner_team_id(self) -> UUID | None:
        return self.team_memberships[0].team_id if self.team_memberships else None


@dataclass
class FakeRecoveryCode:
    id: UUID
    user_id: UUID
    code_hash: str
    used_at: datetime | None = None


@dataclass
class FakeRefreshToken:
    id: UUID
    organization_id: UUID
    user_id: UUID
    family_id: UUID
    token_hash: str
    expires_at: datetime
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    revoked_at: datetime | None = None
    replaced_by_token_id: UUID | None = None


@dataclass
class FakeAuditLog:
    id: UUID
    organization_id: UUID | None
    actor_user_id: UUID | None
    actor_email: str | None
    action: str
    target_type: str
    target_id: str | None
    request_id: str | None
    ip_address: str | None
    outcome: str
    details: dict[str, Any]
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakeAsset:
    id: UUID
    organization_id: UUID
    owner_team_id: UUID
    name: str
    type: str
    hostname: str | None
    ip: str | None
    environment: str
    criticality: int
    internet_exposed: bool
    tags: dict[str, str] = field(default_factory=dict)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    deleted_at: datetime | None = None


class InMemoryStore:
    """In-memory transactional test store shared across Auth, IAM, Asset, and Audit repositories."""

    def __init__(self) -> None:
        self.roles: dict[str, FakeRoleRecord] = {
            r.value: FakeRoleRecord(
                id=uuid4(),
                name=r.value,
                description=f"{r.value} role",
                is_read_only=r in (Role.AUDITOR, Role.EXECUTIVE),
            )
            for r in Role
        }
        self.users: dict[UUID, FakeUser] = {}
        self.teams: dict[UUID, FakeTeam] = {}
        self.assets: dict[UUID, FakeAsset] = {}
        self.refresh_tokens: dict[str, FakeRefreshToken] = {}
        self.recovery_codes: list[FakeRecoveryCode] = []
        self.audit_logs: list[FakeAuditLog] = []


class FakeAuditRepository:
    def __init__(self, store: InMemoryStore) -> None:
        self._store = store

    async def create_event(self, **kwargs: Any) -> FakeAuditLog:
        entry = FakeAuditLog(
            id=uuid4(),
            organization_id=kwargs.get("organization_id"),
            actor_user_id=kwargs.get("actor_user_id"),
            actor_email=kwargs.get("actor_email"),
            action=kwargs["action"],
            target_type=kwargs["target_type"],
            target_id=kwargs.get("target_id"),
            request_id=kwargs.get("request_id"),
            ip_address=kwargs.get("ip_address"),
            outcome=kwargs.get("outcome", "success"),
            details=kwargs.get("details") or {},
        )
        self._store.audit_logs.append(entry)
        return entry

    async def list_for_organization(
        self,
        *,
        organization_id: UUID,
        action: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[FakeAuditLog], int]:
        rows = [
            row
            for row in reversed(self._store.audit_logs)
            if row.organization_id == organization_id and (action is None or row.action == action)
        ]
        return rows[offset : offset + limit], len(rows)


class FakeAuthRepository:
    def __init__(self, store: InMemoryStore) -> None:
        self._store = store

    async def get_user_by_email(self, email: str) -> FakeUser | None:
        target = email.strip().lower()
        return next((u for u in self._store.users.values() if u.email == target), None)

    async def get_user_by_id(self, user_id: UUID) -> FakeUser | None:
        return self._store.users.get(user_id)

    async def save_user(self, user: FakeUser) -> FakeUser:
        self._store.users[user.id] = user
        return user

    async def create_refresh_token(
        self,
        *,
        organization_id: UUID,
        user_id: UUID,
        family_id: UUID,
        token_hash: str,
        expires_at: datetime,
    ) -> FakeRefreshToken:
        record = FakeRefreshToken(
            id=uuid4(),
            organization_id=organization_id,
            user_id=user_id,
            family_id=family_id,
            token_hash=token_hash,
            expires_at=expires_at,
        )
        self._store.refresh_tokens[token_hash] = record
        return record

    async def get_refresh_token_by_hash(self, token_hash: str) -> FakeRefreshToken | None:
        return self._store.refresh_tokens.get(token_hash)

    async def revoke_refresh_token(
        self,
        token: FakeRefreshToken,
        *,
        replaced_by_token_id: UUID | None = None,
    ) -> None:
        token.revoked_at = datetime.now(UTC)
        token.replaced_by_token_id = replaced_by_token_id

    async def revoke_token_family(self, family_id: UUID) -> None:
        now = datetime.now(UTC)
        for token in self._store.refresh_tokens.values():
            if token.family_id == family_id and token.revoked_at is None:
                token.revoked_at = now

    async def revoke_all_user_tokens(self, user_id: UUID) -> None:
        now = datetime.now(UTC)
        for token in self._store.refresh_tokens.values():
            if token.user_id == user_id and token.revoked_at is None:
                token.revoked_at = now

    async def replace_recovery_codes(self, *, user_id: UUID, code_hashes: list[str]) -> None:
        self._store.recovery_codes = [
            c for c in self._store.recovery_codes if c.user_id != user_id
        ]
        for digest in code_hashes:
            self._store.recovery_codes.append(
                FakeRecoveryCode(id=uuid4(), user_id=user_id, code_hash=digest)
            )

    async def list_unused_recovery_codes(self, user_id: UUID) -> list[FakeRecoveryCode]:
        return [
            c for c in self._store.recovery_codes if c.user_id == user_id and c.used_at is None
        ]

    async def mark_recovery_code_used(self, code: FakeRecoveryCode) -> None:
        code.used_at = datetime.now(UTC)


class FakeIamRepository:
    def __init__(self, store: InMemoryStore) -> None:
        self._store = store

    async def get_role_by_name(self, name: str) -> FakeRoleRecord | None:
        return self._store.roles.get(name)

    async def list_users_for_organization(
        self,
        *,
        organization_id: UUID,
        team_ids: tuple[UUID, ...] | None = None,
    ) -> list[FakeUser]:
        users = [u for u in self._store.users.values() if u.organization_id == organization_id]
        if team_ids is not None:
            team_set = set(team_ids)
            users = [u for u in users if any(tid in team_set for tid in u.team_ids)]
        return users

    async def get_user_by_id(self, user_id: UUID) -> FakeUser | None:
        return self._store.users.get(user_id)

    async def get_user_by_email_in_org(self, *, organization_id: UUID, email: str) -> FakeUser | None:
        normalized = email.strip().lower()
        return next(
            (
                u
                for u in self._store.users.values()
                if u.organization_id == organization_id and u.email == normalized
            ),
            None,
        )

    async def create_user(
        self,
        *,
        organization_id: UUID,
        role: FakeRoleRecord,
        email: str,
        full_name: str,
        password_hash: str,
        team_ids: list[UUID],
    ) -> FakeUser:
        user_id = uuid4()
        memberships = [
            FakeTeamMembership(organization_id=organization_id, team_id=tid, user_id=user_id)
            for tid in team_ids
        ]
        user = FakeUser(
            id=user_id,
            organization_id=organization_id,
            role_record=role,
            email=email.strip().lower(),
            full_name=full_name.strip(),
            password_hash=password_hash,
            team_memberships=memberships,
        )
        self._store.users[user_id] = user
        for m in memberships:
            if m.team_id in self._store.teams:
                self._store.teams[m.team_id].memberships.append(m)
        return user

    async def update_user_role(self, user: FakeUser, role: FakeRoleRecord) -> FakeUser:
        user.role_record = role
        return user

    async def update_user_status(self, user: FakeUser, *, is_active: bool) -> FakeUser:
        user.is_active = is_active
        return user

    async def list_teams_for_organization(
        self,
        *,
        organization_id: UUID,
        team_ids: tuple[UUID, ...] | None = None,
    ) -> list[FakeTeam]:
        teams = [t for t in self._store.teams.values() if t.organization_id == organization_id]
        if team_ids is not None:
            team_set = set(team_ids)
            teams = [t for t in teams if t.id in team_set]
        return teams

    async def get_team_by_id(self, team_id: UUID) -> FakeTeam | None:
        return self._store.teams.get(team_id)

    async def get_team_by_slug_in_org(self, *, organization_id: UUID, slug: str) -> FakeTeam | None:
        return next(
            (
                t
                for t in self._store.teams.values()
                if t.organization_id == organization_id and t.slug == slug
            ),
            None,
        )

    async def create_team(
        self,
        *,
        organization_id: UUID,
        name: str,
        slug: str,
        description: str | None,
    ) -> FakeTeam:
        team = FakeTeam(
            id=uuid4(),
            organization_id=organization_id,
            name=name.strip(),
            slug=slug.strip().lower(),
            description=description,
        )
        self._store.teams[team.id] = team
        return team

    async def add_team_member(
        self,
        *,
        organization_id: UUID,
        team_id: UUID,
        user_id: UUID,
    ) -> FakeTeamMembership:
        membership = FakeTeamMembership(
            organization_id=organization_id,
            team_id=team_id,
            user_id=user_id,
        )
        team = self._store.teams[team_id]
        if not any(m.user_id == user_id for m in team.memberships):
            team.memberships.append(membership)
        user = self._store.users[user_id]
        if not any(m.team_id == team_id for m in user.team_memberships):
            user.team_memberships.append(membership)
        return membership


class FakeAssetRepository:
    def __init__(self, store: InMemoryStore) -> None:
        self._store = store

    async def list_assets(
        self,
        *,
        organization_id: UUID,
        team_scope: tuple[UUID, ...] | None = None,
        asset_type: str | None = None,
        environment: str | None = None,
        criticality: int | None = None,
        internet_exposed: bool | None = None,
        owner_team_id: UUID | None = None,
        tag_key: str | None = None,
        tag_value: str | None = None,
        search: str | None = None,
        sort_by: AssetSortField = AssetSortField.UPDATED_AT,
        sort_dir: SortDirection = SortDirection.DESC,
        page: int = 1,
        page_size: int = 20,
    ) -> tuple[list[FakeAsset], int]:
        if team_scope is not None and len(team_scope) == 0:
            return [], 0

        rows = [
            a
            for a in self._store.assets.values()
            if a.organization_id == organization_id and a.deleted_at is None
        ]
        if team_scope is not None:
            allowed_teams = set(team_scope)
            rows = [a for a in rows if a.owner_team_id in allowed_teams]
        if asset_type is not None:
            rows = [a for a in rows if a.type == asset_type]
        if environment is not None:
            rows = [a for a in rows if a.environment == environment]
        if criticality is not None:
            rows = [a for a in rows if a.criticality == criticality]
        if internet_exposed is not None:
            rows = [a for a in rows if a.internet_exposed is internet_exposed]
        if owner_team_id is not None:
            rows = [a for a in rows if a.owner_team_id == owner_team_id]
        if tag_key is not None and tag_value is not None:
            rows = [a for a in rows if a.tags.get(tag_key) == tag_value]
        elif tag_key is not None:
            rows = [a for a in rows if tag_key in a.tags]
        if search and search.strip():
            q = search.strip().lower()
            rows = [
                a
                for a in rows
                if q in a.name.lower()
                or (a.hostname and q in a.hostname.lower())
                or (a.ip and q in a.ip.lower())
            ]

        reverse = sort_dir == SortDirection.DESC
        rows.sort(key=lambda a: (getattr(a, sort_by.value), str(a.id)), reverse=reverse)
        total = len(rows)
        start = (page - 1) * page_size
        return rows[start : start + page_size], total

    async def get_by_id(self, asset_id: UUID) -> FakeAsset | None:
        asset = self._store.assets.get(asset_id)
        if asset is None or asset.deleted_at is not None:
            return None
        return asset

    async def get_active_by_name_in_org(
        self, *, organization_id: UUID, name: str
    ) -> FakeAsset | None:
        cleaned = name.strip()
        return next(
            (
                a
                for a in self._store.assets.values()
                if a.organization_id == organization_id
                and a.deleted_at is None
                and a.name == cleaned
            ),
            None,
        )

    async def create_asset(
        self,
        *,
        organization_id: UUID,
        owner_team_id: UUID,
        name: str,
        asset_type: str,
        hostname: str | None,
        ip: str | None,
        environment: str,
        criticality: int,
        internet_exposed: bool,
        tags: dict[str, str],
    ) -> FakeAsset:
        asset = FakeAsset(
            id=uuid4(),
            organization_id=organization_id,
            owner_team_id=owner_team_id,
            name=name,
            type=asset_type,
            hostname=hostname,
            ip=ip,
            environment=environment,
            criticality=criticality,
            internet_exposed=internet_exposed,
            tags=dict(tags),
        )
        self._store.assets[asset.id] = asset
        return asset

    async def update_asset(self, asset: FakeAsset, changes: dict[str, Any]) -> FakeAsset:
        for field_name, value in changes.items():
            setattr(asset, field_name, value)
        asset.updated_at = datetime.now(UTC)
        return asset

    async def soft_delete_asset(self, asset: FakeAsset) -> FakeAsset:
        now = datetime.now(UTC)
        asset.deleted_at = now
        asset.updated_at = now
        return asset


class DummyAsyncSession:
    async def commit(self) -> None:
        return None


@pytest.fixture
def test_settings() -> Settings:
    get_settings.cache_clear()
    return get_settings()


@pytest.fixture
def org_id() -> UUID:
    return uuid4()


@pytest.fixture
def other_org_id() -> UUID:
    return uuid4()


@pytest.fixture
def store() -> InMemoryStore:
    return InMemoryStore()


@pytest.fixture
def fake_health_repo() -> FakeHealthRepository:
    return FakeHealthRepository(pg_ok=True, redis_ok=True)


@pytest.fixture
def rate_limiter() -> AuthRateLimiter:
    return AuthRateLimiter(redis_client=None)


@pytest.fixture
def app(
    test_settings: Settings,
    fake_health_repo: FakeHealthRepository,
    store: InMemoryStore,
    rate_limiter: AuthRateLimiter,
) -> FastAPI:
    application = create_app(settings=test_settings)
    audit_repo = FakeAuditRepository(store)
    auth_repo = FakeAuthRepository(store)
    iam_repo = FakeIamRepository(store)
    asset_repo = FakeAssetRepository(store)

    async def _dummy_session() -> AsyncIterator[DummyAsyncSession]:
        yield DummyAsyncSession()

    application.dependency_overrides[get_db_session] = _dummy_session
    application.dependency_overrides[get_auth_rate_limiter] = lambda: rate_limiter
    application.dependency_overrides[get_denial_audit_recorder] = lambda: audit_repo.create_event
    application.dependency_overrides[get_health_service] = lambda: HealthService(
        repository=fake_health_repo,  # type: ignore[arg-type]
        settings=test_settings,
    )
    application.dependency_overrides[get_auth_service] = lambda: AuthService(
        auth_repo=auth_repo,  # type: ignore[arg-type]
        audit_repo=audit_repo,  # type: ignore[arg-type]
        settings=test_settings,
    )
    application.dependency_overrides[get_iam_service] = lambda: IamService(
        iam_repo=iam_repo,  # type: ignore[arg-type]
        auth_repo=auth_repo,  # type: ignore[arg-type]
        audit_repo=audit_repo,  # type: ignore[arg-type]
    )
    application.dependency_overrides[get_asset_service] = lambda: AssetService(
        asset_repo=asset_repo,  # type: ignore[arg-type]
        iam_repo=iam_repo,  # type: ignore[arg-type]
        audit_repo=audit_repo,  # type: ignore[arg-type]
    )
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as async_client:
        yield async_client


def seed_team(store: InMemoryStore, *, organization_id: UUID, name: str, slug: str) -> FakeTeam:
    team = FakeTeam(id=uuid4(), organization_id=organization_id, name=name, slug=slug)
    store.teams[team.id] = team
    return team


def seed_user(
    store: InMemoryStore,
    *,
    organization_id: UUID,
    role: Role,
    email: str,
    password: str = "KavachStrong!2026",
    full_name: str = "Test User",
    team_ids: tuple[UUID, ...] = (),
) -> FakeUser:
    user_id = uuid4()
    memberships = [
        FakeTeamMembership(organization_id=organization_id, team_id=tid, user_id=user_id)
        for tid in team_ids
    ]
    user = FakeUser(
        id=user_id,
        organization_id=organization_id,
        role_record=store.roles[role.value],
        email=email.lower(),
        full_name=full_name,
        password_hash=hash_password(password),
        team_memberships=memberships,
    )
    store.users[user_id] = user
    for m in memberships:
        if m.team_id in store.teams:
            store.teams[m.team_id].memberships.append(m)
    return user


def auth_headers_for(user: FakeUser, settings: Settings) -> dict[str, str]:
    token, _ = create_access_token(
        user_id=user.id,
        organization_id=user.organization_id,
        email=user.email,
        role=user.role_name,
        team_ids=user.team_ids,
        mfa_verified=user.mfa_enabled,
        settings=settings,
    )
    return {"Authorization": f"Bearer {token}"}


def make_principal(
    *, role: Role, organization_id: UUID, team_ids: tuple[UUID, ...] = ()
) -> Principal:
    return Principal(
        user_id=uuid4(),
        organization_id=organization_id,
        email=f"{role.value}@kavach.local",
        role=role,
        team_ids=team_ids,
    )


def seed_asset(
    store: InMemoryStore,
    *,
    organization_id: UUID,
    owner_team_id: UUID,
    name: str,
    asset_type: str = "host",
    hostname: str | None = "app-01.internal",
    ip: str | None = "10.20.1.15",
    environment: str = "prod",
    criticality: int = 4,
    internet_exposed: bool = False,
    tags: dict[str, str] | None = None,
) -> FakeAsset:
    asset = FakeAsset(
        id=uuid4(),
        organization_id=organization_id,
        owner_team_id=owner_team_id,
        name=name,
        type=asset_type,
        hostname=hostname,
        ip=ip,
        environment=environment,
        criticality=criticality,
        internet_exposed=internet_exposed,
        tags=dict(tags or {}),
    )
    store.assets[asset.id] = asset
    return asset


def override_principal(app: FastAPI, principal: Principal) -> None:
    async def _provider() -> Principal:
        return principal

    app.dependency_overrides[get_current_principal] = _provider
