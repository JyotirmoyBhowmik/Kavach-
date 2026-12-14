from __future__ import annotations

import json
import secrets
import string
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.core.crypto import hash_password
from app.core.security import Role

DEFAULT_ORG_NAME = "JyotirmoyB"
DEFAULT_ORG_SLUG = "jyotirmoyb"
DEMO_EMAIL_DOMAIN = "acme.sec"
TEMP_PASSWORD_LENGTH = 20

# Unambiguous symbol set avoiding shell/quote hazards while maintaining high entropy.
_UPPERCASE = "ABCDEFGHJKLMNPQRSTUVWXYZ"
_LOWERCASE = "abcdefghijkmnopqrstuvwxyz"
_DIGITS = "23456789"
_SYMBOLS = "!@#$%^&*-_=+"
_ALL_CHARS = _UPPERCASE + _LOWERCASE + _DIGITS + _SYMBOLS
_SYSTEM_RANDOM = secrets.SystemRandom()

CANONICAL_ROLE_DEFINITIONS: tuple[tuple[str, str, bool], ...] = (
    ("platform_admin", "Platform administrator above tenants (provisioning and invites).", False),
    ("tenant_admin", "Full tenant administration, IAM, connectors, and policy control.", False),
    ("analyst", "Triage findings, manage vulnerabilities, and assign remediations.", False),
    ("remediator", "Remediate assets and findings belonging to assigned groups.", False),
    ("auditor", "Read-only tenant-wide visibility into findings and audit logs.", True),
    ("executive", "Read-only access to aggregated executive risk dashboards.", True),
)


class SeedError(Exception):
    """Base error raised by user seeding operations."""


class ProductionConfirmationRequiredError(SeedError):
    """Raised when running in production without explicit --confirm."""


class SeedValidationError(SeedError):
    """Raised when the user manifest fails validation or contains forbidden fields."""


class SeedUserNotFoundError(SeedError):
    """Raised when --reset-password targets an unknown email address."""


class SeedUserSpec(BaseModel):
    """Strict schema for users.production.json entries (no password fields permitted)."""

    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    full_name: str = Field(min_length=1, max_length=160)
    role: Role

    @property
    def normalized_email(self) -> str:
        return str(self.email).strip().lower()


@dataclass(frozen=True, slots=True)
class IssuedCredential:
    """In-memory one-time temporary credential printed once to terminal stdout."""

    user_id: UUID
    email: str
    full_name: str
    role: Role
    temporary_password: str
    must_change_password: bool
    mfa_enrollment_required: bool


@dataclass(slots=True)
class SeedRunResult:
    organization_id: UUID
    organization_name: str
    organization_created: bool
    roles_created: list[str] = field(default_factory=list)
    created_credentials: list[IssuedCredential] = field(default_factory=list)
    skipped_emails: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class ResetPasswordResult:
    credential: IssuedCredential


@dataclass(frozen=True, slots=True)
class PurgeDemoResult:
    domain: str
    deleted_emails: list[str]


class SeedRepositoryProtocol(Protocol):
    async def get_organization_by_slug(self, slug: str) -> Any: ...
    async def get_organization_by_name(self, name: str) -> Any: ...
    async def create_organization(self, *, name: str, slug: str) -> Any: ...
    async def get_role_by_name(self, name: str) -> Any: ...
    async def create_role(
        self,
        *,
        role_id: UUID,
        name: str,
        description: str,
        is_read_only: bool,
    ) -> Any: ...
    async def get_user_by_email_in_org(
        self, *, organization_id: UUID, email: str
    ) -> Any: ...
    async def get_user_by_email(self, email: str) -> Any: ...
    async def create_seeded_user(
        self,
        *,
        organization_id: UUID,
        role: Any,
        email: str,
        full_name: str,
        password_hash: str,
        must_change_password: bool,
        mfa_enrollment_required: bool,
    ) -> Any: ...
    async def update_user_temporary_password(
        self,
        user: Any,
        *,
        password_hash: str,
        must_change_password: bool,
        mfa_enrollment_required: bool,
    ) -> Any: ...
    async def revoke_all_user_tokens(self, user_id: UUID) -> None: ...
    async def list_users_by_email_domain(self, domain: str) -> list[Any]: ...
    async def delete_user(self, user: Any) -> None: ...


class AuditRepositoryProtocol(Protocol):
    async def create_event(
        self,
        *,
        organization_id: UUID | None,
        actor_user_id: UUID | None,
        actor_email: str | None,
        action: str,
        target_type: str,
        target_id: str | None = None,
        request_id: str | None = None,
        ip_address: str | None = None,
        outcome: str = "success",
        details: dict[str, Any] | None = None,
    ) -> Any: ...


def check_production_guard(*, app_env: str, confirm: bool) -> None:
    """Refuse execution when APP_ENV is production unless --confirm is explicitly provided."""
    if app_env.strip().lower() == "production" and not confirm:
        raise ProductionConfirmationRequiredError(
            "Refusing to run in production (APP_ENV=production) without --confirm."
        )


def generate_temporary_password(length: int = TEMP_PASSWORD_LENGTH) -> str:
    """Generate a cryptographically random temporary password meeting strict complexity rules."""
    if length < 12:
        raise ValueError("Temporary password length must be at least 12 characters.")

    required_chars = [
        secrets.choice(_UPPERCASE),
        secrets.choice(_UPPERCASE),
        secrets.choice(_LOWERCASE),
        secrets.choice(_LOWERCASE),
        secrets.choice(_DIGITS),
        secrets.choice(_DIGITS),
        secrets.choice(_SYMBOLS),
        secrets.choice(_SYMBOLS),
    ]
    remaining_count = length - len(required_chars)
    chars = required_chars + [secrets.choice(_ALL_CHARS) for _ in range(remaining_count)]
    _SYSTEM_RANDOM.shuffle(chars)
    return "".join(chars)


def load_seed_users_file(users_file: Path) -> list[SeedUserSpec]:
    """Load and strictly validate a JSON user manifest containing emails, names, and roles only."""
    if not users_file.is_file():
        raise SeedValidationError(f"Users manifest file does not exist: {users_file}")

    try:
        raw_data = json.loads(users_file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SeedValidationError(f"Invalid JSON in {users_file}: {exc}") from exc

    if isinstance(raw_data, dict):
        if set(raw_data.keys()) - {"users"}:
            extra_keys = sorted(set(raw_data.keys()) - {"users"})
            raise SeedValidationError(
                f"Unexpected top-level keys in {users_file}: {', '.join(extra_keys)}"
            )
        entries = raw_data.get("users")
    else:
        entries = raw_data

    if not isinstance(entries, list) or len(entries) == 0:
        raise SeedValidationError(f"{users_file} must contain a non-empty list of user objects.")

    parsed: list[SeedUserSpec] = []
    seen_emails: set[str] = set()
    for index, raw_entry in enumerate(entries):
        if not isinstance(raw_entry, dict):
            raise SeedValidationError(f"Entry #{index + 1} in {users_file} must be a JSON object.")
        try:
            spec = SeedUserSpec.model_validate(raw_entry)
        except Exception as exc:
            raise SeedValidationError(
                f"Invalid user entry #{index + 1} in {users_file}: {exc}"
            ) from exc

        normalized = spec.normalized_email
        if normalized in seen_emails:
            raise SeedValidationError(f"Duplicate email in {users_file}: {normalized}")
        seen_emails.add(normalized)
        parsed.append(spec)

    return parsed


def _slugify_org_name(name: str) -> str:
    cleaned = "".join(ch.lower() if ch in string.ascii_letters + string.digits else "-" for ch in name)
    parts = [segment for segment in cleaned.split("-") if segment]
    return "-".join(parts) or DEFAULT_ORG_SLUG


class SeedUsersService:
    """Orchestrates idempotent organization/role/user seeding, password resets, and demo purges."""

    def __init__(
        self,
        *,
        seed_repo: SeedRepositoryProtocol,
        audit_repo: AuditRepositoryProtocol,
        actor_email: str = "cli:seed_users",
        request_id: str | None = None,
    ) -> None:
        self._seed_repo = seed_repo
        self._audit_repo = audit_repo
        self._actor_email = actor_email
        self._request_id = request_id or str(uuid.uuid4())

    async def seed_organization_and_users(
        self,
        *,
        users: Sequence[SeedUserSpec],
        org_name: str = DEFAULT_ORG_NAME,
        org_slug: str | None = None,
    ) -> SeedRunResult:
        resolved_slug = (org_slug or _slugify_org_name(org_name)).strip().lower()
        organization = await self._seed_repo.get_organization_by_slug(resolved_slug)
        if organization is None:
            organization = await self._seed_repo.get_organization_by_name(org_name)

        org_created = False
        if organization is None:
            organization = await self._seed_repo.create_organization(
                name=org_name,
                slug=resolved_slug,
            )
            org_created = True
            await self._audit_repo.create_event(
                organization_id=organization.id,
                actor_user_id=None,
                actor_email=self._actor_email,
                action="seed.organization.created",
                target_type="organization",
                target_id=str(organization.id),
                request_id=self._request_id,
                outcome="success",
                details={"name": organization.name, "slug": organization.slug},
            )

        roles_by_name: dict[str, Any] = {}
        roles_created: list[str] = []
        for role_name, description, is_read_only in CANONICAL_ROLE_DEFINITIONS:
            role_record = await self._seed_repo.get_role_by_name(role_name)
            if role_record is None:
                role_record = await self._seed_repo.create_role(
                    role_id=uuid.uuid5(uuid.NAMESPACE_DNS, f"kavach.role.{role_name}"),
                    name=role_name,
                    description=description,
                    is_read_only=is_read_only,
                )
                roles_created.append(role_name)
                await self._audit_repo.create_event(
                    organization_id=organization.id,
                    actor_user_id=None,
                    actor_email=self._actor_email,
                    action="seed.role.created",
                    target_type="role",
                    target_id=str(role_record.id),
                    request_id=self._request_id,
                    outcome="success",
                    details={"role": role_name, "is_read_only": is_read_only},
                )
            roles_by_name[role_name] = role_record

        result = SeedRunResult(
            organization_id=organization.id,
            organization_name=organization.name,
            organization_created=org_created,
            roles_created=roles_created,
        )

        for spec in users:
            existing = await self._seed_repo.get_user_by_email_in_org(
                organization_id=organization.id,
                email=spec.normalized_email,
            )
            if existing is not None:
                result.skipped_emails.append(spec.normalized_email)
                await self._audit_repo.create_event(
                    organization_id=organization.id,
                    actor_user_id=None,
                    actor_email=self._actor_email,
                    action="seed.user.skipped",
                    target_type="user",
                    target_id=str(existing.id),
                    request_id=self._request_id,
                    outcome="success",
                    details={"email": spec.normalized_email, "reason": "already_exists"},
                )
                continue

            role_record = roles_by_name[spec.role.value]
            mfa_enrollment_required = spec.role in (Role.TENANT_ADMIN, Role.PLATFORM_ADMIN)
            temp_password = generate_temporary_password(TEMP_PASSWORD_LENGTH)
            password_hash = hash_password(temp_password)

            created_user = await self._seed_repo.create_seeded_user(
                organization_id=organization.id,
                role=role_record,
                email=spec.normalized_email,
                full_name=spec.full_name,
                password_hash=password_hash,
                must_change_password=True,
                mfa_enrollment_required=mfa_enrollment_required,
            )

            await self._audit_repo.create_event(
                organization_id=organization.id,
                actor_user_id=None,
                actor_email=self._actor_email,
                action="seed.user.created",
                target_type="user",
                target_id=str(created_user.id),
                request_id=self._request_id,
                outcome="success",
                details={
                    "email": created_user.email,
                    "role": spec.role.value,
                    "must_change_password": True,
                    "mfa_enrollment_required": mfa_enrollment_required,
                },
            )

            result.created_credentials.append(
                IssuedCredential(
                    user_id=created_user.id,
                    email=created_user.email,
                    full_name=created_user.full_name,
                    role=spec.role,
                    temporary_password=temp_password,
                    must_change_password=True,
                    mfa_enrollment_required=mfa_enrollment_required,
                )
            )

        return result

    async def reset_user_password(
        self,
        *,
        email: str,
        org_slug: str = DEFAULT_ORG_SLUG,
    ) -> ResetPasswordResult:
        normalized_email = email.strip().lower()
        organization = await self._seed_repo.get_organization_by_slug(org_slug)
        user = None
        if organization is not None:
            user = await self._seed_repo.get_user_by_email_in_org(
                organization_id=organization.id,
                email=normalized_email,
            )
        if user is None:
            user = await self._seed_repo.get_user_by_email(normalized_email)

        if user is None:
            if organization is not None:
                await self._audit_repo.create_event(
                    organization_id=organization.id,
                    actor_user_id=None,
                    actor_email=self._actor_email,
                    action="seed.password.reset_failed",
                    target_type="user",
                    target_id=None,
                    request_id=self._request_id,
                    outcome="failure",
                    details={"email": normalized_email, "reason": "user_not_found"},
                )
            raise SeedUserNotFoundError(f"User not found: {normalized_email}")

        user_role = Role(user.role_name)
        mfa_enrollment_required = bool(
            getattr(user, "mfa_enrollment_required", False)
            or (user_role in (Role.TENANT_ADMIN, Role.PLATFORM_ADMIN) and not user.mfa_enabled)
        )
        temp_password = generate_temporary_password(TEMP_PASSWORD_LENGTH)
        password_hash = hash_password(temp_password)

        await self._seed_repo.update_user_temporary_password(
            user,
            password_hash=password_hash,
            must_change_password=True,
            mfa_enrollment_required=mfa_enrollment_required,
        )
        await self._seed_repo.revoke_all_user_tokens(user.id)

        await self._audit_repo.create_event(
            organization_id=user.organization_id,
            actor_user_id=None,
            actor_email=self._actor_email,
            action="seed.password.reset",
            target_type="user",
            target_id=str(user.id),
            request_id=self._request_id,
            outcome="success",
            details={
                "email": user.email,
                "role": user_role.value,
                "must_change_password": True,
                "mfa_enrollment_required": mfa_enrollment_required,
                "sessions_revoked": True,
            },
        )

        return ResetPasswordResult(
            credential=IssuedCredential(
                user_id=user.id,
                email=user.email,
                full_name=user.full_name,
                role=user_role,
                temporary_password=temp_password,
                must_change_password=True,
                mfa_enrollment_required=mfa_enrollment_required,
            )
        )

    async def purge_demo_users(self, *, domain: str = DEMO_EMAIL_DOMAIN) -> PurgeDemoResult:
        cleaned_domain = domain.strip().lower().lstrip("@")
        demo_users = await self._seed_repo.list_users_by_email_domain(cleaned_domain)
        deleted_emails: list[str] = []

        for demo_user in demo_users:
            email = demo_user.email
            role_name = demo_user.role_name
            org_id = demo_user.organization_id
            user_id = demo_user.id

            await self._seed_repo.revoke_all_user_tokens(user_id)
            await self._seed_repo.delete_user(demo_user)
            deleted_emails.append(email)

            await self._audit_repo.create_event(
                organization_id=org_id,
                actor_user_id=None,
                actor_email=self._actor_email,
                action="seed.demo_user.purged",
                target_type="user",
                target_id=str(user_id),
                request_id=self._request_id,
                outcome="success",
                details={"email": email, "role": role_name, "domain": cleaned_domain},
            )

        if not deleted_emails:
            default_org = await self._seed_repo.get_organization_by_slug(DEFAULT_ORG_SLUG)
            if default_org is not None:
                await self._audit_repo.create_event(
                    organization_id=default_org.id,
                    actor_user_id=None,
                    actor_email=self._actor_email,
                    action="seed.demo_user.purge_noop",
                    target_type="user",
                    target_id=None,
                    request_id=self._request_id,
                    outcome="success",
                    details={"domain": cleaned_domain, "deleted_count": 0},
                )

        return PurgeDemoResult(domain=cleaned_domain, deleted_emails=deleted_emails)
