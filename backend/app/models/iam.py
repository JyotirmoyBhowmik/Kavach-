from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class Tenant(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Top-level tenant boundary isolating Kavach domains, groups, users, assets, scans, and audit logs."""

    __tablename__ = "tenants"
    __table_args__ = (
        Index(
            "ux_tenants_active_slug",
            "slug",
            unique=True,
            postgresql_where=text("deleted_at IS NULL"),
        ),
        Index("ix_tenants_status_deleted", "status", "deleted_at"),
    )

    name: Mapped[str] = mapped_column(String(160), nullable=False)
    slug: Mapped[str] = mapped_column(String(80), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active")
    suspended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    suspended_reason: Mapped[str | None] = mapped_column(String(400), nullable=True)
    suspended_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    purge_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    settings: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    @property
    def is_suspended(self) -> bool:
        return (
            self.status in ("suspended", "pending_delete")
            or self.deleted_at is not None
            or not self.is_active
        )

    domains: Mapped[list[Domain]] = relationship(
        back_populates="tenant", cascade="all, delete-orphan"
    )
    groups: Mapped[list[Group]] = relationship(
        back_populates="tenant", cascade="all, delete-orphan"
    )
    users: Mapped[list[User]] = relationship(back_populates="tenant", cascade="all, delete-orphan")
    invites: Mapped[list[TenantInvite]] = relationship(
        back_populates="tenant", cascade="all, delete-orphan"
    )


class RoleModel(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Canonical RBAC roles table (platform_admin, tenant_admin, analyst, remediator, auditor, executive)."""

    __tablename__ = "roles"

    name: Mapped[str] = mapped_column(String(32), nullable=False, unique=True, index=True)
    description: Mapped[str] = mapped_column(String(255), nullable=False)
    is_read_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    users: Mapped[list[User]] = relationship(back_populates="role_record")


class Domain(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Business unit inside a tenant (Tenant -> Domain -> Group)."""

    __tablename__ = "domains"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_domains_tenant_id"),
        Index(
            "ux_domains_tenant_active_slug",
            "tenant_id",
            "slug",
            unique=True,
            postgresql_where=text("deleted_at IS NULL"),
        ),
        Index("ix_domains_tenant_id", "tenant_id"),
        Index("ix_domains_tenant_deleted", "tenant_id", "deleted_at"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    slug: Mapped[str] = mapped_column(String(80), nullable=False)
    description: Mapped[str | None] = mapped_column(String(400), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    tenant: Mapped[Tenant] = relationship(back_populates="domains")
    groups: Mapped[list[Group]] = relationship(
        back_populates="domain",
        primaryjoin="and_(Domain.tenant_id == Group.tenant_id, Domain.id == Group.domain_id)",
        foreign_keys="[Group.tenant_id, Group.domain_id]",
        overlaps="groups,tenant",
    )
    memberships: Mapped[list[DomainMembership]] = relationship(
        back_populates="domain",
        primaryjoin="and_(Domain.tenant_id == DomainMembership.tenant_id, Domain.id == DomainMembership.domain_id)",
        foreign_keys="[DomainMembership.tenant_id, DomainMembership.domain_id]",
        cascade="all, delete-orphan",
        overlaps="domain_memberships,user",
    )

    @property
    def organization_id(self) -> uuid.UUID:
        return self.tenant_id


class Group(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Team inside a Domain used for group-scoped object-level authorization."""

    __tablename__ = "groups"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_groups_tenant_id"),
        Index(
            "ux_groups_tenant_active_slug",
            "tenant_id",
            "slug",
            unique=True,
            postgresql_where=text("deleted_at IS NULL"),
        ),
        ForeignKeyConstraint(
            ["tenant_id", "domain_id"],
            ["domains.tenant_id", "domains.id"],
            name="fk_groups_tenant_domain",
            ondelete="RESTRICT",
        ),
        Index("ix_groups_tenant_id", "tenant_id"),
        Index("ix_groups_tenant_domain", "tenant_id", "domain_id"),
        Index("ix_groups_tenant_deleted", "tenant_id", "deleted_at"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    domain_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    slug: Mapped[str] = mapped_column(String(80), nullable=False)
    description: Mapped[str | None] = mapped_column(String(400), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    tenant: Mapped[Tenant] = relationship(
        back_populates="groups",
        foreign_keys=[tenant_id],
        overlaps="domain,groups",
    )
    domain: Mapped[Domain] = relationship(
        back_populates="groups",
        primaryjoin="and_(Group.tenant_id == Domain.tenant_id, Group.domain_id == Domain.id)",
        foreign_keys=[tenant_id, domain_id],
        overlaps="groups,tenant",
    )
    memberships: Mapped[list[GroupMembership]] = relationship(
        back_populates="group",
        primaryjoin="and_(Group.tenant_id == GroupMembership.tenant_id, Group.id == GroupMembership.group_id)",
        foreign_keys="[GroupMembership.tenant_id, GroupMembership.group_id]",
        cascade="all, delete-orphan",
        overlaps="group_memberships,user",
    )

    @property
    def organization_id(self) -> uuid.UUID:
        return self.tenant_id

    @property
    def owner_group_id(self) -> uuid.UUID:
        return self.id

    @property
    def owner_team_id(self) -> uuid.UUID:
        return self.id


class User(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Single-tenant Kavach user supporting local Argon2id auth, TOTP MFA, and pluggable OIDC."""

    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_users_tenant_id"),
        UniqueConstraint("tenant_id", "email", name="uq_users_tenant_email"),
        UniqueConstraint(
            "tenant_id",
            "auth_provider",
            "external_subject",
            name="uq_users_tenant_provider_subject",
        ),
        Index("ix_users_tenant_id", "tenant_id"),
        Index("ix_users_tenant_role", "tenant_id", "role_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    role_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("roles.id", ondelete="RESTRICT"),
        nullable=False,
    )
    email: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(160), nullable=False)
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Pluggable identity provider columns (local vs OIDC Keycloak/Auth0)
    auth_provider: Mapped[str] = mapped_column(String(32), nullable=False, default="local")
    external_subject: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # TOTP MFA & onboarding security flags (secret stored Fernet-encrypted at rest)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    mfa_enrollment_required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    mfa_secret_encrypted: Mapped[str | None] = mapped_column(String(512), nullable=True)
    must_change_password: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    # Account status & lockout state
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    tenant: Mapped[Tenant] = relationship(back_populates="users")
    role_record: Mapped[RoleModel] = relationship(back_populates="users", lazy="joined")
    domain_memberships: Mapped[list[DomainMembership]] = relationship(
        back_populates="user",
        primaryjoin="and_(User.tenant_id == DomainMembership.tenant_id, User.id == DomainMembership.user_id)",
        foreign_keys="[DomainMembership.tenant_id, DomainMembership.user_id]",
        cascade="all, delete-orphan",
        lazy="selectin",
        overlaps="domain,memberships",
    )
    group_memberships: Mapped[list[GroupMembership]] = relationship(
        back_populates="user",
        primaryjoin="and_(User.tenant_id == GroupMembership.tenant_id, User.id == GroupMembership.user_id)",
        foreign_keys="[GroupMembership.tenant_id, GroupMembership.user_id]",
        cascade="all, delete-orphan",
        lazy="selectin",
        overlaps="group,memberships",
    )
    refresh_tokens: Mapped[list[RefreshToken]] = relationship(
        back_populates="user",
        primaryjoin="and_(User.tenant_id == RefreshToken.tenant_id, User.id == RefreshToken.user_id)",
        foreign_keys="[RefreshToken.tenant_id, RefreshToken.user_id]",
        cascade="all, delete-orphan",
    )
    recovery_codes: Mapped[list[MfaRecoveryCode]] = relationship(
        back_populates="user",
        primaryjoin="and_(User.tenant_id == MfaRecoveryCode.tenant_id, User.id == MfaRecoveryCode.user_id)",
        foreign_keys="[MfaRecoveryCode.tenant_id, MfaRecoveryCode.user_id]",
        cascade="all, delete-orphan",
    )

    @property
    def organization_id(self) -> uuid.UUID:
        return self.tenant_id

    @property
    def role_name(self) -> str:
        return self.role_record.name

    @property
    def domain_ids(self) -> tuple[uuid.UUID, ...]:
        return tuple(m.domain_id for m in self.domain_memberships)

    @property
    def group_ids(self) -> tuple[uuid.UUID, ...]:
        return tuple(m.group_id for m in self.group_memberships)

    @property
    def domain_roles(self) -> dict[uuid.UUID, str]:
        return {m.domain_id: m.role for m in self.domain_memberships}

    @property
    def group_roles(self) -> dict[uuid.UUID, str]:
        return {m.group_id: m.role for m in self.group_memberships}

    @property
    def team_memberships(self) -> list[GroupMembership]:
        return self.group_memberships

    @property
    def team_ids(self) -> tuple[uuid.UUID, ...]:
        return self.group_ids

    @property
    def owner_group_id(self) -> uuid.UUID | None:
        return self.group_memberships[0].group_id if self.group_memberships else None

    @property
    def owner_team_id(self) -> uuid.UUID | None:
        return self.owner_group_id


class DomainMembership(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Many-to-many user membership in a Domain with a per-membership role."""

    __tablename__ = "domain_memberships"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id", "domain_id", "user_id", name="uq_domain_memberships_tenant_domain_user"
        ),
        ForeignKeyConstraint(
            ["tenant_id", "domain_id"],
            ["domains.tenant_id", "domains.id"],
            name="fk_domain_memberships_tenant_domain",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_domain_memberships_tenant_user",
            ondelete="CASCADE",
        ),
        Index("ix_domain_memberships_tenant_id", "tenant_id"),
        Index("ix_domain_memberships_user_id", "tenant_id", "user_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    domain_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="remediator")

    domain: Mapped[Domain] = relationship(
        back_populates="memberships",
        primaryjoin="and_(DomainMembership.tenant_id == Domain.tenant_id, DomainMembership.domain_id == Domain.id)",
        foreign_keys=[tenant_id, domain_id],
        overlaps="domain_memberships,user",
    )
    user: Mapped[User] = relationship(
        back_populates="domain_memberships",
        primaryjoin="and_(DomainMembership.tenant_id == User.tenant_id, DomainMembership.user_id == User.id)",
        foreign_keys=[tenant_id, user_id],
        overlaps="domain,memberships",
    )


class GroupMembership(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Many-to-many user membership in a Group within the same tenant with a per-membership role."""

    __tablename__ = "group_memberships"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id", "group_id", "user_id", name="uq_group_memberships_tenant_group_user"
        ),
        ForeignKeyConstraint(
            ["tenant_id", "group_id"],
            ["groups.tenant_id", "groups.id"],
            name="fk_group_memberships_tenant_group",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_group_memberships_tenant_user",
            ondelete="CASCADE",
        ),
        Index("ix_group_memberships_tenant_id", "tenant_id"),
        Index("ix_group_memberships_user_id", "tenant_id", "user_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    group_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="remediator")

    group: Mapped[Group] = relationship(
        back_populates="memberships",
        primaryjoin="and_(GroupMembership.tenant_id == Group.tenant_id, GroupMembership.group_id == Group.id)",
        foreign_keys=[tenant_id, group_id],
        overlaps="group_memberships,user",
    )
    user: Mapped[User] = relationship(
        back_populates="group_memberships",
        primaryjoin="and_(GroupMembership.tenant_id == User.tenant_id, GroupMembership.user_id == User.id)",
        foreign_keys=[tenant_id, user_id],
        overlaps="group,memberships",
    )

    @property
    def organization_id(self) -> uuid.UUID:
        return self.tenant_id

    @property
    def team_id(self) -> uuid.UUID:
        return self.group_id


class MfaRecoveryCode(UUIDPrimaryKeyMixin, Base):
    """Single-use hashed MFA recovery codes burned upon verification."""

    __tablename__ = "mfa_recovery_codes"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_mfa_recovery_codes_tenant_user",
            ondelete="CASCADE",
        ),
        Index("ix_mfa_recovery_codes_tenant_id", "tenant_id"),
        Index("ix_mfa_recovery_codes_tenant_user", "tenant_id", "user_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    user: Mapped[User] = relationship(
        back_populates="recovery_codes",
        primaryjoin="and_(MfaRecoveryCode.tenant_id == User.tenant_id, MfaRecoveryCode.user_id == User.id)",
        foreign_keys=[tenant_id, user_id],
    )


class RefreshToken(UUIDPrimaryKeyMixin, Base):
    """Rotating refresh token store (SHA-256 hash only) with token-family reuse detection."""

    __tablename__ = "refresh_tokens"
    __table_args__ = (
        UniqueConstraint("tenant_id", "token_hash", name="uq_refresh_tokens_tenant_hash"),
        ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_refresh_tokens_tenant_user",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "device_session_id"],
            ["device_sessions.tenant_id", "device_sessions.id"],
            name="fk_refresh_tokens_tenant_session",
        ),
        Index("ix_refresh_tokens_tenant_id", "tenant_id"),
        Index("ix_refresh_tokens_family_id", "tenant_id", "family_id"),
        Index("ix_refresh_tokens_user_active", "tenant_id", "user_id", "revoked_at"),
        Index("ix_refresh_tokens_device_session", "tenant_id", "device_session_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    device_session_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    family_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    replaced_by_token_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )

    user: Mapped[User] = relationship(
        back_populates="refresh_tokens",
        primaryjoin="and_(RefreshToken.tenant_id == User.tenant_id, RefreshToken.user_id == User.id)",
        foreign_keys=[tenant_id, user_id],
    )

    @property
    def organization_id(self) -> uuid.UUID:
        return self.tenant_id


class AuditLog(UUIDPrimaryKeyMixin, Base):
    """Append-only, tenant-scoped security audit log table recording logins, role changes, and denials."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "actor_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_audit_logs_tenant_actor",
        ),
        Index("ix_audit_logs_tenant_id", "tenant_id"),
        Index("ix_audit_logs_tenant_created", "tenant_id", "created_at"),
        Index("ix_audit_logs_action", "tenant_id", "action"),
        Index(
            "ix_audit_logs_tenant_created_id_desc",
            "tenant_id",
            text("created_at DESC"),
            text("id DESC"),
        ),
        Index(
            "ix_audit_logs_tenant_action_created_id_desc",
            "tenant_id",
            "action",
            text("created_at DESC"),
            text("id DESC"),
        ),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    actor_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    action: Mapped[str] = mapped_column(String(80), nullable=False)
    target_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False, default="success")
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    @property
    def organization_id(self) -> uuid.UUID:
        return self.tenant_id

    @property
    def owner_team_id(self) -> uuid.UUID | None:
        return None


class TenantInvite(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Single-use hashed onboarding invitation link for a tenant's initial admin or new member."""

    __tablename__ = "tenant_invites"
    __table_args__ = (
        UniqueConstraint("tenant_id", "token_hash", name="uq_tenant_invites_tenant_hash"),
        ForeignKeyConstraint(
            ["tenant_id", "invited_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_tenant_invites_tenant_inviter",
        ),
        Index("ix_tenant_invites_tenant_id", "tenant_id"),
        Index("ix_tenant_invites_token_hash", "token_hash"),
        Index("ix_tenant_invites_tenant_email", "tenant_id", "email"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    email: Mapped[str] = mapped_column(String(255), nullable=False)
    full_name: Mapped[str] = mapped_column(String(160), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="tenant_admin")
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    invited_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    tenant: Mapped[Tenant] = relationship(back_populates="invites")


# Backward-compatible class aliases
Organization = Tenant
Team = Group
TeamMembership = GroupMembership
