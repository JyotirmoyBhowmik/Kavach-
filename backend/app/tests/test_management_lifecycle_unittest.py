"""Pure-stdlib verification suite for management lifecycle invariants, migration chain, and service logic."""

from __future__ import annotations

import ast
import importlib.util
import pathlib
import sys
import types
import unittest
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID, uuid4

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[2]
API_DIR = BACKEND_DIR / "app" / "api"
VERSIONS_DIR = BACKEND_DIR / "alembic" / "versions"


def _load_mod(name: str, path: pathlib.Path) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _install_stdlib_stubs() -> None:
    for pkg in ("app", "app.core", "app.models", "app.repositories", "app.schemas", "app.services"):
        if pkg not in sys.modules:
            mod = types.ModuleType(pkg)
            mod.__path__ = [str(BACKEND_DIR / pkg.replace(".", "/"))]  # type: ignore[attr-defined]
            sys.modules[pkg] = mod

    class _KavachError(Exception):
        def __init__(
            self, *, code: str = "ERROR", message: str = "", status_code: int = 400
        ) -> None:
            super().__init__(message)
            self.code = code
            self.message = message
            self.status_code = status_code

    class _AuthorizationError(_KavachError):
        def __init__(self, message: str = "Forbidden") -> None:
            super().__init__(code="AUTHORIZATION_ERROR", message=message, status_code=403)

    class _NotFoundError(_KavachError):
        def __init__(self, message: str = "Not found") -> None:
            super().__init__(code="NOT_FOUND", message=message, status_code=404)

    class _ConflictError(_KavachError):
        def __init__(self, message: str = "Conflict") -> None:
            super().__init__(code="CONFLICT", message=message, status_code=409)

    err_mod = types.ModuleType("app.core.errors")
    err_mod.KavachError = _KavachError  # type: ignore[attr-defined]
    err_mod.AuthorizationError = _AuthorizationError  # type: ignore[attr-defined]
    err_mod.NotFoundError = _NotFoundError  # type: ignore[attr-defined]
    err_mod.ConflictError = _ConflictError  # type: ignore[attr-defined]
    sys.modules["app.core.errors"] = err_mod

    log_mod = types.ModuleType("app.core.logging")
    log_mod.request_id_ctx = ContextVar("req_id", default="req-test")  # type: ignore[attr-defined]
    sys.modules["app.core.logging"] = log_mod

    crypto_mod = types.ModuleType("app.core.crypto")
    crypto_mod.hash_opaque_token = lambda raw: f"sha256:{raw}"  # type: ignore[attr-defined]
    crypto_mod.hash_password = lambda pw: f"argon2:{pw}"  # type: ignore[attr-defined]
    sys.modules["app.core.crypto"] = crypto_mod

    sec_mod = types.ModuleType("app.core.security")

    class _Role:
        PLATFORM_ADMIN = type("R", (), {"value": "platform_admin"})()
        TENANT_ADMIN = type("R", (), {"value": "tenant_admin"})()
        ANALYST = type("R", (), {"value": "analyst"})()

    @dataclass
    class _Principal:
        user_id: UUID
        tenant_id: UUID
        email: str
        role: object
        mfa_verified: bool = True
        api_key_id: UUID | None = None
        acting_session_id: UUID | None = None
        acting_tenant_id: UUID | None = None
        home_tenant_id: UUID | None = None
        group_ids: tuple[UUID, ...] = ()

        @property
        def is_platform_admin(self) -> bool:
            return self.role == _Role.PLATFORM_ADMIN

        @property
        def is_tenant_admin(self) -> bool:
            return self.role in (_Role.TENANT_ADMIN, _Role.PLATFORM_ADMIN)

        @property
        def has_tenant_wide_read(self) -> bool:
            return self.is_tenant_admin

        @property
        def audit_actor_user_id(self) -> UUID | None:
            return None if self.acting_session_id is not None else self.user_id

    async def _enforce(principal, resource, **_kw) -> None:
        if getattr(resource, "tenant_id", None) != principal.tenant_id:
            raise _NotFoundError("Resource not found.")

    sec_mod.Role = _Role  # type: ignore[attr-defined]
    sec_mod.Principal = _Principal  # type: ignore[attr-defined]
    sec_mod.enforce_object_access_with_audit = _enforce  # type: ignore[attr-defined]
    sys.modules["app.core.security"] = sec_mod

    for name, attrs in (
        ("app.models.iam", {"Tenant": object, "User": object}),
        (
            "app.models.platform",
            {
                "TenantStatus": type(
                    "TS",
                    (),
                    {
                        "ACTIVE": type("V", (), {"value": "active"})(),
                        "SUSPENDED": type("V", (), {"value": "suspended"})(),
                        "PENDING_DELETE": type("V", (), {"value": "pending_delete"})(),
                    },
                )
            },
        ),
        (
            "app.models.agent",
            {
                "AgentStatus": type(
                    "AS",
                    (),
                    {
                        "ACTIVE": type("V", (), {"value": "active"})(),
                        "OFFLINE": type("V", (), {"value": "offline"})(),
                        "REVOKED": type("V", (), {"value": "revoked"})(),
                        "DECOMMISSIONED": type("V", (), {"value": "decommissioned"})(),
                        "SUPERSEDED": type("V", (), {"value": "superseded"})(),
                    },
                )
            },
        ),
        (
            "app.models.integration",
            {
                "TenantApiKey": lambda **kw: type(
                    "ApiKey",
                    (),
                    {
                        **kw,
                        "id": uuid4(),
                        "revoked_at": None,
                        "expires_at": None,
                        "last_used_at": None,
                        "last_used_ip": None,
                        "created_at": datetime.now(UTC),
                        "updated_at": datetime.now(UTC),
                    },
                )()
            },
        ),
    ):
        m = types.ModuleType(name)
        for k, v in attrs.items():
            setattr(m, k, v)
        sys.modules[name] = m

    for rname, cls in (
        ("app.repositories.audit_repository", "AuditRepository"),
        ("app.repositories.auth_repository", "AuthRepository"),
        ("app.repositories.iam_repository", "IamRepository"),
        ("app.repositories.platform_repository", "PlatformRepository"),
        ("app.repositories.session_repository", "SessionRepository"),
        ("app.repositories.tenant_repository", "TenantRepository"),
    ):
        m = types.ModuleType(rname)
        setattr(m, cls, object)
        sys.modules[rname] = m

    @dataclass
    class _Model:
        def __init__(self, **kw: object) -> None:
            self.__dict__.update(kw)

    for sname, classes in (
        ("app.schemas.auth", ["UserSummary"]),
        ("app.schemas.platform", ["PlatformTenantHealthResponse"]),
        (
            "app.schemas.tenant",
            [
                "TenantDeleteResponse",
                "TenantResponse",
                "TenantUpdateRequest",
                "TenantFirstAdminCreateRequest",
                "DomainDeleteResponse",
                "DomainMemberRoleUpdateRequest",
                "DomainResponse",
                "DomainUpdateRequest",
                "GroupDeleteResponse",
                "GroupMemberRoleUpdateRequest",
                "GroupResponse",
                "GroupUpdateRequest",
            ],
        ),
        (
            "app.schemas.iam",
            ["UserGroupsUpdateRequest", "UserProfileUpdateRequest", "UserSecurityActionResponse"],
        ),
        (
            "app.schemas.agent",
            [
                "AgentBulkActionRequest",
                "AgentBulkActionResponse",
                "AgentBulkFailureItem",
                "AgentSummaryResponse",
                "AgentUpdateRequest",
            ],
        ),
        (
            "app.schemas.integration",
            [
                "ApiKeyCreatedResponse",
                "ApiKeyCreateRequest",
                "ApiKeyListResponse",
                "ApiKeyResponse",
                "ApiKeyUpdateRequest",
            ],
        ),
    ):
        m = types.ModuleType(sname)
        for cname in classes:
            setattr(m, cname, type(cname, (_Model,), {}))
        sys.modules[sname] = m


class ManagementLifecycleUnittest(unittest.TestCase):
    def test_single_alembic_head_and_0035_up_down_symmetry(self) -> None:
        revisions: dict[str, str | None] = {}
        for path in sorted(VERSIONS_DIR.glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            rev: str | None = None
            down: str | None = None
            for node in tree.body:
                if isinstance(node, ast.Assign | ast.AnnAssign):
                    target = (
                        node.targets[0].id
                        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
                        else (
                            node.target.id
                            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)
                            else None
                        )
                    )
                    val = (
                        node.value.value
                        if isinstance(node.value, ast.Constant)
                        and isinstance(node.value.value, str)
                        else None
                    )
                    if target == "revision":
                        rev = val
                    elif target == "down_revision":
                        down = val
            if rev:
                revisions[rev] = down

        referenced_parents = {d for d in revisions.values() if d is not None}
        heads = sorted(set(revisions.keys()) - referenced_parents)
        self.assertEqual(
            heads,
            ["0036_drop_legacy_asset_id_ck"],
            f"Expected single alembic head 0036, got {heads}",
        )

        m35_src = (VERSIONS_DIR / "0035_management_gaps_lifecycle.py").read_text(encoding="utf-8")
        m35_ast = ast.parse(m35_src)
        fns = {n.name for n in m35_ast.body if isinstance(n, ast.FunctionDef)}
        self.assertTrue({"upgrade", "downgrade"}.issubset(fns))
        for idx in (
            "ux_tenants_active_slug",
            "ux_domains_tenant_active_slug",
            "ux_groups_tenant_active_slug",
        ):
            self.assertIn(idx, m35_src)
        for col in ("deleted_at", "purge_after", "deleted_by_user_id"):
            self.assertIn(col, m35_src)

    def test_new_management_endpoints_have_rbac_audit_and_openapi_metadata(self) -> None:
        checked_targets = {
            "tenants.py": (
                "update_tenant",
                "delete_tenant",
                "restore_tenant",
                "create_first_tenant_admin",
                "list_tenant_invites_platform",
                "resend_tenant_invite_platform",
                "list_current_tenant_invites",
                "resend_current_tenant_invite",
            ),
            "org_hierarchy.py": (
                "update_domain",
                "delete_domain",
                "update_domain_member_role",
                "remove_domain_member",
                "update_group",
                "delete_group",
                "update_group_member_role",
                "remove_group_member",
            ),
            "iam.py": (
                "update_user_profile",
                "reset_user_mfa",
                "force_user_password_reset",
                "revoke_all_user_sessions",
                "replace_user_groups",
                "update_team",
                "delete_team",
                "update_team_member_role",
                "remove_team_member",
            ),
            "agents_lifecycle.py": ("bulk_agent_action", "decommission_agent"),
            "integrations.py": ("update_api_key", "revoke_api_key"),
            "connectors.py": ("rotate_connector_credentials",),
        }
        for filename, fn_names in checked_targets.items():
            src = (API_DIR / filename).read_text(encoding="utf-8")
            lines = src.splitlines()
            tree = ast.parse(src)
            found: dict[str, ast.AsyncFunctionDef] = {
                n.name: n for n in tree.body if isinstance(n, ast.AsyncFunctionDef)
            }
            for fn_name in fn_names:
                self.assertIn(fn_name, found, f"Missing route {fn_name} in {filename}")
                fn_node = found[fn_name]
                start_line = (
                    fn_node.decorator_list[0].lineno if fn_node.decorator_list else fn_node.lineno
                )
                end_line = fn_node.end_lineno or fn_node.lineno
                seg = "\n".join(lines[start_line - 1 : end_line])
                self.assertTrue(
                    "require_role" in seg or "require_roles" in seg,
                    f"{filename}:{fn_name} missing require_role",
                )
                self.assertIn("summary=", seg, f"{filename}:{fn_name} missing OpenAPI summary")
                self.assertIn("responses=", seg, f"{filename}:{fn_name} missing OpenAPI responses")

    def test_tenant_delete_requires_export_and_grants_30_day_restore(self) -> None:
        import asyncio

        _saved_modules = dict(sys.modules)
        try:
            _install_stdlib_stubs()
            mod = _load_mod(
                "app.services.platform_tenant_lifecycle",
                BACKEND_DIR / "app" / "services" / "platform_tenant_lifecycle.py",
            )
            ConflictError = sys.modules["app.core.errors"].ConflictError
            Principal = sys.modules["app.core.security"].Principal
            Role = sys.modules["app.core.security"].Role
        finally:
            for _m in list(sys.modules):
                if _m not in _saved_modules:
                    sys.modules.pop(_m, None)
            sys.modules.update(_saved_modules)

        home_id, cust_id, admin_id = uuid4(), uuid4(), uuid4()
        principal = Principal(
            user_id=admin_id,
            tenant_id=home_id,
            email="admin@jyotirmoyb.com",
            role=Role.PLATFORM_ADMIN,
            home_tenant_id=home_id,
        )
        tenant = type(
            "T",
            (),
            {
                "id": cust_id,
                "name": "Acme",
                "slug": "acme",
                "is_active": True,
                "status": "active",
                "settings": {},
                "suspended_at": None,
                "suspended_reason": None,
                "deleted_at": None,
                "purge_after": None,
                "created_at": datetime.now(UTC),
                "updated_at": datetime.now(UTC),
            },
        )()
        audits: list[dict[str, object]] = []
        state = {"has_export": False}

        class _Repo:
            async def get_tenant_by_id(self, tid: UUID):
                return tenant if tid == cust_id else None

            async def has_recent_tenant_export(self, _tid: UUID, **_kw):
                return (state["has_export"], datetime.now(UTC) if state["has_export"] else None)

            async def save_tenant(self, t):
                return t

            async def create_platform_alert(self, **_kw):
                return None

            async def create_platform_audit_log(self, **kw):
                audits.append(kw)

        class _Audit:
            async def create_event(self, **kw):
                audits.append(kw)

        with self.assertRaises(ConflictError):
            asyncio.run(
                mod.execute_soft_delete_tenant(
                    platform_repo=_Repo(),
                    audit_repo=_Audit(),
                    tenant_id=cust_id,
                    reason="Offboarding",
                    principal=principal,
                )
            )

        state["has_export"] = True
        deleted = asyncio.run(
            mod.execute_soft_delete_tenant(
                platform_repo=_Repo(),
                audit_repo=_Audit(),
                tenant_id=cust_id,
                reason="Offboarding complete",
                principal=principal,
            )
        )
        self.assertEqual(deleted.status, "pending_delete")
        self.assertEqual(deleted.grace_period_days, 30)
        self.assertEqual(tenant.status, "pending_delete")
        self.assertFalse(tenant.is_active)

        restored = asyncio.run(
            mod.execute_restore_tenant(
                platform_repo=_Repo(),
                audit_repo=_Audit(),
                tenant_id=cust_id,
                reason="Customer renewed",
                principal=principal,
            )
        )
        self.assertEqual(restored.status, "active")
        self.assertTrue(restored.is_active)
        self.assertTrue(any(a.get("action") == "tenant.soft_deleted" for a in audits))
        self.assertTrue(any(a.get("action") == "tenant.restored" for a in audits))

    def test_domain_and_group_delete_refuse_when_non_empty_and_allow_reassign(self) -> None:
        import asyncio

        _saved_modules = dict(sys.modules)
        try:
            _install_stdlib_stubs()
            dom_mod = _load_mod(
                "app.services.org_hierarchy_lifecycle",
                BACKEND_DIR / "app" / "services" / "org_hierarchy_lifecycle.py",
            )
            grp_mod = _load_mod(
                "app.services.org_group_lifecycle",
                BACKEND_DIR / "app" / "services" / "org_group_lifecycle.py",
            )
            ConflictError = sys.modules["app.core.errors"].ConflictError
            Principal = sys.modules["app.core.security"].Principal
            Role = sys.modules["app.core.security"].Role
        finally:
            for _m in list(sys.modules):
                if _m not in _saved_modules:
                    sys.modules.pop(_m, None)
            sys.modules.update(_saved_modules)

        tid = uuid4()
        dom_a, dom_b = uuid4(), uuid4()
        grp_a, grp_b = uuid4(), uuid4()
        principal = Principal(
            user_id=uuid4(), tenant_id=tid, email="ta@acme.test", role=Role.TENANT_ADMIN
        )
        domains = {
            dom_a: type(
                "D", (), {"id": dom_a, "tenant_id": tid, "slug": "old-dom", "name": "Old"}
            )(),
            dom_b: type(
                "D", (), {"id": dom_b, "tenant_id": tid, "slug": "new-dom", "name": "New"}
            )(),
        }
        groups = {
            grp_a: type(
                "G", (), {"id": grp_a, "tenant_id": tid, "slug": "old-grp", "name": "OldG"}
            )(),
            grp_b: type(
                "G", (), {"id": grp_b, "tenant_id": tid, "slug": "new-grp", "name": "NewG"}
            )(),
        }
        reassigned: list[tuple[str, UUID, UUID | None]] = []

        class _TRepo:
            async def get_domain_by_id(self, *, tenant_id: UUID, domain_id: UUID):
                return domains.get(domain_id) if tenant_id == tid else None

            async def count_domain_blockers(self, **_kw):
                return {"groups": 1, "members": 2}

            async def reassign_and_soft_delete_domain(
                self, *, domain, reassign_to_domain_id, **_kw
            ):
                reassigned.append(("domain", domain.id, reassign_to_domain_id))

            async def get_group_by_id(self, *, tenant_id: UUID, group_id: UUID):
                return groups.get(group_id) if tenant_id == tid else None

            async def count_group_blockers(self, **_kw):
                return {"assets": 3, "agents": 1, "members": 0}

            async def reassign_and_soft_delete_group(self, *, group, reassign_to_group_id, **_kw):
                reassigned.append(("group", group.id, reassign_to_group_id))

        class _Audit:
            async def create_event(self, **_kw):
                return None

        with self.assertRaises(ConflictError):
            asyncio.run(
                dom_mod.execute_soft_delete_domain(
                    tenant_repo=_TRepo(),
                    audit_repo=_Audit(),
                    domain_id=dom_a,
                    reassign_to_domain_id=None,
                    principal=principal,
                )
            )
        with self.assertRaises(ConflictError):
            asyncio.run(
                grp_mod.execute_soft_delete_group(
                    tenant_repo=_TRepo(),
                    audit_repo=_Audit(),
                    group_id=grp_a,
                    reassign_to_group_id=None,
                    principal=principal,
                )
            )

        d_res = asyncio.run(
            dom_mod.execute_soft_delete_domain(
                tenant_repo=_TRepo(),
                audit_repo=_Audit(),
                domain_id=dom_a,
                reassign_to_domain_id=dom_b,
                principal=principal,
            )
        )
        g_res = asyncio.run(
            grp_mod.execute_soft_delete_group(
                tenant_repo=_TRepo(),
                audit_repo=_Audit(),
                group_id=grp_a,
                reassign_to_group_id=grp_b,
                principal=principal,
            )
        )
        self.assertTrue(d_res.deleted and d_res.reassigned_to_domain_id == dom_b)
        self.assertTrue(g_res.deleted and g_res.reassigned_to_group_id == grp_b)
        self.assertEqual(reassigned, [("domain", dom_a, dom_b), ("group", grp_a, grp_b)])

    def test_asset_delete_blocked_until_agents_decommissioned(self) -> None:
        src = (BACKEND_DIR / "app" / "services" / "asset_service.py").read_text(encoding="utf-8")
        self.assertIn("list_non_decommissioned_agents_for_asset", src)
        self.assertIn("list_non_decommissioned_asset_ids", src)
        self.assertIn("Decommission all enrolled agents before deleting this asset.", src)


if __name__ == "__main__":
    unittest.main()
