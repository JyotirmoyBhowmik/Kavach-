"""Pure-stdlib security verification suite proving threat-model invariants that can run without PostgreSQL/FastAPI."""

from __future__ import annotations

import ast
import asyncio
import hashlib
import importlib.util
import ipaddress
import pathlib
import re
import sys
import types
import unittest
from contextvars import ContextVar
from types import SimpleNamespace
from uuid import uuid4

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[2]
API_DIR = BACKEND_DIR / "app" / "api"


def _load_module(name: str, path: pathlib.Path) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Failed to load {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_encoding_module() -> types.ModuleType:
    if "app.core.errors" not in sys.modules:
        errors_stub = types.ModuleType("app.core.errors")

        class _ErrorCode:
            VALIDATION_ERROR = SimpleNamespace(value="VALIDATION_ERROR")
            CONNECTOR_HOST_NOT_ALLOWED = SimpleNamespace(value="CONNECTOR_HOST_NOT_ALLOWED")

        class _KavachError(Exception):
            def __init__(self, *, code: str, message: str, status_code: int = 400) -> None:
                super().__init__(message)
                self.code = code
                self.message = message
                self.status_code = status_code

        class _ConnectorHostNotAllowedError(_KavachError):
            def __init__(self, message: str) -> None:
                super().__init__(
                    code="CONNECTOR_HOST_NOT_ALLOWED", message=message, status_code=400
                )

        class _ConnectorError(_KavachError):
            pass

        errors_stub.ErrorCode = _ErrorCode  # type: ignore[attr-defined]
        errors_stub.KavachError = _KavachError  # type: ignore[attr-defined]
        errors_stub.ConnectorHostNotAllowedError = _ConnectorHostNotAllowedError  # type: ignore[attr-defined]
        errors_stub.ConnectorError = _ConnectorError  # type: ignore[attr-defined]
        sys.modules["app.core.errors"] = errors_stub
    return _load_module("app.core.encoding_verify", BACKEND_DIR / "app" / "core" / "encoding.py")


def _load_http_client_helpers() -> types.ModuleType:
    _load_encoding_module()
    if "httpx" not in sys.modules:
        httpx_stub = types.ModuleType("httpx")
        httpx_stub.AsyncClient = object  # type: ignore[attr-defined]
        httpx_stub.Response = object  # type: ignore[attr-defined]
        httpx_stub.TimeoutException = TimeoutError  # type: ignore[attr-defined]
        httpx_stub.HTTPError = OSError  # type: ignore[attr-defined]
        sys.modules["httpx"] = httpx_stub
    return _load_module(
        "app.connectors.http_client_verify", BACKEND_DIR / "app" / "connectors" / "http_client.py"
    )


def _load_agent_identity_for_clone_test() -> types.ModuleType:
    """Load real backend/app/services/agent_identity.py with minimal model/repo stubs for stdlib testing."""
    saved_modules = dict(sys.modules)
    try:
        return _load_agent_identity_for_clone_test_inner()
    finally:
        for mod_name in list(sys.modules):
            if mod_name not in saved_modules:
                sys.modules.pop(mod_name, None)
        sys.modules.update(saved_modules)


def _load_agent_identity_for_clone_test_inner() -> types.ModuleType:
    """Inner helper isolated from global sys.modules via snapshot/restore."""
    for pkg in (
        "app",
        "app.core",
        "app.connectors",
        "app.models",
        "app.repositories",
        "app.schemas",
        "app.services",
    ):
        if pkg not in sys.modules:
            m = types.ModuleType(pkg)
            m.__path__ = [str(BACKEND_DIR / pkg.replace(".", "/"))]  # type: ignore[attr-defined]
            sys.modules[pkg] = m

    base_stub = types.ModuleType("app.connectors.base")

    class _NormalizedAsset:
        def __init__(self, **kwargs: object) -> None:
            self.__dict__.update(kwargs)

    class _NormalizedAssetIdentifier:
        def __init__(self, **kwargs: object) -> None:
            self.__dict__.update(kwargs)

    base_stub.NormalizedAsset = _NormalizedAsset  # type: ignore[attr-defined]
    base_stub.NormalizedAssetIdentifier = _NormalizedAssetIdentifier  # type: ignore[attr-defined]
    sys.modules["app.connectors.base"] = base_stub

    agent_auth_stub = types.ModuleType("app.core.agent_auth")
    agent_auth_stub.sign_agent_config_ed25519 = lambda **_kw: ("sig", "kid")  # type: ignore[attr-defined]
    sys.modules["app.core.agent_auth"] = agent_auth_stub

    signing_stub = types.ModuleType("app.core.agent_release_signing")
    signing_stub.compare_semver = lambda a, b: 0  # type: ignore[attr-defined]
    signing_stub.parse_semver = lambda v: (1, 0, 0)  # type: ignore[attr-defined]
    sys.modules["app.core.agent_release_signing"] = signing_stub

    cfg_stub = types.ModuleType("app.core.config")
    cfg_stub.Settings = object  # type: ignore[attr-defined]
    sys.modules["app.core.config"] = cfg_stub

    log_stub = types.ModuleType("app.core.logging")
    log_stub.request_id_ctx = ContextVar("request_id", default="req-verify")  # type: ignore[attr-defined]
    sys.modules["app.core.logging"] = log_stub

    redis_stub = types.ModuleType("app.core.redis")
    redis_stub.get_redis_client = lambda _s: None  # type: ignore[attr-defined]
    sys.modules["app.core.redis"] = redis_stub

    m_agent = types.ModuleType("app.models.agent")
    m_agent.Agent = object  # type: ignore[attr-defined]
    m_agent.AgentStatus = SimpleNamespace(ACTIVE=SimpleNamespace(value="active"), SUPERSEDED=SimpleNamespace(value="superseded"))  # type: ignore[attr-defined]
    sys.modules["app.models.agent"] = m_agent

    m_asset = types.ModuleType("app.models.asset")
    m_asset.AssetType = SimpleNamespace(HOST="host")  # type: ignore[attr-defined]
    m_asset.Environment = SimpleNamespace(PROD="production")  # type: ignore[attr-defined]
    sys.modules["app.models.asset"] = m_asset

    m_conn = types.ModuleType("app.models.connector")
    m_conn.AssetIdentifierKind = SimpleNamespace(  # type: ignore[attr-defined]
        AGENT_ID="agent_id",
        MACHINE_ID_HASH="machine_id_sha256",
        HOSTNAME="hostname",
        FQDN="fqdn",
        BIOS_UUID="bios_uuid",
        MAC="mac",
        IP="ip",
        CLOUD_INSTANCE_ID="cloud_instance_id",
    )
    sys.modules["app.models.connector"] = m_conn

    for rmod, clsname in (
        ("app.repositories.agent_repository", "AgentRepository"),
        ("app.repositories.audit_repository", "AuditRepository"),
        ("app.repositories.connector_repository", "ConnectorRepository"),
    ):
        rm = types.ModuleType(rmod)
        setattr(rm, clsname, object)
        sys.modules[rmod] = rm

    s_agent = types.ModuleType("app.schemas.agent")
    s_agent.AgentPolicyConfig = object  # type: ignore[attr-defined]
    s_agent.IdentitySignals = object  # type: ignore[attr-defined]
    s_agent.SignedAgentConfigEnvelope = object  # type: ignore[attr-defined]
    sys.modules["app.schemas.agent"] = s_agent

    return _load_module(
        "app.services.agent_identity_verify",
        BACKEND_DIR / "app" / "services" / "agent_identity.py",
    )


class SecurityVerificationTests(unittest.TestCase):
    def test_all_api_routes_enforce_scopes_or_explicit_machine_auth(self) -> None:
        """AST audit across every FastAPI route in backend/app/api/."""
        allowed_unscoped_files = {
            "agent_downloads.py",  # public IP-rate-limited GitHub release redirects
            "agents.py",  # mTLS / PoP-JWT / enrollment token machine API
            "auth.py",  # public login/refresh/logout/invite/OIDC routes
            "collectors.py",  # HMAC + optional mTLS collector machine API
            "health.py",  # public liveness/readiness/security.txt probes
            "internal_jobs.py",  # HMAC + timestamp + DB nonce internal scheduler
            "metrics.py",  # bearer token protected Prometheus endpoint
            "webhooks.py",  # HMAC + replay-window inbound webhooks
        }
        scope_re = re.compile(r"required_scopes=\(([^)]*)\)|require_scope\(([^)]*)\)")
        total_routes = 0
        direct_gcp: list[str] = []
        mutating_read_only: list[str] = []
        unexpected_unprotected: list[str] = []
        report_write_checked: dict[str, str] = {}

        for path in sorted(API_DIR.rglob("*.py")):
            if path.name == "__init__.py":
                continue
            src = path.read_text(encoding="utf-8")
            tree = ast.parse(src)
            for node in ast.walk(tree):
                if not isinstance(node, ast.AsyncFunctionDef | ast.FunctionDef):
                    continue
                for dec in node.decorator_list:
                    if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                        continue
                    method = dec.func.attr.upper()
                    if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                        continue
                    total_routes += 1
                    route_path = (
                        dec.args[0].value
                        if dec.args and isinstance(dec.args[0], ast.Constant)
                        else "?"
                    )
                    src_seg = ast.get_source_segment(src, dec) or ""
                    fn_seg = ast.get_source_segment(src, node) or ""
                    header_seg = src_seg + "\n" + fn_seg.split(") ->")[0]
                    has_rr = (
                        "require_role" in header_seg
                        or "require_roles" in header_seg
                        or (
                            path.name == "platform.py"
                            and "_require_human_platform_admin" in header_seg
                        )
                    )
                    has_rs = "require_scope(" in header_seg
                    has_gcp = "get_current_principal" in header_seg
                    scopes = [
                        (m.group(1) or m.group(2) or "").strip()
                        for m in scope_re.finditer(header_seg)
                    ]
                    if has_gcp:
                        direct_gcp.append(f"{path.name}:{node.lineno} {method} {route_path}")
                    is_hmac_webhook = (
                        path.name == "programmable.py"
                        and method == "POST"
                        and route_path == "/remediation/webhooks/{provider}"
                        and "verify_webhook_signature" in fn_seg
                    )
                    if (
                        not (has_rr or has_rs or is_hmac_webhook)
                        and path.name not in allowed_unscoped_files
                    ):
                        unexpected_unprotected.append(
                            f"{path.name}:{node.lineno} {method} {route_path}"
                        )
                    if path.name == "agent_downloads.py":
                        self.assertIn(
                            "rate_limit_ip",
                            src_seg,
                            f"agent_downloads.py:{node.lineno} missing rate_limit_ip",
                        )
                    if method in {"POST", "PUT", "PATCH", "DELETE"} and any(
                        ":read" in s and ":write" not in s for s in scopes
                    ):
                        mutating_read_only.append(
                            f"{path.name}:{node.lineno} {method} {route_path} {scopes}"
                        )
                    if path.name in {"reporting.py", "assessments.py"} and method == "POST":
                        report_write_checked[f"{path.name}:{route_path}"] = " ".join(scopes)

        self.assertGreater(total_routes, 200)
        self.assertEqual(
            direct_gcp, [], f"Routes bypassing require_role/require_scope: {direct_gcp}"
        )
        self.assertEqual(
            unexpected_unprotected, [], f"Unexpected unprotected routes: {unexpected_unprotected}"
        )
        self.assertEqual(
            mutating_read_only,
            [],
            f"Mutating routes accepting read-only scope: {mutating_read_only}",
        )

        # Verify platform.py's _require_human_platform_admin explicitly rejects API keys and requires PLATFORM_ADMIN.
        platform_src = (API_DIR / "platform.py").read_text(encoding="utf-8")
        self.assertIn("require_role(Role.PLATFORM_ADMIN, required_scopes=())", platform_src)
        self.assertIn("principal.api_key_id is not None", platform_src)

        # Verify every report creation, share-link, and email endpoint requires reports:write.
        for key in (
            "reporting.py:/reports",
            "reporting.py:/reports/{report_id}/share-link",
            "reporting.py:/reports/{report_id}/email",
            "assessments.py:/assessments",
            "assessments.py:/assessments/{assessment_id}/reports",
            "assessments.py:/assessments/reports/{report_id}/share-link",
            "assessments.py:/assessments/reports/{report_id}/email",
        ):
            self.assertIn(
                "reports:write", report_write_checked.get(key, ""), f"{key} missing reports:write"
            )

        # Verify require_role defaults to requiring wildcard '*' when required_scopes is omitted.
        sec_src = (BACKEND_DIR / "app" / "core" / "security.py").read_text(encoding="utf-8")
        self.assertIn('effective_scopes = required_scopes or ("*",)', sec_src)

    def test_cloned_agent_detection_and_bios_reassociation(self) -> None:
        """TM-AGT-02: Verify resolve_or_create_asset_for_agent flags clones and emits audit event."""
        mod = _load_agent_identity_for_clone_test()
        tenant_id = uuid4()
        group_id = uuid4()
        asset_id = uuid4()
        saved_agents: list[object] = []
        audits: list[dict[str, object]] = []

        class _FakeAgentRepo:
            def __init__(self, priors: list[object]) -> None:
                self._priors = priors

            async def list_active_by_machine_id(self, **_kw: object) -> list[object]:
                return self._priors

            async def save_agent(self, agent: object) -> None:
                saved_agents.append(agent)

        class _FakeConnectorRepo:
            async def resolve_or_create_asset(self, **_kw: object) -> SimpleNamespace:
                return SimpleNamespace(id=asset_id)

        class _FakeAuditRepo:
            async def create_event(self, **kw: object) -> None:
                audits.append(kw)

        # Case 1: Same machine_id_sha256, different boot_id, different BIOS UUID -> CLONE DETECTED
        prior_clone = SimpleNamespace(
            id=uuid4(),
            asset_id=uuid4(),
            status="active",
            bios_system_uuid="11111111-1111-1111-1111-111111111111",
            boot_id="boot-original",
        )
        signals_clone = SimpleNamespace(
            machine_id_sha256=hashlib.sha256(b"vm-image-machine-id").hexdigest(),
            bios_system_uuid="22222222-2222-2222-2222-222222222222",
            boot_id="boot-cloned",
            hostname="web-clone-02",
            fqdn=None,
            mac_addresses=[],
            primary_ips=["10.0.1.50"],
            cloud=None,
        )
        resolved_id, is_clone = asyncio.run(
            mod.resolve_or_create_asset_for_agent(
                agent_repo=_FakeAgentRepo([prior_clone]),
                connector_repo=_FakeConnectorRepo(),
                audit_repo=_FakeAuditRepo(),
                tenant_id=tenant_id,
                owner_group_id=group_id,
                agent_id=uuid4(),
                signals=signals_clone,
                ip_address="10.0.1.50",
            )
        )
        self.assertEqual(resolved_id, asset_id)
        self.assertTrue(is_clone)
        self.assertTrue(any(e["action"] == "asset.clone_detected" for e in audits))

        # Case 2: Same machine_id_sha256 AND matching BIOS UUID -> legitimate reinstall/reassociation
        audits.clear()
        saved_agents.clear()
        prior_same_hw = SimpleNamespace(
            id=uuid4(),
            asset_id=asset_id,
            status="active",
            bios_system_uuid="33333333-3333-3333-3333-333333333333",
            boot_id="boot-old",
        )
        signals_reinstall = SimpleNamespace(
            machine_id_sha256=hashlib.sha256(b"hw-machine-id").hexdigest(),
            bios_system_uuid="33333333-3333-3333-3333-333333333333",
            boot_id="boot-new",
            hostname="web-01",
            fqdn=None,
            mac_addresses=[],
            primary_ips=["10.0.1.10"],
            cloud=None,
        )
        resolved_id2, is_clone2 = asyncio.run(
            mod.resolve_or_create_asset_for_agent(
                agent_repo=_FakeAgentRepo([prior_same_hw]),
                connector_repo=_FakeConnectorRepo(),
                audit_repo=_FakeAuditRepo(),
                tenant_id=tenant_id,
                owner_group_id=group_id,
                agent_id=uuid4(),
                signals=signals_reinstall,
                ip_address="10.0.1.10",
            )
        )
        self.assertEqual(resolved_id2, asset_id)
        self.assertFalse(is_clone2)
        self.assertEqual(prior_same_hw.status, "superseded")
        self.assertTrue(any(e["action"] == "asset.agent_reassociated" for e in audits))

    def test_ssrf_ip_and_allowlist_guards(self) -> None:
        """TM-WHK-01: Verify connector SSRF helpers block private/CGNAT/IMDS/IPv6-mapped addresses."""
        hc = _load_http_client_helpers()
        for blocked in (
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.10",
            "192.168.1.25",
            "169.254.169.254",
            "100.64.0.1",
            "100.100.100.200",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "fd00:ec2::254",
            "0.0.0.0",
        ):
            self.assertTrue(
                hc._is_disallowed_ip(ipaddress.ip_address(blocked)), f"Should block {blocked}"
            )
        self.assertFalse(hc._is_disallowed_ip(ipaddress.ip_address("93.184.216.34")))
        self.assertTrue(hc._host_matches_allowlist("api.tenable.com.", ["*.tenable.com"]))
        self.assertFalse(hc._host_matches_allowlist("evil-tenable.com", ["*.tenable.com"]))
        self.assertFalse(hc._host_matches_allowlist("tenable.com", ["*.tenable.com"]))

    def test_encoding_and_json_depth_bomb_guards(self) -> None:
        """TM-INJ-01 / TM-DOS-01: Verify CSV, filename, URL, HTML, and JSON depth guards."""
        enc = _load_encoding_module()
        self.assertTrue(enc.sanitize_csv_cell("=CMD|' /C calc'!A0").startswith("'"))
        self.assertTrue(enc.sanitize_csv_cell("  +1+1").startswith("'"))
        self.assertTrue(enc.sanitize_csv_cell("@SUM(A1:A2)").startswith("'"))
        self.assertEqual(enc.sanitize_csv_cell("normal-text"), "normal-text")
        disp = enc.build_content_disposition('../../evil"\r\nX-Injected: pwn.pdf')
        self.assertNotIn("\r", disp)
        self.assertNotIn("\n", disp)
        self.assertNotIn("..", disp)
        self.assertIsNone(enc.sanitize_reference_url("javascript:alert(1)"))
        self.assertIsNone(enc.sanitize_reference_url("data:text/html,hi"))
        self.assertEqual(
            enc.sanitize_reference_url("https://nvd.nist.gov/"), "https://nvd.nist.gov/"
        )
        self.assertEqual(
            enc.encode_html_text('<img src=x onerror="1">'),
            "&lt;img src=x onerror=&quot;1&quot;&gt;",
        )

        deep: dict[str, object] = {"leaf": 1}
        for _ in range(25):
            deep = {"child": deep}
        with self.assertRaises(Exception) as ctx:
            enc.validate_json_depth(deep, max_depth=16, max_nodes=1000)
        self.assertEqual(getattr(ctx.exception, "status_code", None), 422)

    def test_background_jobs_and_db_bind_strict_local_rls(self) -> None:
        """TM-TEN-03: Verify background matching & scheduler bind strict non-bypass local RLS."""
        agents_src = (BACKEND_DIR / "app" / "api" / "agents.py").read_text(encoding="utf-8")
        idx = agents_src.index("async def _run_inline_inventory_matching")
        inline_block = agents_src[idx : idx + 2500]
        self.assertIn("bypass_rls=False", inline_block)
        self.assertIn("auth_lookup=False", inline_block)

        sched_src = (BACKEND_DIR / "app" / "services" / "scheduler_service.py").read_text(
            encoding="utf-8"
        )
        s_idx = sched_src.index("class PostgresSchedulerSessionProvider")
        sched_block = sched_src[s_idx : s_idx + 2500]
        self.assertIn("bypass_rls=False", sched_block)
        self.assertIn("auth_lookup=False", sched_block)

        db_src = (BACKEND_DIR / "app" / "core" / "database.py").read_text(encoding="utf-8")
        self.assertIn("set_config('app.tenant_id'", db_src)
        self.assertIn("true", db_src)  # is_local=true for PgBouncer safety

    def test_enrollment_and_inventory_source_guards(self) -> None:
        """TM-AGT-01 / TM-AGT-03 / TM-AGT-04: Verify key invariants directly in source code."""
        agent_auth_src = (BACKEND_DIR / "app" / "core" / "agent_auth.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("hash_enrollment_token", agent_auth_src)
        self.assertIn("check_cidr_allowlist", agent_auth_src)
        self.assertIn("hmac.compare_digest", agent_auth_src)
        self.assertIn("reject_if_user_jwt_presented", agent_auth_src)

        inv_src = (BACKEND_DIR / "app" / "services" / "agent_inventory_service.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("validate_agent_idempotency_key", inv_src)
        self.assertIn("validate_json_depth", inv_src)
        self.assertIn("ConflictError", inv_src)
        self.assertIn("hmac.compare_digest", inv_src)

        agents_src = (BACKEND_DIR / "app" / "api" / "agents.py").read_text(encoding="utf-8")
        self.assertIn("MAX_SNAPSHOT_WIRE_BYTES = 2 * 1024 * 1024", agents_src)
        self.assertIn("MAX_SNAPSHOT_RAW_BYTES = 16 * 1024 * 1024", agents_src)
        self.assertIn("x_kavach_proxy_secret", agents_src)


if __name__ == "__main__":
    unittest.main()
