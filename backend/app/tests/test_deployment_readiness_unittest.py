from __future__ import annotations

import ast
import asyncio
import errno
import re
import sys
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[2]
REPO_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.db_retry import (  # noqa: E402
    InlineJobBudget,
    is_transient_db_connect_error,
    run_with_cold_start_retry,
)
from scripts.vercel_migrate import (  # noqa: E402
    resolve_target_revision,
    should_run_migrations,
)


class CannotConnectNowError(Exception):
    pass


class OperationalError(Exception):
    pass


class ProgrammingError(Exception):
    pass


class InvalidPasswordError(Exception):
    pass


class DBAPIError(Exception):
    def __init__(self, msg: str, *, connection_invalidated: bool = False) -> None:
        super().__init__(msg)
        self.connection_invalidated = connection_invalidated


class _WrappedError(Exception):
    def __init__(self, msg: str, orig: BaseException) -> None:
        super().__init__(msg)
        self.orig = orig


class _FakeClock:
    def __init__(self) -> None:
        self.now = 100.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, delay: float) -> None:
        self.sleeps.append(delay)
        self.now += delay


class ColdStartRetryTests(unittest.TestCase):
    def test_transient_error_classification(self) -> None:
        self.assertTrue(is_transient_db_connect_error(ConnectionRefusedError("refused")))
        self.assertTrue(is_transient_db_connect_error(TimeoutError("timed out")))
        self.assertTrue(is_transient_db_connect_error(OSError(errno.ECONNRESET, "reset")))
        self.assertTrue(is_transient_db_connect_error(CannotConnectNowError("waking")))
        self.assertTrue(
            is_transient_db_connect_error(
                OperationalError("the database system is starting up")
            )
        )
        self.assertTrue(
            is_transient_db_connect_error(
                DBAPIError("dropped", connection_invalidated=True)
            )
        )
        self.assertTrue(
            is_transient_db_connect_error(
                _WrappedError("wrapper", ConnectionRefusedError("neon asleep"))
            )
        )

    def test_permanent_errors_never_retried(self) -> None:
        self.assertFalse(is_transient_db_connect_error(ProgrammingError("bad SQL")))
        self.assertFalse(is_transient_db_connect_error(InvalidPasswordError("bad pass")))
        self.assertFalse(is_transient_db_connect_error(ValueError("bad input")))
        self.assertFalse(is_transient_db_connect_error(FileNotFoundError("missing")))
        self.assertFalse(
            is_transient_db_connect_error(
                OperationalError("FATAL: password authentication failed for user kavach_app")
            )
        )
        self.assertFalse(
            is_transient_db_connect_error(
                OperationalError("ERROR: permission denied for table findings")
            )
        )
        self.assertFalse(
            is_transient_db_connect_error(
                DBAPIError("syntax error at or near SELECT", connection_invalidated=False)
            )
        )

    def test_retry_succeeds_after_transient_wake_failures(self) -> None:
        clock = _FakeClock()
        calls = 0
        retry_events: list[int] = []

        async def _op() -> str:
            nonlocal calls
            calls += 1
            if calls < 3:
                raise ConnectionRefusedError("Neon compute waking")
            return "ok"

        result = asyncio.run(
            run_with_cold_start_retry(
                _op,
                max_attempts=3,
                base_delay_seconds=0.5,
                max_delay_seconds=2.0,
                max_elapsed_seconds=5.0,
                jitter_ratio=0.0,
                on_retry=lambda attempt, _exc, _delay: retry_events.append(attempt),
                sleep_fn=clock.sleep,
                clock_fn=clock,
            )
        )
        self.assertEqual(result, "ok")
        self.assertEqual(calls, 3)
        self.assertEqual(retry_events, [1, 2])
        self.assertEqual(clock.sleeps, [0.5, 1.0])

    def test_retry_respects_max_elapsed_budget(self) -> None:
        clock = _FakeClock()
        calls = 0

        async def _always_sleepy() -> str:
            nonlocal calls
            calls += 1
            raise CannotConnectNowError("the database system is starting up")

        with self.assertRaises(CannotConnectNowError):
            asyncio.run(
                run_with_cold_start_retry(
                    _always_sleepy,
                    max_attempts=5,
                    base_delay_seconds=1.0,
                    max_delay_seconds=4.0,
                    max_elapsed_seconds=1.5,
                    jitter_ratio=0.0,
                    sleep_fn=clock.sleep,
                    clock_fn=clock,
                )
            )
        self.assertLessEqual(sum(clock.sleeps), 1.5 + 1e-9)
        self.assertEqual(calls, 3)

    def test_retry_aborts_immediately_on_permanent_error(self) -> None:
        clock = _FakeClock()
        calls = 0

        async def _bad_sql() -> None:
            nonlocal calls
            calls += 1
            raise ProgrammingError("relation does not exist")

        with self.assertRaises(ProgrammingError):
            asyncio.run(
                run_with_cold_start_retry(
                    _bad_sql,
                    max_attempts=4,
                    sleep_fn=clock.sleep,
                    clock_fn=clock,
                )
            )
        self.assertEqual(calls, 1)
        self.assertEqual(clock.sleeps, [])


class InlineJobBudgetTests(unittest.TestCase):
    def test_budget_clamps_and_slices_cleanly(self) -> None:
        clock = _FakeClock()
        high_budget = InlineJobBudget(total_budget_seconds=120.0, reserve_seconds=0.5, clock_fn=clock)
        self.assertEqual(high_budget.clamped_total_seconds, 55.0)
        self.assertTrue(high_budget.can_start_step(1.0))
        self.assertAlmostEqual(
            high_budget.slice_budget(max_step_seconds=8.0, remaining_slots=1), 8.0
        )

        # Advance near end of budget
        clock.now += 54.4
        self.assertAlmostEqual(high_budget.remaining_seconds(), 0.6, places=4)
        self.assertFalse(high_budget.can_start_step(0.2))
        self.assertTrue(high_budget.can_start_step(0.05))

        clock.now += 1.0
        self.assertEqual(high_budget.remaining_seconds(), 0.0)
        self.assertFalse(high_budget.can_start_step(0.0))
        self.assertEqual(high_budget.slice_budget(), 0.0)

        low_budget = InlineJobBudget(total_budget_seconds=0.1, reserve_seconds=0.1, clock_fn=clock)
        self.assertEqual(low_budget.clamped_total_seconds, 0.5)


class DeploymentContractTests(unittest.TestCase):
    def test_no_auto_migrations_in_app_runtime(self) -> None:
        app_dir = BACKEND_DIR / "app"
        forbidden = re.compile(r"\b(alembic|create_all|command\.upgrade)\b")
        offenders: list[str] = []
        for py_file in sorted(app_dir.rglob("*.py")):
            if "tests" in py_file.parts or "__pycache__" in py_file.parts:
                continue
            text = py_file.read_text(encoding="utf-8")
            if forbidden.search(text):
                offenders.append(str(py_file.relative_to(REPO_ROOT)))
        self.assertEqual(offenders, [], f"Auto-migration token found in runtime code: {offenders}")

        # Verify main.py AST never imports alembic
        main_tree = ast.parse((app_dir / "main.py").read_text(encoding="utf-8"))
        imported_modules = [
            alias.name
            for node in ast.walk(main_tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        ] + [
            node.module or ""
            for node in ast.walk(main_tree)
            if isinstance(node, ast.ImportFrom)
        ]
        self.assertFalse(any("alembic" in name for name in imported_modules))

    def test_vercel_migrate_guards_and_single_head(self) -> None:
        should_run_preview, _ = should_run_migrations({"VERCEL_ENV": "preview"})
        should_run_unset, _ = should_run_migrations({})
        should_run_prod, _ = should_run_migrations({"VERCEL_ENV": "production"})
        self.assertFalse(should_run_preview)
        self.assertFalse(should_run_unset)
        self.assertTrue(should_run_prod)

        target, ignored = resolve_target_revision({}, versions_dir=BACKEND_DIR / "alembic" / "versions")
        self.assertEqual(target, "head")
        self.assertEqual(ignored, [])

    def test_deploy_workflows_migrate_before_rollout_and_smoke_test(self) -> None:
        for wf_name in ("deploy-staging.yml", "deploy-production.yml"):
            wf_text = (REPO_ROOT / ".github" / "workflows" / wf_name).read_text(encoding="utf-8")
            idx_expand = wf_text.index("check_expand_contract.py")
            idx_migrate = wf_text.index('--task-definition "$MIGRATIONS_FAMILY"')
            idx_rollout = wf_text.index("aws ecs update-service")
            idx_health = wf_text.index("/health")
            idx_ready = wf_text.index("/ready")
            self.assertLess(idx_expand, idx_migrate, wf_name)
            self.assertLess(idx_migrate, idx_rollout, wf_name)
            self.assertLess(idx_rollout, idx_health, wf_name)
            self.assertLess(idx_health, idx_ready, wf_name)

    def test_rollback_workflow_never_downgrades_db_and_checks_probes(self) -> None:
        wf_text = (REPO_ROOT / ".github" / "workflows" / "rollback.yml").read_text(encoding="utf-8")
        self.assertNotIn("alembic downgrade", wf_text.lower())
        self.assertIn("services-stable", wf_text)
        self.assertIn("/health", wf_text)
        self.assertIn("/ready", wf_text)

    def test_backup_workflow_and_script_verify_rls_and_heartbeat(self) -> None:
        wf_text = (REPO_ROOT / ".github" / "workflows" / "nightly-db-backup.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("./scripts/backup_and_restore.sh backup", wf_text)
        self.assertIn("./scripts/backup_and_restore.sh verify-latest", wf_text)
        self.assertIn("BACKUP_HEARTBEAT_URL", wf_text)

        sh_text = (REPO_ROOT / "scripts" / "backup_and_restore.sh").read_text(encoding="utf-8")
        self.assertIn("alembic_version", sh_text)
        self.assertIn("FORCE ROW LEVEL SECURITY", sh_text)
        self.assertIn("--exit-on-error", sh_text)

    def test_observability_alerts_and_sentry_scrubbing(self) -> None:
        alerts_text = (
            REPO_ROOT / "infra" / "monitoring" / "prometheus" / "alerts.yml"
        ).read_text(encoding="utf-8")
        metrics_text = (BACKEND_DIR / "app" / "core" / "metrics.py").read_text(encoding="utf-8")

        # Extract all kavach_* metric names (strip _bucket/_sum/_count histogram suffixes)
        referenced = {
            re.sub(r"_(bucket|sum|count)$", "", m)
            for m in re.findall(r"\bkavach_[a-z0-9_]+\b", alerts_text)
        }
        self.assertGreaterEqual(len(referenced), 5)
        for metric_name in sorted(referenced):
            self.assertIn(f'"{metric_name}"', metrics_text, f"Missing metric {metric_name}")

        obs_text = (BACKEND_DIR / "app" / "core" / "observability.py").read_text(encoding="utf-8")
        self.assertIn("send_default_pii=False", obs_text)
        self.assertIn("before_send=sanitize_sentry_event", obs_text)
        self.assertIn("401", obs_text)
        self.assertIn("429", obs_text)


if __name__ == "__main__":
    unittest.main()
