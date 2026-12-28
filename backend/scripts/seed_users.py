#!/usr/bin/env python3
"""Safe, repeatable CLI for seeding Kavach users, resetting temp passwords, and purging demo accounts.

Role layout in scripts/users.production.json:
  - admin@jyotirmoyb.com -> platform_admin (global platform operator; MFA enrollment forced;
    operates across tenants via explicit time-boxed acting sessions rather than blanket bypass).
  - jyotu@jyotirmoyb.com -> analyst (separate daily-work tenant analyst account).
  - me@jyotirmoyb.com    -> remediator.

Usage examples (from backend/ or inside the API container):
  python scripts/seed_users.py
  APP_ENV=production python scripts/seed_users.py --confirm
  APP_ENV=production python scripts/seed_users.py --reset-password admin@jyotirmoyb.com --confirm
  APP_ENV=production python scripts/seed_users.py --purge-demo --confirm
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import TextIO

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from sqlalchemy.exc import ProgrammingError  # noqa: E402

from app.core.config import get_settings  # noqa: E402
from app.core.database import dispose_engine, get_session_factory, set_rls_context  # noqa: E402
from app.repositories.audit_repository import AuditRepository  # noqa: E402
from app.repositories.seed_repository import SeedRepository  # noqa: E402
from app.services.seed_users_service import (  # noqa: E402
    DEFAULT_ORG_NAME,
    DEFAULT_ORG_SLUG,
    DEMO_EMAIL_DOMAIN,
    IssuedCredential,
    ProductionConfirmationRequiredError,
    SeedError,
    SeedUsersService,
    check_production_guard,
    load_seed_users_file,
)

DEFAULT_USERS_FILE = Path(__file__).resolve().parent / "users.production.json"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="seed_users.py",
        description=(
            "Idempotently seed Kavach users from scripts/users.production.json, "
            "issue one-time temporary passwords, or purge @acme.sec demo accounts."
        ),
    )
    parser.add_argument(
        "--users-file",
        type=Path,
        default=DEFAULT_USERS_FILE,
        help="Path to JSON manifest containing emails, full names, and roles only.",
    )
    parser.add_argument(
        "--org-name",
        type=str,
        default=DEFAULT_ORG_NAME,
        help=f"Organization display name (default: {DEFAULT_ORG_NAME}).",
    )
    parser.add_argument(
        "--org-slug",
        type=str,
        default=DEFAULT_ORG_SLUG,
        help=f"Organization slug (default: {DEFAULT_ORG_SLUG}).",
    )
    parser.add_argument(
        "--reset-password",
        metavar="EMAIL",
        type=str,
        default=None,
        help="Issue a new 20-character temporary password for a single existing user.",
    )
    parser.add_argument(
        "--purge-demo",
        action="store_true",
        help=f"Delete every user whose email ends in @{DEMO_EMAIL_DOMAIN}.",
    )
    parser.add_argument(
        "--confirm",
        action="store_true",
        help="Required safety acknowledgement when APP_ENV=production.",
    )
    return parser


def _print_credential_once(credential: IssuedCredential, *, stdout: TextIO) -> None:
    """Print a generated temporary password ONCE to terminal stdout (never logged or saved)."""
    mfa_note = (
        "MFA enrollment REQUIRED at first login"
        if credential.mfa_enrollment_required
        else "MFA optional"
    )
    stdout.write(
        f"  {credential.email} ({credential.role.value}) | "
        f"TEMP PASSWORD (shown once): {credential.temporary_password} | "
        f"must_change_password=true | {mfa_note}\n"
    )


async def execute_seed_cli(
    args: argparse.Namespace,
    *,
    service: SeedUsersService,
    stdout: TextIO,
    stderr: TextIO,
    app_env: str,
) -> int:
    """Execute the parsed CLI action against an injected SeedUsersService."""
    check_production_guard(app_env=app_env, confirm=bool(args.confirm))

    if args.reset_password and args.purge_demo:
        stderr.write(
            "Error: --reset-password and --purge-demo cannot be combined in one invocation.\n"
        )
        return 2

    if args.reset_password:
        reset_result = await service.reset_user_password(
            email=args.reset_password,
            org_slug=args.org_slug,
        )
        stdout.write(
            "Temporary password issued (displayed ONCE; not written to any log or file):\n"
        )
        _print_credential_once(reset_result.credential, stdout=stdout)
        return 0

    if args.purge_demo:
        purge_result = await service.purge_demo_users(domain=DEMO_EMAIL_DOMAIN)
        if purge_result.deleted_emails:
            stdout.write(
                f"Purged {len(purge_result.deleted_emails)} demo user(s) ending in @{purge_result.domain}:\n"
            )
            for email in purge_result.deleted_emails:
                stdout.write(f"  - {email}\n")
        else:
            stdout.write(f"No demo users ending in @{purge_result.domain} were found.\n")
        return 0

    users = load_seed_users_file(args.users_file)
    seed_result = await service.seed_organization_and_users(
        users=users,
        org_name=args.org_name,
        org_slug=args.org_slug,
    )

    org_status = "created" if seed_result.organization_created else "existing"
    stdout.write(f"Organization '{seed_result.organization_name}' ({org_status}).\n")
    if seed_result.roles_created:
        stdout.write(f"Created missing roles: {', '.join(seed_result.roles_created)}.\n")

    if seed_result.created_credentials:
        stdout.write(
            f"Created {len(seed_result.created_credentials)} user(s). "
            "Temporary passwords are displayed ONCE below and never written to files or logs:\n"
        )
        for cred in seed_result.created_credentials:
            _print_credential_once(cred, stdout=stdout)
    else:
        stdout.write("No new users created.\n")

    if seed_result.skipped_emails:
        stdout.write(
            f"Skipped {len(seed_result.skipped_emails)} existing user(s): "
            f"{', '.join(seed_result.skipped_emails)}\n"
        )
    return 0


async def _run_with_database(
    args: argparse.Namespace,
    *,
    app_env: str,
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    # Enforce production safety guard from both process env and .env Settings before DB access.
    check_production_guard(app_env=app_env, confirm=bool(args.confirm))
    settings_env = get_settings().app_env
    check_production_guard(app_env=settings_env, confirm=bool(args.confirm))
    effective_env = (
        "production" if "production" in (app_env.lower(), settings_env.lower()) else app_env
    )

    session_factory = get_session_factory()
    try:
        async with session_factory() as session:
            await set_rls_context(session, bypass_rls=True)
            service = SeedUsersService(
                seed_repo=SeedRepository(session),
                audit_repo=AuditRepository(session),
            )
            try:
                exit_code = await execute_seed_cli(
                    args,
                    service=service,
                    stdout=stdout,
                    stderr=stderr,
                    app_env=effective_env,
                )
                await session.commit()
                return exit_code
            except SeedError:
                await session.commit()
                raise
            except Exception:
                await session.rollback()
                raise
    finally:
        await dispose_engine()


def run_cli(
    argv: Sequence[str] | None = None,
    *,
    env: dict[str, str] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    runner: Callable[[argparse.Namespace, str, TextIO, TextIO], Awaitable[int]] | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    effective_env = env if env is not None else os.environ
    app_env = effective_env.get("APP_ENV", "development")

    async def _default_runner(
        parsed_args: argparse.Namespace,
        resolved_env: str,
        out_stream: TextIO,
        err_stream: TextIO,
    ) -> int:
        return await _run_with_database(
            parsed_args,
            app_env=resolved_env,
            stdout=out_stream,
            stderr=err_stream,
        )

    exec_fn = runner if runner is not None else _default_runner

    try:
        check_production_guard(app_env=app_env, confirm=bool(args.confirm))
        return asyncio.run(exec_fn(args, app_env, out, err))
    except ProductionConfirmationRequiredError as exc:
        err.write(f"Error: {exc}\n")
        return 2
    except SeedError as exc:
        err.write(f"Error: {exc}\n")
        return 1
    except ProgrammingError as exc:
        if "does not exist" in str(exc):
            err.write(
                "Error: Database schema is missing required tables or columns.\n"
                "Run 'alembic upgrade head' from the backend/ directory first, then re-run this script.\n"
            )
            return 1
        raise


def main() -> None:
    raise SystemExit(run_cli())


if __name__ == "__main__":
    main()
