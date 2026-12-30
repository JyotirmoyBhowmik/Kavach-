#!/usr/bin/env python3
"""Operational CLI for Kavach VMS secret generation and zero-downtime key rotation.

Supports:
  1. Generating high-entropy secrets formatted for Vercel & GitHub Actions:
       python3 backend/scripts/rotate_secrets.py generate --kind encryption_key --key-id v2
       python3 backend/scripts/rotate_secrets.py generate --kind secret_key
       python3 backend/scripts/rotate_secrets.py generate --kind internal_job_secret

  2. Re-encrypting stored tenant credentials under the active ENCRYPTION_KEY
     (with old key staged in ENCRYPTION_PREVIOUS_KEYS):
       python3 backend/scripts/rotate_secrets.py rotate-encryption-key --dry-run
       python3 backend/scripts/rotate_secrets.py rotate-encryption-key --apply

  3. Re-encrypting users.mfa_secret_encrypted during SECRET_KEY rotation:
       OLD_SECRET_KEY=... NEW_SECRET_KEY=... \
       python3 backend/scripts/rotate_secrets.py rotate-mfa-key --dry-run
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


def generate_secret_value(kind: str, key_id: str = "v2") -> dict[str, str]:
    """Generate a CSPRNG secret formatted to satisfy Kavach production validators."""
    raw = secrets.token_urlsafe(48)
    if kind == "encryption_key":
        cleaned_kid = key_id.strip()
        if not cleaned_kid or any(ch.isspace() for ch in cleaned_kid) or len(cleaned_kid) > 64:
            raise ValueError("key_id must be 1-64 non-whitespace characters.")
        return {
            "env_var": "ENCRYPTION_KEY",
            "key_id": cleaned_kid,
            "value": f"{cleaned_kid}:{raw}",
        }
    if kind == "secret_key":
        return {"env_var": "SECRET_KEY", "value": raw}
    if kind == "internal_job_secret":
        return {"env_var": "INTERNAL_JOB_SECRET", "value": raw}
    raise ValueError(f"Unsupported secret kind: {kind}")


def _derive_fernet_key_from_secret(secret_key: str) -> bytes:
    digest = hashlib.sha256(f"kavach-mfa-fernet:{secret_key}".encode()).digest()
    return base64.urlsafe_b64encode(digest)


def _normalize_dsn(url: str) -> str:
    if url.startswith("postgresql+asyncpg://"):
        return "postgresql://" + url[len("postgresql+asyncpg://") :]
    if url.startswith("postgres://"):
        return "postgresql://" + url[len("postgres://") :]
    return url


async def rotate_encryption_key_in_db(
    *,
    database_url: str,
    primary_key_spec: str,
    previous_key_specs: list[str],
    apply: bool,
) -> dict[str, Any]:
    """Re-encrypt connector and integration credential ciphertexts onto active ENCRYPTION_KEY."""
    import asyncpg  # type: ignore[import-not-found]

    from app.core.encryption import CredentialEncryptionService

    cipher = CredentialEncryptionService(
        primary_key_spec=primary_key_spec,
        previous_key_specs=previous_key_specs,
    )
    active_kid = cipher.active_key_id

    conn = await asyncpg.connect(_normalize_dsn(database_url))
    report: dict[str, Any] = {
        "active_key_id": active_kid,
        "apply": apply,
        "tables": {},
    }
    try:
        async with conn.transaction():
            await conn.execute("SET LOCAL app.bypass_rls = 'on'")

            # 1. Connectors table (credentials_encrypted + credentials_key_id)
            connector_rows = await conn.fetch(
                """
                SELECT id, tenant_id, credentials_encrypted, credentials_key_id
                FROM connectors
                WHERE credentials_encrypted IS NOT NULL
                  AND COALESCE(credentials_key_id, '') <> $1
                """,
                active_kid,
            )
            rotated_connectors = 0
            for row in connector_rows:
                decrypted = cipher.decrypt_dict(
                    row["credentials_encrypted"], tenant_id=str(row["tenant_id"])
                )
                new_ct, new_kid = cipher.encrypt_dict(decrypted, tenant_id=str(row["tenant_id"]))
                if apply:
                    await conn.execute(
                        """
                        UPDATE connectors
                        SET credentials_encrypted = $1, credentials_key_id = $2, updated_at = NOW()
                        WHERE id = $3 AND tenant_id = $4
                        """,
                        new_ct,
                        new_kid,
                        row["id"],
                        row["tenant_id"],
                    )
                rotated_connectors += 1
            report["tables"]["connectors"] = {
                "candidates": len(connector_rows),
                "rotated": rotated_connectors if apply else 0,
            }

            # 2. Ticketing integrations (credentials_encrypted + credentials_key_id)
            has_ticketing = await conn.fetchval(
                "SELECT to_regclass('public.ticketing_integrations') IS NOT NULL"
            )
            if has_ticketing:
                t_rows = await conn.fetch(
                    """
                    SELECT id, tenant_id, credentials_encrypted, credentials_key_id
                    FROM ticketing_integrations
                    WHERE credentials_encrypted IS NOT NULL
                      AND COALESCE(credentials_key_id, '') <> $1
                    """,
                    active_kid,
                )
                rotated_t = 0
                for row in t_rows:
                    decrypted = cipher.decrypt_dict(
                        row["credentials_encrypted"], tenant_id=str(row["tenant_id"])
                    )
                    new_ct, new_kid = cipher.encrypt_dict(
                        decrypted, tenant_id=str(row["tenant_id"])
                    )
                    if apply:
                        await conn.execute(
                            """
                            UPDATE ticketing_integrations
                            SET credentials_encrypted = $1, credentials_key_id = $2, updated_at = NOW()
                            WHERE id = $3 AND tenant_id = $4
                            """,
                            new_ct,
                            new_kid,
                            row["id"],
                            row["tenant_id"],
                        )
                    rotated_t += 1
                report["tables"]["ticketing_integrations"] = {
                    "candidates": len(t_rows),
                    "rotated": rotated_t if apply else 0,
                }
    finally:
        await conn.close()

    return report


async def rotate_mfa_secrets_in_db(
    *,
    database_url: str,
    old_secret_key: str,
    new_secret_key: str,
    apply: bool,
) -> dict[str, Any]:
    """Re-encrypt users.mfa_secret_encrypted atomically from old SECRET_KEY to new SECRET_KEY."""
    import asyncpg  # type: ignore[import-not-found]
    from cryptography.fernet import Fernet  # type: ignore[import-not-found]

    old_fernet = Fernet(_derive_fernet_key_from_secret(old_secret_key))
    new_fernet = Fernet(_derive_fernet_key_from_secret(new_secret_key))

    conn = await asyncpg.connect(_normalize_dsn(database_url))
    try:
        async with conn.transaction():
            await conn.execute("SET LOCAL app.bypass_rls = 'on'")
            rows = await conn.fetch(
                "SELECT id, tenant_id, mfa_secret_encrypted FROM users WHERE mfa_secret_encrypted IS NOT NULL"
            )
            rotated = 0
            for row in rows:
                plaintext = old_fernet.decrypt(row["mfa_secret_encrypted"].encode("ascii"))
                reencrypted = new_fernet.encrypt(plaintext).decode("ascii")
                if apply:
                    await conn.execute(
                        "UPDATE users SET mfa_secret_encrypted = $1, updated_at = NOW() WHERE id = $2 AND tenant_id = $3",
                        reencrypted,
                        row["id"],
                        row["tenant_id"],
                    )
                rotated += 1
            return {
                "apply": apply,
                "users_with_mfa": len(rows),
                "rotated": rotated if apply else 0,
            }
    finally:
        await conn.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rotate_secrets.py",
        description="Generate high-entropy secrets and execute zero-downtime Kavach key rotations.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate", help="Generate a new CSPRNG secret value.")
    gen.add_argument(
        "--kind",
        choices=("encryption_key", "secret_key", "internal_job_secret"),
        required=True,
    )
    gen.add_argument(
        "--key-id", default="v2", help="Logical key ID prefix for ENCRYPTION_KEY (default: v2)."
    )

    enc = sub.add_parser(
        "rotate-encryption-key",
        help="Re-encrypt connector and ticketing secrets from ENCRYPTION_PREVIOUS_KEYS onto ENCRYPTION_KEY.",
    )
    enc.add_argument(
        "--database-url",
        default=os.environ.get("MIGRATION_DATABASE_URL") or os.environ.get("DATABASE_URL") or "",
    )
    enc.add_argument(
        "--apply", action="store_true", help="Commit re-encrypted ciphertexts (default is dry-run)."
    )
    enc.add_argument(
        "--dry-run", action="store_true", help="Inspect candidate rows without modifying the DB."
    )

    mfa = sub.add_parser(
        "rotate-mfa-key",
        help="Re-encrypt users.mfa_secret_encrypted from OLD_SECRET_KEY to NEW_SECRET_KEY.",
    )
    mfa.add_argument(
        "--database-url",
        default=os.environ.get("MIGRATION_DATABASE_URL") or os.environ.get("DATABASE_URL") or "",
    )
    mfa.add_argument("--apply", action="store_true", help="Commit re-encrypted MFA secrets.")
    mfa.add_argument(
        "--dry-run", action="store_true", help="Verify decryption without modifying the DB."
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "generate":
        payload = generate_secret_value(args.kind, key_id=args.key_id)
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return 0

    if not args.database_url:
        sys.stderr.write(
            "Error: --database-url (or MIGRATION_DATABASE_URL / DATABASE_URL) is required.\n"
        )
        return 2

    if args.command == "rotate-encryption-key":
        primary = os.environ.get("ENCRYPTION_KEY", "").strip()
        previous = [
            p.strip()
            for p in os.environ.get("ENCRYPTION_PREVIOUS_KEYS", "").split(",")
            if p.strip()
        ]
        if not primary:
            sys.stderr.write("Error: ENCRYPTION_KEY environment variable is required.\n")
            return 2
        res = asyncio.run(
            rotate_encryption_key_in_db(
                database_url=args.database_url,
                primary_key_spec=primary,
                previous_key_specs=previous,
                apply=bool(args.apply and not args.dry_run),
            )
        )
        sys.stdout.write(json.dumps(res, indent=2) + "\n")
        return 0

    if args.command == "rotate-mfa-key":
        old_key = os.environ.get("OLD_SECRET_KEY", "").strip()
        new_key = os.environ.get("NEW_SECRET_KEY", "").strip()
        if len(old_key) < 32 or len(new_key) < 32:
            sys.stderr.write("Error: OLD_SECRET_KEY and NEW_SECRET_KEY (>=32 chars) must be set.\n")
            return 2
        res = asyncio.run(
            rotate_mfa_secrets_in_db(
                database_url=args.database_url,
                old_secret_key=old_key,
                new_secret_key=new_key,
                apply=bool(args.apply and not args.dry_run),
            )
        )
        sys.stdout.write(json.dumps(res, indent=2) + "\n")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
