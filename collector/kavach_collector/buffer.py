from __future__ import annotations

import os
import random
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class BufferedItem:
    item_id: int
    endpoint: str
    idempotency_key: str
    payload_bytes: bytes
    attempts: int
    next_attempt_at: float


class DiskBuffer:
    """Durable SQLite-backed local disk spool with exponential backoff for outbound collector uploads."""

    def __init__(self, db_path: str | Path, *, max_items: int = 5000) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._max_items = max(1, max_items)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=15.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS spool_items (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    endpoint TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    payload BLOB NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at REAL NOT NULL,
                    last_error TEXT,
                    created_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS ix_spool_next_attempt ON spool_items (next_attempt_at, id)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS seen_job_nonces (
                    nonce TEXT PRIMARY KEY,
                    seen_at REAL NOT NULL
                )
                """
            )
        try:
            os.chmod(self._db_path, 0o600)
        except OSError:
            pass

    def enqueue(self, *, endpoint: str, idempotency_key: str, payload_bytes: bytes) -> bool:
        """Persist a signed-ingest payload to disk. Returns False if idempotency_key is already queued."""
        now = time.time()
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT 1 FROM spool_items WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if existing is not None:
                return False

            count = int(conn.execute("SELECT COUNT(*) FROM spool_items").fetchone()[0])
            if count >= self._max_items:
                raise OverflowError(
                    f"Collector disk buffer reached maximum capacity of {self._max_items} items."
                )

            conn.execute(
                """
                INSERT INTO spool_items (endpoint, idempotency_key, payload, attempts, next_attempt_at, created_at)
                VALUES (?, ?, ?, 0, ?, ?)
                """,
                (endpoint, idempotency_key, sqlite3.Binary(payload_bytes), now, now),
            )
            return True

    def fetch_due(self, *, limit: int = 20, now: float | None = None) -> list[BufferedItem]:
        current = now if now is not None else time.time()
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, endpoint, idempotency_key, payload, attempts, next_attempt_at
                FROM spool_items
                WHERE next_attempt_at <= ?
                ORDER BY next_attempt_at ASC, id ASC
                LIMIT ?
                """,
                (current, limit),
            ).fetchall()
        return [
            BufferedItem(
                item_id=int(row[0]),
                endpoint=str(row[1]),
                idempotency_key=str(row[2]),
                payload_bytes=bytes(row[3]),
                attempts=int(row[4]),
                next_attempt_at=float(row[5]),
            )
            for row in rows
        ]

    def ack(self, item_id: int) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM spool_items WHERE id = ?", (item_id,))

    def nack(
        self,
        item_id: int,
        *,
        error: str,
        retry_after_seconds: float | None = None,
        now: float | None = None,
    ) -> float:
        current = now if now is not None else time.time()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT attempts FROM spool_items WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return 0.0
            attempts = int(row[0]) + 1
            if retry_after_seconds is not None and retry_after_seconds > 0:
                delay = min(600.0, float(retry_after_seconds))
            else:
                base_delay = min(300.0, float(2 ** min(attempts, 9)))
                jitter = random.uniform(0.0, min(5.0, base_delay * 0.25))
                delay = base_delay + jitter
            next_at = current + delay
            conn.execute(
                """
                UPDATE spool_items
                SET attempts = ?, next_attempt_at = ?, last_error = ?
                WHERE id = ?
                """,
                (attempts, next_at, error[:500], item_id),
            )
            return delay

    def depth(self) -> int:
        with self._connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM spool_items").fetchone()[0])

    def has_seen_nonce(self, nonce: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM seen_job_nonces WHERE nonce = ?",
                (nonce,),
            ).fetchone()
            return row is not None

    def record_seen_nonce(self, nonce: str, *, max_retained: int = 5000) -> None:
        now = time.time()
        with self._connect() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO seen_job_nonces (nonce, seen_at) VALUES (?, ?)",
                (nonce, now),
            )
            conn.execute(
                """
                DELETE FROM seen_job_nonces
                WHERE nonce NOT IN (
                    SELECT nonce FROM seen_job_nonces ORDER BY seen_at DESC LIMIT ?
                )
                """,
                (max_retained,),
            )

    def seen_nonces_set(self) -> set[str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT nonce FROM seen_job_nonces").fetchall()
            return {str(r[0]) for r in rows}
