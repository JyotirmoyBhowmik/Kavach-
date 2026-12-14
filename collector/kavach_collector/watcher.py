from __future__ import annotations

import base64
import hashlib
import json
import logging
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger("kavach.collector.watcher")

DEFAULT_MAX_SCAN_BYTES: int = 2 * 1024 * 1024
SUPPORTED_SCANNERS: frozenset[str] = frozenset({"nessus", "trivy", "nuclei", "sarif", "csv"})


@dataclass(frozen=True, slots=True)
class DiscoveredScanFile:
    path: Path
    filename: str
    scanner: str
    sha256: str
    idempotency_key: str
    payload_bytes: bytes


def detect_scanner_type(filename: str, raw_bytes: bytes) -> str | None:
    """Inspect extension and safe header signatures to identify Nessus, Trivy, Nuclei, SARIF, or CSV."""
    lower = filename.lower()
    if lower.endswith(".nessus"):
        return "nessus"
    if lower.endswith(".sarif") or lower.endswith(".sarif.json"):
        return "sarif"
    if lower.endswith(".csv"):
        return "csv"
    if lower.endswith(".xml"):
        head = raw_bytes[:4096].decode("utf-8", errors="ignore")
        if "NessusClientData" in head:
            return "nessus"
        return None
    if lower.endswith(".json") or lower.endswith(".jsonl"):
        text = raw_bytes[:65536].decode("utf-8", errors="ignore").strip()
        if not text:
            return None
        try:
            first_obj = json.loads(text)
        except json.JSONDecodeError:
            # Handle JSONL (Nuclei often outputs one JSON object per line)
            first_line = text.splitlines()[0].strip()
            try:
                first_obj = json.loads(first_line)
            except json.JSONDecodeError:
                return None

        if isinstance(first_obj, list) and first_obj and isinstance(first_obj[0], dict):
            first_obj = first_obj[0]

        if isinstance(first_obj, dict):
            if "runs" in first_obj and ("$schema" in first_obj or first_obj.get("version") == "2.1.0"):
                return "sarif"
            if "Results" in first_obj and ("SchemaVersion" in first_obj or "ArtifactName" in first_obj):
                return "trivy"
            if "template-id" in first_obj or "templateID" in first_obj:
                return "nuclei"
    return None


class FolderWatcher:
    """Path-confined local folder watcher that discovers new scan files and deduplicates by SHA-256."""

    def __init__(
        self,
        *,
        watch_dir: str | Path,
        state_db_path: str | Path,
        allowed_scanners: set[str] | None = None,
        default_scan_type: str = "incremental",
        default_environment: str = "prod",
        max_file_bytes: int = DEFAULT_MAX_SCAN_BYTES,
    ) -> None:
        self._watch_dir = Path(watch_dir).resolve()
        self._state_db = Path(state_db_path)
        self._state_db.parent.mkdir(parents=True, exist_ok=True)
        self._allowed_scanners = (
            set(allowed_scanners) & SUPPORTED_SCANNERS
            if allowed_scanners is not None
            else set(SUPPORTED_SCANNERS)
        )
        self._default_scan_type = default_scan_type
        self._default_environment = default_environment
        self._max_file_bytes = max_file_bytes
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._state_db, timeout=15.0)

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS processed_files (
                    sha256 TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    scanner TEXT NOT NULL,
                    processed_at REAL NOT NULL
                )
                """
            )

    def _is_processed(self, sha256_hex: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM processed_files WHERE sha256 = ?",
                (sha256_hex,),
            ).fetchone()
            return row is not None

    def mark_processed(self, *, sha256_hex: str, filename: str, scanner: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO processed_files (sha256, filename, scanner, processed_at)
                VALUES (?, ?, ?, ?)
                """,
                (sha256_hex, filename, scanner, time.time()),
            )

    def scan_once(self) -> list[DiscoveredScanFile]:
        """Inspect the watch directory safely and return newly discovered scan files."""
        if not self._watch_dir.exists() or not self._watch_dir.is_dir():
            return []

        discovered: list[DiscoveredScanFile] = []
        for entry in sorted(self._watch_dir.iterdir()):
            name = entry.name
            if name.startswith(".") or name.endswith((".tmp", ".part", ".swp")):
                continue
            # Reject symlinks outright to prevent escaping watch_dir into host filesystems
            if entry.is_symlink():
                logger.warning("Skipping symlink in watch directory: %s", name)
                continue
            try:
                resolved = entry.resolve(strict=True)
                resolved.relative_to(self._watch_dir)
            except (OSError, ValueError):
                logger.warning("Skipping path outside watch directory: %s", name)
                continue
            if not resolved.is_file():
                continue

            size = resolved.stat().st_size
            if size == 0 or size > self._max_file_bytes:
                logger.warning("Skipping scan file %s with unsupported size %d bytes", name, size)
                continue

            raw_bytes = resolved.read_bytes()
            sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
            if self._is_processed(sha256_hex):
                continue

            scanner = detect_scanner_type(name, raw_bytes)
            if scanner is None or scanner not in self._allowed_scanners:
                continue

            body = json.dumps(
                {
                    "scanner": scanner,
                    "scan_type": self._default_scan_type,
                    "default_environment": self._default_environment,
                    "filename": name,
                    "content_base64": base64.b64encode(raw_bytes).decode("ascii"),
                },
                separators=(",", ":"),
            ).encode("utf-8")
            idempotency_key = f"scan:{scanner}:{sha256_hex[:32]}"
            discovered.append(
                DiscoveredScanFile(
                    path=resolved,
                    filename=name,
                    scanner=scanner,
                    sha256=sha256_hex,
                    idempotency_key=idempotency_key,
                    payload_bytes=body,
                )
            )
            self.mark_processed(sha256_hex=sha256_hex, filename=name, scanner=scanner)

        return discovered
