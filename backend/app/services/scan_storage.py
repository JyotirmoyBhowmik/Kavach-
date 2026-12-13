from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from app.core.errors import KavachError
from app.models.scan import ScannerType

ALLOWED_EXTENSIONS: dict[ScannerType, frozenset[str]] = {
    ScannerType.CSV: frozenset({".csv"}),
    ScannerType.NESSUS: frozenset({".nessus", ".xml"}),
    ScannerType.TRIVY: frozenset({".json"}),
    ScannerType.NUCLEI: frozenset({".json", ".jsonl", ".ndjson"}),
    ScannerType.SARIF: frozenset({".sarif", ".json"}),
}

_BINARY_MAGIC_PREFIXES: tuple[bytes, ...] = (
    b"\x7fELF",  # ELF binary
    b"MZ",  # Windows PE/EXE
    b"%PDF-",  # PDF
    b"PK\x03\x04",  # ZIP / JAR / DOCX
    b"\x1f\x8b",  # GZIP
    b"\x89PNG\r\n\x1a\n",  # PNG
    b"\xff\xd8\xff",  # JPEG
    b"\xca\xfe\xba\xbe",  # Mach-O universal
    b"\xcf\xfa\xed\xfe",  # Mach-O 64-bit
)

_XML_FORBIDDEN_RE = re.compile(rb"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


@dataclass(frozen=True)
class StoredScanFile:
    """Metadata returned after safely validating and persisting an uploaded scan file."""

    original_filename: str
    stored_path: str
    sha256: str
    size_bytes: int


def sanitize_original_filename(raw_name: str | None) -> str:
    """Strip directory components and unsafe characters for display/audit storage."""
    base = Path(raw_name or "scan-upload.dat").name
    cleaned = _SAFE_FILENAME_RE.sub("_", base).strip("._")
    if not cleaned:
        return "scan-upload.dat"
    return cleaned[:200]


def validate_scan_upload(
    *,
    filename: str | None,
    raw_bytes: bytes,
    scanner: ScannerType,
    max_bytes: int,
) -> tuple[str, str]:
    """Validate extension, byte cap, magic bytes, UTF-8 encoding, and scanner-specific structure."""
    if not raw_bytes:
        raise KavachError(
            code="EMPTY_SCAN_FILE",
            message="Uploaded scan file is empty.",
            status_code=400,
        )
    if len(raw_bytes) > max_bytes:
        raise KavachError(
            code="SCAN_FILE_TOO_LARGE",
            message=f"Scan file exceeds the maximum {max_bytes // (1024 * 1024)} MiB upload limit.",
            status_code=413,
        )

    safe_name = sanitize_original_filename(filename)
    ext = Path(safe_name).suffix.lower()
    allowed = ALLOWED_EXTENSIONS[scanner]
    if ext not in allowed:
        raise KavachError(
            code="INVALID_SCAN_FILE_TYPE",
            message=(
                f"Extension '{ext or '(none)'}' is not allowed for {scanner.value} scans. "
                f"Allowed: {', '.join(sorted(allowed))}."
            ),
            status_code=422,
        )

    if b"\x00" in raw_bytes:
        raise KavachError(
            code="UNSAFE_SCAN_CONTENT",
            message="Binary null bytes are not permitted in scan report uploads.",
            status_code=422,
        )

    for magic in _BINARY_MAGIC_PREFIXES:
        if raw_bytes.startswith(magic):
            raise KavachError(
                code="UNSAFE_SCAN_CONTENT",
                message="Uploaded content matches a disallowed binary file signature.",
                status_code=422,
            )

    try:
        decoded_preview = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise KavachError(
            code="INVALID_SCAN_ENCODING",
            message="Scan file must be valid UTF-8 text.",
            status_code=422,
        ) from exc

    stripped = decoded_preview.lstrip()
    if not stripped:
        raise KavachError(
            code="EMPTY_SCAN_FILE",
            message="Scan file contains only whitespace.",
            status_code=400,
        )

    if scanner == ScannerType.NESSUS:
        if not stripped.startswith("<"):
            raise KavachError(
                code="INVALID_SCAN_CONTENT",
                message="Nessus scan files must contain XML starting with '<'.",
                status_code=422,
            )
        if _XML_FORBIDDEN_RE.search(raw_bytes):
            raise KavachError(
                code="UNSAFE_XML_CONTENT",
                message="XML DTD and ENTITY declarations are strictly prohibited.",
                status_code=422,
            )
    elif scanner in (ScannerType.TRIVY, ScannerType.NUCLEI, ScannerType.SARIF):
        if stripped[0] not in ("{", "["):
            raise KavachError(
                code="INVALID_SCAN_CONTENT",
                message=f"{scanner.value.upper()} scan files must contain valid JSON or JSONL text.",
                status_code=422,
            )

    return safe_name, ext


class ScanFileStorage:
    """Confined filesystem store placing uploaded scan files strictly outside any web root."""

    def __init__(self, base_dir: str | Path) -> None:
        self._base_dir = Path(base_dir).resolve()

    @property
    def base_dir(self) -> Path:
        return self._base_dir

    def _resolve_confined_path(self, relative_parts: tuple[str, ...]) -> Path:
        candidate = (self._base_dir.joinpath(*relative_parts)).resolve()
        base_prefix = str(self._base_dir) + os.sep
        if not str(candidate).startswith(base_prefix):
            raise KavachError(
                code="INVALID_STORAGE_PATH",
                message="Resolved storage path escaped the configured scan directory.",
                status_code=400,
            )
        return candidate

    def save(
        self,
        *,
        organization_id: UUID,
        scan_id: UUID,
        original_filename: str,
        extension: str,
        raw_bytes: bytes,
    ) -> StoredScanFile:
        """Persist validated bytes under <base_dir>/<org_id>/<scan_id><ext> with 0600 permissions."""
        target = self._resolve_confined_path((str(organization_id), f"{scan_id}{extension}"))
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw_bytes)
        except Exception:
            if target.exists():
                target.unlink(missing_ok=True)
            raise

        digest = hashlib.sha256(raw_bytes).hexdigest()
        return StoredScanFile(
            original_filename=original_filename,
            stored_path=str(target),
            sha256=digest,
            size_bytes=len(raw_bytes),
        )

    def read(self, stored_path: str) -> bytes:
        """Read a previously stored scan file while re-verifying directory confinement."""
        candidate = Path(stored_path).resolve()
        base_prefix = str(self._base_dir) + os.sep
        if not str(candidate).startswith(base_prefix):
            raise KavachError(
                code="INVALID_STORAGE_PATH",
                message="Attempted to read scan artifact outside the configured storage directory.",
                status_code=400,
            )
        if not candidate.is_file():
            raise KavachError(
                code="SCAN_ARTIFACT_MISSING",
                message="Stored scan artifact is missing from disk.",
                status_code=404,
            )
        return candidate.read_bytes()
