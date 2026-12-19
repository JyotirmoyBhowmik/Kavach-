from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import PurePosixPath, PureWindowsPath

from app.core.errors import KavachError
from app.models.scan import ScannerType

ALLOWED_EXTENSIONS: dict[ScannerType, frozenset[str]] = {
    ScannerType.CSV: frozenset({".csv"}),
    ScannerType.NESSUS: frozenset({".nessus", ".xml"}),
    ScannerType.TRIVY: frozenset({".json"}),
    ScannerType.NUCLEI: frozenset({".json", ".jsonl", ".ndjson"}),
    ScannerType.SARIF: frozenset({".sarif", ".json"}),
    ScannerType.NMAP: frozenset({".xml"}),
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


@dataclass(frozen=True, slots=True)
class ValidatedScanUpload:
    """In-memory metadata produced after validating an uploaded scan payload (never written to disk)."""

    original_filename: str
    extension: str
    sha256: str
    size_bytes: int


def format_upload_limit(max_bytes: int) -> str:
    """Render a human-readable upload size cap without truncating sub-MiB limits to 0 MiB."""
    if max_bytes >= 1024 * 1024 and max_bytes % (1024 * 1024) == 0:
        return f"{max_bytes // (1024 * 1024)} MiB"
    if max_bytes >= 1024 and max_bytes % 1024 == 0:
        return f"{max_bytes // 1024} KiB"
    return f"{max_bytes} bytes"


def sanitize_original_filename(raw_name: str | None) -> str:
    """Strip directory components and unsafe characters purely in memory for audit metadata."""
    candidate = (raw_name or "scan-upload.dat").replace("\\", "/")
    base = PurePosixPath(PureWindowsPath(candidate).name).name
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
) -> ValidatedScanUpload:
    """Validate upload size, extension, magic bytes, UTF-8 encoding, and scanner format in memory.

    Raw file bytes are never persisted to the local filesystem or database.
    """
    if not raw_bytes:
        raise KavachError(
            code="EMPTY_SCAN_FILE",
            message="Uploaded scan file is empty.",
            status_code=400,
        )
    if len(raw_bytes) > max_bytes:
        raise KavachError(
            code="SCAN_FILE_TOO_LARGE",
            message=f"Scan file exceeds the maximum {format_upload_limit(max_bytes)} upload limit.",
            status_code=413,
        )

    safe_name = sanitize_original_filename(filename)
    ext = PurePosixPath(safe_name).suffix.lower()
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

    if scanner in (ScannerType.NESSUS, ScannerType.NMAP):
        if not stripped.startswith("<"):
            raise KavachError(
                code="INVALID_SCAN_CONTENT",
                message=f"{scanner.value.title()} scan files must contain XML starting with '<'.",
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

    return ValidatedScanUpload(
        original_filename=safe_name,
        extension=ext,
        sha256=hashlib.sha256(raw_bytes).hexdigest(),
        size_bytes=len(raw_bytes),
    )
