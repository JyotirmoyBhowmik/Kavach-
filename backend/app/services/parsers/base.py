from __future__ import annotations

import ipaddress
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from app.models.asset import AssetType, Environment
from app.models.scan import ScannerType, Severity

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


def normalize_severity(raw: str | int | float | None) -> Severity:
    """Normalize scanner-specific severity labels or numeric ranks into canonical Severity."""
    if raw is None:
        return Severity.INFO
    if isinstance(raw, (int, float)):
        num = float(raw)
        if num >= 4.0:
            return Severity.CRITICAL
        if num >= 3.0:
            return Severity.HIGH
        if num >= 2.0:
            return Severity.MEDIUM
        if num >= 1.0:
            return Severity.LOW
        return Severity.INFO

    cleaned = raw.strip().lower()
    mapping: dict[str, Severity] = {
        "critical": Severity.CRITICAL,
        "crit": Severity.CRITICAL,
        "4": Severity.CRITICAL,
        "high": Severity.HIGH,
        "error": Severity.HIGH,
        "3": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "med": Severity.MEDIUM,
        "moderate": Severity.MEDIUM,
        "warning": Severity.MEDIUM,
        "warn": Severity.MEDIUM,
        "2": Severity.MEDIUM,
        "low": Severity.LOW,
        "note": Severity.LOW,
        "1": Severity.LOW,
        "info": Severity.INFO,
        "informational": Severity.INFO,
        "none": Severity.INFO,
        "unknown": Severity.INFO,
        "0": Severity.INFO,
    }
    return mapping.get(cleaned, Severity.INFO)


def normalize_severity_from_cvss(score: float | None) -> Severity | None:
    if score is None:
        return None
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFO


def parse_optional_ip(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def parse_optional_hostname(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = value.strip().lower()
    if not cleaned or not _HOSTNAME_RE.match(cleaned):
        return None
    return cleaned


def parse_optional_float(value: Any) -> float | None:
    if value is None or value == "":
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    if parsed < 0.0 or parsed > 10.0:
        return None
    return round(parsed, 1)


def parse_optional_port(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    if port <= 0 or port > 65535:
        return None
    return port


@dataclass(frozen=True)
class ParsedAssetRef:
    """Normalized asset identifier extracted from a scan report."""

    name: str
    asset_type: AssetType = AssetType.HOST
    hostname: str | None = None
    ip: str | None = None
    environment: Environment | None = None
    tags: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class ParsedFindingRecord:
    """Normalized finding emitted by any ScanParserPlugin."""

    record_index: int
    asset: ParsedAssetRef
    vulnerability_external_id: str
    title: str
    severity: Severity
    description: str | None = None
    cvss_score: float | None = None
    cwe_id: str | None = None
    remediation: str | None = None
    references: tuple[str, ...] = ()
    port: int | None = None
    protocol: str | None = None
    location: str | None = None
    evidence: str | None = None


@dataclass(frozen=True)
class ParserErrorEntry:
    """Non-fatal row/item error captured during scan parsing."""

    record_index: int
    message: str
    context: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_index": self.record_index,
            "message": self.message,
            "context": self.context,
        }


@dataclass
class ParseResult:
    """Aggregate parser output containing scanned assets, parsed findings, and item errors."""

    findings: list[ParsedFindingRecord] = field(default_factory=list)
    scanned_assets: list[ParsedAssetRef] = field(default_factory=list)
    errors: list[ParserErrorEntry] = field(default_factory=list)


class ScanParserPlugin(ABC):
    """Common interface implemented by all vulnerability scan parser plugins."""

    scanner: ScannerType

    @abstractmethod
    def parse(self, raw_bytes: bytes) -> ParseResult:
        """Parse raw UTF-8 scan bytes into normalized findings and structured errors."""
