from __future__ import annotations

import hashlib
import json
import time
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from app.connectors.http_client import SafeVendorHttpClient
from app.models.asset import AssetType, Environment
from app.models.connector import AssetIdentifierKind, FindingSourceState
from app.models.scan import Severity

DEFAULT_CONNECTOR_TIME_BUDGET_SECONDS: float = 40.0


def compute_payload_sha256(normalized_record: Mapping[str, Any]) -> str:
    """Compute a deterministic SHA-256 digest of a normalized record without storing raw payloads."""
    canonical = json.dumps(
        dict(normalized_record),
        sort_keys=True,
        separators=(",", ":"),
        default=str,
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def remaining_budget_seconds(deadline_monotonic: float) -> float:
    """Return remaining seconds before the hard serverless invocation budget expires."""
    return max(0.0, deadline_monotonic - time.monotonic())


@dataclass(frozen=True, slots=True)
class NormalizedAssetIdentifier:
    kind: AssetIdentifierKind
    value: str


@dataclass(frozen=True, slots=True)
class NormalizedAsset:
    name: str
    asset_type: AssetType = AssetType.HOST
    environment: Environment = Environment.PROD
    ip_address: str | None = None
    hostname: str | None = None
    criticality: int | None = None
    tags: tuple[tuple[str, str], ...] = ()
    identifiers: tuple[NormalizedAssetIdentifier, ...] = ()


@dataclass(frozen=True, slots=True)
class NormalizedFinding:
    source_finding_id: str
    asset: NormalizedAsset
    title: str
    severity: Severity
    source_severity: str
    first_seen: datetime
    last_seen: datetime
    payload_sha256: str
    cve_id: str | None = None
    cve_list: tuple[str, ...] = ()
    plugin_id: str | None = None
    description: str | None = None
    source_score: float | None = None
    cvss_score: float | None = None
    vpr_score: float | None = None
    remediation: str | None = None
    port: int | None = None
    protocol: str | None = None
    location: str | None = None
    evidence: str | None = None
    extra_references: tuple[str, ...] = ()
    state: FindingSourceState = FindingSourceState.OPEN


@dataclass(frozen=True, slots=True)
class ConnectorValidationResult:
    ok: bool
    message: str
    checked_host: str | None = None
    latency_ms: int = 0


@dataclass(frozen=True, slots=True)
class ConnectorBatch:
    assets: tuple[NormalizedAsset, ...] = ()
    findings: tuple[NormalizedFinding, ...] = ()
    closed_source_finding_ids: tuple[str, ...] = ()
    next_cursor: dict[str, Any] | None = None
    has_more: bool = False
    failed_count: int = 0
    errors: tuple[str, ...] = ()
    batch_payload_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class ConnectorDescriptor:
    type: str
    display_name: str
    description: str
    allowed_hosts: tuple[str, ...]
    required_credential_fields: tuple[str, ...]
    optional_config_fields: tuple[str, ...]
    read_only_guidance: str
    implemented: bool = True


class BaseConnector(ABC):
    """Abstract contract for all Kavach external vulnerability/asset connectors.

    Rules enforced by every implementation:
    - Read-only credentials only, passed decrypted in-memory and never logged or persisted in output.
    - All outbound HTTP goes through ``build_http_client()`` with explicit ``allowed_hosts``.
    - ``start_or_resume()`` must be idempotent, resumable via ``cursor``, and stop cleanly before
      ``deadline_monotonic`` (default 40s serverless budget).
    - Never store raw vendor payloads; return normalized models plus ``payload_sha256``.
    """

    connector_type: str = ""
    display_name: str = ""
    description: str = ""
    allowed_hosts: tuple[str, ...] = ()
    required_credential_fields: tuple[str, ...] = ()
    optional_config_fields: tuple[str, ...] = ()
    read_only_guidance: str = (
        "Provide read-only API credentials scoped to vulnerability/asset export."
    )

    def build_http_client(
        self,
        *,
        timeout_seconds: float = 10.0,
        max_retries: int = 3,
    ) -> SafeVendorHttpClient:
        return SafeVendorHttpClient(
            allowed_hosts=self.allowed_hosts,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
        )

    @classmethod
    def descriptor(cls) -> ConnectorDescriptor:
        return ConnectorDescriptor(
            type=cls.connector_type,
            display_name=cls.display_name,
            description=cls.description,
            allowed_hosts=cls.allowed_hosts,
            required_credential_fields=cls.required_credential_fields,
            optional_config_fields=cls.optional_config_fields,
            read_only_guidance=cls.read_only_guidance,
            implemented=True,
        )

    def validate_credentials_and_config(
        self,
        credentials: Mapping[str, Any] | None,
        config: Mapping[str, Any] | None,
    ) -> None:
        """Optional connector-specific validation enforced on create and update."""
        return None

    @abstractmethod
    async def validate_credentials(
        self,
        credentials: Mapping[str, Any],
        config: Mapping[str, Any],
        *,
        timeout_seconds: float = 10.0,
    ) -> ConnectorValidationResult:
        """Verify read-only credentials against the vendor API without mutating remote state."""

    @abstractmethod
    async def start_or_resume(
        self,
        cursor: dict[str, Any] | None,
        credentials: Mapping[str, Any],
        config: Mapping[str, Any],
        *,
        deadline_monotonic: float,
    ) -> ConnectorBatch:
        """Fetch one resumable normalized batch within ``deadline_monotonic``."""
