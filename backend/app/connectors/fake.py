from __future__ import annotations

import asyncio
import time
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from app.connectors.base import (
    BaseConnector,
    ConnectorBatch,
    ConnectorValidationResult,
    NormalizedAsset,
    NormalizedAssetIdentifier,
    NormalizedFinding,
    compute_payload_sha256,
    remaining_budget_seconds,
)
from app.core.errors import ConnectorError, ErrorCode
from app.models.asset import AssetType, Environment
from app.models.connector import AssetIdentifierKind, FindingSourceState
from app.models.scan import Severity

_SEVERITY_CYCLE: tuple[tuple[Severity, str, float], ...] = (
    (Severity.CRITICAL, "critical", 9.8),
    (Severity.HIGH, "high", 8.1),
    (Severity.MEDIUM, "medium", 5.6),
    (Severity.LOW, "low", 3.1),
)


class FakeConnector(BaseConnector):
    """Deterministic in-memory connector for tests, staging validation, and cursor-resume drills.

    Config knobs (all optional, non-secret):
    - ``total_pages`` (int, default 2): number of pages in a full dataset.
    - ``page_size`` (int, default 2): findings generated per page.
    - ``environment`` (str, default "prod"): asset environment ("prod", "staging", "dev").
    - ``max_pages_per_call`` (int, default 1): pages emitted per ``start_or_resume`` invocation.
    - ``interrupt_after_pages`` (int | None): stop early and emit a resumable cursor after N pages
      in a single run to verify serverless time-budget / interruption resumption.
    - ``fail_on_page`` (int | None): raise a simulated transient upstream failure on a specific page.
    - ``close_finding_ids`` (list[str]): source finding IDs reported closed on the final page.
    - ``simulated_page_delay_seconds`` (float, default 0.0): optional sleep per page to test budget cutoff.
    """

    connector_type = "fake"
    display_name = "Kavach Test Connector (Fake)"
    description = (
        "Deterministic test connector for validating credential encryption, resumable cursor syncs, "
        "canonical asset correlation, and idempotent finding deduplication."
    )
    allowed_hosts = ("fake.connector.invalid",)
    required_credential_fields = ("api_token",)
    optional_config_fields = (
        "total_pages",
        "page_size",
        "environment",
        "max_pages_per_call",
        "interrupt_after_pages",
        "close_finding_ids",
    )
    read_only_guidance = (
        "Enter any read-only test token (e.g. 'ro_test_token_001'). Tokens prefixed with 'invalid' "
        "or 'write_' are rejected by credential validation."
    )

    async def validate_credentials(
        self,
        credentials: Mapping[str, Any],
        config: Mapping[str, Any],
        *,
        timeout_seconds: float = 10.0,
    ) -> ConnectorValidationResult:
        started = time.monotonic()
        token = str(credentials.get("api_token", "")).strip()
        if not token:
            return ConnectorValidationResult(
                ok=False,
                message="Missing required read-only credential field 'api_token'.",
                checked_host=self.allowed_hosts[0],
                latency_ms=int((time.monotonic() - started) * 1000),
            )
        if token.lower().startswith("invalid"):
            return ConnectorValidationResult(
                ok=False,
                message="Remote authentication rejected the supplied API token.",
                checked_host=self.allowed_hosts[0],
                latency_ms=int((time.monotonic() - started) * 1000),
            )
        if token.lower().startswith("write_"):
            return ConnectorValidationResult(
                ok=False,
                message="Write-scoped credentials are prohibited; supply a read-only token.",
                checked_host=self.allowed_hosts[0],
                latency_ms=int((time.monotonic() - started) * 1000),
            )
        return ConnectorValidationResult(
            ok=True,
            message="Read-only test connector credentials validated successfully.",
            checked_host=self.allowed_hosts[0],
            latency_ms=max(1, int((time.monotonic() - started) * 1000)),
        )

    async def start_or_resume(
        self,
        cursor: dict[str, Any] | None,
        credentials: Mapping[str, Any],
        config: Mapping[str, Any],
        *,
        deadline_monotonic: float,
    ) -> ConnectorBatch:
        validation = await self.validate_credentials(credentials, config)
        if not validation.ok:
            raise ConnectorError(
                validation.message,
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=502,
            )

        total_pages = max(1, min(int(config.get("total_pages", 2)), 20))
        page_size = max(1, min(int(config.get("page_size", 2)), 50))
        env_value = str(config.get("environment", Environment.PROD.value)).lower()
        environment = (
            Environment(env_value)
            if env_value in {e.value for e in Environment}
            else Environment.PROD
        )
        fail_on_page = config.get("fail_on_page")
        page_delay = float(config.get("simulated_page_delay_seconds", 0.0))
        close_ids_cfg = config.get("close_finding_ids") or []
        close_ids = tuple(str(item).strip() for item in close_ids_cfg if str(item).strip())
        dataset_prefix = str(config.get("dataset_prefix", "fake")).strip() or "fake"

        current_page = int((cursor or {}).get("next_page", 1))
        if current_page < 1:
            current_page = 1

        if fail_on_page is not None and current_page == int(fail_on_page):
            raise ConnectorError(
                f"Simulated transient failure on upstream page {current_page}.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
            )

        if remaining_budget_seconds(deadline_monotonic) <= 0.05:
            return ConnectorBatch(
                next_cursor={"next_page": current_page, "total_pages": total_pages},
                has_more=True,
                batch_payload_sha256=compute_payload_sha256(
                    {"status": "budget_paused", "next_page": current_page}
                ),
            )

        if page_delay > 0:
            await asyncio.sleep(
                min(page_delay, max(0.0, remaining_budget_seconds(deadline_monotonic)))
            )

        now = datetime.now(UTC)
        assets: list[NormalizedAsset] = []
        findings: list[NormalizedFinding] = []
        digest_inputs: list[dict[str, Any]] = []

        for idx in range(page_size):
            seq = (current_page - 1) * page_size + idx + 1
            host = f"{dataset_prefix}-srv-{seq:02d}"
            fqdn = f"{host}.internal.example"
            ip_addr = f"10.42.{current_page}.{10 + idx}"
            cloud_id = f"i-0kavach{seq:08x}"
            agent_id = f"agent-{dataset_prefix}-{seq:04d}"

            asset = NormalizedAsset(
                name=host,
                asset_type=AssetType.HOST,
                environment=environment,
                ip_address=ip_addr,
                hostname=host,
                identifiers=(
                    NormalizedAssetIdentifier(AssetIdentifierKind.HOSTNAME, host),
                    NormalizedAssetIdentifier(AssetIdentifierKind.FQDN, fqdn),
                    NormalizedAssetIdentifier(AssetIdentifierKind.IP, ip_addr),
                    NormalizedAssetIdentifier(AssetIdentifierKind.CLOUD_INSTANCE_ID, cloud_id),
                    NormalizedAssetIdentifier(AssetIdentifierKind.AGENT_ID, agent_id),
                ),
            )
            assets.append(asset)

            sev, src_sev, score = _SEVERITY_CYCLE[(seq - 1) % len(_SEVERITY_CYCLE)]
            cve_id = f"CVE-2026-{4000 + seq:04d}"
            source_finding_id = f"{dataset_prefix}-finding-{seq:04d}"
            first_seen = now - timedelta(days=seq)

            normalized_snapshot = {
                "source_finding_id": source_finding_id,
                "cve_id": cve_id,
                "host": host,
                "ip": ip_addr,
                "severity": src_sev,
                "score": score,
                "state": FindingSourceState.OPEN.value,
            }
            payload_sha = compute_payload_sha256(normalized_snapshot)
            digest_inputs.append(normalized_snapshot)

            findings.append(
                NormalizedFinding(
                    source_finding_id=source_finding_id,
                    asset=asset,
                    cve_id=cve_id,
                    title=f"Simulated vulnerability {cve_id} on {host}",
                    description=(
                        f"Normalized finding generated by FakeConnector page {current_page} "
                        f"for host {fqdn}."
                    ),
                    severity=sev,
                    source_severity=src_sev,
                    source_score=score,
                    cvss_score=score,
                    remediation="Upgrade the affected package to the latest security patch.",
                    port=443 if seq % 2 == 0 else 22,
                    protocol="tcp",
                    location=f"/usr/lib/pkg-{seq}",
                    state=FindingSourceState.OPEN,
                    first_seen=first_seen,
                    last_seen=now,
                    payload_sha256=payload_sha,
                )
            )

        has_more = current_page < total_pages
        closed_batch = close_ids if not has_more else ()
        next_cursor = (
            {"next_page": current_page + 1, "total_pages": total_pages} if has_more else None
        )
        batch_sha = compute_payload_sha256(
            {
                "page": current_page,
                "records": digest_inputs,
                "closed": list(closed_batch),
            }
        )

        return ConnectorBatch(
            assets=tuple(assets),
            findings=tuple(findings),
            closed_source_finding_ids=closed_batch,
            next_cursor=next_cursor,
            has_more=has_more,
            batch_payload_sha256=batch_sha,
        )
