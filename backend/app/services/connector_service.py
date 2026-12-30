from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from app.connectors.aws_inspector import (
    AwsInspectorConnector,
    normalize_inspector_finding,
)
from app.connectors.base import (
    DEFAULT_CONNECTOR_TIME_BUDGET_SECONDS,
    ConnectorDescriptor,
    compute_payload_sha256,
    remaining_budget_seconds,
)
from app.connectors.generic import (
    GENERIC_MODE_WEBHOOK,
    GenericConnector,
    extract_records_from_json,
    normalize_generic_record,
    preview_generic_mapping,
    validate_generic_connector_config,
    validate_generic_mapping_config,
)
from app.connectors.registry import get_connector_instance, list_supported_connectors
from app.core.encryption import CredentialEncryptionService, redact_sensitive_dict
from app.core.errors import (
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    ConnectorError,
    ErrorCode,
    NotFoundError,
)
from app.core.logging import request_id_ctx
from app.core.pagination import encode_cursor
from app.core.security import Principal, Role, enforce_object_access_with_audit
from app.models.connector import (
    Connector,
    ConnectorMappingTemplate,
    ConnectorStatus,
    SyncRun,
    SyncRunStatus,
)
from app.repositories.audit_repository import AuditRepository
from app.repositories.connector_repository import ConnectorRepository
from app.repositories.iam_repository import IamRepository
from app.schemas.connector import (
    AwsInspectorWebhookResponse,
    ConnectorCreateRequest,
    ConnectorDescriptorResponse,
    ConnectorListResponse,
    ConnectorResponse,
    ConnectorRotateCredentialsRequest,
    ConnectorTestResponse,
    ConnectorUpdateRequest,
    GenericMappingPreviewRequest,
    GenericMappingPreviewResponse,
    GenericWebhookResponse,
    KeyRotationResponse,
    MappingTemplateCreateRequest,
    MappingTemplateExportResponse,
    MappingTemplateImportRequest,
    MappingTemplateListResponse,
    MappingTemplateResponse,
    SyncRunListResponse,
    SyncRunResponse,
    SyncRunTriggerRequest,
)

logger = logging.getLogger("kavach.services.connectors")

WEBHOOK_MAX_CLOCK_SKEW_SECONDS: int = 300


def compute_aws_inspector_webhook_signature(
    *,
    secret: str,
    timestamp: str,
    raw_body: bytes,
) -> str:
    """Compute ``sha256=<hex>`` HMAC-SHA256 over ``f"{timestamp}." + raw_body`` for EventBridge webhook signing."""
    mac = hmac.new(
        secret.encode("utf-8"),
        f"{timestamp}.".encode() + raw_body,
        hashlib.sha256,
    ).hexdigest()
    return f"sha256={mac}"


def _connector_to_response(connector: Connector) -> ConnectorResponse:
    """Serialize Connector strictly WITHOUT decrypted or encrypted credentials (write-only)."""
    return ConnectorResponse(
        id=connector.id,
        tenant_id=connector.tenant_id,
        owner_group_id=connector.owner_group_id,
        type=connector.type,
        name=connector.name,
        config=redact_sensitive_dict(connector.config or {}),
        has_credentials=bool(connector.credentials_encrypted),
        credentials_key_id=connector.credentials_key_id,
        status=ConnectorStatus(connector.status),
        schedule=connector.schedule,
        last_success_at=connector.last_success_at,
        last_error=connector.last_error,
        consecutive_failures=int(getattr(connector, "consecutive_failures", 0) or 0),
        next_retry_at=getattr(connector, "next_retry_at", None),
        failure_alerted_at=getattr(connector, "failure_alerted_at", None),
        created_by_user_id=connector.created_by_user_id,
        created_at=connector.created_at,
        updated_at=connector.updated_at,
    )


def _sync_run_to_response(run: SyncRun) -> SyncRunResponse:
    return SyncRunResponse(
        id=run.id,
        tenant_id=run.tenant_id,
        connector_id=run.connector_id,
        triggered_by_user_id=run.triggered_by_user_id,
        status=SyncRunStatus(run.status),
        started_at=run.started_at,
        finished_at=run.finished_at,
        cursor=dict(run.cursor) if run.cursor else None,
        new_count=run.new_count,
        updated_count=run.updated_count,
        closed_count=run.closed_count,
        failed_count=run.failed_count,
        error_summary=run.error_summary,
        last_payload_sha256=run.last_payload_sha256,
        created_at=run.created_at,
        updated_at=run.updated_at,
    )


def _descriptor_to_response(desc: ConnectorDescriptor) -> ConnectorDescriptorResponse:
    return ConnectorDescriptorResponse(
        type=desc.type,
        display_name=desc.display_name,
        description=desc.description,
        allowed_hosts=list(desc.allowed_hosts),
        required_credential_fields=list(desc.required_credential_fields),
        optional_config_fields=list(desc.optional_config_fields),
        read_only_guidance=desc.read_only_guidance,
        implemented=desc.implemented,
    )


def _template_to_response(template: ConnectorMappingTemplate) -> MappingTemplateResponse:
    return MappingTemplateResponse(
        id=template.id,
        tenant_id=template.tenant_id,
        name=template.name,
        description=template.description,
        mode=template.mode,
        vendor_hint=template.vendor_hint,
        schema_version=template.schema_version,
        definition=redact_sensitive_dict(template.definition or {}),
        created_by_user_id=template.created_by_user_id,
        created_at=template.created_at,
        updated_at=template.updated_at,
    )


class ConnectorService:
    """Business logic for tenant-scoped connectors, encrypted credentials, and resumable sync runs."""

    def __init__(
        self,
        *,
        connector_repo: ConnectorRepository,
        iam_repo: IamRepository,
        audit_repo: AuditRepository,
        encryption_service: CredentialEncryptionService,
        time_budget_seconds: float = DEFAULT_CONNECTOR_TIME_BUDGET_SECONDS,
    ) -> None:
        self._repo = connector_repo
        self._iam_repo = iam_repo
        self._audit_repo = audit_repo
        self._encryption = encryption_service
        self._time_budget_seconds = max(1.0, min(time_budget_seconds, 55.0))

    @staticmethod
    def list_supported_types() -> list[ConnectorDescriptorResponse]:
        return [_descriptor_to_response(item) for item in list_supported_connectors()]

    async def list_connectors(
        self,
        *,
        principal: Principal,
        connector_type: str | None = None,
        status_filter: ConnectorStatus | None = None,
        limit: int = 25,
        cursor: str | None = None,
    ) -> ConnectorListResponse:
        allowed_groups = None if principal.has_tenant_wide_read else set(principal.group_ids)
        rows, total, has_more = await self._repo.list_connectors(
            tenant_id=principal.tenant_id,
            allowed_group_ids=allowed_groups,
            connector_type=connector_type,
            status_filter=status_filter,
            limit=limit,
            cursor=cursor,
        )
        next_cursor = (
            encode_cursor(
                sort_by="created_at",
                sort_dir="desc",
                sort_value=rows[-1].created_at,
                item_id=rows[-1].id,
            )
            if has_more and rows
            else None
        )
        return ConnectorListResponse(
            items=[_connector_to_response(row) for row in rows],
            total=total,
            limit=limit,
            next_cursor=next_cursor,
            has_more=has_more,
        )

    async def get_connector(
        self,
        *,
        connector_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> ConnectorResponse:
        connector = await self._load_connector_authorized(
            connector_id=connector_id,
            principal=principal,
            action="connector.read",
            ip_address=ip_address,
        )
        return _connector_to_response(connector)

    async def rotate_single_connector_credentials(
        self,
        *,
        connector_id: UUID,
        payload: ConnectorRotateCredentialsRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> ConnectorResponse:
        self._require_admin_role(principal)
        connector = await self._load_connector_authorized(
            connector_id=connector_id,
            principal=principal,
            action="connector.rotate_credentials",
            ip_address=ip_address,
        )
        impl = get_connector_instance(connector.type)
        self._validate_required_credentials(impl.required_credential_fields, payload.credentials)
        impl.validate_credentials_and_config(payload.credentials, connector.config or {})
        encrypted, key_id = self._encryption.encrypt_dict(
            payload.credentials,
            tenant_id=str(principal.tenant_id),
        )
        connector.credentials_encrypted = encrypted
        connector.credentials_key_id = key_id
        if payload.clear_last_error:
            connector.last_error = None
            connector.consecutive_failures = 0
            if connector.status == ConnectorStatus.ERROR.value:
                connector.status = ConnectorStatus.ACTIVE.value
        await self._repo.save_connector(connector)

        await self._audit(
            principal=principal,
            action="connector.credentials_rotated",
            resource_id=str(connector.id),
            outcome="success",
            ip_address=ip_address,
            details={
                "connector_type": connector.type,
                "credentials_key_id": key_id,
                "credential_fields_supplied": sorted(payload.credentials.keys()),
                "clear_last_error": payload.clear_last_error,
            },
        )
        return _connector_to_response(connector)

    async def create_connector(
        self,
        *,
        payload: ConnectorCreateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> ConnectorResponse:
        self._require_admin_role(principal)
        impl = get_connector_instance(payload.type)
        self._validate_required_credentials(impl.required_credential_fields, payload.credentials)
        impl.validate_credentials_and_config(payload.credentials, payload.config)

        group = await self._iam_repo.get_group_by_id(
            tenant_id=principal.tenant_id,
            group_id=payload.owner_group_id,
        )
        if group is None:
            raise NotFoundError("Owner group was not found in the active tenant.")

        existing = await self._repo.get_connector_by_name(
            tenant_id=principal.tenant_id,
            name=payload.name,
        )
        if existing is not None:
            raise ConflictError(f"Connector '{payload.name}' already exists in this tenant.")

        encrypted, key_id = self._encryption.encrypt_dict(
            payload.credentials,
            tenant_id=str(principal.tenant_id),
        )
        connector = await self._repo.create_connector(
            tenant_id=principal.tenant_id,
            owner_group_id=payload.owner_group_id,
            connector_type=payload.type,
            name=payload.name,
            config=payload.config,
            credentials_encrypted=encrypted,
            credentials_key_id=key_id,
            schedule=payload.schedule,
            created_by_user_id=principal.audit_actor_user_id,
        )

        await self._audit(
            principal=principal,
            action="connector.created",
            resource_id=str(connector.id),
            outcome="success",
            ip_address=ip_address,
            details={
                "connector_type": connector.type,
                "name": connector.name,
                "owner_group_id": str(connector.owner_group_id),
                "schedule": connector.schedule,
                "credentials_key_id": key_id,
                "credential_fields_supplied": sorted(payload.credentials.keys()),
            },
        )
        return _connector_to_response(connector)

    async def update_connector(
        self,
        *,
        connector_id: UUID,
        payload: ConnectorUpdateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> ConnectorResponse:
        self._require_admin_role(principal)
        connector = await self._load_connector_authorized(
            connector_id=connector_id,
            principal=principal,
            action="connector.update",
            ip_address=ip_address,
        )

        changed_fields: list[str] = []
        if payload.name is not None and payload.name != connector.name:
            conflict = await self._repo.get_connector_by_name(
                tenant_id=principal.tenant_id,
                name=payload.name,
            )
            if conflict is not None and conflict.id != connector.id:
                raise ConflictError(f"Connector '{payload.name}' already exists in this tenant.")
            connector.name = payload.name
            changed_fields.append("name")

        if (
            payload.owner_group_id is not None
            and payload.owner_group_id != connector.owner_group_id
        ):
            group = await self._iam_repo.get_group_by_id(
                tenant_id=principal.tenant_id,
                group_id=payload.owner_group_id,
            )
            if group is None:
                raise NotFoundError("Owner group was not found in the active tenant.")
            connector.owner_group_id = payload.owner_group_id
            changed_fields.append("owner_group_id")

        impl = get_connector_instance(connector.type)
        if payload.config is not None:
            impl.validate_credentials_and_config(None, payload.config)
            connector.config = dict(payload.config)
            changed_fields.append("config")

        if payload.schedule is not None:
            connector.schedule = payload.schedule
            changed_fields.append("schedule")

        if payload.status is not None:
            connector.status = payload.status.value
            changed_fields.append("status")

        if payload.credentials is not None:
            self._validate_required_credentials(
                impl.required_credential_fields, payload.credentials
            )
            impl.validate_credentials_and_config(payload.credentials, connector.config)
            encrypted, key_id = self._encryption.encrypt_dict(
                payload.credentials,
                tenant_id=str(principal.tenant_id),
            )
            connector.credentials_encrypted = encrypted
            connector.credentials_key_id = key_id
            changed_fields.append("credentials")

        await self._repo.save_connector(connector)

        await self._audit(
            principal=principal,
            action="connector.updated",
            resource_id=str(connector.id),
            outcome="success",
            ip_address=ip_address,
            details={
                "changed_fields": changed_fields,
                "credentials_rotated": "credentials" in changed_fields,
                "credentials_key_id": connector.credentials_key_id,
            },
        )
        return _connector_to_response(connector)

    async def set_connector_status(
        self,
        *,
        connector_id: UUID,
        status_target: ConnectorStatus,
        principal: Principal,
        ip_address: str | None = None,
    ) -> ConnectorResponse:
        self._require_admin_role(principal)
        connector = await self._load_connector_authorized(
            connector_id=connector_id,
            principal=principal,
            action="connector.status_change",
            ip_address=ip_address,
        )
        previous_status = connector.status
        connector.status = status_target.value
        if status_target == ConnectorStatus.ACTIVE:
            connector.last_error = None
        await self._repo.save_connector(connector)

        action_name = (
            "connector.disabled"
            if status_target == ConnectorStatus.DISABLED
            else "connector.enabled"
        )
        await self._audit(
            principal=principal,
            action=action_name,
            resource_id=str(connector.id),
            outcome="success",
            ip_address=ip_address,
            details={"previous_status": previous_status, "status": connector.status},
        )
        return _connector_to_response(connector)

    async def test_connector(
        self,
        *,
        connector_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> ConnectorTestResponse:
        self._require_admin_role(principal)
        connector = await self._load_connector_authorized(
            connector_id=connector_id,
            principal=principal,
            action="connector.test",
            ip_address=ip_address,
        )
        impl = get_connector_instance(connector.type)
        credentials = self._encryption.decrypt_dict(
            connector.credentials_encrypted,
            tenant_id=str(principal.tenant_id),
        )
        result = await impl.validate_credentials(credentials, connector.config or {})
        now = datetime.now(UTC)

        if not result.ok:
            connector.last_error = result.message[:500]
            if connector.status != ConnectorStatus.DISABLED.value:
                connector.status = ConnectorStatus.ERROR.value
        elif connector.status == ConnectorStatus.ERROR.value:
            connector.status = ConnectorStatus.ACTIVE.value
            connector.last_error = None
        await self._repo.save_connector(connector)

        await self._audit(
            principal=principal,
            action="connector.tested",
            resource_id=str(connector.id),
            outcome="success" if result.ok else "failure",
            ip_address=ip_address,
            details={
                "connector_type": connector.type,
                "checked_host": result.checked_host,
                "latency_ms": result.latency_ms,
                "ok": result.ok,
            },
        )
        return ConnectorTestResponse(
            connector_id=connector.id,
            ok=result.ok,
            message=result.message,
            checked_host=result.checked_host,
            latency_ms=result.latency_ms,
            tested_at=now,
        )

    async def run_or_resume_sync(
        self,
        *,
        connector_id: UUID,
        request: SyncRunTriggerRequest,
        principal: Principal,
        ip_address: str | None = None,
        budget_override_seconds: float | None = None,
        system_triggered: bool = False,
    ) -> SyncRunResponse:
        """Execute an idempotent, resumable sync run within the serverless time budget (~40s)."""
        self._require_admin_role(principal)
        connector = await self._load_connector_authorized(
            connector_id=connector_id,
            principal=principal,
            action="connector.run",
            ip_address=ip_address,
        )
        if connector.status == ConnectorStatus.DISABLED.value:
            raise ConflictError("Cannot run a disabled connector. Enable it first.")

        impl = get_connector_instance(connector.type)
        credentials = self._encryption.decrypt_dict(
            connector.credentials_encrypted,
            tenant_id=str(principal.tenant_id),
        )

        active_running = await self._repo.get_active_running_sync_run(
            tenant_id=principal.tenant_id,
            connector_id=connector.id,
        )
        if active_running is not None:
            raise ConflictError(
                f"Sync run '{active_running.id}' is already running for this connector. "
                "Only one active export may run per connector at a time."
            )

        # Resume an explicit or latest partial run if requested
        run: SyncRun | None = None
        resumed = False
        if request.resume_run_id is not None:
            run = await self._repo.get_sync_run_by_id(
                tenant_id=principal.tenant_id,
                connector_id=connector.id,
                run_id=request.resume_run_id,
            )
            if run is None:
                raise NotFoundError("Sync run to resume was not found for this connector.")
            if run.status not in (SyncRunStatus.PARTIAL.value, SyncRunStatus.FAILED.value):
                raise ConflictError("Only partial or failed sync runs can be resumed.")
            run.status = SyncRunStatus.RUNNING.value
            run.finished_at = None
            run.error_summary = None
            await self._repo.save_sync_run(run)
            resumed = True
        else:
            latest_partial = await self._repo.get_latest_partial_sync_run(
                tenant_id=principal.tenant_id,
                connector_id=connector.id,
            )
            if (
                latest_partial is not None
                and isinstance(latest_partial.cursor, dict)
                and latest_partial.cursor.get("export_uuid")
            ):
                raise ConflictError(
                    f"Sync run '{latest_partial.id}' already has an active vendor export "
                    f"({latest_partial.cursor['export_uuid']}). Resume it before starting a new export."
                )
            run = await self._repo.create_sync_run(
                tenant_id=principal.tenant_id,
                connector_id=connector.id,
                triggered_by_user_id=None if system_triggered else principal.user_id,
            )

        effective_budget = (
            max(0.05, min(budget_override_seconds, 55.0))
            if budget_override_seconds is not None
            else self._time_budget_seconds
        )
        deadline = time.monotonic() + effective_budget

        # Optional deterministic batch cap (from request or connector config) for serverless chunking
        cfg = dict(connector.config or {})
        if request.sources:
            cfg["_override_sources"] = list(request.sources)
        if connector.last_success_at is not None and "_last_success_epoch" not in cfg:
            cfg["_last_success_epoch"] = int(connector.last_success_at.timestamp())
            cfg["_last_success_iso"] = connector.last_success_at.astimezone(UTC).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
        if not resumed and "_last_updated_timestamp" not in cfg:
            completed_runs, _, _ = await self._repo.list_sync_runs(
                tenant_id=principal.tenant_id,
                connector_id=connector.id,
                status_filter=SyncRunStatus.COMPLETED,
                limit=1,
            )
            if completed_runs and isinstance(completed_runs[0].cursor, dict):
                prev_watermark = completed_runs[0].cursor.get("last_updated_timestamp")
                if prev_watermark:
                    cfg["_last_updated_timestamp"] = str(prev_watermark)
        cfg_interrupt = cfg.get("interrupt_after_pages")
        max_batches = request.max_batches
        if cfg_interrupt is not None and not resumed:
            interrupt_limit = max(1, int(cfg_interrupt))
            max_batches = (
                min(max_batches, interrupt_limit) if max_batches is not None else interrupt_limit
            )

        batches_processed = 0
        current_cursor: dict[str, Any] | None = dict(run.cursor) if run.cursor else None
        errors_collected: list[str] = []

        try:
            while True:
                if remaining_budget_seconds(deadline) <= 0.05:
                    run.status = SyncRunStatus.PARTIAL.value
                    run.cursor = current_cursor
                    run.error_summary = (
                        "Paused at serverless time budget limit; resume using the persisted cursor."
                    )
                    break

                batch = await impl.start_or_resume(
                    current_cursor,
                    credentials,
                    cfg,
                    deadline_monotonic=deadline,
                )
                batches_processed += 1

                # Upsert standalone assets first (if any without findings)
                for norm_asset in batch.assets:
                    await self._repo.resolve_or_create_asset(
                        tenant_id=principal.tenant_id,
                        owner_group_id=connector.owner_group_id,
                        source=connector.type,
                        normalized_asset=norm_asset,
                    )

                for norm_finding in batch.findings:
                    try:
                        asset = await self._repo.resolve_or_create_asset(
                            tenant_id=principal.tenant_id,
                            owner_group_id=connector.owner_group_id,
                            source=connector.type,
                            normalized_asset=norm_finding.asset,
                        )
                        outcome = await self._repo.upsert_normalized_finding(
                            tenant_id=principal.tenant_id,
                            connector_id=connector.id,
                            source=connector.type,
                            asset=asset,
                            normalized=norm_finding,
                        )
                        if outcome == "new":
                            run.new_count += 1
                        elif outcome == "closed":
                            run.closed_count += 1
                        else:
                            run.updated_count += 1
                    except Exception as finding_exc:
                        run.failed_count += 1
                        errors_collected.append(f"{norm_finding.source_finding_id}: {finding_exc}")

                if batch.closed_source_finding_ids:
                    closed_cnt = await self._repo.close_finding_sources(
                        tenant_id=principal.tenant_id,
                        source=connector.type,
                        source_finding_ids=batch.closed_source_finding_ids,
                    )
                    run.closed_count += closed_cnt

                run.failed_count += batch.failed_count
                errors_collected.extend(batch.errors)
                if batch.batch_payload_sha256:
                    run.last_payload_sha256 = batch.batch_payload_sha256

                current_cursor = dict(batch.next_cursor) if batch.next_cursor else None
                run.cursor = current_cursor

                if not batch.has_more:
                    now = datetime.now(UTC)
                    run.status = SyncRunStatus.COMPLETED.value
                    run.finished_at = now
                    run.cursor = current_cursor
                    run.error_summary = (
                        "; ".join(errors_collected[:5]) if errors_collected else None
                    )
                    if run.failed_count == 0:
                        connector.last_success_at = now
                        connector.last_error = None
                        connector.status = ConnectorStatus.ACTIVE.value
                        connector.consecutive_failures = 0
                        connector.next_retry_at = None
                        connector.failure_alerted_at = None
                    else:
                        connector.last_error = run.error_summary
                    break

                if max_batches is not None and batches_processed >= max_batches:
                    run.status = SyncRunStatus.PARTIAL.value
                    run.error_summary = "Checkpoint saved before invocation limit; call Run Now / Resume to continue."
                    break

                # Checkpoint progress after every batch so crashes never lose work
                await self._repo.save_sync_run(run)

        except TimeoutError as exc:
            run.status = SyncRunStatus.PARTIAL.value
            run.cursor = current_cursor
            run.error_summary = str(exc)[:500]
        except ConnectorError as exc:
            now = datetime.now(UTC)
            run.status = SyncRunStatus.FAILED.value
            run.finished_at = now
            run.cursor = current_cursor
            run.error_summary = exc.message[:500]
            connector.last_error = exc.message[:500]
            connector.status = ConnectorStatus.ERROR.value
        except Exception as exc:
            now = datetime.now(UTC)
            logger.exception(
                "Connector sync failed unexpectedly",
                extra={"connector_id": str(connector.id), "tenant_id": str(principal.tenant_id)},
            )
            run.status = SyncRunStatus.FAILED.value
            run.finished_at = now
            run.cursor = current_cursor
            run.error_summary = f"Unexpected sync error: {type(exc).__name__}"
            connector.last_error = run.error_summary
            connector.status = ConnectorStatus.ERROR.value

        await self._repo.save_sync_run(run)
        await self._repo.save_connector(connector)

        if system_triggered:
            await self._audit_repo.create_event(
                tenant_id=principal.tenant_id,
                actor_user_id=None,
                actor_email="scheduler@system.kavach",
                action="connector.sync_resumed" if resumed else "connector.sync_run",
                target_type="connector",
                target_id=str(connector.id),
                outcome="failure" if run.status == SyncRunStatus.FAILED.value else "success",
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                details=redact_sensitive_dict(
                    {
                        "sync_run_id": str(run.id),
                        "status": run.status,
                        "batches_processed": batches_processed,
                        "new_count": run.new_count,
                        "updated_count": run.updated_count,
                        "closed_count": run.closed_count,
                        "failed_count": run.failed_count,
                        "has_saved_cursor": run.cursor is not None,
                        "triggered_by": "scheduler",
                    }
                ),
            )
        else:
            await self._audit(
                principal=principal,
                action="connector.sync_resumed" if resumed else "connector.sync_run",
                resource_id=str(connector.id),
                outcome="failure" if run.status == SyncRunStatus.FAILED.value else "success",
                ip_address=ip_address,
                details={
                    "sync_run_id": str(run.id),
                    "status": run.status,
                    "batches_processed": batches_processed,
                    "new_count": run.new_count,
                    "updated_count": run.updated_count,
                    "closed_count": run.closed_count,
                    "failed_count": run.failed_count,
                    "has_saved_cursor": run.cursor is not None,
                },
            )
        return _sync_run_to_response(run)

    async def list_sync_runs(
        self,
        *,
        connector_id: UUID,
        principal: Principal,
        status_filter: SyncRunStatus | None = None,
        limit: int = 25,
        cursor: str | None = None,
        ip_address: str | None = None,
    ) -> SyncRunListResponse:
        connector = await self._load_connector_authorized(
            connector_id=connector_id,
            principal=principal,
            action="connector.runs.list",
            ip_address=ip_address,
        )
        rows, total, has_more = await self._repo.list_sync_runs(
            tenant_id=principal.tenant_id,
            connector_id=connector.id,
            status_filter=status_filter,
            limit=limit,
            cursor=cursor,
        )
        next_cursor = (
            encode_cursor(
                sort_by="created_at",
                sort_dir="desc",
                sort_value=rows[-1].created_at,
                item_id=rows[-1].id,
            )
            if has_more and rows
            else None
        )
        return SyncRunListResponse(
            items=[_sync_run_to_response(row) for row in rows],
            total=total,
            limit=limit,
            next_cursor=next_cursor,
            has_more=has_more,
        )

    async def get_sync_run(
        self,
        *,
        connector_id: UUID,
        run_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> SyncRunResponse:
        connector = await self._load_connector_authorized(
            connector_id=connector_id,
            principal=principal,
            action="connector.runs.read",
            ip_address=ip_address,
        )
        run = await self._repo.get_sync_run_by_id(
            tenant_id=principal.tenant_id,
            connector_id=connector.id,
            run_id=run_id,
        )
        if run is None:
            raise NotFoundError("Sync run was not found.")
        return _sync_run_to_response(run)

    async def rotate_tenant_credentials(
        self,
        *,
        principal: Principal,
        ip_address: str | None = None,
    ) -> KeyRotationResponse:
        """Re-encrypt any tenant connector credentials using legacy key IDs under the active key."""
        self._require_admin_role(principal)
        connectors = await self._repo.list_all_connectors_for_tenant(tenant_id=principal.tenant_id)
        rotated = 0
        for connector in connectors:
            new_ciphertext, new_kid, did_rotate = self._encryption.rotate_ciphertext(
                connector.credentials_encrypted,
                tenant_id=str(principal.tenant_id),
            )
            if did_rotate:
                connector.credentials_encrypted = new_ciphertext
                connector.credentials_key_id = new_kid
                await self._repo.save_connector(connector)
                rotated += 1

        now = datetime.now(UTC)
        await self._audit(
            principal=principal,
            action="connector.keys_rotated",
            resource_id=str(principal.tenant_id),
            outcome="success",
            ip_address=ip_address,
            details={
                "active_key_id": self._encryption.active_key_id,
                "evaluated_count": len(connectors),
                "rotated_count": rotated,
            },
        )
        return KeyRotationResponse(
            tenant_id=principal.tenant_id,
            active_key_id=self._encryption.active_key_id,
            evaluated_count=len(connectors),
            rotated_count=rotated,
            rotated_at=now,
        )

    async def ingest_aws_inspector_webhook(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        raw_body: bytes,
        timestamp_header: str | None,
        signature_header: str | None,
        ip_address: str | None = None,
        now_epoch: float | None = None,
    ) -> AwsInspectorWebhookResponse:
        """Verify HMAC-SHA256 signed EventBridge Inspector2 finding push and upsert normalized records."""
        connector = await self._repo.get_connector_by_id(
            tenant_id=tenant_id,
            connector_id=connector_id,
        )
        if connector is None or connector.type != AwsInspectorConnector.connector_type:
            raise NotFoundError("AWS Inspector2 connector was not found for this tenant.")

        if connector.status == ConnectorStatus.DISABLED.value:
            raise ConflictError(
                "Connector is disabled and cannot accept EventBridge webhook deliveries."
            )

        credentials = self._encryption.decrypt_dict(
            connector.credentials_encrypted,
            tenant_id=str(tenant_id),
        )
        webhook_secret = str(credentials.get("webhook_secret") or "").strip()
        if len(webhook_secret) < 24:
            await self._audit_webhook(
                tenant_id=tenant_id,
                connector_id=connector.id,
                action="connector.webhook_rejected",
                outcome="failure",
                ip_address=ip_address,
                details={"reason": "webhook_secret_not_configured"},
            )
            raise AuthorizationError(
                "EventBridge push webhook is not enabled for this connector (no webhook_secret configured)."
            )

        ts_clean = (timestamp_header or "").strip()
        sig_clean = (signature_header or "").strip()
        if not ts_clean or not sig_clean:
            await self._audit_webhook(
                tenant_id=tenant_id,
                connector_id=connector.id,
                action="connector.webhook_rejected",
                outcome="failure",
                ip_address=ip_address,
                details={"reason": "missing_signature_headers"},
            )
            raise AuthenticationError(
                "Missing required X-Kavach-Timestamp or X-Kavach-Signature webhook headers."
            )

        try:
            ts_int = int(ts_clean)
        except ValueError as exc:
            await self._audit_webhook(
                tenant_id=tenant_id,
                connector_id=connector.id,
                action="connector.webhook_rejected",
                outcome="failure",
                ip_address=ip_address,
                details={"reason": "invalid_timestamp"},
            )
            raise AuthenticationError("Invalid X-Kavach-Timestamp header.") from exc

        current_epoch = now_epoch if now_epoch is not None else time.time()
        if abs(current_epoch - ts_int) > WEBHOOK_MAX_CLOCK_SKEW_SECONDS:
            await self._audit_webhook(
                tenant_id=tenant_id,
                connector_id=connector.id,
                action="connector.webhook_rejected",
                outcome="failure",
                ip_address=ip_address,
                details={"reason": "timestamp_outside_replay_window"},
            )
            raise AuthenticationError(
                "Webhook timestamp is outside the allowed 5-minute replay window."
            )

        expected_sig = compute_aws_inspector_webhook_signature(
            secret=webhook_secret,
            timestamp=ts_clean,
            raw_body=raw_body,
        )
        if not hmac.compare_digest(sig_clean, expected_sig):
            await self._audit_webhook(
                tenant_id=tenant_id,
                connector_id=connector.id,
                action="connector.webhook_rejected",
                outcome="failure",
                ip_address=ip_address,
                details={"reason": "invalid_signature"},
            )
            raise AuthenticationError("Webhook HMAC signature verification failed.")

        try:
            envelope = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ConnectorError(
                "EventBridge webhook body must be valid UTF-8 JSON.",
                code=ErrorCode.VALIDATION_ERROR,
                status_code=400,
            ) from exc

        if not isinstance(envelope, dict):
            raise ConnectorError(
                "EventBridge webhook payload must be a JSON object.",
                code=ErrorCode.VALIDATION_ERROR,
                status_code=400,
            )

        source_val = str(envelope.get("source") or "").strip()
        detail_type = str(envelope.get("detail-type") or "").strip()
        detail = envelope.get("detail")
        if (
            source_val != "aws.inspector2"
            or detail_type != "Inspector2 Finding"
            or not isinstance(detail, dict)
        ):
            raise ConnectorError(
                "Expected AWS EventBridge envelope with source='aws.inspector2', "
                "detail-type='Inspector2 Finding', and object 'detail'.",
                code=ErrorCode.VALIDATION_ERROR,
                status_code=400,
            )

        configured_accounts: set[str] = set()
        raw_accounts = (connector.config or {}).get("accounts")
        if isinstance(raw_accounts, list):
            for entry in raw_accounts:
                if isinstance(entry, dict) and entry.get("account_id"):
                    configured_accounts.add(str(entry["account_id"]).strip())

        finding_account = str(detail.get("awsAccountId") or envelope.get("account") or "").strip()
        if configured_accounts and finding_account not in configured_accounts:
            await self._audit_webhook(
                tenant_id=tenant_id,
                connector_id=connector.id,
                action="connector.webhook_rejected",
                outcome="failure",
                ip_address=ip_address,
                details={"reason": "account_not_configured", "aws_account_id": finding_account},
            )
            raise AuthorizationError(
                f"AWS account '{finding_account}' is not configured on this AWS Inspector2 connector."
            )

        envelope_region = str(envelope.get("region") or "").strip().lower() or "us-east-1"
        try:
            normalized = normalize_inspector_finding(
                detail,
                default_region=envelope_region,
                config=connector.config or {},
            )
        except ValueError as exc:
            raise ConnectorError(
                str(exc),
                code=ErrorCode.VALIDATION_ERROR,
                status_code=400,
            ) from exc

        asset = await self._repo.resolve_or_create_asset(
            tenant_id=tenant_id,
            owner_group_id=connector.owner_group_id,
            source=connector.type,
            normalized_asset=normalized.asset,
        )
        outcome = await self._repo.upsert_normalized_finding(
            tenant_id=tenant_id,
            connector_id=connector.id,
            source=connector.type,
            asset=asset,
            normalized=normalized,
        )

        now = datetime.now(UTC)
        connector.last_success_at = now
        connector.last_error = None
        if connector.status == ConnectorStatus.ERROR.value:
            connector.status = ConnectorStatus.ACTIVE.value
        await self._repo.save_connector(connector)

        await self._audit_webhook(
            tenant_id=tenant_id,
            connector_id=connector.id,
            action="connector.webhook_ingested",
            outcome="success",
            ip_address=ip_address,
            details={
                "connector_type": connector.type,
                "finding_arn": normalized.source_finding_id,
                "aws_account_id": finding_account,
                "outcome": outcome,
                "state": normalized.state.value,
                "payload_sha256": normalized.payload_sha256,
            },
        )
        return AwsInspectorWebhookResponse(
            connector_id=connector.id,
            tenant_id=tenant_id,
            finding_arn=normalized.source_finding_id,
            outcome=outcome,
            payload_sha256=normalized.payload_sha256,
            received_at=now,
        )

    # --- Generic Connector: Safe Mapping Preview, Tenant Mapping Templates, Signed Webhook ---

    @staticmethod
    def _validate_template_definition(mode: str, definition: dict[str, Any]) -> dict[str, Any]:
        """Ensure template definitions contain valid safe JSONPath mappings, no secrets, and safe hosts."""
        if not isinstance(definition, dict):
            raise ConnectorError(
                "Template definition must be a JSON object.",
                code=ErrorCode.VALIDATION_ERROR,
                status_code=400,
            )
        if "credentials" in definition:
            raise ConnectorError(
                "Mapping templates must not contain credentials or secrets.",
                code=ErrorCode.VALIDATION_ERROR,
                status_code=400,
            )
        cleaned_def = dict(definition)
        cleaned_def["mode"] = mode
        # If template includes full connector config (allowed_hosts/base_url/file_url), validate SSRF too;
        # otherwise validate mapping block strictly.
        if any(
            key in cleaned_def
            for key in (
                "allowed_hosts",
                "base_url",
                "file_url",
                "endpoint_path",
                "pagination",
                "auth",
            )
        ):
            validate_generic_connector_config(cleaned_def, credentials=None)
        else:
            validate_generic_mapping_config(cleaned_def.get("mapping"))
        return cleaned_def

    def preview_generic_mapping_dry_run(
        self,
        *,
        payload: GenericMappingPreviewRequest,
        principal: Principal,
    ) -> GenericMappingPreviewResponse:
        """Dry-run a safe JSONPath mapping against sample JSON or CSV data (no persistence or network)."""
        if principal.role not in (Role.PLATFORM_ADMIN, Role.TENANT_ADMIN, Role.ANALYST):
            raise AuthorizationError(
                "Only administrators or analysts may preview connector mappings."
            )
        result = preview_generic_mapping(
            mapping=payload.mapping,
            sample_payload=payload.sample_payload,
            payload_format=payload.payload_format,
            csv_delimiter=payload.csv_delimiter,
        )
        return GenericMappingPreviewResponse(**result)

    async def list_mapping_templates(
        self,
        *,
        principal: Principal,
        mode_filter: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> MappingTemplateListResponse:
        rows, total, has_more = await self._repo.list_mapping_templates(
            tenant_id=principal.tenant_id,
            mode_filter=mode_filter,
            limit=limit,
            cursor=cursor,
        )
        next_cursor = (
            encode_cursor(
                sort_by="created_at",
                sort_dir="desc",
                sort_value=rows[-1].created_at,
                item_id=rows[-1].id,
            )
            if has_more and rows
            else None
        )
        return MappingTemplateListResponse(
            items=[_template_to_response(row) for row in rows],
            total=total,
            limit=limit,
            next_cursor=next_cursor,
            has_more=has_more,
        )

    async def create_mapping_template(
        self,
        *,
        payload: MappingTemplateCreateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> MappingTemplateResponse:
        self._require_admin_role(principal)
        validated_def = self._validate_template_definition(payload.mode, payload.definition)
        existing = await self._repo.get_mapping_template_by_name(
            tenant_id=principal.tenant_id,
            name=payload.name,
        )
        if existing is not None:
            raise ConflictError(f"Mapping template '{payload.name}' already exists in this tenant.")
        template = await self._repo.create_mapping_template(
            tenant_id=principal.tenant_id,
            name=payload.name,
            description=payload.description,
            mode=payload.mode,
            vendor_hint=payload.vendor_hint,
            schema_version="1.0",
            definition=validated_def,
            created_by_user_id=principal.user_id,
        )
        await self._audit(
            principal=principal,
            action="connector.template_created",
            resource_id=str(template.id),
            outcome="success",
            ip_address=ip_address,
            details={"name": template.name, "mode": template.mode},
        )
        return _template_to_response(template)

    async def export_mapping_template(
        self,
        *,
        template_id: UUID,
        principal: Principal,
    ) -> MappingTemplateExportResponse:
        template = await self._repo.get_mapping_template_by_id(
            tenant_id=principal.tenant_id,
            template_id=template_id,
        )
        if template is None:
            raise NotFoundError("Mapping template was not found.")
        return MappingTemplateExportResponse(
            schema_version=template.schema_version,
            exported_at=datetime.now(UTC),
            name=template.name,
            description=template.description,
            mode=template.mode,
            vendor_hint=template.vendor_hint,
            definition=redact_sensitive_dict(template.definition or {}),
        )

    async def import_mapping_template(
        self,
        *,
        payload: MappingTemplateImportRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> MappingTemplateResponse:
        self._require_admin_role(principal)
        validated_def = self._validate_template_definition(payload.mode, payload.definition)
        existing = await self._repo.get_mapping_template_by_name(
            tenant_id=principal.tenant_id,
            name=payload.name,
        )
        if existing is not None:
            raise ConflictError(f"Mapping template '{payload.name}' already exists in this tenant.")
        template = await self._repo.create_mapping_template(
            tenant_id=principal.tenant_id,
            name=payload.name,
            description=payload.description,
            mode=payload.mode,
            vendor_hint=payload.vendor_hint,
            schema_version=payload.schema_version,
            definition=validated_def,
            created_by_user_id=principal.user_id,
        )
        await self._audit(
            principal=principal,
            action="connector.template_imported",
            resource_id=str(template.id),
            outcome="success",
            ip_address=ip_address,
            details={
                "name": template.name,
                "mode": template.mode,
                "schema_version": template.schema_version,
            },
        )
        return _template_to_response(template)

    async def delete_mapping_template(
        self,
        *,
        template_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> None:
        self._require_admin_role(principal)
        deleted = await self._repo.delete_mapping_template(
            tenant_id=principal.tenant_id,
            template_id=template_id,
        )
        if not deleted:
            raise NotFoundError("Mapping template was not found.")
        await self._audit(
            principal=principal,
            action="connector.template_deleted",
            resource_id=str(template_id),
            outcome="success",
            ip_address=ip_address,
            details={},
        )

    async def ingest_generic_webhook(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        raw_body: bytes,
        timestamp_header: str | None,
        signature_header: str | None,
        ip_address: str | None = None,
        now_epoch: float | None = None,
    ) -> GenericWebhookResponse:
        """Verify HMAC-SHA256 signed generic webhook payload and normalize records via safe JSONPath."""
        connector = await self._repo.get_connector_by_id(
            tenant_id=tenant_id,
            connector_id=connector_id,
        )
        if connector is None or connector.type != GenericConnector.connector_type:
            raise NotFoundError("Generic connector was not found for this tenant.")

        if connector.status == ConnectorStatus.DISABLED.value:
            raise ConflictError("Connector is disabled and cannot accept webhook deliveries.")

        cfg = connector.config or {}
        if str(cfg.get("mode") or "").strip().lower() != GENERIC_MODE_WEBHOOK:
            raise ConflictError("This generic connector is not configured in 'webhook' mode.")

        credentials = self._encryption.decrypt_dict(
            connector.credentials_encrypted,
            tenant_id=str(tenant_id),
        )
        webhook_secret = str(credentials.get("webhook_secret") or "").strip()
        if len(webhook_secret) < 24:
            await self._audit_webhook(
                tenant_id=tenant_id,
                connector_id=connector.id,
                action="connector.webhook_rejected",
                outcome="failure",
                ip_address=ip_address,
                details={"reason": "webhook_secret_not_configured", "connector_type": "generic"},
                actor_email="generic-webhook@system.kavach",
            )
            raise AuthorizationError("Webhook secret is not configured for this generic connector.")

        ts_clean = (timestamp_header or "").strip()
        sig_clean = (signature_header or "").strip()
        if not ts_clean or not sig_clean:
            await self._audit_webhook(
                tenant_id=tenant_id,
                connector_id=connector.id,
                action="connector.webhook_rejected",
                outcome="failure",
                ip_address=ip_address,
                details={"reason": "missing_signature_headers", "connector_type": "generic"},
                actor_email="generic-webhook@system.kavach",
            )
            raise AuthenticationError(
                "Missing required X-Kavach-Timestamp or X-Kavach-Signature webhook headers."
            )

        try:
            ts_int = int(ts_clean)
        except ValueError as exc:
            raise AuthenticationError("Invalid X-Kavach-Timestamp header.") from exc

        current_epoch = now_epoch if now_epoch is not None else time.time()
        if abs(current_epoch - ts_int) > WEBHOOK_MAX_CLOCK_SKEW_SECONDS:
            await self._audit_webhook(
                tenant_id=tenant_id,
                connector_id=connector.id,
                action="connector.webhook_rejected",
                outcome="failure",
                ip_address=ip_address,
                details={"reason": "timestamp_outside_replay_window", "connector_type": "generic"},
                actor_email="generic-webhook@system.kavach",
            )
            raise AuthenticationError(
                "Webhook timestamp is outside the allowed 5-minute replay window."
            )

        expected_sig = compute_aws_inspector_webhook_signature(
            secret=webhook_secret,
            timestamp=ts_clean,
            raw_body=raw_body,
        )
        if not hmac.compare_digest(sig_clean, expected_sig):
            await self._audit_webhook(
                tenant_id=tenant_id,
                connector_id=connector.id,
                action="connector.webhook_rejected",
                outcome="failure",
                ip_address=ip_address,
                details={"reason": "invalid_signature", "connector_type": "generic"},
                actor_email="generic-webhook@system.kavach",
            )
            raise AuthenticationError("Webhook HMAC signature verification failed.")

        try:
            parsed_body = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ConnectorError(
                "Generic webhook body must be valid UTF-8 JSON.",
                code=ErrorCode.VALIDATION_ERROR,
                status_code=400,
            ) from exc

        validated_mapping = validate_generic_mapping_config(cfg.get("mapping"))
        records = extract_records_from_json(parsed_body, validated_mapping["records_path"])
        if not records:
            raise ConnectorError(
                "Webhook JSON payload did not yield any records matching mapping.records_path.",
                code=ErrorCode.VALIDATION_ERROR,
                status_code=400,
            )

        new_count = 0
        updated_count = 0
        closed_count = 0
        failed_count = 0
        errors: list[str] = []
        hashes: list[str] = []

        for idx, rec in enumerate(records[:500]):
            try:
                normalized = normalize_generic_record(
                    rec,
                    validated_mapping=validated_mapping,
                    source_prefix="generic",
                )
                asset = await self._repo.resolve_or_create_asset(
                    tenant_id=tenant_id,
                    owner_group_id=connector.owner_group_id,
                    source=connector.type,
                    normalized_asset=normalized.asset,
                )
                outcome = await self._repo.upsert_normalized_finding(
                    tenant_id=tenant_id,
                    connector_id=connector.id,
                    source=connector.type,
                    asset=asset,
                    normalized=normalized,
                )
                hashes.append(normalized.payload_sha256)
                if outcome == "new":
                    new_count += 1
                elif outcome == "closed":
                    closed_count += 1
                else:
                    updated_count += 1
            except Exception as exc:
                failed_count += 1
                errors.append(f"record[{idx}]: {exc}")

        now = datetime.now(UTC)
        batch_sha = compute_payload_sha256({"connector_id": str(connector.id), "hashes": hashes})
        connector.last_success_at = now
        connector.last_error = "; ".join(errors[:3]) if errors else None
        if connector.status == ConnectorStatus.ERROR.value and not errors:
            connector.status = ConnectorStatus.ACTIVE.value
        await self._repo.save_connector(connector)

        await self._audit_webhook(
            tenant_id=tenant_id,
            connector_id=connector.id,
            action="connector.webhook_ingested",
            outcome="success",
            ip_address=ip_address,
            details={
                "connector_type": connector.type,
                "ingested_count": new_count + updated_count + closed_count,
                "new_count": new_count,
                "updated_count": updated_count,
                "closed_count": closed_count,
                "failed_count": failed_count,
                "payload_sha256": batch_sha,
            },
            actor_email="generic-webhook@system.kavach",
        )
        return GenericWebhookResponse(
            connector_id=connector.id,
            tenant_id=tenant_id,
            ingested_count=new_count + updated_count + closed_count,
            new_count=new_count,
            updated_count=updated_count,
            closed_count=closed_count,
            failed_count=failed_count,
            errors=errors[:10],
            payload_sha256=batch_sha,
            received_at=now,
        )

    # --- Internal Authorization & Audit Helpers ---

    @staticmethod
    def _require_admin_role(principal: Principal) -> None:
        if principal.role not in (Role.PLATFORM_ADMIN, Role.TENANT_ADMIN):
            raise AuthorizationError(
                "Only tenant or platform administrators may manage connectors."
            )

    @staticmethod
    def _validate_required_credentials(
        required_fields: tuple[str, ...],
        credentials: dict[str, Any],
    ) -> None:
        missing = [
            field for field in required_fields if not str(credentials.get(field, "")).strip()
        ]
        if missing:
            raise ConnectorError(
                f"Missing required credential fields: {', '.join(missing)}.",
                code=ErrorCode.CONNECTOR_AUTH_FAILED,
                status_code=400,
            )

    async def _load_connector_authorized(
        self,
        *,
        connector_id: UUID,
        principal: Principal,
        action: str,
        ip_address: str | None,
    ) -> Connector:
        connector = await self._repo.get_connector_by_id(
            tenant_id=principal.tenant_id,
            connector_id=connector_id,
        )
        if connector is None:
            raise NotFoundError("Connector was not found.")
        await enforce_object_access_with_audit(
            principal=principal,
            resource=connector,
            target_type="connector",
            target_id=str(connector.id),
            record_denial=self._audit_repo.create_event,
            ip_address=ip_address,
        )
        return connector

    async def _audit(
        self,
        *,
        principal: Principal,
        action: str,
        resource_id: str,
        outcome: str,
        ip_address: str | None,
        details: dict[str, Any],
    ) -> None:
        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.audit_actor_user_id,
            actor_email=principal.email,
            action=action,
            target_type="connector",
            target_id=resource_id,
            outcome=outcome,
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details=redact_sensitive_dict(details),
        )

    async def _audit_webhook(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        action: str,
        outcome: str,
        ip_address: str | None,
        details: dict[str, Any],
        actor_email: str = "aws-eventbridge-webhook@system.kavach",
    ) -> None:
        await self._audit_repo.create_event(
            tenant_id=tenant_id,
            actor_user_id=None,
            actor_email=actor_email,
            action=action,
            target_type="connector",
            target_id=str(connector_id),
            outcome=outcome,
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details=redact_sensitive_dict(details),
        )
