from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import secrets
import time
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any
from uuid import UUID

if TYPE_CHECKING:
    from app.services.agentless_service import AgentlessService

from app.connectors.base import (
    NormalizedAsset,
    NormalizedAssetIdentifier,
    NormalizedFinding,
    compute_payload_sha256,
)
from app.core.config import Settings
from app.core.encryption import CredentialEncryptionService, redact_sensitive_dict
from app.core.errors import (
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    ErrorCode,
    KavachError,
    NotFoundError,
)
from app.core.logging import request_id_ctx
from app.core.pagination import encode_cursor
from app.core.rate_limit import AuthRateLimiter
from app.core.security import Principal, Role, enforce_object_access_with_audit
from app.models.collector import Collector, CollectorBatchType, CollectorStatus
from app.repositories.audit_repository import AuditRepository
from app.repositories.collector_repository import CollectorRepository
from app.repositories.connector_repository import ConnectorRepository
from app.repositories.iam_repository import IamRepository
from app.schemas.agentless import (
    CollectorJobResultRequest,
    CollectorJobResultResponse,
    CollectorPollJobsResponse,
)
from app.schemas.collector import (
    CollectorAlertListResponse,
    CollectorBatchIngestRequest,
    CollectorBatchIngestResponse,
    CollectorCreateRequest,
    CollectorCreateResponse,
    CollectorEnrollRequest,
    CollectorEnrollResponse,
    CollectorHeartbeatRequest,
    CollectorHeartbeatResponse,
    CollectorListResponse,
    CollectorOfflineAlert,
    CollectorResponse,
    CollectorRotateResponse,
    CollectorScanIngestRequest,
    CollectorScanIngestResponse,
    CollectorUpdateRequest,
    SignedCollectorConfigEnvelope,
    validate_idempotency_key,
)
from app.services.scan_service import ScanService

logger = logging.getLogger("kavach.services.collectors")

COLLECTOR_MAX_CLOCK_SKEW_SECONDS: int = 300
COLLECTOR_ROTATION_WINDOW_DAYS: int = 5


def hash_collector_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def compute_collector_request_signature(
    *,
    signing_secret: str,
    timestamp: str,
    idempotency_key: str,
    raw_body: bytes,
) -> str:
    """Compute ``sha256=<hex>`` HMAC over ``f"{timestamp}.{idempotency_key}." + raw_body``."""
    prefix = f"{timestamp}.{idempotency_key}.".encode()
    digest = hmac.new(signing_secret.encode("utf-8"), prefix + raw_body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def derive_collector_config_key(
    *,
    master_key: str,
    tenant_id: UUID,
    collector_id: UUID,
) -> str:
    """Derive a per-collector HMAC key so compromising one collector never exposes the server master key."""
    return hmac.new(
        master_key.encode("utf-8"),
        f"kavach-collector-config-v1:{tenant_id}:{collector_id}".encode(),
        hashlib.sha256,
    ).hexdigest()


def canonicalize_signed_config_payload(
    *,
    collector_id: UUID,
    tenant_id: UUID,
    config_version: int,
    issued_at_iso: str,
    config: dict[str, Any],
) -> bytes:
    payload = {
        "collector_id": str(collector_id),
        "tenant_id": str(tenant_id),
        "config_version": int(config_version),
        "issued_at": issued_at_iso,
        "config": config,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_collector_config(
    *,
    config_verification_key: str,
    collector_id: UUID,
    tenant_id: UUID,
    config_version: int,
    config: dict[str, Any],
    issued_at: datetime | None = None,
) -> SignedCollectorConfigEnvelope:
    issued = (issued_at or datetime.now(UTC)).replace(microsecond=0)
    issued_iso = issued.isoformat()
    canonical = canonicalize_signed_config_payload(
        collector_id=collector_id,
        tenant_id=tenant_id,
        config_version=config_version,
        issued_at_iso=issued_iso,
        config=config,
    )
    sig = hmac.new(config_verification_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return SignedCollectorConfigEnvelope(
        collector_id=collector_id,
        tenant_id=tenant_id,
        config_version=config_version,
        issued_at=issued,
        config=dict(config),
        algorithm="hmac-sha256",
        signature=f"sha256={sig}",
    )


def _sanitize_host_info(raw: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    allowed_keys = {"hostname", "os", "platform", "arch", "python_version", "container_id"}
    sanitized: dict[str, Any] = {}
    for key, value in raw.items():
        if key in allowed_keys and value is not None:
            sanitized[key] = str(value).strip()[:160]
    return sanitized


class CollectorService:
    """Lifecycle, enrollment, credential rotation, signed config, and signed ingest for Kavach Collectors."""

    def __init__(
        self,
        *,
        collector_repo: CollectorRepository,
        connector_repo: ConnectorRepository,
        iam_repo: IamRepository,
        audit_repo: AuditRepository,
        encryption_service: CredentialEncryptionService,
        rate_limiter: AuthRateLimiter,
        settings: Settings,
        scan_service: ScanService | None = None,
        agentless_service: AgentlessService | None = None,
    ) -> None:
        self._repo = collector_repo
        self._connector_repo = connector_repo
        self._iam_repo = iam_repo
        self._audit_repo = audit_repo
        self._encryption = encryption_service
        self._rate_limiter = rate_limiter
        self._settings = settings
        self._scan_service = scan_service
        self._agentless_service = agentless_service

    # --- Admin / Tenant-Scoped Operations ---

    async def list_collectors(
        self,
        *,
        principal: Principal,
        status_filter: CollectorStatus | None = None,
        limit: int = 25,
        cursor: str | None = None,
        now: datetime | None = None,
    ) -> CollectorListResponse:
        allowed_groups = None if principal.has_tenant_wide_read else set(principal.group_ids)
        rows, total, has_more = await self._repo.list_collectors(
            tenant_id=principal.tenant_id,
            allowed_group_ids=allowed_groups,
            status_filter=status_filter,
            limit=limit,
            cursor=cursor,
        )
        current_time = now or datetime.now(UTC)
        items: list[CollectorResponse] = []
        offline_count = 0
        for row in rows:
            await self._sync_offline_state_if_needed(row, now=current_time)
            resp = self._to_response(row, now=current_time)
            if resp.is_offline:
                offline_count += 1
            items.append(resp)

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
        return CollectorListResponse(
            items=items,
            total=total,
            limit=limit,
            next_cursor=next_cursor,
            has_more=has_more,
            offline_count=offline_count,
        )

    async def get_collector(
        self,
        *,
        collector_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
        now: datetime | None = None,
    ) -> CollectorResponse:
        collector = await self._load_authorized(
            collector_id=collector_id,
            principal=principal,
            ip_address=ip_address,
        )
        current_time = now or datetime.now(UTC)
        await self._sync_offline_state_if_needed(collector, now=current_time)
        return self._to_response(collector, now=current_time)

    async def create_collector(
        self,
        *,
        payload: CollectorCreateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> CollectorCreateResponse:
        self._require_admin(principal)
        group = await self._iam_repo.get_group_by_id(
            tenant_id=principal.tenant_id,
            group_id=payload.owner_group_id,
        )
        if group is None:
            raise NotFoundError("Owner group was not found in the active tenant.")

        existing = await self._repo.get_by_name(tenant_id=principal.tenant_id, name=payload.name)
        if existing is not None:
            raise ConflictError(
                f"A collector named '{payload.name}' already exists in this tenant."
            )

        now = datetime.now(UTC)
        enrollment_token = f"kvc_enroll_{secrets.token_urlsafe(36)}"
        token_expires_at = now + timedelta(hours=self._settings.collector_enrollment_ttl_hours)

        collector = await self._repo.create_collector(
            tenant_id=principal.tenant_id,
            owner_group_id=payload.owner_group_id,
            name=payload.name,
            config=payload.config.model_dump(mode="json"),
            enrollment_token_hash=hash_collector_secret(enrollment_token),
            enrollment_token_expires_at=token_expires_at,
            rate_limit_per_minute=payload.rate_limit_per_minute,
            mtls_cert_sha256=payload.mtls_cert_sha256,
            created_by_user_id=principal.user_id,
        )
        await self._audit_admin(
            principal=principal,
            action="collector.created",
            collector_id=collector.id,
            outcome="success",
            ip_address=ip_address,
            details={
                "name": collector.name,
                "owner_group_id": str(collector.owner_group_id),
                "rate_limit_per_minute": collector.rate_limit_per_minute,
                "mtls_required": bool(collector.mtls_cert_sha256),
            },
        )
        return CollectorCreateResponse(
            collector=self._to_response(collector, now=now),
            enrollment_token=enrollment_token,
            enrollment_token_expires_at=token_expires_at,
        )

    async def update_collector(
        self,
        *,
        collector_id: UUID,
        payload: CollectorUpdateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> CollectorResponse:
        self._require_admin(principal)
        collector = await self._load_authorized(
            collector_id=collector_id,
            principal=principal,
            ip_address=ip_address,
        )
        if collector.status == CollectorStatus.REVOKED.value:
            raise ConflictError("Revoked collectors cannot be modified.")

        changed_fields: list[str] = []
        if payload.name is not None and payload.name != collector.name:
            dup = await self._repo.get_by_name(tenant_id=principal.tenant_id, name=payload.name)
            if dup is not None and dup.id != collector.id:
                raise ConflictError(f"A collector named '{payload.name}' already exists.")
            collector.name = payload.name
            changed_fields.append("name")

        if payload.rate_limit_per_minute is not None:
            collector.rate_limit_per_minute = payload.rate_limit_per_minute
            changed_fields.append("rate_limit_per_minute")

        if payload.clear_mtls_pin:
            collector.mtls_cert_sha256 = None
            changed_fields.append("mtls_cert_sha256")
        elif payload.mtls_cert_sha256 is not None:
            collector.mtls_cert_sha256 = payload.mtls_cert_sha256
            changed_fields.append("mtls_cert_sha256")

        if payload.config is not None:
            collector.config = payload.config.model_dump(mode="json")
            collector.config_version = int(collector.config_version or 1) + 1
            changed_fields.append("config")

        await self._repo.save_collector(collector)
        await self._audit_admin(
            principal=principal,
            action="collector.updated",
            collector_id=collector.id,
            outcome="success",
            ip_address=ip_address,
            details={"changed_fields": changed_fields, "config_version": collector.config_version},
        )
        return self._to_response(collector)

    async def revoke_collector(
        self,
        *,
        collector_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> CollectorResponse:
        self._require_admin(principal)
        collector = await self._load_authorized(
            collector_id=collector_id,
            principal=principal,
            ip_address=ip_address,
        )
        now = datetime.now(UTC)
        collector.status = CollectorStatus.REVOKED.value
        collector.revoked_at = now
        collector.revoked_by_user_id = principal.user_id
        # Immediately invalidate one-time enrollment token AND all active/grace credentials
        collector.enrollment_token_hash = None
        collector.enrollment_token_expires_at = None
        collector.credential_hash = None
        collector.signing_secret_encrypted = None
        collector.previous_credential_hash = None
        collector.previous_signing_secret_encrypted = None
        collector.previous_credential_grace_until = None
        collector.offline_alerted_at = None

        await self._repo.save_collector(collector)
        await self._audit_admin(
            principal=principal,
            action="collector.revoked",
            collector_id=collector.id,
            outcome="success",
            ip_address=ip_address,
            details={"name": collector.name},
        )
        return self._to_response(collector, now=now)

    async def list_offline_alerts(
        self,
        *,
        principal: Principal,
        now: datetime | None = None,
    ) -> CollectorAlertListResponse:
        allowed_groups = None if principal.has_tenant_wide_read else set(principal.group_ids)
        rows = await self._repo.list_all_for_alerts(
            tenant_id=principal.tenant_id,
            allowed_group_ids=allowed_groups,
        )
        current_time = now or datetime.now(UTC)
        alerts: list[CollectorOfflineAlert] = []
        threshold = self._settings.collector_offline_threshold_seconds
        for row in rows:
            await self._sync_offline_state_if_needed(row, now=current_time)
            if self._is_collector_offline(row, now=current_time):
                last_hb = row.last_heartbeat or row.created_at
                offline_secs = max(0, int((current_time - last_hb).total_seconds()))
                alerts.append(
                    CollectorOfflineAlert(
                        collector_id=row.id,
                        tenant_id=row.tenant_id,
                        name=row.name,
                        version=row.version,
                        last_heartbeat=row.last_heartbeat,
                        offline_seconds=offline_secs,
                        offline_alerted_at=row.offline_alerted_at,
                        queue_depth=row.queue_depth,
                        message=(
                            f"Collector '{row.name}' has not reported a heartbeat for "
                            f"{offline_secs}s (threshold: {threshold}s)."
                        ),
                    )
                )
        return CollectorAlertListResponse(
            items=alerts,
            total=len(alerts),
            threshold_seconds=threshold,
        )

    # --- Machine-to-Machine Collector Endpoints ---

    async def enroll(
        self,
        *,
        payload: CollectorEnrollRequest,
        client_cert_sha256: str | None = None,
        proxy_auth_header: str | None = None,
        ip_address: str | None = None,
    ) -> CollectorEnrollResponse:
        token_hash = hash_collector_secret(payload.enrollment_token.strip())
        collector = await self._repo.get_by_enrollment_token_hash(token_hash)
        if collector is None:
            raise AuthenticationError(
                "Enrollment token is invalid, expired, or has already been used.",
                code=ErrorCode.COLLECTOR_ENROLLMENT_INVALID,
            )

        # Immediately bind transaction RLS strictly to the collector's tenant
        await self._repo.bind_tenant_rls(collector.tenant_id)
        now = datetime.now(UTC)

        if collector.status == CollectorStatus.REVOKED.value:
            raise AuthenticationError(
                "Collector has been revoked and cannot be enrolled.",
                code=ErrorCode.COLLECTOR_REVOKED,
            )
        if collector.status != CollectorStatus.PENDING_ENROLLMENT.value:
            raise AuthenticationError(
                "Enrollment token has already been exchanged.",
                code=ErrorCode.COLLECTOR_ENROLLMENT_INVALID,
            )
        if (
            collector.enrollment_token_expires_at is None
            or collector.enrollment_token_expires_at <= now
        ):
            raise AuthenticationError(
                "Enrollment token has expired.",
                code=ErrorCode.COLLECTOR_ENROLLMENT_INVALID,
            )

        self._verify_optional_mtls(
            collector,
            client_cert_sha256,
            proxy_auth_header=proxy_auth_header,
        )

        credential_id = f"cred_{secrets.token_hex(8)}"
        api_key = f"kvc_key_{secrets.token_urlsafe(36)}"
        signing_secret = secrets.token_urlsafe(36)
        encrypted_secret, key_id = self._encryption.encrypt_dict(
            {"signing_secret": signing_secret},
            tenant_id=str(collector.tenant_id),
        )
        expires_at = now + timedelta(days=self._settings.collector_credential_ttl_days)

        # Consume one-time enrollment token atomically
        collector.enrollment_token_hash = None
        collector.enrollment_token_expires_at = None
        collector.credential_id = credential_id
        collector.credential_hash = hash_collector_secret(api_key)
        collector.signing_secret_encrypted = encrypted_secret
        collector.signing_secret_key_id = key_id
        collector.credential_expires_at = expires_at
        collector.status = CollectorStatus.ACTIVE.value
        collector.version = payload.version.strip()[:64]
        collector.host_info = _sanitize_host_info(payload.host_info)
        collector.last_heartbeat = now
        collector.offline_alerted_at = None

        await self._repo.save_collector(collector)
        await self._audit_collector(
            tenant_id=collector.tenant_id,
            collector_id=collector.id,
            action="collector.enrolled",
            outcome="success",
            ip_address=ip_address,
            details={
                "credential_id": credential_id,
                "version": collector.version,
                "mtls_verified": bool(collector.mtls_cert_sha256),
            },
        )

        config_key = self._config_key_for(collector)
        signed_config = sign_collector_config(
            config_verification_key=config_key,
            collector_id=collector.id,
            tenant_id=collector.tenant_id,
            config_version=collector.config_version,
            config=collector.config or {},
            issued_at=now,
        )
        return CollectorEnrollResponse(
            collector_id=collector.id,
            tenant_id=collector.tenant_id,
            name=collector.name,
            credential_id=credential_id,
            api_key=api_key,
            signing_secret=signing_secret,
            config_verification_key=config_key,
            credential_expires_at=expires_at,
            rate_limit_per_minute=collector.rate_limit_per_minute,
            signed_config=signed_config,
        )

    async def rotate_credentials(
        self,
        *,
        collector_id: UUID,
        authorization_header: str | None,
        timestamp_header: str | None,
        signature_header: str | None,
        raw_body: bytes,
        client_cert_sha256: str | None = None,
        proxy_auth_header: str | None = None,
        ip_address: str | None = None,
        now_epoch: float | None = None,
    ) -> CollectorRotateResponse:
        collector = await self._authenticate_signed_request(
            collector_id=collector_id,
            authorization_header=authorization_header,
            timestamp_header=timestamp_header,
            signature_header=signature_header,
            idempotency_key="",
            raw_body=raw_body,
            client_cert_sha256=client_cert_sha256,
            proxy_auth_header=proxy_auth_header,
            ip_address=ip_address,
            now_epoch=now_epoch,
            enforce_rate_limit=True,
        )
        now = datetime.now(UTC)
        grace_until = (
            now + timedelta(minutes=self._settings.collector_rotation_grace_minutes)
            if self._settings.collector_rotation_grace_minutes > 0
            else None
        )

        collector.previous_credential_hash = collector.credential_hash
        collector.previous_signing_secret_encrypted = collector.signing_secret_encrypted
        collector.previous_credential_grace_until = grace_until

        credential_id = f"cred_{secrets.token_hex(8)}"
        api_key = f"kvc_key_{secrets.token_urlsafe(36)}"
        signing_secret = secrets.token_urlsafe(36)
        encrypted_secret, key_id = self._encryption.encrypt_dict(
            {"signing_secret": signing_secret},
            tenant_id=str(collector.tenant_id),
        )
        expires_at = now + timedelta(days=self._settings.collector_credential_ttl_days)

        collector.credential_id = credential_id
        collector.credential_hash = hash_collector_secret(api_key)
        collector.signing_secret_encrypted = encrypted_secret
        collector.signing_secret_key_id = key_id
        collector.credential_expires_at = expires_at
        await self._repo.save_collector(collector)

        await self._audit_collector(
            tenant_id=collector.tenant_id,
            collector_id=collector.id,
            action="collector.credential_rotated",
            outcome="success",
            ip_address=ip_address,
            details={"credential_id": credential_id},
        )

        config_key = self._config_key_for(collector)
        signed_config = sign_collector_config(
            config_verification_key=config_key,
            collector_id=collector.id,
            tenant_id=collector.tenant_id,
            config_version=collector.config_version,
            config=collector.config or {},
            issued_at=now,
        )
        return CollectorRotateResponse(
            collector_id=collector.id,
            credential_id=credential_id,
            api_key=api_key,
            signing_secret=signing_secret,
            config_verification_key=config_key,
            credential_expires_at=expires_at,
            previous_credential_grace_until=grace_until,
            signed_config=signed_config,
        )

    async def record_heartbeat(
        self,
        *,
        collector_id: UUID,
        authorization_header: str | None,
        timestamp_header: str | None,
        signature_header: str | None,
        raw_body: bytes,
        client_cert_sha256: str | None = None,
        proxy_auth_header: str | None = None,
        ip_address: str | None = None,
        now_epoch: float | None = None,
    ) -> CollectorHeartbeatResponse:
        collector = await self._authenticate_signed_request(
            collector_id=collector_id,
            authorization_header=authorization_header,
            timestamp_header=timestamp_header,
            signature_header=signature_header,
            idempotency_key="",
            raw_body=raw_body,
            client_cert_sha256=client_cert_sha256,
            proxy_auth_header=proxy_auth_header,
            ip_address=ip_address,
            now_epoch=now_epoch,
            enforce_rate_limit=True,
        )

        try:
            payload = CollectorHeartbeatRequest.model_validate_json(raw_body)
        except Exception as exc:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message=f"Invalid heartbeat payload: {exc}",
                status_code=400,
            ) from exc

        now = datetime.now(UTC)
        was_offline = (
            collector.status == CollectorStatus.OFFLINE.value
            or collector.offline_alerted_at is not None
        )
        collector.status = CollectorStatus.ACTIVE.value
        collector.version = payload.version.strip()[:64]
        collector.host_info = _sanitize_host_info(payload.host_info)
        collector.queue_depth = payload.queue_depth
        collector.last_heartbeat = now
        collector.offline_alerted_at = None
        await self._repo.save_collector(collector)

        if was_offline:
            await self._audit_collector(
                tenant_id=collector.tenant_id,
                collector_id=collector.id,
                action="collector.recovered",
                outcome="success",
                ip_address=ip_address,
                details={"version": collector.version, "queue_depth": collector.queue_depth},
            )

        rotation_recommended = bool(
            collector.credential_expires_at is not None
            and collector.credential_expires_at - now
            <= timedelta(days=COLLECTOR_ROTATION_WINDOW_DAYS)
        )
        signed_config = sign_collector_config(
            config_verification_key=self._config_key_for(collector),
            collector_id=collector.id,
            tenant_id=collector.tenant_id,
            config_version=collector.config_version,
            config=collector.config or {},
            issued_at=now,
        )
        return CollectorHeartbeatResponse(
            collector_id=collector.id,
            status=CollectorStatus.ACTIVE,
            server_time=now,
            rotation_recommended=rotation_recommended,
            signed_config=signed_config,
        )

    async def ingest_signed_batch(
        self,
        *,
        collector_id: UUID,
        authorization_header: str | None,
        timestamp_header: str | None,
        signature_header: str | None,
        idempotency_key_header: str | None,
        raw_body: bytes,
        client_cert_sha256: str | None = None,
        proxy_auth_header: str | None = None,
        ip_address: str | None = None,
        now_epoch: float | None = None,
    ) -> CollectorBatchIngestResponse:
        try:
            idempotency_key = validate_idempotency_key(idempotency_key_header)
        except ValueError as exc:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message=str(exc),
                status_code=400,
            ) from exc

        collector = await self._authenticate_signed_request(
            collector_id=collector_id,
            authorization_header=authorization_header,
            timestamp_header=timestamp_header,
            signature_header=signature_header,
            idempotency_key=idempotency_key,
            raw_body=raw_body,
            client_cert_sha256=client_cert_sha256,
            proxy_auth_header=proxy_auth_header,
            ip_address=ip_address,
            now_epoch=now_epoch,
            enforce_rate_limit=True,
        )

        payload_sha = hashlib.sha256(raw_body).hexdigest()
        existing_batch = await self._repo.get_batch_by_idempotency_key(
            tenant_id=collector.tenant_id,
            collector_id=collector.id,
            idempotency_key=idempotency_key,
        )
        if existing_batch is not None:
            if not hmac.compare_digest(existing_batch.payload_sha256, payload_sha):
                await self._audit_collector(
                    tenant_id=collector.tenant_id,
                    collector_id=collector.id,
                    action="collector.batch_conflict",
                    outcome="failure",
                    ip_address=ip_address,
                    details={
                        "idempotency_key": idempotency_key,
                        "reason": "payload_hash_mismatch",
                    },
                )
                raise ConflictError(
                    "Idempotency-Key was already used with a different payload digest."
                )
            return CollectorBatchIngestResponse(
                batch_id=existing_batch.id,
                collector_id=collector.id,
                tenant_id=collector.tenant_id,
                idempotency_key=idempotency_key,
                replayed=True,
                batch_type=CollectorBatchType(existing_batch.batch_type),
                new_count=existing_batch.new_count,
                updated_count=existing_batch.updated_count,
                closed_count=existing_batch.closed_count,
                failed_count=existing_batch.failed_count,
                errors=[],
                payload_sha256=existing_batch.payload_sha256,
                received_at=existing_batch.received_at,
            )

        try:
            payload = CollectorBatchIngestRequest.model_validate_json(raw_body)
        except Exception as exc:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message=f"Invalid collector batch payload: {exc}",
                status_code=400,
            ) from exc

        now = datetime.now(UTC)
        source_label = f"collector:{payload.source}"[:64]
        new_count = 0
        updated_count = 0
        closed_count = 0
        failed_count = 0
        errors: list[str] = []

        for idx, item in enumerate(payload.findings):
            try:
                identifiers = tuple(
                    NormalizedAssetIdentifier(kind=ident.kind, value=ident.value)
                    for ident in item.asset.identifiers
                )
                normalized_asset = NormalizedAsset(
                    name=item.asset.name,
                    asset_type=item.asset.asset_type,
                    hostname=item.asset.hostname,
                    ip_address=item.asset.ip,
                    environment=item.asset.environment,
                    criticality=item.asset.criticality,
                    tags=tuple(item.asset.tags.items()),
                    identifiers=identifiers,
                )
                item_hash = compute_payload_sha256(item.model_dump(mode="json"))
                normalized_finding = NormalizedFinding(
                    source_finding_id=item.source_finding_id,
                    title=item.title,
                    severity=item.severity,
                    source_severity=item.source_severity or item.severity.value,
                    state=item.state,
                    asset=normalized_asset,
                    cve_id=item.cve_ids[0] if item.cve_ids else None,
                    cve_list=tuple(item.cve_ids),
                    plugin_id=item.vulnerability_external_id,
                    cvss_score=item.cvss_score,
                    source_score=item.source_score,
                    description=item.description,
                    remediation=item.solution,
                    port=item.port,
                    protocol=item.protocol,
                    first_seen=item.first_seen or now,
                    last_seen=item.last_seen or now,
                    payload_sha256=item_hash,
                )
                asset = await self._connector_repo.resolve_or_create_asset(
                    tenant_id=collector.tenant_id,
                    owner_group_id=collector.owner_group_id,
                    source=source_label,
                    normalized_asset=normalized_asset,
                )
                outcome = await self._connector_repo.upsert_normalized_finding(
                    tenant_id=collector.tenant_id,
                    connector_id=None,
                    source=source_label,
                    asset=asset,
                    normalized=normalized_finding,
                )
                if outcome == "new":
                    new_count += 1
                elif outcome == "closed":
                    closed_count += 1
                else:
                    updated_count += 1
            except Exception as exc:
                failed_count += 1
                errors.append(f"finding[{idx}]: {exc}")

        batch = await self._repo.create_batch(
            tenant_id=collector.tenant_id,
            collector_id=collector.id,
            idempotency_key=idempotency_key,
            batch_type=CollectorBatchType.FINDINGS.value,
            payload_sha256=payload_sha,
            source=source_label,
            new_count=new_count,
            updated_count=updated_count,
            closed_count=closed_count,
            failed_count=failed_count,
            received_at=now,
        )

        collector.last_heartbeat = now
        collector.status = CollectorStatus.ACTIVE.value
        collector.offline_alerted_at = None
        await self._repo.save_collector(collector)

        await self._audit_collector(
            tenant_id=collector.tenant_id,
            collector_id=collector.id,
            action="collector.batch_ingested",
            outcome="success",
            ip_address=ip_address,
            details={
                "batch_id": str(batch.id),
                "idempotency_key": idempotency_key,
                "source": source_label,
                "new_count": new_count,
                "updated_count": updated_count,
                "closed_count": closed_count,
                "failed_count": failed_count,
                "payload_sha256": payload_sha,
            },
        )
        return CollectorBatchIngestResponse(
            batch_id=batch.id,
            collector_id=collector.id,
            tenant_id=collector.tenant_id,
            idempotency_key=idempotency_key,
            replayed=False,
            batch_type=CollectorBatchType.FINDINGS,
            new_count=new_count,
            updated_count=updated_count,
            closed_count=closed_count,
            failed_count=failed_count,
            errors=errors[:10],
            payload_sha256=payload_sha,
            received_at=now,
        )

    async def ingest_signed_scan(
        self,
        *,
        collector_id: UUID,
        authorization_header: str | None,
        timestamp_header: str | None,
        signature_header: str | None,
        idempotency_key_header: str | None,
        raw_body: bytes,
        client_cert_sha256: str | None = None,
        proxy_auth_header: str | None = None,
        ip_address: str | None = None,
        now_epoch: float | None = None,
    ) -> CollectorScanIngestResponse:
        try:
            idempotency_key = validate_idempotency_key(idempotency_key_header)
        except ValueError as exc:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message=str(exc),
                status_code=400,
            ) from exc

        collector = await self._authenticate_signed_request(
            collector_id=collector_id,
            authorization_header=authorization_header,
            timestamp_header=timestamp_header,
            signature_header=signature_header,
            idempotency_key=idempotency_key,
            raw_body=raw_body,
            client_cert_sha256=client_cert_sha256,
            proxy_auth_header=proxy_auth_header,
            ip_address=ip_address,
            now_epoch=now_epoch,
            enforce_rate_limit=True,
        )

        payload_sha = hashlib.sha256(raw_body).hexdigest()
        existing_batch = await self._repo.get_batch_by_idempotency_key(
            tenant_id=collector.tenant_id,
            collector_id=collector.id,
            idempotency_key=idempotency_key,
        )
        try:
            payload = CollectorScanIngestRequest.model_validate_json(raw_body)
        except Exception as exc:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message=f"Invalid collector scan payload: {exc}",
                status_code=400,
            ) from exc

        if existing_batch is not None:
            if not hmac.compare_digest(existing_batch.payload_sha256, payload_sha):
                raise ConflictError(
                    "Idempotency-Key was already used with a different scan payload."
                )
            return CollectorScanIngestResponse(
                batch_id=existing_batch.id,
                collector_id=collector.id,
                tenant_id=collector.tenant_id,
                idempotency_key=idempotency_key,
                replayed=True,
                scan_id=existing_batch.scan_id,
                scanner=payload.scanner,
                filename=payload.filename,
                new_count=existing_batch.new_count,
                updated_count=existing_batch.updated_count,
                closed_count=existing_batch.closed_count,
                failed_count=existing_batch.failed_count,
                payload_sha256=existing_batch.payload_sha256,
                received_at=existing_batch.received_at,
            )

        if self._scan_service is None:
            raise KavachError(
                code=ErrorCode.SERVICE_UNAVAILABLE,
                message="Scan ingestion pipeline is not attached to collector service.",
                status_code=503,
            )

        try:
            raw_scan_bytes = base64.b64decode(payload.content_base64, validate=True)
        except Exception as exc:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message="content_base64 must be valid base64-encoded scan file bytes.",
                status_code=400,
            ) from exc

        # Synthetic collector principal scoped strictly to the collector's tenant & owner_group_id
        collector_principal = Principal(
            user_id=collector.created_by_user_id or collector.id,
            tenant_id=collector.tenant_id,
            email=f"collector+{collector.id}@system.kavach",
            role=Role.ANALYST,
            group_ids=(collector.owner_group_id,),
        )
        scan_result = await self._scan_service.upload_scan(
            filename=payload.filename,
            raw_bytes=raw_scan_bytes,
            scanner=payload.scanner,
            scan_type=payload.scan_type,
            owner_team_id=collector.owner_group_id,
            default_environment=payload.default_environment,
            principal=collector_principal,
            ip_address=ip_address,
        )

        now = datetime.now(UTC)
        batch = await self._repo.create_batch(
            tenant_id=collector.tenant_id,
            collector_id=collector.id,
            idempotency_key=idempotency_key,
            batch_type=CollectorBatchType.SCAN_FILE.value,
            payload_sha256=payload_sha,
            source=f"collector:{payload.scanner.value}",
            new_count=scan_result.new_count,
            updated_count=scan_result.updated_count,
            closed_count=scan_result.possibly_fixed_count,
            failed_count=scan_result.failed_count,
            scan_id=scan_result.id,
            received_at=now,
        )

        collector.last_heartbeat = now
        collector.status = CollectorStatus.ACTIVE.value
        collector.offline_alerted_at = None
        await self._repo.save_collector(collector)

        await self._audit_collector(
            tenant_id=collector.tenant_id,
            collector_id=collector.id,
            action="collector.scan_ingested",
            outcome="success",
            ip_address=ip_address,
            details={
                "batch_id": str(batch.id),
                "scan_id": str(scan_result.id),
                "scanner": payload.scanner.value,
                "filename": payload.filename,
                "idempotency_key": idempotency_key,
                "payload_sha256": payload_sha,
            },
        )
        return CollectorScanIngestResponse(
            batch_id=batch.id,
            collector_id=collector.id,
            tenant_id=collector.tenant_id,
            idempotency_key=idempotency_key,
            replayed=False,
            scan_id=scan_result.id,
            scanner=payload.scanner,
            filename=payload.filename,
            new_count=scan_result.new_count,
            updated_count=scan_result.updated_count,
            closed_count=scan_result.possibly_fixed_count,
            failed_count=scan_result.failed_count,
            payload_sha256=payload_sha,
            received_at=now,
        )

    async def poll_agentless_jobs(
        self,
        *,
        collector_id: UUID,
        authorization_header: str | None,
        timestamp_header: str | None,
        signature_header: str | None,
        raw_body: bytes,
        client_cert_sha256: str | None = None,
        proxy_auth_header: str | None = None,
        ip_address: str | None = None,
        now_epoch: float | None = None,
    ) -> CollectorPollJobsResponse:
        collector = await self._authenticate_signed_request(
            collector_id=collector_id,
            authorization_header=authorization_header,
            timestamp_header=timestamp_header,
            signature_header=signature_header,
            idempotency_key="",
            raw_body=raw_body,
            client_cert_sha256=client_cert_sha256,
            proxy_auth_header=proxy_auth_header,
            ip_address=ip_address,
            now_epoch=now_epoch,
            enforce_rate_limit=True,
        )
        if self._agentless_service is None:
            raise KavachError(
                code=ErrorCode.SERVICE_UNAVAILABLE,
                message="Agentless scanning orchestration is not attached to collector service.",
                status_code=503,
            )
        return await self._agentless_service.poll_collector_jobs(
            tenant_id=collector.tenant_id,
            collector_id=collector.id,
        )

    async def submit_agentless_job_result(
        self,
        *,
        collector_id: UUID,
        job_id: UUID,
        authorization_header: str | None,
        timestamp_header: str | None,
        signature_header: str | None,
        idempotency_key_header: str | None,
        raw_body: bytes,
        client_cert_sha256: str | None = None,
        proxy_auth_header: str | None = None,
        ip_address: str | None = None,
        now_epoch: float | None = None,
    ) -> CollectorJobResultResponse:
        idempotency_key = ""
        if idempotency_key_header:
            try:
                idempotency_key = validate_idempotency_key(idempotency_key_header)
            except ValueError as exc:
                raise KavachError(
                    code=ErrorCode.VALIDATION_ERROR,
                    message=str(exc),
                    status_code=400,
                ) from exc

        collector = await self._authenticate_signed_request(
            collector_id=collector_id,
            authorization_header=authorization_header,
            timestamp_header=timestamp_header,
            signature_header=signature_header,
            idempotency_key=idempotency_key,
            raw_body=raw_body,
            client_cert_sha256=client_cert_sha256,
            proxy_auth_header=proxy_auth_header,
            ip_address=ip_address,
            now_epoch=now_epoch,
            enforce_rate_limit=True,
        )
        if self._agentless_service is None:
            raise KavachError(
                code=ErrorCode.SERVICE_UNAVAILABLE,
                message="Agentless scanning orchestration is not attached to collector service.",
                status_code=503,
            )
        try:
            payload = CollectorJobResultRequest.model_validate_json(raw_body)
        except Exception as exc:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message=f"Invalid collector job result payload: {exc}",
                status_code=400,
            ) from exc

        return await self._agentless_service.submit_collector_job_result(
            tenant_id=collector.tenant_id,
            collector_id=collector.id,
            collector_owner_group_id=collector.owner_group_id,
            collector_created_by_user_id=collector.created_by_user_id,
            job_id=job_id,
            payload=payload,
            ip_address=ip_address,
        )

    # --- Internal Auth, Signature, Offline Alert & Helper Methods ---

    async def _authenticate_signed_request(
        self,
        *,
        collector_id: UUID,
        authorization_header: str | None,
        timestamp_header: str | None,
        signature_header: str | None,
        idempotency_key: str,
        raw_body: bytes,
        client_cert_sha256: str | None,
        ip_address: str | None,
        now_epoch: float | None,
        enforce_rate_limit: bool,
        proxy_auth_header: str | None = None,
    ) -> Collector:
        collector = await self._repo.get_by_id_for_auth(collector_id)
        if collector is None:
            raise AuthenticationError("Unknown collector credentials.")

        # Bind transaction RLS strictly to the collector's tenant before any further checks or writes
        await self._repo.bind_tenant_rls(collector.tenant_id)

        if collector.status == CollectorStatus.REVOKED.value:
            await self._audit_collector(
                tenant_id=collector.tenant_id,
                collector_id=collector.id,
                action="collector.auth_rejected",
                outcome="failure",
                ip_address=ip_address,
                details={"reason": "revoked"},
            )
            raise AuthenticationError(
                "Collector has been revoked.",
                code=ErrorCode.COLLECTOR_REVOKED,
            )

        self._verify_optional_mtls(
            collector,
            client_cert_sha256,
            proxy_auth_header=proxy_auth_header,
        )

        token = self._extract_bearer_token(authorization_header)
        if not token:
            raise AuthenticationError("Missing Bearer collector API credential.")

        now = datetime.now(UTC)
        token_hash = hash_collector_secret(token)
        matched_secret_encrypted: str | None = None

        if collector.credential_hash and hmac.compare_digest(collector.credential_hash, token_hash):
            if (
                collector.credential_expires_at is not None
                and collector.credential_expires_at <= now
            ):
                raise AuthenticationError(
                    "Collector credential has expired; re-enroll or rotate credentials.",
                    code=ErrorCode.TOKEN_EXPIRED,
                )
            matched_secret_encrypted = collector.signing_secret_encrypted
        elif (
            collector.previous_credential_hash
            and collector.previous_credential_grace_until is not None
            and collector.previous_credential_grace_until > now
            and hmac.compare_digest(collector.previous_credential_hash, token_hash)
        ):
            matched_secret_encrypted = collector.previous_signing_secret_encrypted

        if not matched_secret_encrypted:
            await self._audit_collector(
                tenant_id=collector.tenant_id,
                collector_id=collector.id,
                action="collector.auth_rejected",
                outcome="failure",
                ip_address=ip_address,
                details={"reason": "invalid_api_key"},
            )
            raise AuthenticationError("Invalid collector API credential.")

        ts_clean = (timestamp_header or "").strip()
        sig_clean = (signature_header or "").strip()
        if not ts_clean or not sig_clean:
            raise AuthenticationError(
                "Missing required X-Kavach-Timestamp or X-Kavach-Signature headers.",
                code=ErrorCode.COLLECTOR_SIGNATURE_INVALID,
            )

        try:
            ts_int = int(ts_clean)
        except ValueError as exc:
            raise AuthenticationError(
                "Invalid X-Kavach-Timestamp header.",
                code=ErrorCode.COLLECTOR_SIGNATURE_INVALID,
            ) from exc

        current_epoch = now_epoch if now_epoch is not None else time.time()
        if abs(current_epoch - ts_int) > COLLECTOR_MAX_CLOCK_SKEW_SECONDS:
            await self._audit_collector(
                tenant_id=collector.tenant_id,
                collector_id=collector.id,
                action="collector.auth_rejected",
                outcome="failure",
                ip_address=ip_address,
                details={"reason": "timestamp_outside_window"},
            )
            raise AuthenticationError(
                "Collector request timestamp is outside the allowed 5-minute window.",
                code=ErrorCode.COLLECTOR_SIGNATURE_INVALID,
            )

        secret_dict = self._encryption.decrypt_dict(
            matched_secret_encrypted,
            tenant_id=str(collector.tenant_id),
        )
        signing_secret = str(secret_dict.get("signing_secret", ""))
        expected_sig = compute_collector_request_signature(
            signing_secret=signing_secret,
            timestamp=ts_clean,
            idempotency_key=idempotency_key,
            raw_body=raw_body,
        )
        if not hmac.compare_digest(sig_clean, expected_sig):
            await self._audit_collector(
                tenant_id=collector.tenant_id,
                collector_id=collector.id,
                action="collector.signature_invalid",
                outcome="failure",
                ip_address=ip_address,
                details={"reason": "hmac_mismatch"},
            )
            raise AuthenticationError(
                "Collector HMAC signature verification failed.",
                code=ErrorCode.COLLECTOR_SIGNATURE_INVALID,
            )

        if enforce_rate_limit:
            await self._rate_limiter.check(
                key=f"collector:{collector.id}",
                tenant_id=collector.tenant_id,
                max_requests=collector.rate_limit_per_minute,
                window_seconds=60,
            )

        return collector

    @staticmethod
    def _extract_bearer_token(header_value: str | None) -> str | None:
        if not header_value:
            return None
        parts = header_value.strip().split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        return parts[1].strip() or None

    def _verify_optional_mtls(
        self,
        collector: Collector,
        client_cert_sha256: str | None,
        proxy_auth_header: str | None = None,
    ) -> None:
        if not collector.mtls_cert_sha256:
            return
        if self._settings.trusted_mtls_proxy_secret is not None:
            expected_proxy = self._settings.trusted_mtls_proxy_secret.get_secret_value().strip()
            provided_proxy = (proxy_auth_header or "").strip()
            if not expected_proxy or not hmac.compare_digest(expected_proxy, provided_proxy):
                raise KavachError(
                    code=ErrorCode.COLLECTOR_MTLS_REQUIRED,
                    message="mTLS certificate header must originate from a verified TLS-terminating proxy.",
                    status_code=403,
                )
        provided = (client_cert_sha256 or "").strip().lower().replace(":", "")
        if not provided or not hmac.compare_digest(collector.mtls_cert_sha256, provided):
            raise KavachError(
                code=ErrorCode.COLLECTOR_MTLS_REQUIRED,
                message="Valid mTLS client certificate matching pinned SHA-256 fingerprint is required.",
                status_code=403,
            )

    def _config_key_for(self, collector: Collector) -> str:
        master = (
            self._settings.collector_config_signing_key.get_secret_value()
            if self._settings.collector_config_signing_key is not None
            else self._settings.secret_key.get_secret_value()
        )
        return derive_collector_config_key(
            master_key=master,
            tenant_id=collector.tenant_id,
            collector_id=collector.id,
        )

    def _is_collector_offline(self, collector: Collector, *, now: datetime) -> bool:
        if collector.status not in (CollectorStatus.ACTIVE.value, CollectorStatus.OFFLINE.value):
            return False
        if collector.last_heartbeat is None:
            return False
        elapsed = (now - collector.last_heartbeat).total_seconds()
        return elapsed > self._settings.collector_offline_threshold_seconds

    async def _sync_offline_state_if_needed(self, collector: Collector, *, now: datetime) -> None:
        if self._is_collector_offline(collector, now=now) and (
            collector.status != CollectorStatus.OFFLINE.value
            or collector.offline_alerted_at is None
        ):
            collector.status = CollectorStatus.OFFLINE.value
            if collector.offline_alerted_at is None:
                collector.offline_alerted_at = now
                await self._audit_collector(
                    tenant_id=collector.tenant_id,
                    collector_id=collector.id,
                    action="collector.offline_alert",
                    outcome="failure",
                    ip_address=None,
                    details={
                        "name": collector.name,
                        "last_heartbeat": (
                            collector.last_heartbeat.isoformat()
                            if collector.last_heartbeat
                            else None
                        ),
                        "threshold_seconds": self._settings.collector_offline_threshold_seconds,
                    },
                )
            await self._repo.save_collector(collector)

    def _to_response(
        self,
        collector: Collector,
        *,
        now: datetime | None = None,
    ) -> CollectorResponse:
        current_time = now or datetime.now(UTC)
        is_offline = self._is_collector_offline(collector, now=current_time)
        effective_status = (
            CollectorStatus.OFFLINE
            if is_offline and collector.status == CollectorStatus.ACTIVE.value
            else CollectorStatus(collector.status)
        )
        offline_since = (
            collector.last_heartbeat
            + timedelta(seconds=self._settings.collector_offline_threshold_seconds)
            if is_offline and collector.last_heartbeat is not None
            else None
        )
        return CollectorResponse(
            id=collector.id,
            tenant_id=collector.tenant_id,
            owner_group_id=collector.owner_group_id,
            name=collector.name,
            status=effective_status,
            version=collector.version,
            last_heartbeat=collector.last_heartbeat,
            host_info=dict(collector.host_info or {}),
            queue_depth=collector.queue_depth,
            config=redact_sensitive_dict(collector.config or {}),
            config_version=collector.config_version,
            credential_id=collector.credential_id,
            credential_expires_at=collector.credential_expires_at,
            enrollment_token_expires_at=collector.enrollment_token_expires_at,
            mtls_required=bool(collector.mtls_cert_sha256),
            mtls_cert_sha256=collector.mtls_cert_sha256,
            rate_limit_per_minute=collector.rate_limit_per_minute,
            is_offline=is_offline,
            offline_since=offline_since,
            offline_alerted_at=collector.offline_alerted_at,
            revoked_at=collector.revoked_at,
            created_by_user_id=collector.created_by_user_id,
            created_at=collector.created_at,
            updated_at=collector.updated_at,
        )

    @staticmethod
    def _require_admin(principal: Principal) -> None:
        if principal.role not in (Role.PLATFORM_ADMIN, Role.TENANT_ADMIN):
            raise AuthorizationError(
                "Only tenant or platform administrators may manage collectors."
            )

    async def _load_authorized(
        self,
        *,
        collector_id: UUID,
        principal: Principal,
        ip_address: str | None,
    ) -> Collector:
        collector = await self._repo.get_by_id(
            tenant_id=principal.tenant_id,
            collector_id=collector_id,
        )
        if collector is None:
            raise NotFoundError("Collector was not found.")
        await enforce_object_access_with_audit(
            principal=principal,
            resource=collector,
            target_type="collector",
            target_id=str(collector.id),
            record_denial=self._audit_repo.create_event,
            ip_address=ip_address,
        )
        return collector

    async def _audit_admin(
        self,
        *,
        principal: Principal,
        action: str,
        collector_id: UUID,
        outcome: str,
        ip_address: str | None,
        details: dict[str, Any],
    ) -> None:
        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action=action,
            target_type="collector",
            target_id=str(collector_id),
            outcome=outcome,
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details=redact_sensitive_dict(details),
        )

    async def _audit_collector(
        self,
        *,
        tenant_id: UUID,
        collector_id: UUID,
        action: str,
        outcome: str,
        ip_address: str | None,
        details: dict[str, Any],
    ) -> None:
        await self._audit_repo.create_event(
            tenant_id=tenant_id,
            actor_user_id=None,
            actor_email=f"collector+{collector_id}@system.kavach",
            action=action,
            target_type="collector",
            target_id=str(collector_id),
            outcome=outcome,
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details=redact_sensitive_dict(details),
        )
