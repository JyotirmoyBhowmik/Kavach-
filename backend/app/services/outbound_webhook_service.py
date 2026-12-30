from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import secrets
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx

from app.connectors.http_client import (
    BLOCKED_HOST_SUFFIXES,
    _default_dns_resolver,
    _is_disallowed_ip,
)
from app.core.config import Settings
from app.core.encryption import CredentialEncryptionService
from app.core.errors import (
    AuthorizationError,
    ConnectorHostNotAllowedError,
    ErrorCode,
    KavachError,
    NotFoundError,
)
from app.core.logging import request_id_ctx
from app.core.security import Principal
from app.models.integration import (
    OutboundWebhook,
    OutboundWebhookDelivery,
    WebhookDeliveryStatus,
)
from app.schemas.integration import (
    OutboundWebhookCreatedResponse,
    OutboundWebhookCreateRequest,
    OutboundWebhookDeliveryListResponse,
    OutboundWebhookDeliveryResponse,
    OutboundWebhookListResponse,
    OutboundWebhookResponse,
    OutboundWebhookRetrySummaryResponse,
    OutboundWebhookUpdateRequest,
)


def validate_webhook_target_url(
    raw_url: str,
    *,
    dns_resolver: Callable[[str], list[str]] | None = _default_dns_resolver,
) -> str:
    """Validate an outbound webhook URL against HTTPS, port 443, and fail-closed private/metadata-IP SSRF rules."""
    cleaned = (raw_url or "").strip()
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() != "https":
        raise ConnectorHostNotAllowedError("Outbound webhook target URLs must use https://.")
    if parsed.username or parsed.password:
        raise ConnectorHostNotAllowedError(
            "Embedded credentials in outbound webhook URLs are not allowed."
        )
    if parsed.port not in (None, 443):
        raise ConnectorHostNotAllowedError(
            f"Outbound webhook targets only permit standard HTTPS port 443 (got port {parsed.port})."
        )
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise ConnectorHostNotAllowedError("Outbound webhook URL is missing a hostname.")

    if hostname in (
        "localhost",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "metadata",
    ) or any(hostname.endswith(sfx) for sfx in BLOCKED_HOST_SUFFIXES):
        raise ConnectorHostNotAllowedError(
            f"Outbound webhook target '{hostname}' is an internal/restricted hostname."
        )

    try:
        literal_ip = ipaddress.ip_address(hostname)
    except ValueError:
        literal_ip = None
    if literal_ip is not None:
        raise ConnectorHostNotAllowedError(
            "Direct IP addresses are not permitted for outbound webhook targets; use a public HTTPS hostname."
        )

    if dns_resolver is not None:
        try:
            resolved_ips = dns_resolver(hostname)
        except OSError as exc:
            raise ConnectorHostNotAllowedError(
                f"DNS resolution failed for webhook host '{hostname}'; refusing fail-open outbound request."
            ) from exc
        if not resolved_ips:
            raise ConnectorHostNotAllowedError(
                f"Webhook host '{hostname}' resolved to no routable IP addresses."
            )
        for ip_text in resolved_ips:
            try:
                ip_obj = ipaddress.ip_address(ip_text)
            except ValueError as exc:
                raise ConnectorHostNotAllowedError(
                    f"Webhook host '{hostname}' resolved to an invalid IP address."
                ) from exc
            if _is_disallowed_ip(ip_obj):
                raise ConnectorHostNotAllowedError(
                    f"Webhook host '{hostname}' resolved to a private or non-public IP address and was blocked."
                )

    return cleaned


def compute_outbound_webhook_signature(
    *,
    secret: str,
    timestamp: str,
    delivery_id: str,
    raw_body: bytes,
) -> str:
    """Compute ``sha256=<hex>`` over ``f'{timestamp}.{delivery_id}.' + raw_body``."""
    signed_bytes = f"{timestamp}.{delivery_id}.".encode() + raw_body
    digest = hmac.new(secret.encode("utf-8"), signed_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_outbound_webhook_signature(
    *,
    secret: str,
    timestamp: str,
    delivery_id: str,
    raw_body: bytes,
    signature_header: str,
) -> bool:
    expected = compute_outbound_webhook_signature(
        secret=secret,
        timestamp=timestamp,
        delivery_id=delivery_id,
        raw_body=raw_body,
    )
    return hmac.compare_digest(expected, (signature_header or "").strip())


def compute_webhook_retry_delay(attempt_count: int) -> timedelta:
    """Exponential backoff starting at 60s: 1m, 4m, 16m, 64m, 4h (capped)."""
    if attempt_count <= 0:
        return timedelta(seconds=60)
    seconds = min(4 * 3600, 60 * (4 ** min(attempt_count - 1, 5)))
    return timedelta(seconds=seconds)


def _webhook_to_response(record: OutboundWebhook) -> OutboundWebhookResponse:
    return OutboundWebhookResponse(
        id=record.id,
        tenant_id=record.tenant_id,
        name=record.name,
        target_url=record.target_url,
        events=list(record.events or []),
        secret_prefix=record.secret_prefix,
        secret_configured=bool(record.secret_encrypted),
        is_active=bool(record.is_active),
        max_retries=int(record.max_retries),
        timeout_seconds=int(record.timeout_seconds),
        last_delivered_at=record.last_delivered_at,
        last_status_code=record.last_status_code,
        last_error=record.last_error,
        created_at=record.created_at,
        updated_at=record.updated_at,
    )


def _delivery_to_response(record: OutboundWebhookDelivery) -> OutboundWebhookDeliveryResponse:
    return OutboundWebhookDeliveryResponse(
        id=record.id,
        tenant_id=record.tenant_id,
        webhook_id=record.webhook_id,
        event_type=record.event_type,
        event_id=record.event_id,
        payload=dict(record.payload or {}),
        status=WebhookDeliveryStatus(record.status),
        attempt_count=int(record.attempt_count),
        max_attempts=int(record.max_attempts),
        next_attempt_at=record.next_attempt_at,
        last_http_status=record.last_http_status,
        last_error=record.last_error,
        delivered_at=record.delivered_at,
        created_at=record.created_at,
        updated_at=record.updated_at,
    )


class OutboundWebhookService:
    """Manage tenant outbound webhooks with encrypted secrets, HMAC-SHA256 signing, and exponential retries."""

    def __init__(
        self,
        *,
        integration_repo: Any,
        audit_repo: Any,
        settings: Settings,
        encryption_service: CredentialEncryptionService | None = None,
        http_client: Any = None,
        dns_resolver: Callable[[str], list[str]] | None = _default_dns_resolver,
    ) -> None:
        self._repo = integration_repo
        self._audit = audit_repo
        self._settings = settings
        self._encryption = encryption_service or CredentialEncryptionService.from_settings(settings)
        self._http_client = http_client
        self._dns_resolver = dns_resolver

    async def _require_admin(
        self,
        *,
        principal: Principal,
        target_id: str,
        ip_address: str | None,
    ) -> None:
        if not principal.is_tenant_admin:
            await self._audit.create_event(
                tenant_id=principal.tenant_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                action="permission.denied",
                target_type="outbound_webhook",
                target_id=target_id,
                outcome="denied",
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                details={"reason": "tenant_admin_required"},
            )
            raise AuthorizationError("Only tenant_admin users can manage outbound webhooks.")

    async def list_webhooks(self, *, principal: Principal) -> OutboundWebhookListResponse:
        if not principal.has_tenant_wide_read:
            raise AuthorizationError(
                "Only tenant_admin or auditor users can view outbound webhooks."
            )
        rows = await self._repo.list_webhooks(tenant_id=principal.tenant_id)
        items = [_webhook_to_response(row) for row in rows]
        return OutboundWebhookListResponse(items=items, total=len(items))

    async def create_webhook(
        self,
        *,
        payload: OutboundWebhookCreateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> OutboundWebhookCreatedResponse:
        await self._require_admin(
            principal=principal,
            target_id=str(principal.tenant_id),
            ip_address=ip_address,
        )
        safe_url = validate_webhook_target_url(
            payload.target_url,
            dns_resolver=self._dns_resolver,
        )
        raw_secret = (
            payload.signing_secret.strip()
            if payload.signing_secret and payload.signing_secret.strip()
            else f"whsec_{secrets.token_urlsafe(32)}"
        )
        encrypted_secret, _kid = self._encryption.encrypt_dict(
            {"signing_secret": raw_secret},
            tenant_id=str(principal.tenant_id),
        )
        webhook = OutboundWebhook(
            tenant_id=principal.tenant_id,
            name=payload.name.strip(),
            target_url=safe_url,
            events=list(payload.events),
            secret_encrypted=encrypted_secret,
            secret_prefix=raw_secret[:10],
            is_active=payload.is_active,
            max_retries=payload.max_retries,
            timeout_seconds=payload.timeout_seconds,
            created_by_user_id=principal.user_id,
        )
        saved = await self._repo.save_webhook(webhook)
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="webhook.outbound.created",
            target_type="outbound_webhook",
            target_id=str(saved.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "name": saved.name,
                "target_url": saved.target_url,
                "events": list(saved.events or []),
            },
        )
        return OutboundWebhookCreatedResponse(
            webhook=_webhook_to_response(saved),
            signing_secret_once=raw_secret,
        )

    async def update_webhook(
        self,
        *,
        webhook_id: UUID,
        payload: OutboundWebhookUpdateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> OutboundWebhookCreatedResponse | OutboundWebhookResponse:
        await self._require_admin(
            principal=principal,
            target_id=str(webhook_id),
            ip_address=ip_address,
        )
        webhook = await self._repo.get_webhook_by_id(
            tenant_id=principal.tenant_id,
            webhook_id=webhook_id,
        )
        if webhook is None:
            raise NotFoundError("Outbound webhook was not found in this tenant.")

        if payload.name is not None:
            webhook.name = payload.name.strip()
        if payload.target_url is not None:
            webhook.target_url = validate_webhook_target_url(
                payload.target_url,
                dns_resolver=self._dns_resolver,
            )
        if payload.events is not None:
            webhook.events = list(payload.events)
        if payload.is_active is not None:
            webhook.is_active = payload.is_active
        if payload.max_retries is not None:
            webhook.max_retries = payload.max_retries
        if payload.timeout_seconds is not None:
            webhook.timeout_seconds = payload.timeout_seconds

        rotated_secret: str | None = None
        if payload.rotate_secret:
            rotated_secret = f"whsec_{secrets.token_urlsafe(32)}"
            encrypted_secret, _kid = self._encryption.encrypt_dict(
                {"signing_secret": rotated_secret},
                tenant_id=str(principal.tenant_id),
            )
            webhook.secret_encrypted = encrypted_secret
            webhook.secret_prefix = rotated_secret[:10]

        saved = await self._repo.save_webhook(webhook)
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="webhook.outbound.updated",
            target_type="outbound_webhook",
            target_id=str(saved.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={"secret_rotated": bool(rotated_secret), "is_active": saved.is_active},
        )
        if rotated_secret is not None:
            return OutboundWebhookCreatedResponse(
                webhook=_webhook_to_response(saved),
                signing_secret_once=rotated_secret,
                notice="Save the rotated HMAC signing secret now; it will not be shown again.",
            )
        return _webhook_to_response(saved)

    async def delete_webhook(
        self,
        *,
        webhook_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> None:
        await self._require_admin(
            principal=principal,
            target_id=str(webhook_id),
            ip_address=ip_address,
        )
        webhook = await self._repo.get_webhook_by_id(
            tenant_id=principal.tenant_id,
            webhook_id=webhook_id,
        )
        if webhook is None:
            raise NotFoundError("Outbound webhook was not found in this tenant.")
        await self._repo.delete_webhook(webhook)
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="webhook.outbound.deleted",
            target_type="outbound_webhook",
            target_id=str(webhook_id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={"name": webhook.name},
        )

    async def list_deliveries(
        self,
        *,
        webhook_id: UUID,
        principal: Principal,
        limit: int = 50,
    ) -> OutboundWebhookDeliveryListResponse:
        if not principal.has_tenant_wide_read:
            raise AuthorizationError(
                "Only tenant_admin or auditor users can view webhook deliveries."
            )
        webhook = await self._repo.get_webhook_by_id(
            tenant_id=principal.tenant_id,
            webhook_id=webhook_id,
        )
        if webhook is None:
            raise NotFoundError("Outbound webhook was not found in this tenant.")
        rows = await self._repo.list_deliveries_for_webhook(
            tenant_id=principal.tenant_id,
            webhook_id=webhook_id,
            limit=limit,
        )
        items = [_delivery_to_response(row) for row in rows]
        return OutboundWebhookDeliveryListResponse(items=items, total=len(items))

    async def enqueue_and_dispatch_event(
        self,
        *,
        tenant_id: UUID,
        event_type: str,
        payload: dict[str, Any],
        now: datetime | None = None,
    ) -> list[OutboundWebhookDelivery]:
        """Enqueue deliveries for matching webhooks and attempt immediate signed delivery."""
        webhooks = await self._repo.list_active_webhooks_for_event(
            tenant_id=tenant_id,
            event_type=event_type,
        )
        if not webhooks:
            return []

        ts = now or datetime.now(UTC)
        event_id = f"evt_{uuid4().hex[:20]}"
        envelope = {
            "event_id": event_id,
            "event_type": event_type,
            "tenant_id": str(tenant_id),
            "occurred_at": ts.isoformat(),
            "data": payload,
        }
        results: list[OutboundWebhookDelivery] = []
        for webhook in webhooks:
            delivery = OutboundWebhookDelivery(
                tenant_id=tenant_id,
                webhook_id=webhook.id,
                event_type=event_type,
                event_id=event_id,
                payload=envelope,
                status=WebhookDeliveryStatus.PENDING.value,
                attempt_count=0,
                max_attempts=max(1, int(webhook.max_retries) + 1),
                next_attempt_at=ts,
            )
            saved = await self._repo.save_delivery(delivery)
            attempted = await self._attempt_delivery(
                webhook=webhook,
                delivery=saved,
                now=ts,
            )
            results.append(attempted)
        return results

    async def trigger_test_delivery(
        self,
        *,
        webhook_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> OutboundWebhookDeliveryResponse:
        await self._require_admin(
            principal=principal,
            target_id=str(webhook_id),
            ip_address=ip_address,
        )
        webhook = await self._repo.get_webhook_by_id(
            tenant_id=principal.tenant_id,
            webhook_id=webhook_id,
        )
        if webhook is None:
            raise NotFoundError("Outbound webhook was not found in this tenant.")
        now = datetime.now(UTC)
        event_id = f"test_{uuid4().hex[:16]}"
        delivery = OutboundWebhookDelivery(
            tenant_id=principal.tenant_id,
            webhook_id=webhook.id,
            event_type="webhook.test",
            event_id=event_id,
            payload={
                "event_id": event_id,
                "event_type": "webhook.test",
                "tenant_id": str(principal.tenant_id),
                "occurred_at": now.isoformat(),
                "data": {"triggered_by": principal.email, "webhook_name": webhook.name},
            },
            status=WebhookDeliveryStatus.PENDING.value,
            attempt_count=0,
            max_attempts=max(1, int(webhook.max_retries) + 1),
            next_attempt_at=now,
        )
        saved = await self._repo.save_delivery(delivery)
        attempted = await self._attempt_delivery(webhook=webhook, delivery=saved, now=now)
        return _delivery_to_response(attempted)

    async def retry_single_delivery(
        self,
        *,
        webhook_id: UUID,
        delivery_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> OutboundWebhookDeliveryResponse:
        await self._require_admin(
            principal=principal,
            target_id=str(delivery_id),
            ip_address=ip_address,
        )
        webhook = await self._repo.get_webhook_by_id(
            tenant_id=principal.tenant_id,
            webhook_id=webhook_id,
        )
        delivery = await self._repo.get_delivery_by_id(
            tenant_id=principal.tenant_id,
            webhook_id=webhook_id,
            delivery_id=delivery_id,
        )
        if webhook is None or delivery is None:
            raise NotFoundError("Webhook delivery record was not found.")

        if delivery.status == WebhookDeliveryStatus.DEAD_LETTER.value:
            delivery.max_attempts = max(delivery.max_attempts, delivery.attempt_count + 1)

        attempted = await self._attempt_delivery(
            webhook=webhook,
            delivery=delivery,
            now=datetime.now(UTC),
        )
        return _delivery_to_response(attempted)

    async def sweep_due_deliveries(
        self,
        *,
        tenant_id: UUID,
        now: datetime | None = None,
        limit: int = 50,
    ) -> OutboundWebhookRetrySummaryResponse:
        ts = now or datetime.now(UTC)
        due = await self._repo.list_due_deliveries(tenant_id=tenant_id, now=ts, limit=limit)
        summary = OutboundWebhookRetrySummaryResponse()
        for delivery, webhook in due:
            summary.attempted += 1
            updated = await self._attempt_delivery(webhook=webhook, delivery=delivery, now=ts)
            if updated.status == WebhookDeliveryStatus.DELIVERED.value:
                summary.delivered += 1
            elif updated.status == WebhookDeliveryStatus.RETRYING.value:
                summary.retrying += 1
            elif updated.status == WebhookDeliveryStatus.DEAD_LETTER.value:
                summary.dead_lettered += 1
        return summary

    async def _attempt_delivery(
        self,
        *,
        webhook: OutboundWebhook,
        delivery: OutboundWebhookDelivery,
        now: datetime,
    ) -> OutboundWebhookDelivery:
        delivery.attempt_count = int(delivery.attempt_count or 0) + 1
        ts_str = str(int(now.timestamp()))
        raw_body = json.dumps(delivery.payload, separators=(",", ":"), sort_keys=True).encode(
            "utf-8"
        )

        try:
            decrypted = self._encryption.decrypt_dict(
                webhook.secret_encrypted,
                tenant_id=str(webhook.tenant_id),
            )
            secret = str(decrypted.get("signing_secret") or "")
            if not secret:
                raise KavachError(
                    code=ErrorCode.INTERNAL_SERVER_ERROR,
                    message="Webhook signing secret is empty.",
                    status_code=500,
                )
            signature = compute_outbound_webhook_signature(
                secret=secret,
                timestamp=ts_str,
                delivery_id=str(delivery.id),
                raw_body=raw_body,
            )
            headers = {
                "Content-Type": "application/json",
                "User-Agent": "Kavach-Webhooks/1.0",
                "X-Kavach-Timestamp": ts_str,
                "X-Kavach-Delivery": str(delivery.id),
                "X-Kavach-Event": delivery.event_type,
                "X-Kavach-Signature": signature,
            }
            safe_url = validate_webhook_target_url(
                webhook.target_url,
                dns_resolver=self._dns_resolver,
            )
            if self._http_client is not None:
                resp = await self._http_client.post(
                    safe_url,
                    content=raw_body,
                    headers=headers,
                )
            else:
                timeout = httpx.Timeout(float(webhook.timeout_seconds), connect=3.0)
                async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
                    resp = await client.post(safe_url, content=raw_body, headers=headers)

            delivery.last_http_status = int(resp.status_code)
            webhook.last_status_code = int(resp.status_code)
            if 200 <= resp.status_code < 300:
                delivery.status = WebhookDeliveryStatus.DELIVERED.value
                delivery.delivered_at = now
                delivery.last_error = None
                webhook.last_delivered_at = now
                webhook.last_error = None
            else:
                self._schedule_retry_or_dead_letter(
                    webhook=webhook,
                    delivery=delivery,
                    now=now,
                    error_msg=f"Target responded with HTTP {resp.status_code}",
                )
        except Exception as exc:
            self._schedule_retry_or_dead_letter(
                webhook=webhook,
                delivery=delivery,
                now=now,
                error_msg=str(exc)[:450] or type(exc).__name__,
            )

        await self._repo.save_webhook(webhook)
        return await self._repo.save_delivery(delivery)

    def _schedule_retry_or_dead_letter(
        self,
        *,
        webhook: OutboundWebhook,
        delivery: OutboundWebhookDelivery,
        now: datetime,
        error_msg: str,
    ) -> None:
        delivery.last_error = error_msg[:500]
        webhook.last_error = error_msg[:500]
        if delivery.attempt_count >= delivery.max_attempts:
            delivery.status = WebhookDeliveryStatus.DEAD_LETTER.value
        else:
            delivery.status = WebhookDeliveryStatus.RETRYING.value
            delivery.next_attempt_at = now + compute_webhook_retry_delay(delivery.attempt_count)
