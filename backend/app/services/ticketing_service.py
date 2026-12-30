from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote
from uuid import UUID

import httpx

from app.connectors.http_client import _default_dns_resolver
from app.core.config import Settings
from app.core.encryption import CredentialEncryptionService
from app.core.errors import (
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    ErrorCode,
    KavachError,
    NotFoundError,
)
from app.core.logging import request_id_ctx
from app.core.security import Principal, Role
from app.models.integration import (
    FindingTicket,
    TenantIntegration,
    TicketingProvider,
)
from app.models.remediation import FindingActivity
from app.schemas.finding import FindingTransitionRequest
from app.schemas.integration import (
    FindingTicketCreateRequest,
    FindingTicketListResponse,
    FindingTicketResponse,
    TicketingIntegrationListResponse,
    TicketingIntegrationResponse,
    TicketingIntegrationUpsertRequest,
    TicketingWebhookAckResponse,
)
from app.services.finding_workflow import normalize_finding_status
from app.services.outbound_webhook_service import validate_webhook_target_url

ALLOWED_KAVACH_STATUSES: frozenset[str] = frozenset(
    {
        "open",
        "assigned",
        "in_progress",
        "fixed",
        "verified",
        "risk_accepted",
        "false_positive",
        "reopened",
    }
)

DEFAULT_INBOUND_STATUS_MAP: dict[str, dict[str, str]] = {
    TicketingProvider.JIRA.value: {
        "to do": "open",
        "open": "open",
        "backlog": "open",
        "selected for development": "assigned",
        "assigned": "assigned",
        "in progress": "in_progress",
        "in review": "in_progress",
        "done": "fixed",
        "resolved": "fixed",
        "closed": "fixed",
        "verified": "verified",
        "won't do": "risk_accepted",
        "won't fix": "risk_accepted",
        "risk accepted": "risk_accepted",
        "duplicate": "false_positive",
        "false positive": "false_positive",
        "reopened": "reopened",
    },
    TicketingProvider.SERVICENOW.value: {
        "new": "open",
        "open": "open",
        "1": "open",
        "assigned": "assigned",
        "in progress": "in_progress",
        "work in progress": "in_progress",
        "2": "in_progress",
        "resolved": "fixed",
        "6": "fixed",
        "closed": "verified",
        "7": "verified",
        "canceled": "risk_accepted",
        "cancelled": "risk_accepted",
        "8": "risk_accepted",
        "false positive": "false_positive",
    },
}

DEFAULT_OUTBOUND_STATUS_MAP: dict[str, dict[str, str]] = {
    TicketingProvider.JIRA.value: {
        "open": "To Do",
        "assigned": "Selected for Development",
        "in_progress": "In Progress",
        "fixed": "Done",
        "verified": "Verified",
        "risk_accepted": "Won't Do",
        "false_positive": "False Positive",
        "reopened": "Reopened",
    },
    TicketingProvider.SERVICENOW.value: {
        "open": "New",
        "assigned": "Assigned",
        "in_progress": "In Progress",
        "fixed": "Resolved",
        "verified": "Closed",
        "risk_accepted": "Cancelled",
        "false_positive": "Cancelled",
        "reopened": "In Progress",
    },
}


def compute_ticketing_webhook_signature(
    *,
    secret: str,
    raw_body: bytes,
    timestamp: str | None = None,
) -> str:
    """Compute ``sha256=<hex>`` over raw body or ``f'{timestamp}.' + raw_body``."""
    signed = f"{timestamp}.".encode() + raw_body if timestamp else raw_body
    digest = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_ticketing_webhook_signature(
    *,
    secret: str,
    raw_body: bytes,
    signature_header: str | None,
    timestamp_header: str | None = None,
    replay_window_seconds: int = 300,
    now: datetime | None = None,
) -> bool:
    """Constant-time verification of Jira/ServiceNow inbound webhook HMAC-SHA256 signatures."""
    if not secret or not signature_header:
        return False

    cleaned_sig = signature_header.strip()
    if not cleaned_sig.startswith("sha256="):
        cleaned_sig = f"sha256={cleaned_sig}"

    if timestamp_header is not None and timestamp_header.strip():
        try:
            ts_int = int(timestamp_header.strip())
        except ValueError:
            return False
        current = now or datetime.now(UTC)
        if abs(int(current.timestamp()) - ts_int) > max(30, replay_window_seconds):
            return False
        expected = compute_ticketing_webhook_signature(
            secret=secret,
            raw_body=raw_body,
            timestamp=timestamp_header.strip(),
        )
        return hmac.compare_digest(expected, cleaned_sig)

    expected_raw = compute_ticketing_webhook_signature(secret=secret, raw_body=raw_body)
    return hmac.compare_digest(expected_raw, cleaned_sig)


def _ticket_to_response(ticket: FindingTicket) -> FindingTicketResponse:
    return FindingTicketResponse(
        id=ticket.id,
        tenant_id=ticket.tenant_id,
        finding_id=ticket.finding_id,
        integration_id=ticket.integration_id,
        provider=TicketingProvider(ticket.provider),
        external_ticket_id=ticket.external_ticket_id,
        external_ticket_key=ticket.external_ticket_key,
        external_url=ticket.external_url,
        external_status=ticket.external_status,
        kavach_status=ticket.kavach_status,
        sync_direction=ticket.sync_direction,
        last_synced_at=ticket.last_synced_at,
        last_error=ticket.last_error,
        created_at=ticket.created_at,
        updated_at=ticket.updated_at,
    )


class TicketingIntegrationService:
    """Manage encrypted Jira & ServiceNow integrations, issue creation, and two-way status sync."""

    def __init__(
        self,
        *,
        integration_repo: Any,
        finding_repo: Any,
        audit_repo: Any,
        settings: Settings,
        encryption_service: CredentialEncryptionService | None = None,
        http_client: Any = None,
        outbound_webhook_service: Any = None,
        dns_resolver: Callable[[str], list[str]] | None = _default_dns_resolver,
    ) -> None:
        self._repo = integration_repo
        self._finding_repo = finding_repo
        self._audit = audit_repo
        self._settings = settings
        self._encryption = encryption_service or CredentialEncryptionService.from_settings(settings)
        self._http_client = http_client
        self._webhooks = outbound_webhook_service
        self._dns_resolver = dns_resolver

    def _inbound_url(self, *, provider: str, tenant_id: UUID, integration_id: UUID) -> str:
        prefix = self._settings.api_v1_prefix.rstrip("/")
        return f"{prefix}/webhooks/{provider}/{tenant_id}/{integration_id}"

    def _to_integration_response(
        self,
        record: TenantIntegration,
        *,
        generated_secret_once: str | None = None,
    ) -> TicketingIntegrationResponse:
        cfg = dict(record.config or {})
        mapping = dict(record.status_mapping or {})
        cred_configured = False
        webhook_configured = bool(record.webhook_secret_prefix)
        if record.credentials_encrypted:
            try:
                decrypted = self._encryption.decrypt_dict(
                    record.credentials_encrypted,
                    tenant_id=str(record.tenant_id),
                )
                cred_configured = bool(decrypted.get("api_token"))
                webhook_configured = bool(decrypted.get("webhook_secret"))
            except Exception:
                cred_configured = True

        return TicketingIntegrationResponse(
            id=record.id,
            tenant_id=record.tenant_id,
            provider=TicketingProvider(record.provider),
            name=record.name,
            base_url=record.base_url,
            project_or_table=record.project_or_table,
            default_issue_type=record.default_issue_type,
            is_enabled=bool(record.is_enabled),
            two_way_sync_enabled=bool(record.two_way_sync_enabled),
            auth_email_or_username=cfg.get("auth_email_or_username"),
            credentials_configured=cred_configured,
            webhook_secret_configured=webhook_configured,
            webhook_secret_prefix=record.webhook_secret_prefix,
            inbound_webhook_url=self._inbound_url(
                provider=record.provider,
                tenant_id=record.tenant_id,
                integration_id=record.id,
            ),
            inbound_status_map=dict(
                mapping.get("inbound") or DEFAULT_INBOUND_STATUS_MAP.get(record.provider, {})
            ),
            outbound_status_map=dict(
                mapping.get("outbound") or DEFAULT_OUTBOUND_STATUS_MAP.get(record.provider, {})
            ),
            last_sync_at=record.last_sync_at,
            last_error=record.last_error,
            created_at=record.created_at,
            updated_at=record.updated_at,
            generated_webhook_secret_once=generated_secret_once,
        )

    async def list_integrations(self, *, principal: Principal) -> TicketingIntegrationListResponse:
        if not principal.has_tenant_wide_read:
            raise AuthorizationError(
                "Only tenant_admin or auditor users can view ticketing integration settings."
            )
        rows = await self._repo.list_integrations(tenant_id=principal.tenant_id)
        items = [self._to_integration_response(row) for row in rows]
        return TicketingIntegrationListResponse(items=items, total=len(items))

    async def upsert_integration(
        self,
        *,
        provider: TicketingProvider,
        payload: TicketingIntegrationUpsertRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> TicketingIntegrationResponse:
        if not principal.is_tenant_admin:
            await self._audit.create_event(
                tenant_id=principal.tenant_id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                action="permission.denied",
                target_type="tenant_integration",
                target_id=provider.value,
                outcome="denied",
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                details={"reason": "tenant_admin_required"},
            )
            raise AuthorizationError(
                "Only tenant_admin users can configure Jira or ServiceNow integrations."
            )

        safe_base_url = validate_webhook_target_url(
            payload.base_url,
            dns_resolver=self._dns_resolver,
        ).rstrip("/")

        existing = await self._repo.get_integration_by_provider(
            tenant_id=principal.tenant_id,
            provider=provider.value,
        )
        existing_secrets: dict[str, Any] = {}
        if existing is not None and existing.credentials_encrypted:
            try:
                existing_secrets = self._encryption.decrypt_dict(
                    existing.credentials_encrypted,
                    tenant_id=str(principal.tenant_id),
                )
            except Exception:
                existing_secrets = {}

        if payload.clear_api_token:
            existing_secrets.pop("api_token", None)
        elif payload.api_token_or_password and payload.api_token_or_password.strip():
            existing_secrets["api_token"] = payload.api_token_or_password.strip()

        generated_secret_once: str | None = None
        if payload.webhook_secret and payload.webhook_secret.strip():
            wh_secret = payload.webhook_secret.strip()
            existing_secrets["webhook_secret"] = wh_secret
        elif payload.rotate_webhook_secret or not existing_secrets.get("webhook_secret"):
            wh_secret = f"whsec_{secrets.token_urlsafe(32)}"
            existing_secrets["webhook_secret"] = wh_secret
            generated_secret_once = wh_secret

        encrypted_blob: str | None = None
        if existing_secrets:
            encrypted_blob, _kid = self._encryption.encrypt_dict(
                existing_secrets,
                tenant_id=str(principal.tenant_id),
            )

        inbound_map = dict(DEFAULT_INBOUND_STATUS_MAP.get(provider.value, {}))
        for ext_key, kavach_val in (payload.inbound_status_map or {}).items():
            norm_val = normalize_finding_status(kavach_val)
            if norm_val in ALLOWED_KAVACH_STATUSES and ext_key.strip():
                inbound_map[ext_key.strip().lower()] = norm_val

        outbound_map = dict(DEFAULT_OUTBOUND_STATUS_MAP.get(provider.value, {}))
        for k_val, ext_target in (payload.outbound_status_map or {}).items():
            norm_k = normalize_finding_status(k_val)
            if norm_k in ALLOWED_KAVACH_STATUSES and ext_target.strip():
                outbound_map[norm_k] = ext_target.strip()

        wh_secret_current = str(existing_secrets.get("webhook_secret") or "")
        wh_prefix = wh_secret_current[:10] if wh_secret_current else None

        if existing is None:
            record = TenantIntegration(
                tenant_id=principal.tenant_id,
                provider=provider.value,
                name=payload.name,
                base_url=safe_base_url,
                project_or_table=payload.project_or_table,
                default_issue_type=payload.default_issue_type,
                is_enabled=payload.is_enabled,
                two_way_sync_enabled=payload.two_way_sync_enabled,
                status_mapping={"inbound": inbound_map, "outbound": outbound_map},
                config={
                    "auth_email_or_username": (payload.auth_email_or_username or "").strip() or None
                },
                credentials_encrypted=encrypted_blob,
                webhook_secret_prefix=wh_prefix,
                created_by_user_id=principal.user_id,
                updated_by_user_id=principal.user_id,
            )
        else:
            record = existing
            record.name = payload.name
            record.base_url = safe_base_url
            record.project_or_table = payload.project_or_table
            record.default_issue_type = payload.default_issue_type
            record.is_enabled = payload.is_enabled
            record.two_way_sync_enabled = payload.two_way_sync_enabled
            record.status_mapping = {"inbound": inbound_map, "outbound": outbound_map}
            record.config = {
                "auth_email_or_username": (payload.auth_email_or_username or "").strip() or None
            }
            record.credentials_encrypted = encrypted_blob
            record.webhook_secret_prefix = wh_prefix
            record.updated_by_user_id = principal.user_id

        saved = await self._repo.save_integration(record)
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="integration.ticketing.configured",
            target_type="tenant_integration",
            target_id=str(saved.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "provider": saved.provider,
                "base_url": saved.base_url,
                "project_or_table": saved.project_or_table,
                "is_enabled": saved.is_enabled,
                "two_way_sync_enabled": saved.two_way_sync_enabled,
            },
        )
        return self._to_integration_response(saved, generated_secret_once=generated_secret_once)

    async def delete_integration(
        self,
        *,
        provider: TicketingProvider,
        principal: Principal,
        ip_address: str | None = None,
    ) -> None:
        if not principal.is_tenant_admin:
            raise AuthorizationError("Only tenant_admin users can remove integrations.")
        existing = await self._repo.get_integration_by_provider(
            tenant_id=principal.tenant_id,
            provider=provider.value,
        )
        if existing is None:
            raise NotFoundError(f"No {provider.value} integration is configured for this tenant.")
        await self._repo.delete_integration(existing)
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="integration.ticketing.deleted",
            target_type="tenant_integration",
            target_id=str(existing.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={"provider": provider.value},
        )

    async def list_tickets_for_finding(
        self,
        *,
        finding_id: UUID,
        principal: Principal,
    ) -> FindingTicketListResponse:
        bundle = await self._finding_repo.get_finding_bundle(
            tenant_id=principal.tenant_id,
            finding_id=finding_id,
        )
        if bundle is None:
            raise NotFoundError("Finding was not found in this tenant.")
        asset = bundle["asset"]
        if not principal.has_tenant_wide_read and not principal.has_group_scope(
            asset.owner_group_id, domain_id=getattr(asset, "domain_id", None)
        ):
            raise AuthorizationError("You do not have access to this finding.")
        rows = await self._repo.list_tickets_for_finding(
            tenant_id=principal.tenant_id,
            finding_id=finding_id,
        )
        items = [_ticket_to_response(row) for row in rows]
        return FindingTicketListResponse(items=items, total=len(items))

    async def create_ticket_for_finding(
        self,
        *,
        finding_id: UUID,
        payload: FindingTicketCreateRequest,
        principal: Principal,
        ip_address: str | None = None,
    ) -> FindingTicketResponse:
        if principal.role not in (
            Role.PLATFORM_ADMIN,
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
        ):
            raise AuthorizationError("Read-only roles cannot create external remediation tickets.")

        bundle = await self._finding_repo.get_finding_bundle(
            tenant_id=principal.tenant_id,
            finding_id=finding_id,
        )
        if bundle is None:
            raise NotFoundError("Finding was not found in the active tenant.")
        finding = bundle["finding"]
        asset = bundle["asset"]
        vuln = bundle["vulnerability"]

        if not principal.has_tenant_wide_read and not principal.has_group_scope(
            asset.owner_group_id, domain_id=getattr(asset, "domain_id", None)
        ):
            raise AuthorizationError("You do not have scope access to this finding.")

        existing_ticket = await self._repo.get_ticket_by_finding_and_provider(
            tenant_id=principal.tenant_id,
            finding_id=finding_id,
            provider=payload.provider.value,
        )
        if existing_ticket is not None:
            raise ConflictError(
                f"Finding already has a linked {payload.provider.value} ticket ({existing_ticket.external_ticket_key})."
            )

        integration = await self._repo.get_integration_by_provider(
            tenant_id=principal.tenant_id,
            provider=payload.provider.value,
        )
        if integration is None or not integration.is_enabled:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message=f"{payload.provider.value.title()} integration is not enabled for this tenant.",
                status_code=422,
            )

        secrets_dict = self._decrypt_integration_secrets(integration)
        api_token = str(secrets_dict.get("api_token") or "").strip()
        if not api_token:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message=f"Configure {payload.provider.value.title()} API credentials before creating tickets.",
                status_code=422,
            )

        cfg = dict(integration.config or {})
        auth_user = str(cfg.get("auth_email_or_username") or principal.email).strip()
        vuln_ref = vuln.cve_id or vuln.external_id or vuln.title
        summary = (
            payload.summary_override.strip()
            if payload.summary_override and payload.summary_override.strip()
            else f"[Kavach · {finding.severity.upper()}] {vuln_ref} on {asset.name}"
        )[:220]
        description_text = (
            f"Vulnerability: {vuln.title} ({vuln_ref})\n"
            f"Asset: {asset.name} ({asset.environment})\n"
            f"Severity: {finding.severity} | Risk Score: {finding.risk_score:.1f}/100\n"
            f"Status: {finding.status}\n"
            f"SLA Due: {finding.sla_due.isoformat() if finding.sla_due else 'Unscheduled'}\n"
            f"Kavach Finding ID: {finding.id}"
        )

        outbound_map = dict(
            (integration.status_mapping or {}).get("outbound")
            or DEFAULT_OUTBOUND_STATUS_MAP.get(integration.provider, {})
        )
        initial_ext_status = outbound_map.get(normalize_finding_status(finding.status), "Open")

        created_remote = await self._dispatch_remote_ticket_create(
            integration=integration,
            auth_user=auth_user,
            api_token=api_token,
            summary=summary,
            description=description_text,
            issue_type=payload.issue_type_override or integration.default_issue_type,
            severity=finding.severity,
            priority=payload.priority,
            fallback_status=initial_ext_status,
        )

        now = datetime.now(UTC)
        ticket = FindingTicket(
            tenant_id=principal.tenant_id,
            finding_id=finding.id,
            integration_id=integration.id,
            provider=integration.provider,
            external_ticket_id=created_remote["id"],
            external_ticket_key=created_remote["key"],
            external_url=created_remote["url"],
            external_status=created_remote["status"],
            kavach_status=normalize_finding_status(finding.status),
            sync_direction="outbound",
            last_synced_at=now,
            created_by_user_id=principal.user_id,
        )
        saved_ticket = await self._repo.save_ticket(ticket)
        integration.last_sync_at = now
        integration.last_error = None
        await self._repo.save_integration(integration)

        await self._finding_repo.create_activity(
            FindingActivity(
                tenant_id=principal.tenant_id,
                finding_id=finding.id,
                actor_user_id=principal.user_id,
                actor_email=principal.email,
                event_type="ticket_created",
                summary=f"Created {integration.provider.title()} ticket {saved_ticket.external_ticket_key}",
                details={
                    "provider": integration.provider,
                    "external_ticket_key": saved_ticket.external_ticket_key,
                    "external_url": saved_ticket.external_url,
                },
            )
        )
        await self._audit.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="integration.ticket.created",
            target_type="finding_ticket",
            target_id=str(saved_ticket.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "finding_id": str(finding.id),
                "provider": integration.provider,
                "external_ticket_key": saved_ticket.external_ticket_key,
            },
        )
        if self._webhooks is not None:
            await self._webhooks.enqueue_and_dispatch_event(
                tenant_id=principal.tenant_id,
                event_type="ticket.created",
                payload={
                    "finding_id": str(finding.id),
                    "provider": saved_ticket.provider,
                    "external_ticket_key": saved_ticket.external_ticket_key,
                    "external_url": saved_ticket.external_url,
                    "kavach_status": saved_ticket.kavach_status,
                },
                now=now,
            )

        return _ticket_to_response(saved_ticket)

    async def sync_finding_status_to_tickets(
        self,
        *,
        tenant_id: UUID,
        finding_id: UUID,
        new_kavach_status: str,
    ) -> int:
        """Push Kavach finding status transition out to linked Jira/ServiceNow tickets."""
        tickets = await self._repo.list_tickets_for_finding(
            tenant_id=tenant_id,
            finding_id=finding_id,
        )
        if not tickets:
            return 0

        synced = 0
        now = datetime.now(UTC)
        norm_status = normalize_finding_status(new_kavach_status)
        for ticket in tickets:
            integration = await self._repo.get_integration_by_id(
                tenant_id=tenant_id,
                integration_id=ticket.integration_id,
            )
            if (
                integration is None
                or not integration.is_enabled
                or not integration.two_way_sync_enabled
            ):
                continue

            outbound_map = dict(
                (integration.status_mapping or {}).get("outbound")
                or DEFAULT_OUTBOUND_STATUS_MAP.get(integration.provider, {})
            )
            target_ext_status = outbound_map.get(norm_status)
            if not target_ext_status:
                continue

            secrets_dict = self._decrypt_integration_secrets(integration)
            api_token = str(secrets_dict.get("api_token") or "").strip()
            if not api_token:
                continue
            auth_user = str(
                (integration.config or {}).get("auth_email_or_username") or "kavach"
            ).strip()

            try:
                await self._dispatch_remote_ticket_status_update(
                    integration=integration,
                    ticket=ticket,
                    auth_user=auth_user,
                    api_token=api_token,
                    target_status=target_ext_status,
                )
                ticket.external_status = target_ext_status
                ticket.kavach_status = norm_status
                ticket.sync_direction = "outbound"
                ticket.last_synced_at = now
                ticket.last_error = None
                integration.last_sync_at = now
                integration.last_error = None
                await self._repo.save_integration(integration)
                await self._repo.save_ticket(ticket)
                synced += 1
            except Exception as exc:
                err_msg = str(exc)[:450]
                ticket.last_error = err_msg
                integration.last_error = err_msg
                await self._repo.save_integration(integration)
                await self._repo.save_ticket(ticket)
        return synced

    async def process_inbound_webhook(
        self,
        *,
        tenant_id: UUID,
        integration_id: UUID,
        provider: TicketingProvider,
        raw_body: bytes,
        signature_header: str | None,
        timestamp_header: str | None,
        finding_service: Any,
        ip_address: str | None = None,
    ) -> TicketingWebhookAckResponse:
        """Verify HMAC signature and apply two-way ticket status sync to the linked finding."""
        integration = await self._repo.get_integration_by_id(
            tenant_id=tenant_id,
            integration_id=integration_id,
        )
        if integration is None or integration.provider != provider.value:
            raise NotFoundError(
                f"{provider.value.title()} integration was not found for this tenant."
            )

        if not integration.is_enabled or not integration.two_way_sync_enabled:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message="Two-way sync is disabled for this integration.",
                status_code=409,
            )

        secrets_dict = self._decrypt_integration_secrets(integration)
        wh_secret = str(secrets_dict.get("webhook_secret") or "").strip()
        if not wh_secret:
            raise AuthenticationError("Integration webhook secret is not configured.")

        if not verify_ticketing_webhook_signature(
            secret=wh_secret,
            raw_body=raw_body,
            signature_header=signature_header,
            timestamp_header=timestamp_header,
        ):
            await self._audit.create_event(
                tenant_id=tenant_id,
                actor_user_id=None,
                actor_email=f"webhook@{provider.value}.integration",
                action="integration.webhook.signature_failed",
                target_type="tenant_integration",
                target_id=str(integration_id),
                outcome="denied",
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                details={"provider": provider.value},
            )
            raise AuthenticationError("Ticketing webhook HMAC signature verification failed.")

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message="Webhook body must be valid JSON.",
                status_code=422,
            ) from exc

        ext_key, ext_status = self._extract_webhook_ticket_and_status(
            provider=provider,
            payload=payload,
        )
        if not ext_key:
            raise KavachError(
                code=ErrorCode.VALIDATION_ERROR,
                message="Webhook payload is missing ticket key/number.",
                status_code=422,
            )

        ticket = await self._repo.get_ticket_by_external_key(
            tenant_id=tenant_id,
            provider=provider.value,
            external_ticket_key=ext_key,
        )
        if ticket is None:
            raise NotFoundError(
                f"No linked Kavach finding ticket found for {provider.value} '{ext_key}'."
            )

        inbound_map = {
            k.lower(): v
            for k, v in (
                (integration.status_mapping or {}).get("inbound")
                or DEFAULT_INBOUND_STATUS_MAP.get(provider.value, {})
            ).items()
        }
        mapped_status = inbound_map.get(ext_status.strip().lower()) if ext_status else None
        now = datetime.now(UTC)

        if not mapped_status or mapped_status not in ALLOWED_KAVACH_STATUSES:
            ticket.external_status = ext_status or ticket.external_status
            ticket.last_synced_at = now
            ticket.sync_direction = "inbound"
            await self._repo.save_ticket(ticket)
            return TicketingWebhookAckResponse(
                accepted=True,
                provider=provider,
                external_ticket_key=ticket.external_ticket_key,
                finding_id=ticket.finding_id,
                previous_status=ticket.kavach_status,
                new_status=ticket.kavach_status,
                transitioned=False,
                message=f"External status '{ext_status}' is unmapped; no transition applied.",
            )

        bundle = await self._finding_repo.get_finding_bundle(
            tenant_id=tenant_id,
            finding_id=ticket.finding_id,
        )
        if bundle is None:
            raise NotFoundError("Linked finding no longer exists.")

        prev_status = normalize_finding_status(bundle["finding"].status)
        transitioned = False
        if mapped_status != prev_status:
            sync_principal = Principal(
                user_id=integration.updated_by_user_id or integration.id,
                tenant_id=tenant_id,
                email=f"sync@{provider.value}.integration",
                role=Role.TENANT_ADMIN,
            )
            await finding_service.transition_finding(
                finding_id=ticket.finding_id,
                payload=FindingTransitionRequest(
                    status=mapped_status,
                    note=f"Synced from {provider.value.title()} {ticket.external_ticket_key} ({ext_status})",
                ),
                principal=sync_principal,
                ip_address=ip_address,
                skip_ticket_push=True,
            )
            transitioned = True

        ticket.external_status = ext_status or mapped_status
        ticket.kavach_status = mapped_status
        ticket.sync_direction = "inbound"
        ticket.last_synced_at = now
        ticket.last_error = None
        await self._repo.save_ticket(ticket)

        integration.last_sync_at = now
        integration.last_error = None
        await self._repo.save_integration(integration)

        await self._audit.create_event(
            tenant_id=tenant_id,
            actor_user_id=None,
            actor_email=f"sync@{provider.value}.integration",
            action="integration.ticket.webhook_synced",
            target_type="finding",
            target_id=str(ticket.finding_id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "provider": provider.value,
                "external_ticket_key": ticket.external_ticket_key,
                "external_status": ext_status,
                "previous_status": prev_status,
                "new_status": mapped_status,
                "transitioned": transitioned,
            },
        )
        if self._webhooks is not None:
            await self._webhooks.enqueue_and_dispatch_event(
                tenant_id=tenant_id,
                event_type="ticket.synced",
                payload={
                    "finding_id": str(ticket.finding_id),
                    "provider": provider.value,
                    "external_ticket_key": ticket.external_ticket_key,
                    "external_status": ticket.external_status,
                    "kavach_status": mapped_status,
                    "transitioned": transitioned,
                },
                now=now,
            )

        return TicketingWebhookAckResponse(
            accepted=True,
            provider=provider,
            external_ticket_key=ticket.external_ticket_key,
            finding_id=ticket.finding_id,
            previous_status=prev_status,
            new_status=mapped_status,
            transitioned=transitioned,
            message=(
                f"Synchronized {ticket.external_ticket_key} ({ext_status}) -> {mapped_status}."
            ),
        )

    def _decrypt_integration_secrets(self, integration: TenantIntegration) -> dict[str, Any]:
        if not integration.credentials_encrypted:
            return {}
        try:
            return self._encryption.decrypt_dict(
                integration.credentials_encrypted,
                tenant_id=str(integration.tenant_id),
            )
        except Exception:
            return {}

    def _extract_webhook_ticket_and_status(
        self, *, provider: TicketingProvider, payload: dict[str, Any]
    ) -> tuple[str | None, str | None]:
        if provider == TicketingProvider.JIRA:
            issue = payload.get("issue") if isinstance(payload.get("issue"), dict) else {}
            key = str(issue.get("key") or payload.get("issue_key") or "").strip() or None
            fields = issue.get("fields") if isinstance(issue.get("fields"), dict) else {}
            status_obj = fields.get("status") if isinstance(fields.get("status"), dict) else {}
            status_name = str(status_obj.get("name") or payload.get("status") or "").strip() or None
            if not status_name and isinstance(payload.get("changelog"), dict):
                for item in payload["changelog"].get("items") or []:
                    if isinstance(item, dict) and str(item.get("field") or "").lower() == "status":
                        status_name = str(item.get("toString") or "").strip() or None
            return key, status_name

        # ServiceNow
        result = payload.get("result") if isinstance(payload.get("result"), dict) else payload
        key = str(result.get("number") or result.get("ticket_key") or "").strip() or None
        status_val = (
            str(
                result.get("state_label") or result.get("state") or result.get("status") or ""
            ).strip()
            or None
        )
        return key, status_val

    def _basic_auth_header(self, username: str, token: str) -> str:
        encoded = base64.b64encode(f"{username}:{token}".encode()).decode("ascii")
        return f"Basic {encoded}"

    async def _dispatch_remote_ticket_create(
        self,
        *,
        integration: TenantIntegration,
        auth_user: str,
        api_token: str,
        summary: str,
        description: str,
        issue_type: str,
        severity: str,
        priority: str | None,
        fallback_status: str,
    ) -> dict[str, str]:
        safe_base = validate_webhook_target_url(
            integration.base_url,
            dns_resolver=self._dns_resolver,
        ).rstrip("/")
        headers = {
            "Authorization": self._basic_auth_header(auth_user, api_token),
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

        if integration.provider == TicketingProvider.JIRA.value:
            endpoint = f"{safe_base}/rest/api/3/issue"
            body: dict[str, Any] = {
                "fields": {
                    "project": {"key": integration.project_or_table},
                    "summary": summary,
                    "issuetype": {"name": issue_type or "Task"},
                    "description": {
                        "type": "doc",
                        "version": 1,
                        "content": [
                            {
                                "type": "paragraph",
                                "content": [{"type": "text", "text": description}],
                            }
                        ],
                    },
                    "labels": ["kavach", f"severity-{severity}"],
                }
            }
            if priority:
                body["fields"]["priority"] = {"name": priority}
            resp = await self._send_http("POST", endpoint, headers=headers, json_body=body)
            if resp.status_code not in (200, 201):
                raise KavachError(
                    code=ErrorCode.CONNECTOR_SYNC_FAILED,
                    message=f"Jira issue creation failed with HTTP {resp.status_code}.",
                    status_code=502,
                )
            data = resp.json()
            key = str(data.get("key") or data.get("id") or "")
            ticket_id = str(data.get("id") or key)
            return {
                "id": ticket_id,
                "key": key,
                "url": f"{safe_base}/browse/{quote(key)}",
                "status": fallback_status,
            }

        # ServiceNow Table API
        table = quote(integration.project_or_table)
        endpoint = f"{safe_base}/api/now/table/{table}"
        urgency_map = {"critical": "1", "high": "1", "medium": "2", "low": "3", "info": "3"}
        body = {
            "short_description": summary,
            "description": description,
            "category": issue_type or "Security",
            "urgency": urgency_map.get(severity.lower(), "2"),
        }
        resp = await self._send_http("POST", endpoint, headers=headers, json_body=body)
        if resp.status_code not in (200, 201):
            raise KavachError(
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
                message=f"ServiceNow ticket creation failed with HTTP {resp.status_code}.",
                status_code=502,
            )
        raw_data = resp.json()
        res = raw_data.get("result") if isinstance(raw_data.get("result"), dict) else raw_data
        sys_id = str(res.get("sys_id") or res.get("id") or "")
        number = str(res.get("number") or sys_id)
        ext_status = str(res.get("state") or fallback_status)
        return {
            "id": sys_id,
            "key": number,
            "url": f"{safe_base}/nav_to.do?uri={table}.do?sys_id={quote(sys_id)}",
            "status": ext_status,
        }

    async def _dispatch_remote_ticket_status_update(
        self,
        *,
        integration: TenantIntegration,
        ticket: FindingTicket,
        auth_user: str,
        api_token: str,
        target_status: str,
    ) -> None:
        safe_base = validate_webhook_target_url(
            integration.base_url,
            dns_resolver=self._dns_resolver,
        ).rstrip("/")
        headers = {
            "Authorization": self._basic_auth_header(auth_user, api_token),
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if integration.provider == TicketingProvider.JIRA.value:
            endpoint = (
                f"{safe_base}/rest/api/3/issue/{quote(ticket.external_ticket_key)}/transitions"
            )
            resp = await self._send_http(
                "POST",
                endpoint,
                headers=headers,
                json_body={"transition": {"name": target_status}},
            )
            if resp.status_code >= 400:
                raise KavachError(
                    code=ErrorCode.CONNECTOR_SYNC_FAILED,
                    message=f"Jira status transition failed with HTTP {resp.status_code}.",
                    status_code=502,
                )
            return

        table = quote(integration.project_or_table)
        endpoint = f"{safe_base}/api/now/table/{table}/{quote(ticket.external_ticket_id)}"
        resp = await self._send_http(
            "PATCH",
            endpoint,
            headers=headers,
            json_body={"state": target_status},
        )
        if resp.status_code >= 400:
            raise KavachError(
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
                message=f"ServiceNow status update failed with HTTP {resp.status_code}.",
                status_code=502,
            )

    async def _send_http(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        json_body: dict[str, Any],
    ) -> httpx.Response:
        if self._http_client is not None:
            return await self._http_client.request(method, url, headers=headers, json=json_body)
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
            return await client.request(method, url, headers=headers, json=json_body)
