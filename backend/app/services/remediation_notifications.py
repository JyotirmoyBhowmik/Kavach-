from __future__ import annotations

import asyncio
import logging
import smtplib
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import httpx

from app.core.config import Settings
from app.core.encryption import CredentialEncryptionService
from app.core.errors import ErrorCode, KavachError
from app.models.remediation import (
    InAppNotification,
    NotificationDeliveryLog,
    NotificationEventType,
    TenantNotificationChannel,
)

logger = logging.getLogger("kavach.services.remediation_notifications")

ALLOWED_SLACK_WEBHOOK_HOSTS: frozenset[str] = frozenset(
    {
        "hooks.slack.com",
        "hooks.slack-gov.com",
    }
)

EmailSender = Callable[[str, str, str], Awaitable[None]]


def validate_slack_webhook_url(raw_url: str) -> str:
    """Strictly validate Slack incoming webhook URLs to prevent SSRF."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="Slack webhook URL must not be empty.",
            status_code=422,
        )
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() != "https":
        raise KavachError(
            code=ErrorCode.CONNECTOR_HOST_NOT_ALLOWED,
            message="Slack webhook URL must use https://.",
            status_code=422,
        )
    if parsed.username or parsed.password:
        raise KavachError(
            code=ErrorCode.CONNECTOR_HOST_NOT_ALLOWED,
            message="Slack webhook URL must not embed credentials.",
            status_code=422,
        )
    hostname = (parsed.hostname or "").strip().lower()
    if hostname not in ALLOWED_SLACK_WEBHOOK_HOSTS:
        raise KavachError(
            code=ErrorCode.CONNECTOR_HOST_NOT_ALLOWED,
            message=(
                "Slack webhook host is not allowlisted. Expected https://hooks.slack.com/services/..."
            ),
            status_code=422,
        )
    if parsed.port not in (None, 443):
        raise KavachError(
            code=ErrorCode.CONNECTOR_HOST_NOT_ALLOWED,
            message="Slack webhook URL must use default HTTPS port 443.",
            status_code=422,
        )
    if not parsed.path.startswith("/services/") or len(parsed.path) <= len("/services/"):
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="Slack webhook URL path must begin with /services/.",
            status_code=422,
        )
    if parsed.query or parsed.fragment:
        raise KavachError(
            code=ErrorCode.VALIDATION_ERROR,
            message="Slack webhook URL must not contain query parameters or fragments.",
            status_code=422,
        )
    return f"https://{hostname}{parsed.path}"


@dataclass(frozen=True)
class NotificationDispatchSummary:
    in_app_created: int = 0
    emails_sent: int = 0
    slack_sent: int = 0
    failures: int = 0


def _channel_allows_event(
    channel_cfg: TenantNotificationChannel | None,
    event_type: NotificationEventType,
) -> bool:
    if channel_cfg is None:
        return True
    if event_type == NotificationEventType.FINDING_ASSIGNED:
        return bool(channel_cfg.notify_on_assignment)
    if event_type == NotificationEventType.SLA_APPROACHING:
        return bool(channel_cfg.notify_on_sla_approaching)
    if event_type == NotificationEventType.SLA_BREACHED:
        return bool(channel_cfg.notify_on_sla_breach)
    if event_type in (
        NotificationEventType.EXCEPTION_EXPIRED,
        NotificationEventType.EXCEPTION_REQUESTED,
        NotificationEventType.EXCEPTION_DECIDED,
    ):
        return bool(channel_cfg.notify_on_exception_expiry)
    return True


def _smtp_send_sync(
    *,
    host: str,
    port: int,
    username: str | None,
    password: str | None,
    from_email: str,
    use_tls: bool,
    to_email: str,
    subject: str,
    body: str,
) -> None:
    msg = EmailMessage()
    msg["From"] = from_email
    msg["To"] = to_email
    msg["Subject"] = subject
    msg.set_content(body)
    with smtplib.SMTP(host, port, timeout=10) as client:
        if use_tls:
            client.starttls()
        if username and password:
            client.login(username, password)
        client.send_message(msg)


class NotificationDispatcher:
    """Multi-channel remediation notification dispatcher (In-App + Email + Slack Webhook)."""

    def __init__(
        self,
        *,
        settings: Settings,
        encryption_service: CredentialEncryptionService | None = None,
        http_client: Any = None,
        email_sender: EmailSender | None = None,
    ) -> None:
        self._settings = settings
        self._encryption = encryption_service or CredentialEncryptionService.from_settings(settings)
        self._http_client = http_client
        self._email_sender = email_sender

    async def _send_email(self, *, to_email: str, subject: str, body: str) -> tuple[str, str | None]:
        if self._email_sender is not None:
            try:
                await self._email_sender(to_email, subject, body)
                return "sent", None
            except Exception as exc:
                return "failed", str(exc)[:450]

        if not self._settings.smtp_host:
            return "skipped_unconfigured", "SMTP_HOST is not configured"

        try:
            smtp_pwd = (
                self._settings.smtp_password.get_secret_value()
                if self._settings.smtp_password is not None
                else None
            )
            await asyncio.to_thread(
                _smtp_send_sync,
                host=self._settings.smtp_host,
                port=int(self._settings.smtp_port),
                username=self._settings.smtp_username,
                password=smtp_pwd,
                from_email=self._settings.smtp_from_email,
                use_tls=bool(self._settings.smtp_use_tls),
                to_email=to_email,
                subject=subject,
                body=body,
            )
            return "sent", None
        except Exception as exc:
            logger.warning("Failed to send remediation notification email: %s", exc)
            return "failed", str(exc)[:450]

    async def _post_slack_webhook(
        self,
        *,
        webhook_url: str,
        title: str,
        body: str,
        severity: str,
        event_type: str,
        finding_id: UUID | None,
        mention_handles: Sequence[str] = (),
    ) -> tuple[str, str | None]:
        safe_url = validate_slack_webhook_url(webhook_url)
        mention_line = ""
        cleaned_handles = [h.strip() for h in mention_handles if h and h.strip()]
        if cleaned_handles:
            formatted = " ".join(
                h if h.startswith("<@") or h.startswith("@") else f"@{h}"
                for h in dict.fromkeys(cleaned_handles)
            )
            mention_line = f"\n*Notify:* {formatted}"

        full_body = f"{body[:2350]}{mention_line}"
        payload: dict[str, Any] = {
            "text": f"[Kavach · {severity.upper()}] {title}\n{full_body}",
            "blocks": [
                {
                    "type": "header",
                    "text": {"type": "plain_text", "text": f"Kavach · {title[:120]}"},
                },
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": full_body[:2500]},
                },
                {
                    "type": "context",
                    "elements": [
                        {
                            "type": "mrkdwn",
                            "text": f"*Event:* `{event_type}`  |  *Severity:* `{severity}`"
                            + (f"  |  *Finding:* `{finding_id}`" if finding_id else ""),
                        }
                    ],
                },
            ],
        }
        try:
            if self._http_client is not None:
                resp = await self._http_client.post(safe_url, json=payload)
            else:
                async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
                    resp = await client.post(safe_url, json=payload)
            if 200 <= resp.status_code < 300:
                return "sent", None
            return "failed", f"Slack returned HTTP {resp.status_code}"
        except Exception as exc:
            logger.warning("Failed to post Slack remediation notification: %s", exc)
            return "failed", str(exc)[:450]

    @staticmethod
    def _pref_allows_event(pref: Any, *, event_type: NotificationEventType, severity: str) -> bool:
        if pref is None:
            return True
        if event_type == NotificationEventType.FINDING_ASSIGNED and not bool(
            getattr(pref, "remediation_assigned_enabled", True)
        ):
            return False
        sev_lower = (severity or "").lower()
        if sev_lower == "critical" and not bool(getattr(pref, "critical_findings_enabled", True)):
            return False
        if sev_lower == "high" and not bool(getattr(pref, "high_findings_enabled", True)):
            return False
        return True

    async def dispatch_event(
        self,
        *,
        repo: Any,
        tenant_id: UUID,
        event_type: NotificationEventType,
        title: str,
        body: str,
        severity: str = "info",
        finding_id: UUID | None = None,
        target_user_ids: Sequence[UUID] = (),
        target_emails: Sequence[str] = (),
        details: dict[str, Any] | None = None,
    ) -> NotificationDispatchSummary:
        channel_cfg: TenantNotificationChannel | None = await repo.get_notification_channel(
            tenant_id=tenant_id
        )
        if not _channel_allows_event(channel_cfg, event_type):
            return NotificationDispatchSummary()

        in_app_enabled = True if channel_cfg is None else bool(channel_cfg.in_app_enabled)
        email_enabled = True if channel_cfg is None else bool(channel_cfg.email_enabled)
        slack_enabled = False if channel_cfg is None else bool(channel_cfg.slack_enabled)

        in_app_count = 0
        emails_sent = 0
        slack_sent = 0
        failures = 0

        dedup_user_ids: list[UUID] = []
        seen_uids: set[UUID] = set()
        for uid in target_user_ids:
            if uid not in seen_uids:
                seen_uids.add(uid)
                dedup_user_ids.append(uid)

        dedup_emails = list(
            dict.fromkeys(e.strip().lower() for e in target_emails if e and e.strip())
        )

        prefs_by_email: dict[str, Any] = {}
        list_prefs_fn = getattr(repo, "list_user_notification_preferences", None)
        if list_prefs_fn is not None and (dedup_user_ids or dedup_emails):
            prefs_by_email = await list_prefs_fn(
                tenant_id=tenant_id,
                user_ids=dedup_user_ids,
                emails=dedup_emails,
            )

        # 1. In-app notification inbox persistence
        if in_app_enabled:
            recipient_uids: list[UUID | None] = (
                list(dedup_user_ids) if dedup_user_ids else [None]
            )
            for uid in recipient_uids:
                notif = InAppNotification(
                    tenant_id=tenant_id,
                    user_id=uid,
                    finding_id=finding_id,
                    event_type=event_type.value,
                    title=title[:200],
                    body=body,
                    severity=(severity or "info").lower()[:16],
                    details=dict(details or {}),
                )
                await repo.create_in_app_notification(notif)
                await repo.create_delivery_log(
                    NotificationDeliveryLog(
                        tenant_id=tenant_id,
                        finding_id=finding_id,
                        channel="in_app",
                        event_type=event_type.value,
                        recipient=str(uid) if uid else "tenant_broadcast",
                        status="sent",
                    )
                )
                in_app_count += 1

        # 2. Email notifications (respecting each user's NotificationPreference)
        if email_enabled and dedup_emails:
            for email in dedup_emails:
                user_pref = prefs_by_email.get(email)
                if user_pref is not None and (
                    not bool(getattr(user_pref, "email_enabled", True))
                    or not self._pref_allows_event(
                        user_pref, event_type=event_type, severity=severity
                    )
                ):
                    await repo.create_delivery_log(
                        NotificationDeliveryLog(
                            tenant_id=tenant_id,
                            finding_id=finding_id,
                            channel="email",
                            event_type=event_type.value,
                            recipient=email[:255],
                            status="skipped_user_preference",
                            error_message="User disabled email or event notifications in preferences.",
                        )
                    )
                    continue

                delivery_status, err = await self._send_email(
                    to_email=email,
                    subject=f"[Kavach] {title}",
                    body=body,
                )
                await repo.create_delivery_log(
                    NotificationDeliveryLog(
                        tenant_id=tenant_id,
                        finding_id=finding_id,
                        channel="email",
                        event_type=event_type.value,
                        recipient=email[:255],
                        status=delivery_status,
                        error_message=err,
                    )
                )
                if delivery_status == "sent":
                    emails_sent += 1
                elif delivery_status == "failed":
                    failures += 1

        # 3. Slack incoming webhook (honors per-user Slack opt-out for user-targeted events and attaches @handles when opted in)
        if (
            slack_enabled
            and channel_cfg is not None
            and channel_cfg.slack_webhook_encrypted
        ):
            mention_handles: list[str] = []
            if prefs_by_email and event_type == NotificationEventType.FINDING_ASSIGNED:
                any_opted_in = False
                for email in dedup_emails:
                    pref = prefs_by_email.get(email)
                    if pref is None or (
                        bool(getattr(pref, "slack_enabled", True))
                        and self._pref_allows_event(
                            pref, event_type=event_type, severity=severity
                        )
                    ):
                        any_opted_in = True
                        if pref is not None and getattr(pref, "slack_handle", None):
                            mention_handles.append(str(pref.slack_handle))
                if dedup_emails and all(e in prefs_by_email for e in dedup_emails) and not any_opted_in:
                    await repo.create_delivery_log(
                        NotificationDeliveryLog(
                            tenant_id=tenant_id,
                            finding_id=finding_id,
                            channel="slack",
                            event_type=event_type.value,
                            recipient=channel_cfg.slack_channel_label or "slack_webhook",
                            status="skipped_user_preference",
                            error_message="Target users opted out of Slack notifications.",
                        )
                    )
                    return NotificationDispatchSummary(
                        in_app_created=in_app_count,
                        emails_sent=emails_sent,
                        slack_sent=slack_sent,
                        failures=failures,
                    )
            else:
                for pref in prefs_by_email.values():
                    if bool(getattr(pref, "slack_enabled", False)) and getattr(
                        pref, "slack_handle", None
                    ):
                        mention_handles.append(str(pref.slack_handle))

            try:
                decrypted = self._encryption.decrypt_dict(
                    channel_cfg.slack_webhook_encrypted,
                    tenant_id=str(tenant_id),
                )
                webhook_url = str(decrypted.get("webhook_url") or "").strip()
            except Exception as exc:
                webhook_url = ""
                failures += 1
                await repo.create_delivery_log(
                    NotificationDeliveryLog(
                        tenant_id=tenant_id,
                        finding_id=finding_id,
                        channel="slack",
                        event_type=event_type.value,
                        recipient=channel_cfg.slack_channel_label or "slack_webhook",
                        status="failed",
                        error_message=f"Decryption failed: {exc}"[:450],
                    )
                )
            if webhook_url:
                delivery_status, err = await self._post_slack_webhook(
                    webhook_url=webhook_url,
                    title=title,
                    body=body,
                    severity=severity,
                    event_type=event_type.value,
                    finding_id=finding_id,
                    mention_handles=mention_handles,
                )
                await repo.create_delivery_log(
                    NotificationDeliveryLog(
                        tenant_id=tenant_id,
                        finding_id=finding_id,
                        channel="slack",
                        event_type=event_type.value,
                        recipient=channel_cfg.slack_channel_label or "slack_webhook",
                        status=delivery_status,
                        error_message=err,
                    )
                )
                if delivery_status == "sent":
                    slack_sent += 1
                elif delivery_status == "failed":
                    failures += 1

        return NotificationDispatchSummary(
            in_app_created=in_app_count,
            emails_sent=emails_sent,
            slack_sent=slack_sent,
            failures=failures,
        )
