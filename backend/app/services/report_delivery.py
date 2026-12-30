"""Pure-Python signed expiring report download links, schedule evaluation, and SMTP email delivery."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import re
import smtplib
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from typing import Literal

TOKEN_DOMAIN = "kavach-report-download-v1"  # noqa: S105
MAX_RECIPIENTS_PER_DELIVERY = 25
DEFAULT_DOWNLOAD_LINK_TTL_HOURS = 24
MAX_DOWNLOAD_LINK_TTL_HOURS = 168  # 7 days

_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
ReportKind = Literal["dashboard", "assessment"]
ScheduleCadence = Literal["daily", "weekly", "monthly"]


class ReportDeliveryError(ValueError):
    """Raised when a signed report download token or recipient configuration is invalid."""


@dataclass(frozen=True)
class SignedDownloadClaims:
    """Verified claims from a signed, expiring report download token."""

    report_kind: ReportKind
    report_id: str
    tenant_id: str
    recipient_email: str | None
    issued_at: int
    expires_at: int


@dataclass(frozen=True)
class ReportScheduleConfig:
    """Tenant-scoped scheduled email delivery specification for a report."""

    schedule_id: str
    tenant_id: str
    report_kind: ReportKind
    report_type: str
    export_format: str
    cadence: ScheduleCadence
    recipients: tuple[str, ...]
    enabled: bool = True
    last_sent_at: datetime | None = None
    next_run_at: datetime | None = None


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * ((4 - len(encoded) % 4) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


def _derive_signing_key(secret_key: str) -> bytes:
    if not secret_key or len(secret_key.strip()) < 16:
        raise ReportDeliveryError("Signing secret must be at least 16 characters.")
    return hmac.new(
        secret_key.encode("utf-8"),
        TOKEN_DOMAIN.encode("utf-8"),
        hashlib.sha256,
    ).digest()


def validate_report_recipients(
    raw_recipients: Sequence[str],
    *,
    max_count: int = MAX_RECIPIENTS_PER_DELIVERY,
) -> tuple[str, ...]:
    """Validate, lowercase, deduplicate, and bound report email recipients against header injection."""
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in raw_recipients:
        if not isinstance(raw, str):
            raise ReportDeliveryError("Recipient email must be a string.")
        if "\r" in raw or "\n" in raw or "\x00" in raw:
            raise ReportDeliveryError("Recipient email contains forbidden control characters.")
        email = raw.strip().lower()
        if not email:
            continue
        if len(email) > 254 or not _EMAIL_RE.fullmatch(email):
            raise ReportDeliveryError(f"Invalid recipient email address: {email[:64]}")
        if email not in seen:
            seen.add(email)
            cleaned.append(email)
    if not cleaned:
        raise ReportDeliveryError("At least one valid recipient email address is required.")
    if len(cleaned) > max_count:
        raise ReportDeliveryError(f"Recipient count exceeds maximum allowed ({max_count}).")
    return tuple(cleaned)


def create_signed_download_token(
    *,
    secret_key: str,
    report_kind: ReportKind,
    report_id: str,
    tenant_id: str,
    recipient_email: str | None = None,
    ttl_hours: int = DEFAULT_DOWNLOAD_LINK_TTL_HOURS,
    now: datetime | None = None,
) -> tuple[str, datetime]:
    """Mint an HMAC-SHA256 signed, expiring download token bound to tenant and report ID."""
    if report_kind not in ("dashboard", "assessment"):
        raise ReportDeliveryError(f"Unsupported report kind: {report_kind}")
    bounded_ttl = max(1, min(int(ttl_hours), MAX_DOWNLOAD_LINK_TTL_HOURS))
    ref_now = (now or datetime.now(UTC)).astimezone(UTC)
    exp_dt = ref_now + timedelta(hours=bounded_ttl)

    safe_recipient: str | None = None
    if recipient_email:
        safe_recipient = validate_report_recipients([recipient_email], max_count=1)[0]

    payload = {
        "k": report_kind,
        "r": str(report_id),
        "t": str(tenant_id),
        "e": safe_recipient,
        "iat": int(ref_now.timestamp()),
        "exp": int(exp_dt.timestamp()),
    }
    encoded_payload = _b64url_encode(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    sig = hmac.new(
        _derive_signing_key(secret_key),
        encoded_payload.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{encoded_payload}.{_b64url_encode(sig)}", exp_dt


def verify_signed_download_token(
    *,
    token: str,
    secret_key: str,
    expected_report_kind: ReportKind | None = None,
    expected_tenant_id: str | None = None,
    now: datetime | None = None,
) -> SignedDownloadClaims:
    """Verify HMAC signature, expiration, report kind, and optional tenant match in constant time."""
    if not token or "." not in token or len(token) > 2048:
        raise ReportDeliveryError("Malformed report download token.")
    parts = token.split(".")
    if len(parts) != 2:
        raise ReportDeliveryError("Malformed report download token.")
    encoded_payload, encoded_sig = parts
    expected_sig = hmac.new(
        _derive_signing_key(secret_key),
        encoded_payload.encode("ascii"),
        hashlib.sha256,
    ).digest()
    try:
        provided_sig = _b64url_decode(encoded_sig)
    except Exception as exc:
        raise ReportDeliveryError("Malformed token signature.") from exc
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise ReportDeliveryError("Invalid report download token signature.")

    try:
        data = json.loads(_b64url_decode(encoded_payload).decode("utf-8"))
    except Exception as exc:
        raise ReportDeliveryError("Malformed token payload.") from exc
    if not isinstance(data, dict):
        raise ReportDeliveryError("Malformed token payload.")

    report_kind = str(data.get("k") or "")
    if report_kind not in ("dashboard", "assessment"):
        raise ReportDeliveryError("Invalid report kind in token.")
    if expected_report_kind is not None and report_kind != expected_report_kind:
        raise ReportDeliveryError("Download token does not match requested report endpoint.")

    tenant_id = str(data.get("t") or "")
    report_id = str(data.get("r") or "")
    if not tenant_id or not report_id:
        raise ReportDeliveryError("Token is missing tenant or report identifier.")
    if expected_tenant_id is not None and tenant_id != str(expected_tenant_id):
        raise ReportDeliveryError("Download token tenant does not match active tenant.")

    try:
        iat = int(data["iat"])
        exp = int(data["exp"])
    except Exception as exc:
        raise ReportDeliveryError("Token timestamps are invalid.") from exc

    ref_ts = int((now or datetime.now(UTC)).astimezone(UTC).timestamp())
    if exp <= ref_ts:
        raise ReportDeliveryError("Report download link has expired.")

    return SignedDownloadClaims(
        report_kind=report_kind,  # type: ignore[arg-type]
        report_id=report_id,
        tenant_id=tenant_id,
        recipient_email=str(data["e"]) if data.get("e") else None,
        issued_at=iat,
        expires_at=exp,
    )


def normalize_schedule_cadence(raw: str) -> ScheduleCadence:
    cleaned = (raw or "").strip().lower()
    if cleaned not in ("daily", "weekly", "monthly"):
        raise ReportDeliveryError("Schedule cadence must be 'daily', 'weekly', or 'monthly'.")
    return cleaned  # type: ignore[return-value]


def next_scheduled_run_at(cadence: ScheduleCadence, *, from_time: datetime) -> datetime:
    base = from_time.astimezone(UTC) if from_time.tzinfo else from_time.replace(tzinfo=UTC)
    if cadence == "daily":
        return base + timedelta(days=1)
    if cadence == "weekly":
        return base + timedelta(days=7)
    return base + timedelta(days=30)


def is_schedule_due(schedule: ReportScheduleConfig, *, now: datetime | None = None) -> bool:
    if not schedule.enabled:
        return False
    ref = (now or datetime.now(UTC)).astimezone(UTC)
    if schedule.next_run_at is not None:
        nxt = (
            schedule.next_run_at.astimezone(UTC)
            if schedule.next_run_at.tzinfo
            else schedule.next_run_at.replace(tzinfo=UTC)
        )
        return ref >= nxt
    if schedule.last_sent_at is None:
        return True
    last = (
        schedule.last_sent_at.astimezone(UTC)
        if schedule.last_sent_at.tzinfo
        else schedule.last_sent_at.replace(tzinfo=UTC)
    )
    return ref >= next_scheduled_run_at(schedule.cadence, from_time=last)


def build_report_email_message(
    *,
    from_email: str,
    to_email: str,
    report_title: str,
    report_type: str,
    export_format: str,
    download_url: str,
    expires_at: datetime,
    content_sha256: str,
    summary_highlights: Sequence[str] = (),
) -> EmailMessage:
    """Build a safe plain-text email containing a signed expiring download link."""
    safe_to = validate_report_recipients([to_email], max_count=1)[0]
    safe_title = report_title.replace("\r", " ").replace("\n", " ").strip()[:140]
    exp_str = expires_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")

    lines = [
        f"Your scheduled Kavach security report is ready: {safe_title}",
        "",
        f"Report type: {report_type}",
        f"Format: {export_format.upper()}",
        f"SHA-256: {content_sha256}",
        f"Download link (expires {exp_str}):",
        download_url,
        "",
    ]
    if summary_highlights:
        lines.append("Highlights:")
        for item in summary_highlights[:10]:
            lines.append(f"- {item}")
        lines.append("")
    lines.append(
        "This link is tenant-scoped, signed, and expires automatically. "
        "Do not forward externally. Any remediation commands are suggestions to test in staging first."
    )

    msg = EmailMessage()
    msg["From"] = from_email.replace("\r", "").replace("\n", "").strip()
    msg["To"] = safe_to
    msg["Subject"] = f"[Kavach Report] {safe_title}"
    msg.set_content("\n".join(lines))
    return msg


def _smtp_send_message_sync(
    *,
    host: str,
    port: int,
    username: str | None,
    password: str | None,
    use_tls: bool,
    message: EmailMessage,
) -> None:
    with smtplib.SMTP(host, port, timeout=10) as client:
        if use_tls:
            client.starttls()
        if username and password:
            client.login(username, password)
        client.send_message(message)


async def send_report_email_async(
    *,
    message: EmailMessage,
    smtp_host: str | None,
    smtp_port: int = 587,
    smtp_username: str | None = None,
    smtp_password: str | None = None,
    smtp_use_tls: bool = True,
) -> tuple[str, str | None]:
    """Send a composed report email via SMTP, returning ``(status, error_message)``."""
    if not smtp_host:
        return "skipped_unconfigured", "SMTP_HOST is not configured."
    try:
        await asyncio.to_thread(
            _smtp_send_message_sync,
            host=smtp_host,
            port=int(smtp_port),
            username=smtp_username,
            password=smtp_password,
            use_tls=bool(smtp_use_tls),
            message=message,
        )
        return "sent", None
    except Exception as exc:
        return "failed", str(exc)[:300]
