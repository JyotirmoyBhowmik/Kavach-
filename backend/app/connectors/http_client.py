from __future__ import annotations

import asyncio
import email.utils
import ipaddress
import logging
import socket
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.core.errors import ConnectorError, ConnectorHostNotAllowedError, ErrorCode

logger = logging.getLogger("kavach.connectors.http")

BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "metadata",
    }
)
BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (
    ".local",
    ".localhost",
    ".internal",
    ".localdomain",
    ".home.arpa",
    ".svc",
    ".cluster.local",
    ".lan",
    ".corp",
)
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_EC2_IPV6_METADATA = ipaddress.ip_network("fd00:ec2::/32")
RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({429, 500, 502, 503, 504})


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Reject loopback, RFC1918 private, CGNAT (100.64/10), link-local (AWS/GCP/Azure metadata), multicast, and reserved IPs."""
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return _is_disallowed_ip(ip_obj.ipv4_mapped)
        if ip_obj in _EC2_IPV6_METADATA:
            return True
    elif ip_obj in _CGNAT_NETWORK:
        return True
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def _host_matches_allowlist(hostname: str, allowed_hosts: Sequence[str]) -> bool:
    """Check whether normalized hostname matches an exact or ``*.suffix`` vendor pattern."""
    host = hostname.lower().rstrip(".")
    for raw_pattern in allowed_hosts:
        pattern = raw_pattern.strip().lower().rstrip(".")
        if not pattern:
            continue
        if pattern.startswith("*."):
            suffix = pattern[1:]  # includes leading '.'
            if host.endswith(suffix) and len(host) > len(suffix):
                return True
        elif host == pattern:
            return True
    return False


def _default_dns_resolver(hostname: str) -> list[str]:
    """Resolve hostname to IP strings via system DNS."""
    infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    return sorted({str(info[4][0]) for info in infos if info[4]})


def _parse_retry_after_seconds(header_value: str | None) -> float | None:
    """Parse HTTP Retry-After header (delta-seconds or HTTP-date) into bounded wait seconds."""
    if not header_value:
        return None
    stripped = header_value.strip()
    if not stripped:
        return None
    try:
        seconds = float(stripped)
        return max(0.0, seconds)
    except ValueError:
        pass
    try:
        parsed_dt = email.utils.parsedate_to_datetime(stripped)
        if parsed_dt.tzinfo is None:
            parsed_dt = parsed_dt.replace(tzinfo=UTC)
        delta = (parsed_dt - datetime.now(UTC)).total_seconds()
        return max(0.0, delta)
    except Exception:
        return None


def _parse_hhmmss_seconds(header_value: str | None) -> float | None:
    """Parse Azure Resource Graph ``x-ms-user-quota-resets-after`` (``HH:MM:SS``) into seconds."""
    if not header_value:
        return None
    parts = header_value.strip().split(":")
    if len(parts) != 3:
        return None
    try:
        hours, minutes, seconds = float(parts[0]), float(parts[1]), float(parts[2])
        return max(0.0, hours * 3600.0 + minutes * 60.0 + seconds)
    except ValueError:
        return None


def _parse_crowdstrike_retry_after(header_value: str | None) -> float | None:
    """Parse CrowdStrike ``X-RateLimit-RetryAfter`` (Unix epoch seconds or delta seconds)."""
    if not header_value:
        return None
    stripped = header_value.strip()
    if not stripped:
        return None
    try:
        numeric = float(stripped)
    except ValueError:
        return None
    if numeric > 1_000_000_000:
        return max(0.0, numeric - time.time())
    return max(0.0, numeric)


def validate_outbound_url(
    url: str,
    *,
    allowed_hosts: Sequence[str],
    dns_resolver: Callable[[str], list[str]] | None = _default_dns_resolver,
) -> str:
    """Validate an outbound vendor URL against HTTPS, hostname allowlist, and private-IP SSRF rules."""
    if not allowed_hosts:
        raise ConnectorHostNotAllowedError(
            "Connector defines no allowed vendor hostnames; outbound HTTP requests are blocked."
        )

    parsed = urlsplit(url.strip())
    if parsed.scheme.lower() != "https":
        raise ConnectorHostNotAllowedError(
            f"Outbound connector requests require https:// (got scheme '{parsed.scheme or 'none'}')."
        )
    if parsed.username or parsed.password:
        raise ConnectorHostNotAllowedError(
            "Embedded credentials in outbound connector URLs are not permitted."
        )
    if parsed.port not in (None, 443):
        raise ConnectorHostNotAllowedError(
            f"Outbound connector requests only permit standard HTTPS port 443 (got port {parsed.port})."
        )
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise ConnectorHostNotAllowedError("Outbound connector URL is missing a hostname.")

    if hostname in BLOCKED_HOSTNAMES or any(
        hostname.endswith(sfx) for sfx in BLOCKED_HOST_SUFFIXES
    ):
        raise ConnectorHostNotAllowedError(
            f"Outbound connector target '{hostname}' is a restricted internal host."
        )

    # Reject literal IP addresses outright (connectors must target allowlisted DNS vendor hostnames)
    try:
        literal_ip = ipaddress.ip_address(hostname)
    except ValueError:
        literal_ip = None
    if literal_ip is not None:
        raise ConnectorHostNotAllowedError(
            f"Direct IP target '{hostname}' is not permitted for vendor connectors."
        )

    if not _host_matches_allowlist(hostname, allowed_hosts):
        raise ConnectorHostNotAllowedError(
            f"Host '{hostname}' is not in this connector's allowed vendor hostnames."
        )

    if dns_resolver is not None:
        try:
            resolved_ips = dns_resolver(hostname)
        except OSError as exc:
            raise ConnectorError(
                f"DNS resolution failed for vendor host '{hostname}'.",
                code=ErrorCode.CONNECTOR_SYNC_FAILED,
            ) from exc
        if not resolved_ips:
            raise ConnectorHostNotAllowedError(
                f"Vendor host '{hostname}' resolved to no routable IP addresses."
            )
        for ip_text in resolved_ips:
            try:
                ip_obj = ipaddress.ip_address(ip_text)
            except ValueError as exc:
                raise ConnectorHostNotAllowedError(
                    f"Vendor host '{hostname}' resolved to an invalid IP address."
                ) from exc
            if _is_disallowed_ip(ip_obj):
                raise ConnectorHostNotAllowedError(
                    f"Vendor host '{hostname}' resolved to a non-public IP address and was blocked."
                )

    return url.strip()


class SafeVendorHttpClient:
    """SSRF-hardened async HTTP client for vendor connectors.

    Enforces:
    - HTTPS-only requests to an explicit vendor hostname allowlist.
    - DNS resolution checks blocking loopback, private, and cloud metadata IPs.
    - ``follow_redirects=False`` to prevent open-redirect SSRF bypasses.
    - Strict per-request timeouts, bounded exponential backoff retries, and ``Retry-After`` respect.
    - Never logs request headers or credential tokens.
    """

    def __init__(
        self,
        *,
        allowed_hosts: Sequence[str],
        timeout_seconds: float = 10.0,
        max_retries: int = 3,
        backoff_base_seconds: float = 0.5,
        max_retry_wait_seconds: float = 10.0,
        dns_resolver: Callable[[str], list[str]] | None = _default_dns_resolver,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep_fn: Callable[[float], Any] = asyncio.sleep,
    ) -> None:
        self._allowed_hosts = tuple(allowed_hosts)
        self._timeout = httpx.Timeout(timeout_seconds, connect=min(5.0, timeout_seconds))
        self._max_retries = max(0, max_retries)
        self._backoff_base = max(0.05, backoff_base_seconds)
        self._max_retry_wait = max(0.5, max_retry_wait_seconds)
        self._dns_resolver = dns_resolver
        self._transport = transport
        self._sleep = sleep_fn

    async def __aenter__(self) -> SafeVendorHttpClient:
        return self

    async def __aexit__(self, *args: object) -> None:
        return None

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        json_body: Any | None = None,
        content: bytes | str | None = None,
        deadline_monotonic: float | None = None,
    ) -> httpx.Response:
        validated_url = validate_outbound_url(
            url,
            allowed_hosts=self._allowed_hosts,
            dns_resolver=self._dns_resolver,
        )

        last_exc: Exception | None = None
        async with httpx.AsyncClient(
            timeout=self._timeout,
            follow_redirects=False,
            transport=self._transport,
        ) as client:
            for attempt in range(self._max_retries + 1):
                if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                    raise TimeoutError(
                        "Connector invocation time budget exhausted before HTTP call."
                    )

                try:
                    request_kwargs: dict[str, Any] = {
                        "method": method.upper(),
                        "url": validated_url,
                        "headers": dict(headers) if headers else None,
                        "params": dict(params) if params else None,
                    }
                    if content is not None:
                        request_kwargs["content"] = content
                    elif json_body is not None:
                        request_kwargs["json"] = json_body
                    response = await client.request(**request_kwargs)
                except (httpx.TimeoutException, httpx.TransportError) as exc:
                    last_exc = exc
                    if attempt >= self._max_retries:
                        raise ConnectorError(
                            f"Vendor API request failed after {attempt + 1} attempts: {type(exc).__name__}.",
                            code=ErrorCode.CONNECTOR_SYNC_FAILED,
                        ) from exc
                    wait_seconds = min(self._backoff_base * (2**attempt), self._max_retry_wait)
                    await self._wait_respecting_deadline(wait_seconds, deadline_monotonic)
                    continue

                if 300 <= response.status_code < 400:
                    raise ConnectorHostNotAllowedError(
                        "Outbound vendor endpoint attempted an HTTP redirect, which is disallowed."
                    )

                if response.status_code in RETRYABLE_STATUS_CODES and attempt < self._max_retries:
                    retry_after = _parse_retry_after_seconds(response.headers.get("Retry-After"))
                    if retry_after is None:
                        retry_after = _parse_crowdstrike_retry_after(
                            response.headers.get("X-RateLimit-RetryAfter")
                        )
                    if retry_after is None:
                        retry_after = _parse_hhmmss_seconds(
                            response.headers.get("x-ms-user-quota-resets-after")
                        )
                    computed_backoff = self._backoff_base * (2**attempt)
                    wait_seconds = min(
                        retry_after if retry_after is not None else computed_backoff,
                        self._max_retry_wait,
                    )
                    logger.info(
                        "Vendor API rate-limited or transient failure; backing off",
                        extra={
                            "status_code": response.status_code,
                            "attempt": attempt + 1,
                            "wait_seconds": round(wait_seconds, 2),
                        },
                    )
                    await self._wait_respecting_deadline(wait_seconds, deadline_monotonic)
                    continue

                return response

        raise ConnectorError(
            f"Vendor API request failed unexpectedly: {type(last_exc).__name__ if last_exc else 'unknown'}."
        )

    async def _wait_respecting_deadline(
        self,
        wait_seconds: float,
        deadline_monotonic: float | None,
    ) -> None:
        if deadline_monotonic is not None:
            remaining = deadline_monotonic - time.monotonic()
            if remaining <= 0.1 or wait_seconds > remaining:
                raise TimeoutError(
                    "Connector invocation time budget insufficient to wait for vendor retry backoff."
                )
        await self._sleep(wait_seconds)
