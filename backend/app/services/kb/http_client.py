"""Rate-limit-compliant, SSRF-hardened conditional HTTP fetcher for KB feeds."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from app.models.knowledge_base import KbSource

ALLOWED_KB_HOSTS_BY_SOURCE: dict[str, frozenset[str]] = {
    KbSource.OSV.value: frozenset(
        {
            "osv-vulnerabilities.storage.googleapis.com",
            "api.osv.dev",
        }
    ),
    KbSource.NVD.value: frozenset({"services.nvd.nist.gov"}),
    KbSource.CISA_KEV.value: frozenset({"www.cisa.gov"}),
    KbSource.EPSS.value: frozenset(
        {
            "epss.empiricalsecurity.com",
            "epss.cyentia.com",
        }
    ),
    KbSource.DEBIAN.value: frozenset({"security-tracker.debian.org"}),
    KbSource.UBUNTU.value: frozenset(
        {
            "security-metadata.canonical.com",
            "ubuntu.com",
            "raw.githubusercontent.com",
        }
    ),
    KbSource.REDHAT.value: frozenset({"security.access.redhat.com"}),
    KbSource.ROCKY.value: frozenset(
        {
            "errata.rockylinux.org",
            "dl.rockylinux.org",
        }
    ),
    KbSource.ALPINE.value: frozenset({"secdb.alpinelinux.org"}),
    KbSource.MSRC.value: frozenset({"api.msrc.microsoft.com"}),
}


class KbHttpError(RuntimeError):
    """Raised on upstream HTTP failure, rate exhaustion, or SSRF allowlist violation."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def validate_kb_url(source: str, url: str) -> str:
    """Enforce HTTPS-only URLs pinned to each source's explicit domain allowlist."""
    cleaned = (url or "").strip()
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise KbHttpError(f"KB feed URL for '{source}' must use HTTPS.")
    if parsed.username or parsed.password:
        raise KbHttpError(f"KB feed URL for '{source}' must not embed credentials.")
    host = (parsed.hostname or "").lower()
    allowed = ALLOWED_KB_HOSTS_BY_SOURCE.get(source, frozenset())
    if host not in allowed:
        raise KbHttpError(f"Host '{host}' is not allowlisted for KB source '{source}'.")
    return cleaned


@dataclass(frozen=True)
class ConditionalHttpResult:
    """Result from a conditional HTTP GET supporting ETag / Last-Modified and 304."""

    not_modified: bool
    status_code: int
    url: str
    content: bytes = b""
    etag: str | None = None
    last_modified: str | None = None


class KbHttpClient:
    """Resilient HTTP client with conditional headers, host-validated redirects, and rate limiting."""

    def __init__(
        self,
        *,
        http_client: httpx.AsyncClient | None = None,
        nvd_api_key: str | None = None,
        max_download_bytes: int = 32 * 1024 * 1024,
        max_retries: int = 3,
        backoff_base_seconds: float = 1.0,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        min_intervals_by_source: dict[str, float] | None = None,
    ) -> None:
        self._http_client = http_client
        self._nvd_api_key = (nvd_api_key or "").strip() or None
        self._max_download_bytes = max(65536, max_download_bytes)
        self._max_retries = max_retries
        self._backoff_base = backoff_base_seconds
        self._sleep_fn = sleep_fn
        # Official NVD rate limit: 5 req/30s unauth (~6.1s), 50 req/30s with key (~0.65s).
        nvd_interval = 0.65 if self._nvd_api_key else 6.1
        self._min_intervals: dict[str, float] = {
            KbSource.NVD.value: nvd_interval,
            KbSource.MSRC.value: 0.5,
            KbSource.ROCKY.value: 0.25,
            KbSource.REDHAT.value: 0.25,
        }
        if min_intervals_by_source:
            self._min_intervals.update(min_intervals_by_source)
        self._last_req_by_source: dict[str, float] = {}

    async def _throttle(self, source: str) -> None:
        interval = self._min_intervals.get(source, 0.0)
        if interval <= 0.0:
            self._last_req_by_source[source] = time.monotonic()
            return
        last = self._last_req_by_source.get(source)
        if last is not None:
            elapsed = time.monotonic() - last
            if elapsed < interval:
                await self._sleep_fn(interval - elapsed)
        self._last_req_by_source[source] = time.monotonic()

    async def fetch_bytes(
        self,
        *,
        source: str,
        url: str,
        params: dict[str, Any] | None = None,
        etag: str | None = None,
        last_modified: str | None = None,
        extra_headers: dict[str, str] | None = None,
        accept: str = "application/json, text/plain, */*",
    ) -> ConditionalHttpResult:
        """Perform an allowlisted conditional GET with retries, Retry-After backoff, and size bounds."""
        current_url = validate_kb_url(source, url)
        headers: dict[str, str] = {
            "Accept": accept,
            "User-Agent": "Kavach-KB-Sync/1.0 (+https://kavach.jyotirmoyb.com)",
        }
        if etag:
            headers["If-None-Match"] = etag
        if last_modified:
            headers["If-Modified-Since"] = last_modified
        if source == KbSource.NVD.value and self._nvd_api_key:
            headers["apiKey"] = self._nvd_api_key
        if extra_headers:
            headers.update(extra_headers)

        owns_client = self._http_client is None
        client = self._http_client or httpx.AsyncClient(timeout=30.0, follow_redirects=False)
        try:
            attempt = 0
            redirects = 0
            while True:
                attempt += 1
                await self._throttle(source)
                try:
                    resp = await client.get(
                        current_url,
                        params=params if redirects == 0 else None,
                        headers=headers,
                        follow_redirects=False,
                    )
                except httpx.HTTPError as exc:
                    if attempt > self._max_retries:
                        raise KbHttpError(
                            f"HTTP transport error fetching {source} ({current_url}): {type(exc).__name__}"
                        ) from exc
                    await self._sleep_fn(self._backoff_base * (2 ** (attempt - 1)))
                    continue

                if resp.status_code in (301, 302, 303, 307, 308):
                    location = resp.headers.get("Location") or resp.headers.get("location")
                    if not location or redirects >= 3:
                        raise KbHttpError(
                            f"Invalid or excessive redirects for {source} ({current_url}).",
                            status_code=resp.status_code,
                        )
                    next_url = urljoin(current_url, location.strip())
                    current_url = validate_kb_url(source, next_url)
                    redirects += 1
                    attempt -= 1
                    continue

                if resp.status_code == 304:
                    return ConditionalHttpResult(
                        not_modified=True,
                        status_code=304,
                        url=current_url,
                        etag=resp.headers.get("ETag") or resp.headers.get("etag") or etag,
                        last_modified=resp.headers.get("Last-Modified")
                        or resp.headers.get("last-modified")
                        or last_modified,
                    )

                if resp.status_code in (429, 500, 502, 503, 504):
                    if attempt > self._max_retries:
                        raise KbHttpError(
                            f"KB source '{source}' returned HTTP {resp.status_code} after {self._max_retries} retries.",
                            status_code=resp.status_code,
                        )
                    retry_after = resp.headers.get("Retry-After")
                    delay = self._backoff_base * (2 ** (attempt - 1))
                    if retry_after:
                        try:
                            delay = max(0.05, min(float(retry_after.strip()), 30.0))
                        except ValueError:
                            pass
                    await self._sleep_fn(delay)
                    continue

                if resp.status_code >= 400:
                    raise KbHttpError(
                        f"KB source '{source}' failed with HTTP {resp.status_code}.",
                        status_code=resp.status_code,
                    )

                if len(resp.content) > self._max_download_bytes:
                    raise KbHttpError(
                        f"KB response from '{source}' exceeded {self._max_download_bytes} bytes."
                    )

                return ConditionalHttpResult(
                    not_modified=False,
                    status_code=resp.status_code,
                    url=current_url,
                    content=resp.content,
                    etag=resp.headers.get("ETag") or resp.headers.get("etag"),
                    last_modified=resp.headers.get("Last-Modified")
                    or resp.headers.get("last-modified"),
                )
        finally:
            if owns_client:
                await client.aclose()
