from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.models.scan import Severity

logger = logging.getLogger("kavach.services.enrichment_clients")

NVD_API_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_FEED_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
EPSS_API_BASE_URL = "https://api.first.org/data/v1/epss"

ALLOWED_ENRICHMENT_HOSTS: frozenset[str] = frozenset(
    {
        "services.nvd.nist.gov",
        "www.cisa.gov",
        "api.first.org",
    }
)

MAX_FEED_RESPONSE_BYTES: int = 25 * 1024 * 1024  # 25 MiB ceiling for KEV JSON catalog
EPSS_BATCH_SIZE: int = 100


class EnrichmentClientError(RuntimeError):
    """Raised when an external threat-intelligence feed fails after retries."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def validate_enrichment_url(url: str) -> str:
    """Enforce strict HTTPS-only host allowlisting for NVD, CISA KEV, and FIRST EPSS."""
    parsed = urlsplit((url or "").strip())
    if parsed.scheme.lower() != "https":
        raise EnrichmentClientError("Enrichment feed URLs must use HTTPS.")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_ENRICHMENT_HOSTS:
        raise EnrichmentClientError(
            f"Host '{host}' is not in the allowlisted threat-intelligence feed hosts."
        )
    return url.strip()


def sanitize_reference_urls(raw_urls: Sequence[str], *, limit: int = 25) -> list[str]:
    """Keep only safe http:// or https:// reference URLs (blocks javascript:/data: schemes)."""
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in raw_urls:
        candidate = (raw or "").strip()
        if not candidate or len(candidate) > 512:
            continue
        parsed = urlsplit(candidate)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            continue
        if candidate not in seen:
            seen.add(candidate)
            cleaned.append(candidate)
            if len(cleaned) >= limit:
                break
    return cleaned


def _parse_iso_datetime(raw: str | None) -> datetime | None:
    if not raw or not raw.strip():
        return None
    text = raw.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _parse_iso_date(raw: str | None) -> date | None:
    if not raw or not raw.strip():
        return None
    try:
        return date.fromisoformat(raw.strip()[:10])
    except ValueError:
        return None


def _severity_from_cvss(score: float | None, raw_sev: str | None = None) -> str:
    cleaned = (raw_sev or "").strip().lower()
    if cleaned in (
        Severity.CRITICAL.value,
        Severity.HIGH.value,
        Severity.MEDIUM.value,
        Severity.LOW.value,
        Severity.INFO.value,
    ):
        return cleaned
    if score is None:
        return Severity.INFO.value
    if score >= 9.0:
        return Severity.CRITICAL.value
    if score >= 7.0:
        return Severity.HIGH.value
    if score >= 4.0:
        return Severity.MEDIUM.value
    if score > 0.0:
        return Severity.LOW.value
    return Severity.INFO.value


async def _request_json_with_retry(
    client: httpx.AsyncClient,
    url: str,
    *,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    max_retries: int = 3,
    backoff_base_seconds: float = 1.0,
    sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> tuple[int, dict[str, str], Any]:
    """Perform an allowlisted GET request with 429/5xx exponential backoff and Retry-After support."""
    validated_url = validate_enrichment_url(url)
    attempt = 0
    while True:
        attempt += 1
        try:
            response = await client.get(validated_url, params=params, headers=headers)
        except httpx.HTTPError as exc:
            if attempt > max_retries:
                raise EnrichmentClientError(
                    f"HTTP transport error querying {validated_url}: {type(exc).__name__}"
                ) from exc
            await sleep_fn(backoff_base_seconds * (2 ** (attempt - 1)))
            continue

        if response.status_code == 304:
            return 304, dict(response.headers), None

        if response.status_code in (429, 500, 502, 503, 504):
            if attempt > max_retries:
                raise EnrichmentClientError(
                    f"Enrichment feed {validated_url} returned HTTP {response.status_code} after {max_retries} retries.",
                    status_code=response.status_code,
                )
            retry_after = response.headers.get("Retry-After")
            delay = backoff_base_seconds * (2 ** (attempt - 1))
            if retry_after:
                try:
                    delay = max(0.1, min(float(retry_after.strip()), 30.0))
                except ValueError:
                    pass
            await sleep_fn(delay)
            continue

        if response.status_code >= 400:
            raise EnrichmentClientError(
                f"Enrichment feed {validated_url} failed with HTTP {response.status_code}.",
                status_code=response.status_code,
            )

        if len(response.content) > MAX_FEED_RESPONSE_BYTES:
            raise EnrichmentClientError(
                f"Enrichment response from {validated_url} exceeded {MAX_FEED_RESPONSE_BYTES} bytes."
            )

        try:
            payload = response.json()
        except ValueError as exc:
            raise EnrichmentClientError(
                f"Enrichment feed {validated_url} returned invalid JSON."
            ) from exc
        return response.status_code, dict(response.headers), payload


# --- NVD CVE API 2.0 Client ---


@dataclass(frozen=True)
class NvdVulnerabilityRecord:
    cve_id: str
    title: str
    description: str | None
    cvss_score: float | None
    cvss_vector: str | None
    severity: str
    cwe: str | None
    references: tuple[str, ...] = ()
    published_at: datetime | None = None
    last_modified_at: datetime | None = None


def parse_nvd_cve_item(cve_wrapper: dict[str, Any]) -> NvdVulnerabilityRecord | None:
    """Parse a single NVD CVE 2.0 ``vulnerabilities[]`` wrapper into a normalized record."""
    cve_obj = cve_wrapper.get("cve") if isinstance(cve_wrapper.get("cve"), dict) else cve_wrapper
    if not isinstance(cve_obj, dict):
        return None
    cve_id = str(cve_obj.get("id") or "").strip().upper()
    if not cve_id.startswith("CVE-"):
        return None

    description: str | None = None
    for desc in cve_obj.get("descriptions") or []:
        if isinstance(desc, dict) and desc.get("lang") == "en" and desc.get("value"):
            description = str(desc["value"]).strip()
            break
    if description is None:
        for desc in cve_obj.get("descriptions") or []:
            if isinstance(desc, dict) and desc.get("value"):
                description = str(desc["value"]).strip()
                break

    metrics = cve_obj.get("metrics") if isinstance(cve_obj.get("metrics"), dict) else {}
    cvss_score: float | None = None
    cvss_vector: str | None = None
    raw_sev: str | None = None

    for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        entries = metrics.get(metric_key)
        if not isinstance(entries, list) or not entries:
            continue
        # Prefer Primary NVD metric over Secondary when available
        chosen = next(
            (e for e in entries if isinstance(e, dict) and e.get("type") == "Primary"),
            entries[0],
        )
        if not isinstance(chosen, dict):
            continue
        cvss_data = chosen.get("cvssData") if isinstance(chosen.get("cvssData"), dict) else {}
        base_score = cvss_data.get("baseScore")
        if base_score is not None:
            try:
                cvss_score = max(0.0, min(10.0, float(base_score)))
            except (TypeError, ValueError):
                cvss_score = None
        if cvss_data.get("vectorString"):
            cvss_vector = str(cvss_data["vectorString"]).strip()[:128]
        raw_sev = str(
            cvss_data.get("baseSeverity") or chosen.get("baseSeverity") or ""
        ).strip()
        if cvss_score is not None:
            break

    cwe: str | None = None
    for weakness in cve_obj.get("weaknesses") or []:
        if not isinstance(weakness, dict):
            continue
        for wdesc in weakness.get("description") or []:
            if isinstance(wdesc, dict) and wdesc.get("value"):
                val = str(wdesc["value"]).strip()
                if val.upper().startswith("CWE-"):
                    cwe = val.upper()[:64]
                    break
        if cwe:
            break

    raw_refs = [
        str(ref.get("url") or "")
        for ref in (cve_obj.get("references") or [])
        if isinstance(ref, dict) and ref.get("url")
    ]
    safe_refs = tuple(sanitize_reference_urls(raw_refs))

    short_summary = (description or cve_id).splitlines()[0].strip()
    title = short_summary[:297] + "..." if len(short_summary) > 300 else short_summary

    return NvdVulnerabilityRecord(
        cve_id=cve_id,
        title=title or cve_id,
        description=description,
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        severity=_severity_from_cvss(cvss_score, raw_sev),
        cwe=cwe,
        references=safe_refs,
        published_at=_parse_iso_datetime(cve_obj.get("published")),
        last_modified_at=_parse_iso_datetime(cve_obj.get("lastModified")),
    )


class NvdClient:
    """Rate-limit-compliant NVD CVE 2.0 API client (supports optional NVD_API_KEY)."""

    def __init__(
        self,
        *,
        api_key: str | None = None,
        http_client: httpx.AsyncClient | None = None,
        min_request_interval_seconds: float | None = None,
        max_retries: int = 3,
        backoff_base_seconds: float = 1.0,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._api_key = (api_key or "").strip() or None
        self._http_client = http_client
        # NVD public limits: 50 req / 30s with API key (~0.65s), 5 req / 30s without (~6.1s)
        if min_request_interval_seconds is not None:
            self._min_interval = max(0.0, float(min_request_interval_seconds))
        else:
            self._min_interval = 0.65 if self._api_key else 6.1
        self._max_retries = max_retries
        self._backoff_base = backoff_base_seconds
        self._sleep_fn = sleep_fn
        self._last_request_mono: float | None = None

    async def _throttle(self) -> None:
        if self._min_interval <= 0 or self._last_request_mono is None:
            self._last_request_mono = time.monotonic()
            return
        elapsed = time.monotonic() - self._last_request_mono
        if elapsed < self._min_interval:
            await self._sleep_fn(self._min_interval - elapsed)
        self._last_request_mono = time.monotonic()

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json", "User-Agent": "Kavach-Enrichment/1.0"}
        if self._api_key:
            headers["apiKey"] = self._api_key
        return headers

    async def fetch_cves(
        self,
        cve_ids: Sequence[str],
        *,
        max_cves: int = 25,
    ) -> list[NvdVulnerabilityRecord]:
        """Fetch enrichment details for a bounded batch of specific CVEs."""
        normalized = list(
            dict.fromkeys(
                c.strip().upper()
                for c in cve_ids
                if c and c.strip().upper().startswith("CVE-")
            )
        )[:max_cves]
        if not normalized:
            return []

        results: list[NvdVulnerabilityRecord] = []
        owns_client = self._http_client is None
        client = self._http_client or httpx.AsyncClient(timeout=15.0)
        try:
            for cve_id in normalized:
                await self._throttle()
                _status, _headers, payload = await _request_json_with_retry(
                    client,
                    NVD_API_BASE_URL,
                    params={"cveId": cve_id},
                    headers=self._headers(),
                    max_retries=self._max_retries,
                    backoff_base_seconds=self._backoff_base,
                    sleep_fn=self._sleep_fn,
                )
                if not isinstance(payload, dict):
                    continue
                for wrapper in payload.get("vulnerabilities") or []:
                    if isinstance(wrapper, dict):
                        record = parse_nvd_cve_item(wrapper)
                        if record is not None:
                            results.append(record)
        finally:
            if owns_client:
                await client.aclose()
        return results

    async def fetch_modified_since(
        self,
        *,
        last_mod_start: datetime,
        last_mod_end: datetime,
        start_index: int = 0,
        results_per_page: int = 200,
    ) -> tuple[list[NvdVulnerabilityRecord], int]:
        """Fetch one paginated window of CVEs modified between ``last_mod_start`` and ``last_mod_end``."""
        owns_client = self._http_client is None
        client = self._http_client or httpx.AsyncClient(timeout=20.0)
        try:
            await self._throttle()
            params = {
                "lastModStartDate": last_mod_start.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000"),
                "lastModEndDate": last_mod_end.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000"),
                "startIndex": str(max(0, start_index)),
                "resultsPerPage": str(max(1, min(results_per_page, 2000))),
            }
            _status, _headers, payload = await _request_json_with_retry(
                client,
                NVD_API_BASE_URL,
                params=params,
                headers=self._headers(),
                max_retries=self._max_retries,
                backoff_base_seconds=self._backoff_base,
                sleep_fn=self._sleep_fn,
            )
            if not isinstance(payload, dict):
                return [], 0
            total_results = int(payload.get("totalResults") or 0)
            records: list[NvdVulnerabilityRecord] = []
            for wrapper in payload.get("vulnerabilities") or []:
                if isinstance(wrapper, dict):
                    rec = parse_nvd_cve_item(wrapper)
                    if rec is not None:
                        records.append(rec)
            return records, total_results
        finally:
            if owns_client:
                await client.aclose()


# --- CISA KEV Catalog Client ---


@dataclass(frozen=True)
class KevCatalogEntry:
    cve_id: str
    vulnerability_name: str
    short_description: str | None
    date_added: date | None
    due_date: date | None
    known_ransomware_use: str | None
    required_action: str | None
    cwe: str | None = None


@dataclass(frozen=True)
class KevCatalogResult:
    not_modified: bool = False
    catalog_version: str | None = None
    date_released: str | None = None
    etag: str | None = None
    entries: tuple[KevCatalogEntry, ...] = field(default_factory=tuple)


class CisaKevClient:
    """Idempotent CISA Known Exploited Vulnerabilities (KEV) JSON catalog client."""

    def __init__(
        self,
        *,
        http_client: httpx.AsyncClient | None = None,
        max_retries: int = 3,
        backoff_base_seconds: float = 1.0,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._http_client = http_client
        self._max_retries = max_retries
        self._backoff_base = backoff_base_seconds
        self._sleep_fn = sleep_fn

    async def fetch_catalog(self, *, etag: str | None = None) -> KevCatalogResult:
        headers = {"Accept": "application/json", "User-Agent": "Kavach-Enrichment/1.0"}
        if etag:
            headers["If-None-Match"] = etag

        owns_client = self._http_client is None
        client = self._http_client or httpx.AsyncClient(timeout=20.0)
        try:
            status_code, resp_headers, payload = await _request_json_with_retry(
                client,
                CISA_KEV_FEED_URL,
                headers=headers,
                max_retries=self._max_retries,
                backoff_base_seconds=self._backoff_base,
                sleep_fn=self._sleep_fn,
            )
            if status_code == 304:
                return KevCatalogResult(not_modified=True, etag=etag)
            if not isinstance(payload, dict):
                raise EnrichmentClientError("CISA KEV payload must be a JSON object.")

            entries: list[KevCatalogEntry] = []
            for raw in payload.get("vulnerabilities") or []:
                if not isinstance(raw, dict):
                    continue
                cve_id = str(raw.get("cveID") or raw.get("cve_id") or "").strip().upper()
                if not cve_id.startswith("CVE-"):
                    continue
                cwes = raw.get("cwes") or []
                first_cwe = (
                    str(cwes[0]).strip().upper()[:64]
                    if isinstance(cwes, list) and cwes and str(cwes[0]).strip().upper().startswith("CWE-")
                    else None
                )
                entries.append(
                    KevCatalogEntry(
                        cve_id=cve_id,
                        vulnerability_name=str(raw.get("vulnerabilityName") or cve_id).strip()[:300],
                        short_description=(
                            str(raw["shortDescription"]).strip()
                            if raw.get("shortDescription")
                            else None
                        ),
                        date_added=_parse_iso_date(raw.get("dateAdded")),
                        due_date=_parse_iso_date(raw.get("dueDate")),
                        known_ransomware_use=(
                            str(raw["knownRansomwareCampaignUse"]).strip()[:32]
                            if raw.get("knownRansomwareCampaignUse")
                            else None
                        ),
                        required_action=(
                            str(raw["requiredAction"]).strip()
                            if raw.get("requiredAction")
                            else None
                        ),
                        cwe=first_cwe,
                    )
                )

            return KevCatalogResult(
                not_modified=False,
                catalog_version=(
                    str(payload["catalogVersion"]).strip()
                    if payload.get("catalogVersion")
                    else None
                ),
                date_released=(
                    str(payload["dateReleased"]).strip()
                    if payload.get("dateReleased")
                    else None
                ),
                etag=resp_headers.get("ETag") or resp_headers.get("etag") or etag,
                entries=tuple(entries),
            )
        finally:
            if owns_client:
                await client.aclose()


# --- FIRST.org EPSS API Client ---


@dataclass(frozen=True)
class EpssScoreEntry:
    cve_id: str
    epss_score: float
    epss_percentile: float
    score_date: date | None = None


class EpssClient:
    """Batched FIRST.org EPSS API client with rate-limit retry and backoff."""

    def __init__(
        self,
        *,
        http_client: httpx.AsyncClient | None = None,
        batch_size: int = EPSS_BATCH_SIZE,
        max_retries: int = 3,
        backoff_base_seconds: float = 1.0,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._http_client = http_client
        self._batch_size = max(1, min(batch_size, 100))
        self._max_retries = max_retries
        self._backoff_base = backoff_base_seconds
        self._sleep_fn = sleep_fn

    async def fetch_scores(self, cve_ids: Sequence[str]) -> list[EpssScoreEntry]:
        normalized = list(
            dict.fromkeys(
                c.strip().upper()
                for c in cve_ids
                if c and c.strip().upper().startswith("CVE-")
            )
        )
        if not normalized:
            return []

        entries: list[EpssScoreEntry] = []
        headers = {"Accept": "application/json", "User-Agent": "Kavach-Enrichment/1.0"}
        owns_client = self._http_client is None
        client = self._http_client or httpx.AsyncClient(timeout=20.0)
        try:
            for offset in range(0, len(normalized), self._batch_size):
                batch = normalized[offset : offset + self._batch_size]
                _status, _headers, payload = await _request_json_with_retry(
                    client,
                    EPSS_API_BASE_URL,
                    params={"cve": ",".join(batch)},
                    headers=headers,
                    max_retries=self._max_retries,
                    backoff_base_seconds=self._backoff_base,
                    sleep_fn=self._sleep_fn,
                )
                if not isinstance(payload, dict):
                    continue
                for row in payload.get("data") or []:
                    if not isinstance(row, dict):
                        continue
                    cve_id = str(row.get("cve") or "").strip().upper()
                    if not cve_id.startswith("CVE-"):
                        continue
                    try:
                        score = max(0.0, min(1.0, float(row["epss"])))
                        pct = max(0.0, min(1.0, float(row["percentile"])))
                    except (KeyError, TypeError, ValueError):
                        continue
                    entries.append(
                        EpssScoreEntry(
                            cve_id=cve_id,
                            epss_score=score,
                            epss_percentile=pct,
                            score_date=_parse_iso_date(row.get("date")),
                        )
                    )
        finally:
            if owns_client:
                await client.aclose()
        return entries
