from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any
from urllib.parse import urlsplit

DEFAULT_AGENT_RELEASE_REPO = "JyotirmoyBhowmik/Kavach-"
DEFAULT_CACHE_TTL_SECONDS = 600.0
GITHUB_API_BASE = "https://api.github.com"

_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_ALLOWED_REDIRECT_HOSTS = frozenset(
    {
        "github.com",
        "raw.githubusercontent.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)


class AgentDownloadAsset(StrEnum):
    WINDOWS_MSI = "windows-msi"
    LINUX_DEB = "linux-deb"
    LINUX_RPM = "linux-rpm"
    LINUX_TAR_AMD64 = "linux-tar-amd64"
    LINUX_TAR_ARM64 = "linux-tar-arm64"
    CHECKSUMS = "checksums"
    INSTALL_PS1 = "install-ps1"
    INSTALL_SH = "install-sh"


class AgentDownloadNotFoundError(LookupError):
    """Raised when no agent-v* release exists or the requested asset cannot be resolved."""


class AgentReleaseRateLimitError(RuntimeError):
    """Raised when GitHub Releases API returns HTTP 403 rate-limit exhaustion or 429."""

    def __init__(self, message: str, *, retry_after_seconds: int = 60) -> None:
        super().__init__(message)
        self.retry_after_seconds = max(1, int(retry_after_seconds))


class AgentReleaseUpstreamError(RuntimeError):
    """Raised when the upstream GitHub Releases API returns an unexpected error."""


@dataclass(frozen=True, slots=True)
class GitHubFetchResponse:
    status_code: int
    body: bytes
    headers: dict[str, str]


@dataclass(frozen=True, slots=True)
class AgentReleaseInfo:
    repo: str
    tag_name: str
    version: str
    published_at: str | None
    html_url: str
    assets: dict[str, str]
    has_cosign_bundles: bool
    checksums_cosign_bundle_url: str | None


@dataclass(slots=True)
class _CacheEntry:
    fetched_at: float
    release: AgentReleaseInfo | None
    not_found_detail: str | None = None


GitHubFetcher = Callable[[str, dict[str, str]], GitHubFetchResponse]


def normalize_agent_release_repo(raw: str | None) -> str:
    candidate = (raw or DEFAULT_AGENT_RELEASE_REPO).strip().strip("/")
    if not _REPO_SLUG_RE.fullmatch(candidate) or ".." in candidate:
        raise ValueError(
            f"AGENT_RELEASE_REPO must be a valid GitHub 'owner/repo' slug (got {raw!r})."
        )
    return candidate


def _validate_https_redirect_url(url: str) -> str:
    parsed = urlsplit(url.strip())
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or host not in _ALLOWED_REDIRECT_HOSTS:
        raise AgentReleaseUpstreamError(
            f"Refusing agent download redirect to untrusted location host: {host or 'unknown'}"
        )
    return url.strip()


def _default_github_fetcher(url: str, headers: dict[str, str]) -> GitHubFetchResponse:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() != "api.github.com":
        raise AgentReleaseUpstreamError("Unexpected GitHub API URL scheme or host.")
    req = urllib.request.Request(url, headers=headers, method="GET")  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=6.0) as resp:  # noqa: S310  # nosec B310
            resp_headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
            return GitHubFetchResponse(
                status_code=int(resp.status), body=resp.read(), headers=resp_headers
            )
    except urllib.error.HTTPError as exc:
        resp_headers = (
            {str(k).lower(): str(v) for k, v in exc.headers.items()} if exc.headers else {}
        )
        body = exc.read() if exc.fp is not None else b""
        return GitHubFetchResponse(status_code=int(exc.code), body=body, headers=resp_headers)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise AgentReleaseUpstreamError(f"Failed to contact GitHub Releases API: {exc}") from exc


def _extract_retry_after(headers: dict[str, str], *, now_epoch: float) -> int:
    retry_after_raw = headers.get("retry-after", "").strip()
    if retry_after_raw.isdigit():
        return max(1, min(3600, int(retry_after_raw)))
    reset_raw = headers.get("x-ratelimit-reset", "").strip()
    if reset_raw.isdigit():
        delta = int(reset_raw) - int(now_epoch)
        if delta > 0:
            return max(1, min(3600, delta))
    return 60


def _pick_asset_url(
    assets_by_name: dict[str, str],
    *,
    preferred_names: tuple[str, ...],
    suffixes: tuple[str, ...] = (),
    contains_all: tuple[str, ...] = (),
) -> str | None:
    lower_lookup = {name.lower(): url for name, url in assets_by_name.items()}
    for preferred in preferred_names:
        hit = lower_lookup.get(preferred.lower())
        if hit is not None:
            return _validate_https_redirect_url(hit)
    if not suffixes and not contains_all:
        return None
    for name in sorted(assets_by_name.keys()):
        lowered = name.lower()
        if suffixes and not any(lowered.endswith(suf) for suf in suffixes):
            continue
        if contains_all and not all(token in lowered for token in contains_all):
            continue
        return _validate_https_redirect_url(assets_by_name[name])
    return None


def _resolve_release_assets(
    repo: str, tag_name: str, version: str, assets_by_name: dict[str, str]
) -> dict[str, str]:
    resolved: dict[str, str] = {}
    match_specs: list[
        tuple[AgentDownloadAsset, tuple[str, ...], tuple[str, ...], tuple[str, ...]]
    ] = [
        (
            AgentDownloadAsset.WINDOWS_MSI,
            (f"kavach-agent-{version}-amd64.msi", f"kavach-agent-{version}.msi"),
            (".msi",),
            ("amd64",),
        ),
        (
            AgentDownloadAsset.LINUX_DEB,
            (f"kavach-agent_{version}_linux_amd64.deb",),
            (".deb",),
            ("amd64",),
        ),
        (
            AgentDownloadAsset.LINUX_RPM,
            (f"kavach-agent_{version}_linux_amd64.rpm",),
            (".rpm",),
            ("amd64",),
        ),
        (
            AgentDownloadAsset.LINUX_TAR_AMD64,
            (f"kavach-agent_{version}_linux_amd64.tar.gz",),
            (".tar.gz",),
            ("linux", "amd64"),
        ),
        (
            AgentDownloadAsset.LINUX_TAR_ARM64,
            (f"kavach-agent_{version}_linux_arm64.tar.gz",),
            (".tar.gz",),
            ("linux", "arm64"),
        ),
        (AgentDownloadAsset.CHECKSUMS, ("checksums.txt",), (), ()),
    ]
    for asset_enum, preferred, suffixes, contains_all in match_specs:
        url = _pick_asset_url(
            assets_by_name, preferred_names=preferred, suffixes=suffixes, contains_all=contains_all
        )
        if not url and suffixes and contains_all == ("amd64",):
            url = _pick_asset_url(assets_by_name, preferred_names=(), suffixes=suffixes)
        if url:
            resolved[asset_enum.value] = url

    resolved[AgentDownloadAsset.INSTALL_PS1.value] = _pick_asset_url(
        assets_by_name, preferred_names=("install.ps1",)
    ) or _validate_https_redirect_url(
        f"https://raw.githubusercontent.com/{repo}/{tag_name}/agent/scripts/install.ps1"
    )
    resolved[AgentDownloadAsset.INSTALL_SH.value] = _pick_asset_url(
        assets_by_name, preferred_names=("install.sh",)
    ) or _validate_https_redirect_url(
        f"https://raw.githubusercontent.com/{repo}/{tag_name}/agent/scripts/install.sh"
    )
    return resolved


def _parse_latest_agent_release(repo: str, payload: Any) -> AgentReleaseInfo:
    if not isinstance(payload, list):
        raise AgentReleaseUpstreamError("GitHub Releases API did not return a release list.")
    selected = next(
        (
            item
            for item in payload
            if isinstance(item, dict)
            and item.get("draft") is not True
            and str(item.get("tag_name") or "").strip().startswith("agent-v")
        ),
        None,
    )
    if selected is None:
        raise AgentDownloadNotFoundError(
            f"No published agent release (tag 'agent-v*') exists yet in repository '{repo}'. "
            "Tag and push a release (for example: git tag agent-v1.0.0 && git push origin agent-v1.0.0)."
        )

    tag_name = str(selected.get("tag_name") or "").strip()
    version = tag_name.removeprefix("agent-v").lstrip("v") or tag_name
    html_url = str(selected.get("html_url") or f"https://github.com/{repo}/releases/tag/{tag_name}")
    published_raw = selected.get("published_at")
    published_at = (
        str(published_raw).strip()
        if isinstance(published_raw, str) and published_raw.strip()
        else None
    )

    assets_by_name: dict[str, str] = {}
    for asset in selected.get("assets") or []:
        if isinstance(asset, dict):
            name = str(asset.get("name") or "").strip()
            dl_url = str(asset.get("browser_download_url") or "").strip()
            if name and dl_url:
                assets_by_name[name] = dl_url

    has_cosign_bundles = any(name.lower().endswith(".sigstore.json") for name in assets_by_name)
    checksums_cosign = _pick_asset_url(
        assets_by_name, preferred_names=("checksums.txt.sigstore.json",)
    )
    return AgentReleaseInfo(
        repo=repo,
        tag_name=tag_name,
        version=version,
        published_at=published_at,
        html_url=html_url,
        assets=_resolve_release_assets(repo, tag_name, version, assets_by_name),
        has_cosign_bundles=has_cosign_bundles,
        checksums_cosign_bundle_url=checksums_cosign,
    )


class AgentDownloadsService:
    """Resolves and caches latest agent-v* GitHub release assets without proxying binaries."""

    def __init__(
        self,
        *,
        fetcher: GitHubFetcher | None = None,
        cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
        clock: Callable[[], float] | None = None,
        epoch_clock: Callable[[], float] | None = None,
    ) -> None:
        self._fetcher = fetcher or _default_github_fetcher
        self._cache_ttl_seconds = max(0.0, float(cache_ttl_seconds))
        self._clock = clock or time.monotonic
        self._epoch_clock = epoch_clock or time.time
        self._lock = threading.Lock()
        self._cache: dict[str, _CacheEntry] = {}

    def clear_cache(self) -> None:
        with self._lock:
            self._cache.clear()

    def get_latest_release(self, *, repo: str = DEFAULT_AGENT_RELEASE_REPO) -> AgentReleaseInfo:
        normalized_repo = normalize_agent_release_repo(repo)
        now = self._clock()
        with self._lock:
            cached = self._cache.get(normalized_repo)
            if cached is not None and (now - cached.fetched_at) < self._cache_ttl_seconds:
                if cached.release is not None:
                    return cached.release
                raise AgentDownloadNotFoundError(
                    cached.not_found_detail
                    or f"No published agent release found in '{normalized_repo}'."
                )

        url = f"{GITHUB_API_BASE}/repos/{normalized_repo}/releases?per_page=25"
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "kavach-api",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        response = self._fetcher(url, headers)
        lower_headers = {str(k).lower(): str(v) for k, v in response.headers.items()}

        if response.status_code == 404:
            detail = f"GitHub repository '{normalized_repo}' or its releases could not be found (no published agent release available)."
            with self._lock:
                self._cache[normalized_repo] = _CacheEntry(
                    fetched_at=self._clock(), release=None, not_found_detail=detail
                )
            raise AgentDownloadNotFoundError(detail)

        if response.status_code == 429 or (
            response.status_code == 403
            and (
                lower_headers.get("x-ratelimit-remaining") == "0"
                or b"rate limit" in response.body.lower()
            )
        ):
            retry_after = _extract_retry_after(lower_headers, now_epoch=self._epoch_clock())
            raise AgentReleaseRateLimitError(
                f"GitHub Releases API rate limit exceeded while looking up '{normalized_repo}'. Please retry after {retry_after} seconds.",
                retry_after_seconds=retry_after,
            )

        if response.status_code < 200 or response.status_code >= 300:
            raise AgentReleaseUpstreamError(
                f"GitHub Releases API returned HTTP {response.status_code} for '{normalized_repo}'."
            )

        try:
            payload = json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AgentReleaseUpstreamError(
                f"GitHub Releases API returned invalid JSON for '{normalized_repo}'."
            ) from exc

        try:
            release = _parse_latest_agent_release(normalized_repo, payload)
        except AgentDownloadNotFoundError as exc:
            with self._lock:
                self._cache[normalized_repo] = _CacheEntry(
                    fetched_at=self._clock(), release=None, not_found_detail=str(exc)
                )
            raise

        with self._lock:
            self._cache[normalized_repo] = _CacheEntry(fetched_at=self._clock(), release=release)
        return release

    def resolve_download_url(
        self, *, asset: AgentDownloadAsset | str, repo: str = DEFAULT_AGENT_RELEASE_REPO
    ) -> str:
        try:
            asset_enum = (
                asset
                if isinstance(asset, AgentDownloadAsset)
                else AgentDownloadAsset(str(asset).strip())
            )
        except ValueError as exc:
            valid = ", ".join(item.value for item in AgentDownloadAsset)
            raise AgentDownloadNotFoundError(
                f"Unknown agent download asset '{asset}'. Valid assets: {valid}."
            ) from exc
        release = self.get_latest_release(repo=repo)
        target = release.assets.get(asset_enum.value)
        if not target:
            raise AgentDownloadNotFoundError(
                f"Asset '{asset_enum.value}' is not attached to release '{release.tag_name}' in '{release.repo}'."
            )
        return target


_default_downloads_service = AgentDownloadsService()


def get_agent_downloads_service() -> AgentDownloadsService:
    return _default_downloads_service


def reset_agent_downloads_cache() -> None:
    _default_downloads_service.clear_cache()
