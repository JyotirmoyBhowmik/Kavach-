from __future__ import annotations

import json

import pytest
from httpx import AsyncClient

from app.api.agent_downloads import get_agent_downloads_service
from app.core.config import Settings, get_settings
from app.core.rate_limit import get_auth_rate_limiter
from app.services.agent_downloads_service import (
    AgentDownloadAsset,
    AgentDownloadsService,
    GitHubFetchResponse,
)


def _json_resp(
    payload: object, *, status_code: int = 200, headers: dict[str, str] | None = None
) -> GitHubFetchResponse:
    return GitHubFetchResponse(
        status_code=status_code,
        body=json.dumps(payload).encode("utf-8"),
        headers=headers or {"content-type": "application/json"},
    )


@pytest.mark.asyncio
async def test_agent_download_redirect_returns_404_when_no_release_exists(
    app,
    client: AsyncClient,
) -> None:
    get_auth_rate_limiter().reset_memory()
    service = AgentDownloadsService(fetcher=lambda _u, _h: _json_resp([]))
    app.dependency_overrides[get_agent_downloads_service] = lambda: service
    try:
        res = await client.get("/api/v1/agent/downloads/windows-msi", follow_redirects=False)
        assert res.status_code == 404
        body = res.json()
        assert body["code"] == "NOT_FOUND"
        assert "agent-v*" in body["detail"]

        meta = await client.get("/api/v1/agent/downloads")
        assert meta.status_code == 200
        assert meta.json()["release_available"] is False
    finally:
        app.dependency_overrides.pop(get_agent_downloads_service, None)


@pytest.mark.asyncio
async def test_agent_download_redirect_302_and_caches_for_10_minutes(
    app,
    client: AsyncClient,
) -> None:
    get_auth_rate_limiter().reset_memory()
    calls = 0
    tag = "agent-v1.0.0"
    dl_base = f"https://github.com/JyotirmoyBhowmik/Kavach-/releases/download/{tag}"
    payload = [
        {
            "tag_name": tag,
            "draft": False,
            "published_at": "2026-12-20T00:00:00Z",
            "html_url": f"https://github.com/JyotirmoyBhowmik/Kavach-/releases/tag/{tag}",
            "assets": [
                {
                    "name": "kavach-agent-1.0.0-amd64.msi",
                    "browser_download_url": f"{dl_base}/kavach-agent-1.0.0-amd64.msi",
                },
                {
                    "name": "kavach-agent_1.0.0_linux_amd64.deb",
                    "browser_download_url": f"{dl_base}/kavach-agent_1.0.0_linux_amd64.deb",
                },
                {
                    "name": "kavach-agent_1.0.0_linux_amd64.rpm",
                    "browser_download_url": f"{dl_base}/kavach-agent_1.0.0_linux_amd64.rpm",
                },
                {
                    "name": "kavach-agent_1.0.0_linux_amd64.tar.gz",
                    "browser_download_url": f"{dl_base}/kavach-agent_1.0.0_linux_amd64.tar.gz",
                },
                {
                    "name": "kavach-agent_1.0.0_linux_arm64.tar.gz",
                    "browser_download_url": f"{dl_base}/kavach-agent_1.0.0_linux_arm64.tar.gz",
                },
                {"name": "checksums.txt", "browser_download_url": f"{dl_base}/checksums.txt"},
                {
                    "name": "checksums.txt.sigstore.json",
                    "browser_download_url": f"{dl_base}/checksums.txt.sigstore.json",
                },
            ],
        }
    ]

    def _fetcher(_u: str, _h: dict[str, str]) -> GitHubFetchResponse:
        nonlocal calls
        calls += 1
        return _json_resp(payload)

    clock_val = 500.0
    service = AgentDownloadsService(
        fetcher=_fetcher, cache_ttl_seconds=600.0, clock=lambda: clock_val
    )
    app.dependency_overrides[get_agent_downloads_service] = lambda: service
    try:
        for asset in AgentDownloadAsset:
            res = await client.get(f"/api/v1/agent/downloads/{asset.value}", follow_redirects=False)
            assert res.status_code == 302, f"Expected 302 for {asset.value}, got {res.status_code}"
            assert res.headers["location"].startswith("https://")
        assert calls == 1

        clock_val += 300.0
        meta = await client.get("/api/v1/agent/downloads")
        assert meta.status_code == 200
        meta_json = meta.json()
        assert meta_json["release_available"] is True
        assert meta_json["version"] == "1.0.0"
        assert meta_json["has_cosign_bundles"] is True
        assert calls == 1

        clock_val += 301.0
        res2 = await client.get("/api/v1/agent/downloads/install-sh", follow_redirects=False)
        assert res2.status_code == 302
        assert calls == 2
    finally:
        app.dependency_overrides.pop(get_agent_downloads_service, None)


@pytest.mark.asyncio
async def test_agent_download_handles_github_rate_limit(
    app,
    client: AsyncClient,
) -> None:
    get_auth_rate_limiter().reset_memory()
    service = AgentDownloadsService(
        fetcher=lambda _u, _h: GitHubFetchResponse(
            status_code=403,
            body=b'{"message":"API rate limit exceeded"}',
            headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1120"},
        ),
        epoch_clock=lambda: 1000.0,
    )
    app.dependency_overrides[get_agent_downloads_service] = lambda: service
    try:
        res = await client.get("/api/v1/agent/downloads/install-ps1", follow_redirects=False)
        assert res.status_code == 503
        assert res.headers.get("retry-after") == "120"
        assert res.json()["code"] == "SERVICE_UNAVAILABLE"
    finally:
        app.dependency_overrides.pop(get_agent_downloads_service, None)


def test_settings_default_agent_release_repo() -> None:
    get_settings.cache_clear()
    settings = Settings()  # type: ignore[call-arg]
    assert settings.agent_release_repo == "JyotirmoyBhowmik/Kavach-"
