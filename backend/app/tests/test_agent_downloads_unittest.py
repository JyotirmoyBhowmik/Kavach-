from __future__ import annotations

import ast
import json
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any

BACKEND_DIR = Path(__file__).resolve().parents[2]
REPO_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.agent_downloads_service import (  # noqa: E402
    DEFAULT_AGENT_RELEASE_REPO,
    AgentDownloadAsset,
    AgentDownloadNotFoundError,
    AgentDownloadsService,
    AgentReleaseRateLimitError,
    AgentReleaseUpstreamError,
    GitHubFetchResponse,
    normalize_agent_release_repo,
)


class _MutableClock:
    def __init__(self, initial: float = 1000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now


def _json_response(
    payload: object, *, status: int = 200, headers: dict[str, str] | None = None
) -> GitHubFetchResponse:
    return GitHubFetchResponse(
        status_code=status,
        body=json.dumps(payload).encode("utf-8"),
        headers=headers or {"content-type": "application/json"},
    )


class AgentDownloadsServiceTests(unittest.TestCase):
    def test_repo_default_and_validation(self) -> None:
        self.assertEqual(DEFAULT_AGENT_RELEASE_REPO, "JyotirmoyBhowmik/Kavach-")
        self.assertEqual(normalize_agent_release_repo(None), "JyotirmoyBhowmik/Kavach-")
        self.assertEqual(
            normalize_agent_release_repo(" JyotirmoyBhowmik/Kavach-/ "), "JyotirmoyBhowmik/Kavach-"
        )
        with self.assertRaises(ValueError):
            normalize_agent_release_repo("https://github.com/evil/repo")
        with self.assertRaises(ValueError):
            normalize_agent_release_repo("../secret/repo")

    def test_no_release_returns_clear_not_found(self) -> None:
        for payload in (
            [],
            [{"tag_name": "v1.0.0", "draft": False, "assets": []}],
            [{"tag_name": "agent-v1.0.0", "draft": True, "assets": []}],
        ):

            def _fetch(
                _u: str,
                _h: dict[str, str],
                data: list[dict[str, Any]] = payload,
            ) -> GitHubFetchResponse:
                return _json_response(data)

            service = AgentDownloadsService(fetcher=_fetch)
            with self.assertRaises(AgentDownloadNotFoundError) as ctx:
                service.resolve_download_url(asset=AgentDownloadAsset.WINDOWS_MSI)
            self.assertIn("agent-v*", str(ctx.exception))
            self.assertIn("JyotirmoyBhowmik/Kavach-", str(ctx.exception))

    def test_github_404_raises_not_found(self) -> None:
        service = AgentDownloadsService(
            fetcher=lambda _u, _h: GitHubFetchResponse(status_code=404, body=b"{}", headers={}),
        )
        with self.assertRaises(AgentDownloadNotFoundError):
            service.resolve_download_url(asset="linux-deb")

    def test_one_release_resolves_all_assets_and_caches_for_10_minutes(self) -> None:
        clock = _MutableClock(100.0)
        fetch_urls: list[str] = []
        tag = "agent-v1.2.3"
        dl_base = f"https://github.com/JyotirmoyBhowmik/Kavach-/releases/download/{tag}"

        releases_payload = [
            {"tag_name": "web-v9.9.9", "draft": False, "assets": []},
            {
                "tag_name": tag,
                "draft": False,
                "published_at": "2026-12-20T10:00:00Z",
                "html_url": f"https://github.com/JyotirmoyBhowmik/Kavach-/releases/tag/{tag}",
                "assets": [
                    {
                        "name": "kavach-agent-1.2.3-amd64.msi",
                        "browser_download_url": f"{dl_base}/kavach-agent-1.2.3-amd64.msi",
                    },
                    {
                        "name": "kavach-agent_1.2.3_linux_amd64.deb",
                        "browser_download_url": f"{dl_base}/kavach-agent_1.2.3_linux_amd64.deb",
                    },
                    {
                        "name": "kavach-agent_1.2.3_linux_amd64.rpm",
                        "browser_download_url": f"{dl_base}/kavach-agent_1.2.3_linux_amd64.rpm",
                    },
                    {
                        "name": "kavach-agent_1.2.3_linux_amd64.tar.gz",
                        "browser_download_url": f"{dl_base}/kavach-agent_1.2.3_linux_amd64.tar.gz",
                    },
                    {
                        "name": "kavach-agent_1.2.3_linux_arm64.tar.gz",
                        "browser_download_url": f"{dl_base}/kavach-agent_1.2.3_linux_arm64.tar.gz",
                    },
                    {"name": "checksums.txt", "browser_download_url": f"{dl_base}/checksums.txt"},
                    {
                        "name": "checksums.txt.sigstore.json",
                        "browser_download_url": f"{dl_base}/checksums.txt.sigstore.json",
                    },
                ],
            },
        ]

        def _fetch(url: str, headers: dict[str, str]) -> GitHubFetchResponse:
            fetch_urls.append(url)
            self.assertEqual(headers.get("Accept"), "application/vnd.github+json")
            return _json_response(releases_payload)

        service = AgentDownloadsService(fetcher=_fetch, cache_ttl_seconds=600.0, clock=clock)

        self.assertEqual(
            service.resolve_download_url(asset="windows-msi"),
            f"{dl_base}/kavach-agent-1.2.3-amd64.msi",
        )
        self.assertEqual(
            service.resolve_download_url(asset="linux-deb"),
            f"{dl_base}/kavach-agent_1.2.3_linux_amd64.deb",
        )
        self.assertEqual(
            service.resolve_download_url(asset="linux-rpm"),
            f"{dl_base}/kavach-agent_1.2.3_linux_amd64.rpm",
        )
        self.assertEqual(
            service.resolve_download_url(asset="linux-tar-amd64"),
            f"{dl_base}/kavach-agent_1.2.3_linux_amd64.tar.gz",
        )
        self.assertEqual(
            service.resolve_download_url(asset="linux-tar-arm64"),
            f"{dl_base}/kavach-agent_1.2.3_linux_arm64.tar.gz",
        )
        self.assertEqual(
            service.resolve_download_url(asset="checksums"),
            f"{dl_base}/checksums.txt",
        )
        self.assertEqual(
            service.resolve_download_url(asset="install-ps1"),
            f"https://raw.githubusercontent.com/JyotirmoyBhowmik/Kavach-/{tag}/agent/scripts/install.ps1",
        )
        self.assertEqual(
            service.resolve_download_url(asset="install-sh"),
            f"https://raw.githubusercontent.com/JyotirmoyBhowmik/Kavach-/{tag}/agent/scripts/install.sh",
        )
        self.assertEqual(len(fetch_urls), 1)

        # Within 10-minute window -> cache hit without hitting GitHub again
        clock.now += 599.0
        meta = service.get_latest_release()
        self.assertEqual(meta.version, "1.2.3")
        self.assertTrue(meta.has_cosign_bundles)
        self.assertEqual(len(fetch_urls), 1)

        # Past 10 minutes -> re-fetches from GitHub
        clock.now += 2.0
        service.resolve_download_url(asset="windows-msi")
        self.assertEqual(len(fetch_urls), 2)

    def test_rate_limited_github_responses_raise_rate_limit_error(self) -> None:
        service_403 = AgentDownloadsService(
            fetcher=lambda _u, _h: GitHubFetchResponse(
                status_code=403,
                body=b'{"message":"API rate limit exceeded"}',
                headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1180"},
            ),
            epoch_clock=lambda: 1000.0,
        )
        with self.assertRaises(AgentReleaseRateLimitError) as ctx_403:
            service_403.resolve_download_url(asset="install-sh")
        self.assertEqual(ctx_403.exception.retry_after_seconds, 180)

        service_429 = AgentDownloadsService(
            fetcher=lambda _u, _h: GitHubFetchResponse(
                status_code=429,
                body=b"{}",
                headers={"retry-after": "45"},
            ),
        )
        with self.assertRaises(AgentReleaseRateLimitError) as ctx_429:
            service_429.resolve_download_url(asset="checksums")
        self.assertEqual(ctx_429.exception.retry_after_seconds, 45)

    def test_untrusted_redirect_host_is_rejected(self) -> None:
        payload = [
            {
                "tag_name": "agent-v1.0.0",
                "draft": False,
                "assets": [
                    {
                        "name": "kavach-agent-1.0.0-amd64.msi",
                        "browser_download_url": "https://evil.attacker.example/payload.msi",
                    }
                ],
            }
        ]
        service = AgentDownloadsService(fetcher=lambda _u, _h: _json_response(payload))
        with self.assertRaises(AgentReleaseUpstreamError):
            service.resolve_download_url(asset="windows-msi")

    def test_repo_defaults_in_scripts_config_and_router_wiring(self) -> None:
        config_src = (BACKEND_DIR / "app" / "core" / "config.py").read_text(encoding="utf-8")
        self.assertIn("agent_release_repo: str = Field(", config_src)
        self.assertIn('default="JyotirmoyBhowmik/Kavach-"', config_src)

        install_sh = (REPO_ROOT / "agent" / "scripts" / "install.sh").read_text(encoding="utf-8")
        self.assertIn("JyotirmoyBhowmik/Kavach-", install_sh)
        self.assertNotIn('DEFAULT_REPO="jyotirmoyb/kavach"', install_sh)

        install_ps1 = (REPO_ROOT / "agent" / "scripts" / "install.ps1").read_text(encoding="utf-8")
        self.assertIn("JyotirmoyBhowmik/Kavach-", install_ps1)
        self.assertNotIn('$Repo = "jyotirmoyb/kavach"', install_ps1)

        # Dry-run shell installer emits the new repository URL cleanly.
        proc = subprocess.run(
            [
                "sh",
                str(REPO_ROOT / "agent" / "scripts" / "install.sh"),
                "--dry-run",
                "--version",
                "1.0.0",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn(
            "https://github.com/JyotirmoyBhowmik/Kavach-/releases/download/agent-v1.0.0",
            proc.stdout,
        )

        # Router wiring AST check
        router_src = (BACKEND_DIR / "app" / "api" / "v1" / "router.py").read_text(encoding="utf-8")
        self.assertIn("api_v1_router.include_router(agent_downloads_v1_router)", router_src)

        downloads_src = (BACKEND_DIR / "app" / "api" / "agent_downloads.py").read_text(
            encoding="utf-8"
        )
        ast.parse(downloads_src)
        self.assertIn('rate_limit_ip("agent_downloads"', downloads_src)
        self.assertIn("status_code=status.HTTP_302_FOUND", downloads_src)
        self.assertIn("NotFoundError", downloads_src)


if __name__ == "__main__":
    unittest.main()
