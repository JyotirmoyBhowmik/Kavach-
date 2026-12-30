from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, Path, status
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field

from app.core.config import Settings, get_settings
from app.core.errors import (
    ErrorCode,
    ErrorEnvelope,
    KavachError,
    NotFoundError,
    ServiceUnavailableError,
)
from app.core.rate_limit import rate_limit_ip
from app.services.agent_downloads_service import (
    AgentDownloadAsset,
    AgentDownloadNotFoundError,
    AgentDownloadsService,
    AgentReleaseRateLimitError,
    AgentReleaseUpstreamError,
    get_agent_downloads_service,
)

agent_downloads_v1_router = APIRouter(prefix="/agent/downloads", tags=["agents"])


class AgentDownloadAssetAvailability(BaseModel):
    asset: str
    path: str
    available: bool


class AgentReleaseMetadataResponse(BaseModel):
    release_available: bool
    repo: str
    tag_name: str | None = None
    version: str | None = None
    published_at: str | None = None
    release_url: str | None = None
    has_cosign_bundles: bool = False
    checksums_cosign_bundle_url: str | None = None
    assets: list[AgentDownloadAssetAvailability] = Field(default_factory=list)
    message: str | None = None


def _asset_availability_list(
    available_keys: set[str], api_prefix: str
) -> list[AgentDownloadAssetAvailability]:
    prefix = api_prefix.rstrip("/")
    return [
        AgentDownloadAssetAvailability(
            asset=item.value,
            path=f"{prefix}/agent/downloads/{item.value}",
            available=item.value in available_keys,
        )
        for item in AgentDownloadAsset
    ]


@agent_downloads_v1_router.get(
    "",
    response_model=AgentReleaseMetadataResponse,
    summary="Inspect latest published Kavach endpoint agent release metadata",
    description=(
        "Public, IP-rate-limited metadata endpoint returning the latest published `agent-v*` release "
        "version, artifact availability, and Cosign verification indicators cached for 10 minutes."
    ),
    responses={
        503: {
            "model": ErrorEnvelope,
            "description": "GitHub Releases API temporarily unavailable or rate-limited.",
        },
    },
    dependencies=[Depends(rate_limit_ip("agent_downloads", max_requests_override=60))],
)
async def get_latest_agent_release_metadata(
    settings: Settings = Depends(get_settings),
    downloads_service: AgentDownloadsService = Depends(get_agent_downloads_service),
) -> AgentReleaseMetadataResponse:
    repo = settings.agent_release_repo
    try:
        release = await asyncio.to_thread(downloads_service.get_latest_release, repo=repo)
    except AgentDownloadNotFoundError as exc:
        return AgentReleaseMetadataResponse(
            release_available=False,
            repo=repo,
            assets=_asset_availability_list(set(), settings.api_v1_prefix),
            message=str(exc),
        )
    except AgentReleaseRateLimitError as exc:
        raise KavachError(
            code=ErrorCode.SERVICE_UNAVAILABLE,
            message=str(exc),
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            headers={"Retry-After": str(exc.retry_after_seconds)},
        ) from exc
    except AgentReleaseUpstreamError as exc:
        raise ServiceUnavailableError(str(exc)) from exc

    return AgentReleaseMetadataResponse(
        release_available=True,
        repo=release.repo,
        tag_name=release.tag_name,
        version=release.version,
        published_at=release.published_at,
        release_url=release.html_url,
        has_cosign_bundles=release.has_cosign_bundles,
        checksums_cosign_bundle_url=release.checksums_cosign_bundle_url,
        assets=_asset_availability_list(set(release.assets.keys()), settings.api_v1_prefix),
    )


@agent_downloads_v1_router.get(
    "/{asset}",
    status_code=status.HTTP_302_FOUND,
    response_class=RedirectResponse,
    summary="Redirect to the latest published Kavach agent release asset",
    description=(
        "Public, IP-rate-limited redirect endpoint that resolves the latest `agent-v*` release in "
        "`AGENT_RELEASE_REPO`, caches metadata for 10 minutes, and responds with an HTTP 302 redirect "
        "directly to the GitHub release asset without proxying binary bytes through serverless."
    ),
    responses={
        302: {"description": "Redirect to GitHub release asset or tagged installer script."},
        404: {
            "model": ErrorEnvelope,
            "description": "No published agent-v* release or matching asset found.",
        },
        503: {
            "model": ErrorEnvelope,
            "description": "GitHub Releases API temporarily unavailable or rate-limited.",
        },
    },
    dependencies=[Depends(rate_limit_ip("agent_downloads", max_requests_override=60))],
)
async def download_agent_asset(
    asset: AgentDownloadAsset = Path(..., description="Agent release artifact identifier."),
    settings: Settings = Depends(get_settings),
    downloads_service: AgentDownloadsService = Depends(get_agent_downloads_service),
) -> RedirectResponse:
    try:
        target_url = await asyncio.to_thread(
            downloads_service.resolve_download_url,
            asset=asset,
            repo=settings.agent_release_repo,
        )
    except AgentDownloadNotFoundError as exc:
        raise NotFoundError(str(exc)) from exc
    except AgentReleaseRateLimitError as exc:
        raise KavachError(
            code=ErrorCode.SERVICE_UNAVAILABLE,
            message=str(exc),
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            headers={"Retry-After": str(exc.retry_after_seconds)},
        ) from exc
    except AgentReleaseUpstreamError as exc:
        raise ServiceUnavailableError(str(exc)) from exc

    return RedirectResponse(
        url=target_url,
        status_code=status.HTTP_302_FOUND,
        headers={"Cache-Control": "public, max-age=300"},
    )
