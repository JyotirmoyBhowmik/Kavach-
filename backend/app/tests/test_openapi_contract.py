from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi import APIRouter, FastAPI
from httpx import ASGITransport, AsyncClient

from app.core.errors import PROBLEM_JSON_MEDIA_TYPE, ErrorCode
from app.core.middleware import (
    API_VERSION_HEADER,
    DEPRECATION_HEADER,
    SUNSET_HEADER,
    ApiVersionMiddleware,
)
from app.main import create_app


def test_openapi_is_single_source_of_truth_with_problem_details_and_v1_prefix(app: FastAPI) -> None:
    schema = app.openapi()
    assert schema["info"]["x-api-prefix"] == "/api/v1"

    schemas = schema["components"]["schemas"]
    assert "ProblemDetails" in schemas
    assert "ProblemFieldError" in schemas
    assert "ErrorCode" in schemas
    for code in ErrorCode:
        assert code.value in schemas["ErrorCode"]["enum"]

    # Every non-probe, non-internal route must be strictly versioned under /api/v1/ or /agent/v1/
    allowed_unprefixed = {"/live", "/health", "/ready", "/internal/jobs/run"}
    for path, path_item in schema["paths"].items():
        if path in allowed_unprefixed:
            continue
        assert path.startswith("/api/v1/") or path.startswith(
            "/agent/v1/"
        ), f"Unversioned route outside /api/v1 or /agent/v1: {path}"
        for method, operation in path_item.items():
            if method not in {"get", "post", "put", "patch", "delete"}:
                continue
            responses = operation.get("responses", {})
            for status_code, resp_spec in responses.items():
                if str(status_code).startswith(("4", "5")):
                    content = resp_spec.get("content", {})
                    assert (
                        PROBLEM_JSON_MEDIA_TYPE in content
                    ), f"{method.upper()} {path} {status_code} must document {PROBLEM_JSON_MEDIA_TYPE}"


def test_checked_in_openapi_json_matches_fastapi_schema(app: FastAPI) -> None:
    openapi_path = Path(__file__).resolve().parents[2] / "openapi.json"
    assert openapi_path.exists(), "backend/openapi.json must exist as the single source of truth"
    committed = json.loads(openapi_path.read_text(encoding="utf-8"))
    live = app.openapi()
    assert set(committed.get("paths", {}).keys()) == set(live.get("paths", {}).keys())
    for path, item in live.get("paths", {}).items():
        committed_item = committed["paths"][path]
        for method in ("get", "post", "put", "patch", "delete"):
            if method in item:
                assert (
                    method in committed_item
                ), f"Missing {method.upper()} {path} in backend/openapi.json"
                assert committed_item[method].get("operationId") == item[method].get("operationId")


@pytest.mark.asyncio
async def test_rfc9457_problem_json_validation_error_contract(client: AsyncClient) -> None:
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": "not-an-email", "password": ""},
        headers={"X-Request-ID": "req-rfc9457-check"},
    )
    assert response.status_code == 422
    assert response.headers["content-type"].startswith(PROBLEM_JSON_MEDIA_TYPE)
    assert response.headers[API_VERSION_HEADER]
    assert response.headers["X-Request-ID"] == "req-rfc9457-check"

    body = response.json()
    assert body["type"].startswith("https://")
    assert body["title"] == "Validation Failed"
    assert body["status"] == 422
    assert body["detail"] == "Request validation failed."
    assert body["instance"] == "/api/v1/auth/login"
    assert body["code"] == ErrorCode.VALIDATION_ERROR.value
    assert body["request_id"] == "req-rfc9457-check"
    assert isinstance(body["errors"], list) and len(body["errors"]) >= 1
    first = body["errors"][0]
    assert {"field", "loc", "message", "code"} <= set(first.keys())


@pytest.mark.asyncio
async def test_deprecated_route_emits_rfc8594_deprecation_and_sunset_headers() -> None:
    app = create_app()
    legacy_router = APIRouter(prefix="/api/v1")

    @legacy_router.get("/legacy-ping", deprecated=True)
    async def legacy_ping() -> dict[str, bool]:
        return {"ok": True}

    app.include_router(legacy_router)
    # Reconfigure sunset date on the version middleware instance for verification
    for mw in app.user_middleware:
        if mw.cls is ApiVersionMiddleware:
            mw.kwargs["sunset_http_date"] = "Wed, 30 Jun 2027 23:59:59 GMT"
    app.middleware_stack = app.build_middleware_stack()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as test_client:
        resp = await test_client.get("/api/v1/legacy-ping")
        assert resp.status_code == 200
        assert resp.headers[DEPRECATION_HEADER] == "true"
        assert resp.headers[SUNSET_HEADER] == "Wed, 30 Jun 2027 23:59:59 GMT"
        assert 'rel="deprecation"' in resp.headers["Link"]
