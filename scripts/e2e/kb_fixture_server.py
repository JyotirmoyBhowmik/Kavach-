#!/usr/bin/env python3
"""Offline loopback HTTP fixture server for real Kavach KB feed sync E2E tests.

Serves Debian Security Tracker, NVD CVE 2.0, CISA KEV, FIRST EPSS (.csv.gz),
and OSV Debian (modified_id.csv + all.zip) over real HTTP with ETags.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import threading
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "kb"

_HOST_TO_ROUTE_PREFIX: dict[str, str] = {
    "www.cisa.gov": "/cisa",
    "services.nvd.nist.gov": "/nvd",
    "epss.empiricalsecurity.com": "/epss",
    "security-tracker.debian.org": "/debian",
    "osv-vulnerabilities.storage.googleapis.com": "/osv",
}


def build_fixture_routes(fixtures_dir: Path = FIXTURES_DIR) -> dict[str, tuple[str, bytes]]:
    """Build exact HTTP routes keyed by path -> (content_type, body_bytes)."""
    debian_bytes = (fixtures_dir / "debian_tracker.json").read_bytes()
    nvd_bytes = (fixtures_dir / "nvd_cve2.json").read_bytes()
    kev_bytes = (fixtures_dir / "cisa_kev.json").read_bytes()
    epss_csv = (fixtures_dir / "epss_scores.csv").read_bytes()
    epss_gz = gzip.compress(epss_csv, mtime=0)

    osv_json = (fixtures_dir / "osv_debian_cve_2024_0727.json").read_bytes()
    osv_zip_buf = io.BytesIO()
    with zipfile.ZipFile(osv_zip_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("DEBIAN-CVE-2024-0727.json", osv_json)
    osv_zip = osv_zip_buf.getvalue()
    osv_modified_csv = b"2026-04-01T12:00:00Z,DEBIAN-CVE-2024-0727.json\n"

    return {
        "/cisa/sites/default/files/feeds/known_exploited_vulnerabilities.json": (
            "application/json",
            kev_bytes,
        ),
        "/nvd/rest/json/cves/2.0": ("application/json", nvd_bytes),
        "/epss/epss_scores-current.csv.gz": ("application/gzip", epss_gz),
        "/debian/tracker/data/json": ("application/json", debian_bytes),
        "/osv/Debian/modified_id.csv": ("text/csv; charset=utf-8", osv_modified_csv),
        "/osv/Debian/all.zip": ("application/zip", osv_zip),
    }


def _make_handler(routes: dict[str, tuple[str, bytes]]) -> type[BaseHTTPRequestHandler]:
    class FixtureHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            entry = routes.get(path)
            if entry is None:
                body = f"unknown fixture route: {path}\n".encode("utf-8")
                self.send_response(404)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            content_type, body = entry
            etag = f'"{hashlib.sha256(body).hexdigest()[:24]}"'
            if self.headers.get("If-None-Match") == etag:
                self.send_response(304)
                self.send_header("ETag", etag)
                self.end_headers()
                return

            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("ETag", etag)
            self.send_header("Last-Modified", "Wed, 01 Apr 2026 12:00:00 GMT")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    return FixtureHandler


@contextmanager
def run_fixture_http_server(
    fixtures_dir: Path = FIXTURES_DIR,
) -> Iterator[tuple[str, list[str]]]:
    """Start a loopback ThreadingHTTPServer serving offline KB fixtures."""
    routes = build_fixture_routes(fixtures_dir)
    requested_paths: list[str] = []
    base_handler = _make_handler(routes)

    class RecordingHandler(base_handler):  # type: ignore[valid-type, misc]
        def do_GET(self) -> None:  # noqa: N802
            requested_paths.append(urlsplit(self.path).path)
            super().do_GET()

    server = ThreadingHTTPServer(("127.0.0.1", 0), RecordingHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", requested_paths
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def make_kb_fixture_async_client(base_url: str) -> object:
    """Return an httpx.AsyncClient that routes allowlisted HTTPS KB URLs to base_url.

    Production validate_kb_url() still executes unchanged against the canonical HTTPS URLs.
    """
    import httpx

    target = urlsplit(base_url)

    class RewriteToFixtureTransport(httpx.AsyncBaseTransport):
        def __init__(self) -> None:
            self._inner = httpx.AsyncHTTPTransport(retries=0)

        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            host = (request.url.host or "").lower()
            prefix = _HOST_TO_ROUTE_PREFIX.get(host)
            if prefix is None:
                return httpx.Response(
                    status_code=403,
                    text=f"offline fixture server blocked unmapped host: {host}",
                )
            rewritten = request.url.copy_with(
                scheme=target.scheme,
                host=target.hostname,
                port=target.port,
                path=f"{prefix}{request.url.path}",
            )
            forwarded = httpx.Request(
                method=request.method,
                url=rewritten,
                headers={k: v for k, v in request.headers.items() if k.lower() != "host"},
            )
            return await self._inner.handle_async_request(forwarded)

        async def aclose(self) -> None:
            await self._inner.aclose()

    return httpx.AsyncClient(
        transport=RewriteToFixtureTransport(),
        timeout=15.0,
        follow_redirects=False,
    )
