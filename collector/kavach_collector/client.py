from __future__ import annotations

import base64
import json
import logging
import os
import platform
import socket
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from kavach_collector import __version__
from kavach_collector.buffer import DiskBuffer
from kavach_collector.crypto import (
    ConfigVerificationError,
    build_signed_headers,
    verify_signed_config,
)
from kavach_collector.logging_redaction import SecretRedactingFilter

logger = logging.getLogger("kavach.collector.client")


class CollectorRevokedError(RuntimeError):
    """Raised when the Kavach server reports that this collector has been revoked."""


@dataclass
class CollectorCredentials:
    collector_id: str
    tenant_id: str
    name: str
    credential_id: str
    api_key: str
    signing_secret: str
    config_verification_key: str
    credential_expires_at: str
    last_config_version: int = 1
    config: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "collector_id": self.collector_id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "credential_id": self.credential_id,
            "api_key": self.api_key,
            "signing_secret": self.signing_secret,
            "config_verification_key": self.config_verification_key,
            "credential_expires_at": self.credential_expires_at,
            "last_config_version": self.last_config_version,
            "config": self.config or {},
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CollectorCredentials:
        return cls(
            collector_id=str(data["collector_id"]),
            tenant_id=str(data["tenant_id"]),
            name=str(data.get("name", "")),
            credential_id=str(data["credential_id"]),
            api_key=str(data["api_key"]),
            signing_secret=str(data["signing_secret"]),
            config_verification_key=str(data["config_verification_key"]),
            credential_expires_at=str(data.get("credential_expires_at", "")),
            last_config_version=int(data.get("last_config_version", 1)),
            config=dict(data.get("config") or {}),
        )


def collect_host_info() -> dict[str, str]:
    return {
        "hostname": socket.gethostname()[:120],
        "os": platform.system()[:64],
        "platform": platform.platform()[:120],
        "arch": platform.machine()[:32],
        "python_version": platform.python_version()[:32],
    }


def validate_server_url(server_url: str, *, allow_insecure_localhost: bool = False) -> str:
    """Enforce outbound HTTPS only (optional loopback HTTP strictly for automated local tests)."""
    cleaned = server_url.strip().rstrip("/")
    parsed = urlsplit(cleaned)
    if parsed.scheme == "https" and parsed.netloc:
        return cleaned
    if (
        allow_insecure_localhost
        and parsed.scheme == "http"
        and parsed.hostname in ("127.0.0.1", "localhost", "testserver")
    ):
        return cleaned
    raise ValueError(
        "KAVACH_SERVER_URL must use outbound HTTPS (https://...). Plain HTTP is disallowed."
    )


def build_outbound_httpx_client(
    *,
    mtls_cert_path: str | None = None,
    mtls_key_path: str | None = None,
    ca_bundle_path: str | None = None,
    timeout_seconds: float = 30.0,
    transport: httpx.BaseTransport | None = None,
) -> httpx.Client:
    """Construct an outbound-only HTTPS client with optional mTLS client certificate authentication."""
    verify: bool | str | ssl.SSLContext = True
    if ca_bundle_path and ca_bundle_path.strip():
        ca_path = Path(ca_bundle_path.strip())
        if not ca_path.is_file():
            raise FileNotFoundError(f"Custom CA bundle not found: {ca_path}")
        verify = str(ca_path)

    cert: tuple[str, str] | str | None = None
    if mtls_cert_path and mtls_cert_path.strip():
        cert_file = Path(mtls_cert_path.strip())
        if not cert_file.is_file():
            raise FileNotFoundError(f"mTLS client certificate not found: {cert_file}")
        if mtls_key_path and mtls_key_path.strip():
            key_file = Path(mtls_key_path.strip())
            if not key_file.is_file():
                raise FileNotFoundError(f"mTLS client private key not found: {key_file}")
            cert = (str(cert_file), str(key_file))
        else:
            cert = str(cert_file)

    kwargs: dict[str, Any] = {
        "timeout": timeout_seconds,
        "follow_redirects": False,
        "verify": verify,
    }
    if cert is not None:
        kwargs["cert"] = cert
    if transport is not None:
        kwargs["transport"] = transport
    return httpx.Client(**kwargs)


class CollectorStateStore:
    """Atomically persists rotating collector credentials on disk with owner-only 0600 permissions."""

    def __init__(self, state_dir: str | Path) -> None:
        self._dir = Path(state_dir)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._cred_path = self._dir / "credentials.json"
        self._heartbeat_marker = self._dir / "heartbeat.ok"

    def load(self) -> CollectorCredentials | None:
        if not self._cred_path.is_file():
            return None
        data = json.loads(self._cred_path.read_text(encoding="utf-8"))
        return CollectorCredentials.from_dict(data)

    def save(self, creds: CollectorCredentials) -> None:
        tmp = self._dir / f".credentials.{os.getpid()}.tmp"
        serialized = json.dumps(creds.to_dict(), indent=2, sort_keys=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, serialized.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self._cred_path)
        try:
            os.chmod(self._cred_path, 0o600)
        except OSError:
            pass

    def touch_heartbeat(self) -> None:
        self._heartbeat_marker.write_text(f"{int(time.time())}\n", encoding="utf-8")


class CollectorClient:
    """Outbound HTTPS client handling enrollment, rotation, signed config verification, heartbeats, and delivery."""

    def __init__(
        self,
        *,
        server_url: str,
        state_store: CollectorStateStore,
        disk_buffer: DiskBuffer,
        http_client: httpx.Client,
        redactor: SecretRedactingFilter | None = None,
        allow_insecure_localhost: bool = False,
    ) -> None:
        self._base_url = validate_server_url(
            server_url, allow_insecure_localhost=allow_insecure_localhost
        )
        self._state_store = state_store
        self._buffer = disk_buffer
        self._http = http_client
        self._redactor = redactor
        self._creds: CollectorCredentials | None = state_store.load()
        if self._creds is not None:
            self._register_secrets(self._creds)

    @property
    def credentials(self) -> CollectorCredentials | None:
        return self._creds

    @property
    def active_config(self) -> dict[str, Any]:
        return dict((self._creds.config if self._creds else None) or {})

    def _register_secrets(self, creds: CollectorCredentials) -> None:
        if self._redactor is None:
            return
        self._redactor.register_secret(creds.api_key)
        self._redactor.register_secret(creds.signing_secret)
        self._redactor.register_secret(creds.config_verification_key)

    def enroll(self, enrollment_token: str) -> CollectorCredentials:
        if self._redactor is not None:
            self._redactor.register_secret(enrollment_token)
        body = {
            "enrollment_token": enrollment_token.strip(),
            "version": __version__,
            "host_info": collect_host_info(),
        }
        response = self._http.post(
            f"{self._base_url}/api/v1/collectors/enroll",
            json=body,
        )
        if response.status_code == 401:
            raise PermissionError("Collector enrollment rejected by server.")
        response.raise_for_status()
        data = response.json()

        signed_env = data["signed_config"]
        verified_cfg = verify_signed_config(
            signed_env,
            expected_collector_id=str(data["collector_id"]),
            expected_tenant_id=str(data["tenant_id"]),
            config_verification_key=str(data["config_verification_key"]),
            min_version=1,
        )
        creds = CollectorCredentials(
            collector_id=str(data["collector_id"]),
            tenant_id=str(data["tenant_id"]),
            name=str(data.get("name", "")),
            credential_id=str(data["credential_id"]),
            api_key=str(data["api_key"]),
            signing_secret=str(data["signing_secret"]),
            config_verification_key=str(data["config_verification_key"]),
            credential_expires_at=str(data.get("credential_expires_at", "")),
            last_config_version=int(signed_env["config_version"]),
            config=verified_cfg,
        )
        self._register_secrets(creds)
        self._state_store.save(creds)
        self._state_store.touch_heartbeat()
        self._creds = creds
        logger.info("Collector enrolled successfully (collector_id=%s)", creds.collector_id)
        return creds

    def _require_creds(self) -> CollectorCredentials:
        if self._creds is None:
            raise RuntimeError("Collector is not enrolled yet.")
        return self._creds

    def _signed_post(
        self,
        path: str,
        raw_body: bytes,
        *,
        idempotency_key: str = "",
    ) -> httpx.Response:
        creds = self._require_creds()
        headers = build_signed_headers(
            collector_id=creds.collector_id,
            api_key=creds.api_key,
            signing_secret=creds.signing_secret,
            raw_body=raw_body,
            idempotency_key=idempotency_key,
        )
        return self._http.post(
            f"{self._base_url}{path}",
            content=raw_body,
            headers=headers,
        )

    def _apply_verified_config(self, envelope: dict[str, Any]) -> bool:
        creds = self._require_creds()
        try:
            verified = verify_signed_config(
                envelope,
                expected_collector_id=creds.collector_id,
                expected_tenant_id=creds.tenant_id,
                config_verification_key=creds.config_verification_key,
                min_version=creds.last_config_version,
            )
        except ConfigVerificationError as exc:
            logger.error("Rejected remote config update: %s", exc)
            return False

        new_version = int(envelope["config_version"])
        if new_version > creds.last_config_version or verified != (creds.config or {}):
            creds.last_config_version = new_version
            creds.config = verified
            self._state_store.save(creds)
            logger.info("Applied verified collector config version=%d", new_version)
        return True

    def rotate_credentials(self) -> CollectorCredentials:
        response = self._signed_post("/api/v1/collectors/rotate", b"{}")
        if response.status_code in (401, 403):
            self._check_revoked(response)
            response.raise_for_status()
        response.raise_for_status()
        data = response.json()
        creds = self._require_creds()
        creds.credential_id = str(data["credential_id"])
        creds.api_key = str(data["api_key"])
        creds.signing_secret = str(data["signing_secret"])
        creds.config_verification_key = str(data["config_verification_key"])
        creds.credential_expires_at = str(data.get("credential_expires_at", ""))
        self._register_secrets(creds)
        self._state_store.save(creds)
        if isinstance(data.get("signed_config"), dict):
            self._apply_verified_config(data["signed_config"])
        logger.info("Rotated collector credentials (credential_id=%s)", creds.credential_id)
        return creds

    def send_heartbeat(self, *, active_jobs: list[str] | None = None) -> dict[str, Any]:
        payload = json.dumps(
            {
                "version": __version__,
                "host_info": collect_host_info(),
                "queue_depth": self._buffer.depth(),
                "active_jobs": list(active_jobs or []),
            },
            separators=(",", ":"),
        ).encode("utf-8")
        response = self._signed_post("/api/v1/collectors/heartbeat", payload)
        if response.status_code in (401, 403):
            self._check_revoked(response)
            response.raise_for_status()
        response.raise_for_status()
        data = response.json()
        self._state_store.touch_heartbeat()

        if isinstance(data.get("signed_config"), dict):
            self._apply_verified_config(data["signed_config"])
        if data.get("rotation_recommended"):
            try:
                self.rotate_credentials()
            except Exception as exc:
                logger.warning("Automatic credential rotation deferred: %s", exc)
        return data

    def poll_scan_jobs(self) -> dict[str, Any]:
        """Poll signed agentless scan jobs for this collector using HMAC-authenticated request."""
        response = self._signed_post("/api/v1/collectors/jobs/poll", b"{}")
        if response.status_code in (401, 403):
            self._check_revoked(response)
            response.raise_for_status()
        response.raise_for_status()
        return response.json()

    def queue_scan_job_result(
        self,
        *,
        job_id: str,
        status: str,
        output_format: str | None = None,
        raw_bytes: bytes | None = None,
        rejection_reason: str | None = None,
        error_message: str | None = None,
    ) -> bool:
        """Persist signed scan-job outcome (completed output or refusal) into durable disk spool."""
        payload_dict: dict[str, Any] = {
            "status": status,
            "output_format": output_format,
            "content_base64": (
                base64.b64encode(raw_bytes).decode("ascii") if raw_bytes is not None else None
            ),
            "rejection_reason": rejection_reason[:1000] if rejection_reason else None,
            "error_message": error_message[:2000] if error_message else None,
        }
        payload_bytes = json.dumps(payload_dict, separators=(",", ":")).encode("utf-8")
        return self._buffer.enqueue(
            endpoint=f"/api/v1/collectors/jobs/{job_id}/result",
            idempotency_key=f"jobres:{job_id}:{status}",
            payload_bytes=payload_bytes,
        )

    def flush_buffer_once(self, *, limit: int = 20) -> tuple[int, int]:
        """Deliver due buffered items. Returns (acknowledged_count, retried_count)."""
        acked = 0
        retried = 0
        for item in self._buffer.fetch_due(limit=limit):
            try:
                response = self._signed_post(
                    item.endpoint,
                    item.payload_bytes,
                    idempotency_key=item.idempotency_key,
                )
            except httpx.HTTPError as exc:
                self._buffer.nack(item.item_id, error=f"transport_error: {exc}")
                retried += 1
                continue

            if response.status_code in (200, 201, 202):
                self._buffer.ack(item.item_id)
                acked += 1
            elif response.status_code == 409:
                # Permanent idempotency conflict — drop to avoid poison-pill loop
                logger.error("Dropping permanently conflicting buffered item %s", item.idempotency_key)
                self._buffer.ack(item.item_id)
                acked += 1
            elif response.status_code == 429:
                retry_after = self._parse_retry_after(response.headers.get("Retry-After"))
                self._buffer.nack(
                    item.item_id,
                    error="rate_limited_429",
                    retry_after_seconds=retry_after,
                )
                retried += 1
            elif response.status_code in (401, 403):
                self._check_revoked(response)
                self._buffer.nack(item.item_id, error=f"auth_error_{response.status_code}")
                retried += 1
            else:
                self._buffer.nack(item.item_id, error=f"http_{response.status_code}")
                retried += 1
        return acked, retried

    @staticmethod
    def _parse_retry_after(raw: str | None) -> float | None:
        if not raw:
            return None
        try:
            return max(1.0, float(raw.strip()))
        except ValueError:
            return None

    @staticmethod
    def _check_revoked(response: httpx.Response) -> None:
        try:
            payload = response.json()
            code = payload.get("error", {}).get("code")
            if code == "COLLECTOR_REVOKED":
                raise CollectorRevokedError("Collector has been revoked by an administrator.")
        except CollectorRevokedError:
            raise
        except Exception:
            return
