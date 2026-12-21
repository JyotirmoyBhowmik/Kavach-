#!/usr/bin/env python3
"""Stdlib-only HTTP, TOTP, CSV/JSON/PDF verification, and subprocess helpers for Kavach E2E."""

from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import io
import json
import struct
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any


@dataclass
class StageResult:
    number: int
    name: str
    status: str  # PASS | FAIL
    detail: str
    elapsed_s: float


def run_cmd(cmd: list[str], *, check: bool = True, timeout: int = 180) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout, check=False)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout.strip()}\nSTDERR:\n{proc.stderr.strip()}"
        )
    return proc


def totp_code(base32_secret: str, *, for_time: float | None = None, step: int = 30, digits: int = 6) -> str:
    """Compute an RFC 6238 TOTP code using only Python stdlib."""
    padded = base32_secret.strip().upper().replace(" ", "")
    padded += "=" * ((8 - len(padded) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    counter = int((for_time if for_time is not None else time.time()) // step)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code_int).zfill(digits)


def http_request(
    method: str,
    url: str,
    *,
    token: str | None = None,
    json_body: dict[str, Any] | None = None,
    timeout: int = 30,
) -> tuple[int, dict[str, str], bytes]:
    headers: dict[str, str] = {"Accept": "*/*"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data: bytes | None = None
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, hdrs, resp.read()
    except urllib.error.HTTPError as err:
        hdrs = {k.lower(): v for k, v in err.headers.items()}
        return err.code, hdrs, err.read()


def http_json(
    method: str,
    url: str,
    *,
    expected_status: int | tuple[int, ...] = 200,
    token: str | None = None,
    json_body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, str], Any]:
    status, headers, raw = http_request(method, url, token=token, json_body=json_body)
    allowed = (expected_status,) if isinstance(expected_status, int) else expected_status
    if status not in allowed:
        preview = raw.decode("utf-8", errors="replace")[:800]
        raise AssertionError(f"{method} {url} returned HTTP {status} (expected {allowed}): {preview}")
    parsed = json.loads(raw.decode("utf-8")) if raw else None
    return status, headers, parsed


def login_with_mfa(
    api_base: str,
    *,
    email: str,
    password: str,
    tenant_slug: str,
    totp_secret: str,
) -> tuple[str, dict[str, Any]]:
    _, _, login_data = http_json(
        "POST",
        f"{api_base}/api/v1/auth/login",
        expected_status=200,
        json_body={
            "email": email,
            "password": password,
            "tenant_slug": tenant_slug,
            "client_type": "web",
        },
    )
    if not login_data.get("mfa_required") or not login_data.get("mfa_challenge_token"):
        raise AssertionError(f"Expected MFA challenge for {email}, got keys: {sorted(login_data.keys())}")
    code = totp_code(totp_secret)
    _, _, verify_data = http_json(
        "POST",
        f"{api_base}/api/v1/auth/mfa/verify",
        expected_status=200,
        json_body={
            "mfa_challenge_token": login_data["mfa_challenge_token"],
            "code": code,
            "client_type": "web",
        },
    )
    access_token = verify_data.get("access_token")
    if not access_token:
        raise AssertionError(f"MFA verify for {email} did not return access_token")
    return str(access_token), dict(verify_data.get("user") or {})


def count_csv_finding_rows(raw_csv: bytes) -> int:
    text = raw_csv.decode("utf-8")
    rows = list(csv.DictReader(io.StringIO(text)))
    return sum(
        1
        for row in rows
        if (row.get("cve_or_id") or row.get("cve_id") or row.get("external_id") or row.get("finding_id"))
    )


def sha256_hex(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def detect_compose_network() -> str:
    import os

    env_net = os.environ.get("KAVACH_E2E_DOCKER_NETWORK", "").strip()
    if env_net:
        return env_net
    cid = run_cmd(["docker", "compose", "ps", "-q", "api"]).stdout.strip()
    nets_raw = run_cmd(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", cid]).stdout.strip()
    nets = list((json.loads(nets_raw) or {}).keys())
    if not nets:
        raise RuntimeError("API container is not attached to any Docker network.")
    return next((n for n in nets if "edge" in n), nets[0])


def run_agent_container(
    *,
    image: str,
    network: str,
    hostname: str,
    volume: str,
    env_vars: dict[str, str],
) -> None:
    cmd = ["docker", "run", "--rm", "--network", network, "--hostname", hostname, "-v", f"{volume}:/var/lib/kavach-agent"]
    for k, v in env_vars.items():
        cmd.extend(["-e", f"{k}={v}"])
    cmd.append(image)
    run_cmd(cmd, timeout=180)


def poll_until(desc: str, fn: Any, *, timeout_s: float = 45.0, interval_s: float = 2.0) -> Any:
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            result = fn()
            if result:
                return result
        except Exception as exc:
            last_err = exc
        time.sleep(interval_s)
    raise AssertionError(f"Timed out waiting for {desc} (last_err={last_err})")
