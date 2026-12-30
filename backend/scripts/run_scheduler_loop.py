#!/usr/bin/env python3
"""Long-running container loop for Kavach scheduler and background job ticks.

Uses the exact same HMAC-SHA256 + timestamp + replay-nonce protocol as
``.github/workflows/sync-scheduler.yml`` against ``POST /internal/jobs/run``,
relying on PostgreSQL transaction-scoped advisory locks for idempotency.

Handles ``SIGTERM`` and ``SIGINT`` cleanly so ECS rolling updates finish the
active tick before exiting.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import secrets
import signal
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

_STOP_REQUESTED = False


def _handle_signal(signum: int, _frame: object) -> None:
    global _STOP_REQUESTED
    _STOP_REQUESTED = True
    print(f"[kavach-loop] Received signal {signum}; draining after current tick.", flush=True)


def _signed_headers(secret: str, raw_body: bytes) -> dict[str, str]:
    timestamp = str(int(time.time()))
    nonce = secrets.token_urlsafe(24)
    signed_bytes = f"{timestamp}.{nonce}.".encode() + raw_body
    signature = (
        "sha256=" + hmac.new(secret.encode("utf-8"), signed_bytes, hashlib.sha256).hexdigest()
    )
    return {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-Kavach-Timestamp": timestamp,
        "X-Kavach-Nonce": nonce,
        "X-Kavach-Signature": signature,
        "User-Agent": "kavach-ecs-scheduler/1.0",
    }


def _invoke_tick(base_url: str, secret: str, max_connectors: int, timeout_seconds: int) -> bool:
    payload = {"max_connectors": max_connectors}
    raw_body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    url = f"{base_url}/internal/jobs/run"
    req = urllib.request.Request(  # noqa: S310
        url=url,
        data=raw_body,
        method="POST",
        headers=_signed_headers(secret, raw_body),
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:  # noqa: S310
            summary = resp.read().decode("utf-8", errors="replace")[:500]
            print(f"[kavach-loop] Tick HTTP {resp.status}: {summary}", flush=True)
            return 200 <= resp.status < 300
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:500]
        print(f"[kavach-loop] Tick HTTP {exc.code}: {body}", file=sys.stderr, flush=True)
        return False
    except Exception as exc:
        print(
            f"[kavach-loop] Tick failed: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True
        )
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Kavach ECS scheduler/worker loop.")
    parser.add_argument("--mode", choices=("scheduler", "worker"), default="scheduler")
    parser.add_argument("--interval-seconds", type=int, default=300)
    parser.add_argument("--max-connectors", type=int, default=5)
    parser.add_argument("--timeout-seconds", type=int, default=65)
    parser.add_argument("--once", action="store_true", help="Run a single tick and exit.")
    args = parser.parse_args()

    base_url = (os.environ.get("KAVACH_API_BASE_URL") or "").strip().rstrip("/")
    secret = (os.environ.get("INTERNAL_JOB_SECRET") or "").strip()

    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        print("[kavach-loop] ERROR: KAVACH_API_BASE_URL must be a valid URL.", file=sys.stderr)
        return 1
    if len(secret) < 32:
        print("[kavach-loop] ERROR: INTERNAL_JOB_SECRET must be >= 32 characters.", file=sys.stderr)
        return 1

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    interval = max(15, int(args.interval_seconds))
    max_connectors = max(1, min(50, int(args.max_connectors)))
    print(
        f"[kavach-loop] Starting mode={args.mode} interval={interval}s max_connectors={max_connectors}",
        flush=True,
    )

    while not _STOP_REQUESTED:
        ok = _invoke_tick(base_url, secret, max_connectors, args.timeout_seconds)
        if args.once:
            return 0 if ok else 1
        sleep_remaining = interval
        while sleep_remaining > 0 and not _STOP_REQUESTED:
            chunk = min(1, sleep_remaining)
            time.sleep(chunk)
            sleep_remaining -= chunk

    print("[kavach-loop] Shutdown complete.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
