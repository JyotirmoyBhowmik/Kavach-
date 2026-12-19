from __future__ import annotations

import logging
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any

from kavach_collector import __version__
from kavach_collector.agentless_runner import ScannerExecutionError, run_authorized_scan_job
from kavach_collector.buffer import DiskBuffer
from kavach_collector.client import (
    CollectorClient,
    CollectorRevokedError,
    CollectorStateStore,
    build_outbound_httpx_client,
)
from kavach_collector.local_runner import LocalConnectorRunner
from kavach_collector.logging_redaction import configure_collector_logging
from kavach_collector.scope_guard import verify_and_authorize_job
from kavach_collector.watcher import FolderWatcher

logger = logging.getLogger("kavach.collector.main")


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


def run_collector_forever() -> int:
    redactor = configure_collector_logging(os.environ.get("KAVACH_LOG_LEVEL", "INFO"))

    server_url = os.environ.get("KAVACH_SERVER_URL", "").strip()
    if not server_url:
        logger.error("KAVACH_SERVER_URL environment variable is required.")
        return 2

    state_dir = Path(os.environ.get("KAVACH_STATE_DIR", "/var/lib/kavach-collector"))
    buffer_dir = Path(os.environ.get("KAVACH_BUFFER_DIR", str(state_dir / "buffer")))
    watch_dir = Path(os.environ.get("KAVACH_WATCH_DIR", "/watch"))
    enrollment_token = os.environ.get("KAVACH_ENROLLMENT_TOKEN", "").strip()
    if enrollment_token:
        redactor.register_secret(enrollment_token)

    http_client = build_outbound_httpx_client(
        mtls_cert_path=os.environ.get("KAVACH_MTLS_CERT_PATH"),
        mtls_key_path=os.environ.get("KAVACH_MTLS_KEY_PATH"),
        ca_bundle_path=os.environ.get("KAVACH_CA_BUNDLE_PATH"),
    )
    state_store = CollectorStateStore(state_dir)
    disk_buffer = DiskBuffer(buffer_dir / "spool.sqlite3")
    client = CollectorClient(
        server_url=server_url,
        state_store=state_store,
        disk_buffer=disk_buffer,
        http_client=http_client,
        redactor=redactor,
        allow_insecure_localhost=_env_bool("KAVACH_ALLOW_INSECURE_LOCALHOST", False),
    )

    if client.credentials is None:
        if not enrollment_token:
            logger.error(
                "Collector is not enrolled and KAVACH_ENROLLMENT_TOKEN is not set."
            )
            return 2
        client.enroll(enrollment_token)

    stop_requested = False

    def _handle_signal(signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        logger.info("Received signal %d; shutting down Kavach Collector gracefully.", signum)
        stop_requested = True

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    local_runner = LocalConnectorRunner()
    last_heartbeat_at = 0.0
    last_watch_at = 0.0
    last_agentless_poll_at = 0.0
    last_job_runs: dict[str, float] = {}

    logger.info("Kavach Collector v%s started (outbound HTTPS only).", __version__)

    while not stop_requested:
        now = time.monotonic()
        cfg = client.active_config
        hb_interval = max(15, int(cfg.get("heartbeat_interval_seconds", 60)))
        max_batch_size = max(1, min(500, int(cfg.get("max_batch_size", 200))))

        watch_cfg = cfg.get("watch_folder") if isinstance(cfg.get("watch_folder"), dict) else {}
        watch_enabled = bool(watch_cfg.get("enabled", True))
        watch_interval = max(5, int(watch_cfg.get("poll_interval_seconds", 15)))
        local_jobs = cfg.get("local_connectors") if isinstance(cfg.get("local_connectors"), list) else []

        active_job_names: list[str] = []
        if watch_enabled:
            active_job_names.append("watch_folder")
        for job in local_jobs:
            if isinstance(job, dict) and job.get("enabled", True) and job.get("job_id"):
                active_job_names.append(f"connector:{job['job_id']}")

        try:
            # 1. Minute heartbeat + verified signed config refresh
            if now - last_heartbeat_at >= hb_interval:
                client.send_heartbeat(active_jobs=active_job_names)
                last_heartbeat_at = now

            # 2. Folder watcher job (Nessus, Trivy, Nuclei, SARIF, CSV)
            if watch_enabled and (now - last_watch_at >= watch_interval):
                allowed = set(watch_cfg.get("allowed_scanners") or []) or None
                watcher = FolderWatcher(
                    watch_dir=watch_dir,
                    state_db_path=state_dir / "watcher.sqlite3",
                    allowed_scanners=allowed,
                    default_scan_type=str(watch_cfg.get("default_scan_type", "incremental")),
                    default_environment=str(watch_cfg.get("default_environment", "prod")),
                )
                for scan_file in watcher.scan_once():
                    disk_buffer.enqueue(
                        endpoint="/api/v1/collectors/ingest/scan",
                        idempotency_key=scan_file.idempotency_key,
                        payload_bytes=scan_file.payload_bytes,
                    )
                    logger.info(
                        "Queued scan file '%s' (%s) for signed upload.",
                        scan_file.filename,
                        scan_file.scanner,
                    )
                last_watch_at = now

            # 3. Local private-network connector jobs
            for job in local_jobs:
                if not isinstance(job, dict) or not job.get("enabled", True):
                    continue
                job_id = str(job.get("job_id", "")).strip()
                if not job_id:
                    continue
                interval = max(30, int(job.get("interval_seconds", 300)))
                if now - last_job_runs.get(job_id, 0.0) >= interval:
                    try:
                        batches = local_runner.run_job(job, max_batch_size=max_batch_size)
                        for idem_key, payload_bytes in batches:
                            disk_buffer.enqueue(
                                endpoint="/api/v1/collectors/ingest/batch",
                                idempotency_key=idem_key,
                                payload_bytes=payload_bytes,
                            )
                        logger.info(
                            "Local connector '%s' queued %d normalized batch(es).",
                            job_id,
                            len(batches),
                        )
                    except Exception as exc:
                        logger.warning("Local connector job '%s' failed: %s", job_id, exc)
                    last_job_runs[job_id] = now

            # 4. Authorized agentless scanning jobs (Nmap / non-intrusive Nuclei / Trivy)
            agentless_poll_interval = max(15, int(cfg.get("agentless_poll_interval_seconds", 30)))
            if now - last_agentless_poll_at >= agentless_poll_interval and client.credentials is not None:
                poll_res = client.poll_scan_jobs()
                kill_active = bool(poll_res.get("kill_switch_active", False))
                kill_reason = str(poll_res.get("kill_switch_reason") or "Kill switch active")
                seen_nonces = disk_buffer.seen_nonces_set()
                for envelope in poll_res.get("jobs") or []:
                    if not isinstance(envelope, dict):
                        continue
                    job_id = str(envelope.get("job_id") or "").strip()
                    if not job_id:
                        continue
                    auth_res = verify_and_authorize_job(
                        envelope,
                        expected_collector_id=client.credentials.collector_id,
                        expected_tenant_id=client.credentials.tenant_id,
                        config_verification_key=client.credentials.config_verification_key,
                        kill_switch_active=kill_active,
                        seen_nonces=seen_nonces,
                    )
                    if not auth_res.allowed:
                        logger.warning(
                            "Collector refused scan job '%s': [%s] %s",
                            job_id,
                            auth_res.reason_code,
                            auth_res.reason,
                        )
                        client.queue_scan_job_result(
                            job_id=job_id,
                            status="rejected",
                            rejection_reason=f"{auth_res.reason_code}: {auth_res.reason}",
                        )
                        continue

                    nonce = str(envelope.get("job_nonce", "")).strip()
                    disk_buffer.record_seen_nonce(nonce)
                    seen_nonces.add(nonce)
                    try:
                        output = run_authorized_scan_job(
                            engine=str(envelope.get("engine", "")),
                            normalized_targets=auth_res.normalized_targets,
                            rate_limit_rps=auth_res.effective_rate_limit_rps,
                            concurrency=auth_res.effective_concurrency,
                            allow_intrusive=bool(envelope.get("allow_intrusive", False)),
                            options=envelope.get("options") if isinstance(envelope.get("options"), dict) else {},
                        )
                        client.queue_scan_job_result(
                            job_id=job_id,
                            status="completed",
                            output_format=output.output_format,
                            raw_bytes=output.raw_bytes,
                        )
                        logger.info(
                            "Completed authorized %s job '%s' (%d bytes).",
                            output.engine,
                            job_id,
                            len(output.raw_bytes),
                        )
                    except (ScannerExecutionError, ValueError) as exc:
                        logger.warning("Agentless scan job '%s' execution failed: %s", job_id, exc)
                        client.queue_scan_job_result(
                            job_id=job_id,
                            status="failed",
                            error_message=str(exc),
                        )
                if kill_active:
                    logger.warning("Agentless scanning paused by server kill switch: %s", kill_reason)
                last_agentless_poll_at = now

            # 5. Flush buffered signed uploads with retry/backoff
            client.flush_buffer_once(limit=20)

        except CollectorRevokedError as exc:
            logger.error("Stopping collector: %s", exc)
            return 3
        except Exception as exc:
            logger.warning("Collector loop transient error (will retry): %s", exc)

        time.sleep(2.0)

    http_client.close()
    return 0


if __name__ == "__main__":
    sys.exit(run_collector_forever())
