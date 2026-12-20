from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

COLLECTOR_ROOT = Path(__file__).resolve().parents[1]
if str(COLLECTOR_ROOT) not in sys.path:
    sys.path.insert(0, str(COLLECTOR_ROOT))

# Allow local_runner import in minimal sandbox environments without third-party httpx installed
if "httpx" not in sys.modules:
    fake_httpx = types.ModuleType("httpx")

    class _DummyClient:
        def __init__(self, *args, **kwargs) -> None:  # type: ignore[no-untyped-def]
            pass

    fake_httpx.Client = _DummyClient  # type: ignore[attr-defined]
    sys.modules["httpx"] = fake_httpx

from kavach_collector.buffer import DiskBuffer
from kavach_collector.crypto import (
    ConfigVerificationError,
    build_signed_headers,
    verify_signed_config,
)
from kavach_collector.local_runner import (
    LocalConnectorRunner,
    build_normalized_batch_payload,
    extract_safe_path,
)
from kavach_collector.logging_redaction import SecretRedactingFilter
from kavach_collector.watcher import FolderWatcher, detect_scanner_type


def _sign_config(
    *,
    collector_id: str,
    tenant_id: str,
    config_version: int,
    issued_at: str,
    config: dict,
    key: str,
) -> dict:
    canonical = json.dumps(
        {
            "collector_id": collector_id,
            "tenant_id": tenant_id,
            "config_version": config_version,
            "issued_at": issued_at[:-1] + "+00:00" if issued_at.endswith("Z") else issued_at,
            "config": config,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    sig = "sha256=" + hmac.new(key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return {
        "collector_id": collector_id,
        "tenant_id": tenant_id,
        "config_version": config_version,
        "issued_at": issued_at,
        "algorithm": "hmac-sha256",
        "config": config,
        "signature": sig,
    }


class CollectorCryptoAndRedactionTests(unittest.TestCase):
    def test_verify_signed_config_accepts_valid_and_rejects_tamper_downgrade_or_wrong_tenant(self) -> None:
        key = "cfg-key-super-secret-0123456789"
        envelope = _sign_config(
            collector_id="col-1",
            tenant_id="tenant-1",
            config_version=3,
            issued_at="2026-12-20T01:00:00Z",
            config={"heartbeat_interval_seconds": 60},
            key=key,
        )
        verified = verify_signed_config(
            envelope,
            expected_collector_id="col-1",
            expected_tenant_id="tenant-1",
            config_verification_key=key,
            min_version=2,
        )
        self.assertEqual(verified["heartbeat_interval_seconds"], 60)

        # Tampered config rejected
        tampered = json.loads(json.dumps(envelope))
        tampered["config"]["heartbeat_interval_seconds"] = 999
        with self.assertRaises(ConfigVerificationError):
            verify_signed_config(
                tampered,
                expected_collector_id="col-1",
                expected_tenant_id="tenant-1",
                config_verification_key=key,
                min_version=2,
            )

        # Downgrade version rejected
        with self.assertRaises(ConfigVerificationError):
            verify_signed_config(
                envelope,
                expected_collector_id="col-1",
                expected_tenant_id="tenant-1",
                config_verification_key=key,
                min_version=4,
            )

        # Cross-tenant replay rejected
        with self.assertRaises(ConfigVerificationError):
            verify_signed_config(
                envelope,
                expected_collector_id="col-1",
                expected_tenant_id="tenant-2",
                config_verification_key=key,
                min_version=1,
            )

    def test_build_signed_headers_and_secret_redaction_filter(self) -> None:
        headers = build_signed_headers(
            collector_id="col-1",
            api_key="kvc_key_secret_token_987654321",
            signing_secret="sig-secret-012345",
            raw_body=b'{"ok":true}',
            idempotency_key="idem-123",
            timestamp=1766190000,
        )
        self.assertEqual(headers["Idempotency-Key"], "idem-123")
        self.assertTrue(headers["X-Kavach-Signature"].startswith("sha256="))

        redactor = SecretRedactingFilter()
        redactor.register_secret("registered-secret-value-xyz")
        record = logging.LogRecord(
            name="test",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="Bearer kvc_key_secret_token_987654321 enrollment=kvc_enroll_abcdef123456 extra=%s",
            args=("registered-secret-value-xyz",),
            exc_info=None,
        )
        redactor.filter(record)
        self.assertNotIn("kvc_key_secret_token_987654321", str(record.msg))
        self.assertNotIn("kvc_enroll_abcdef123456", str(record.msg))
        self.assertEqual(record.args, ("[REDACTED]",))


class DiskBufferTests(unittest.TestCase):
    def test_disk_buffer_enqueue_dedup_nack_ack_and_nonce_tracking(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            buf = DiskBuffer(Path(tmpdir) / "spool.db", max_items=2)
            self.assertTrue(buf.enqueue(endpoint="/batch", idempotency_key="k1", payload_bytes=b"{}"))
            self.assertFalse(buf.enqueue(endpoint="/batch", idempotency_key="k1", payload_bytes=b"{}"))
            self.assertTrue(buf.enqueue(endpoint="/batch", idempotency_key="k2", payload_bytes=b"{}"))
            with self.assertRaises(OverflowError):
                buf.enqueue(endpoint="/batch", idempotency_key="k3", payload_bytes=b"{}")

            due = buf.fetch_due(limit=10, now=10_000_000_000.0)
            self.assertEqual(len(due), 2)
            delay = buf.nack(due[0].item_id, error="503", retry_after_seconds=30.0, now=1000.0)
            self.assertEqual(delay, 30.0)
            buf.ack(due[1].item_id)
            self.assertEqual(buf.depth(), 1)

            buf.record_seen_nonce("nonce-1", max_retained=2)
            self.assertTrue(buf.has_seen_nonce("nonce-1"))
            buf.record_seen_nonce("nonce-2", max_retained=2)
            buf.record_seen_nonce("nonce-3", max_retained=2)
            self.assertEqual(len(buf.seen_nonces_set()), 2)


class FolderWatcherAndLocalRunnerTests(unittest.TestCase):
    def test_folder_watcher_detects_all_scanners_dedups_and_blocks_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            watch_dir = Path(tmpdir) / "watch"
            outside_dir = Path(tmpdir) / "outside"
            watch_dir.mkdir()
            outside_dir.mkdir()

            outside_secret = outside_dir / "escape.csv"
            outside_secret.write_text("host,ip\npwned,1.2.3.4\n", encoding="utf-8")
            (watch_dir / "evil.csv").symlink_to(outside_secret)
            (watch_dir / ".hidden.csv").write_text("host,ip\nh,1.1.1.1\n", encoding="utf-8")

            (watch_dir / "scan.nessus").write_text("<NessusClientData_v2/>", encoding="utf-8")
            (watch_dir / "trivy.json").write_text(
                json.dumps({"ArtifactName": "app:1", "Results": []}), encoding="utf-8"
            )
            (watch_dir / "nuclei.jsonl").write_text(
                json.dumps({"template-id": "http-test", "host": "https://a.test"}) + "\n",
                encoding="utf-8",
            )
            (watch_dir / "report.sarif.json").write_text(
                json.dumps({"version": "2.1.0", "runs": []}), encoding="utf-8"
            )
            (watch_dir / "findings.csv").write_text("title,severity\nBug,high\n", encoding="utf-8")

            watcher = FolderWatcher(
                watch_dir=watch_dir,
                state_db_path=Path(tmpdir) / "watcher.db",
            )
            first_pass = watcher.scan_once()
            scanners = {item.scanner for item in first_pass}
            self.assertEqual(scanners, {"nessus", "trivy", "nuclei", "sarif", "csv"})
            self.assertNotIn("evil.csv", {item.filename for item in first_pass})

            # Second pass deduplicates already processed SHA-256 hashes
            self.assertEqual(watcher.scan_once(), [])
            self.assertEqual(detect_scanner_type("other.xml", b"<other/>"), None)

    def test_local_runner_safe_path_normalization_and_auth_header_injection(self) -> None:
        doc = {"data": {"items": [{"id": "f1", "title": "Vuln", "severity": "CRITICAL", "host": {"name": "lan-01", "ip": "10.0.0.5"}}]}}
        self.assertEqual(extract_safe_path(doc, "$.data.items.0.id"), "f1")
        self.assertIsNone(extract_safe_path(doc, "$.__class__"))

        batches = build_normalized_batch_payload(
            job_id="lan-scanner",
            raw_json=doc,
            mapping={
                "records_path": "$.data.items",
                "fields": {
                    "source_finding_id": "id",
                    "title": "title",
                    "severity": "severity",
                    "asset_name": "host.name",
                    "hostname": "host.name",
                    "ip": "host.ip",
                },
            },
            max_batch_size=10,
        )
        self.assertEqual(len(batches), 1)
        idem_key, raw_payload = batches[0]
        self.assertTrue(idem_key.startswith("batch:lan-scanner:"))
        parsed = json.loads(raw_payload.decode("utf-8"))
        self.assertEqual(parsed["findings"][0]["severity"], "critical")
        self.assertEqual(parsed["findings"][0]["asset"]["ip"], "10.0.0.5")

        class _FakeResp:
            def raise_for_status(self) -> None:
                return None

            def json(self) -> dict:
                return doc

        class _FakeHttp:
            def __init__(self) -> None:
                self.calls: list[tuple[str, dict[str, str]]] = []

            def get(self, url: str, headers: dict[str, str]) -> _FakeResp:
                self.calls.append((url, headers))
                return _FakeResp()

        fake_http = _FakeHttp()
        runner = LocalConnectorRunner(http_client=fake_http)  # type: ignore[arg-type]
        with patch.dict(os.environ, {"LAN_TOKEN": "Bearer local-secret-xyz"}):
            res = runner.run_job(
                {
                    "job_id": "lan-scanner",
                    "base_url": "https://scanner.corp.local",
                    "endpoint_path": "/v1/findings",
                    "auth_env_var": "LAN_TOKEN",
                    "mapping": {"records_path": "$.data.items"},
                }
            )
        self.assertEqual(len(res), 1)
        self.assertEqual(fake_http.calls[0][1]["Authorization"], "Bearer local-secret-xyz")


if __name__ == "__main__":
    unittest.main()
