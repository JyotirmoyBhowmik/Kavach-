"""Collector-side zero-trust job verification, safe subprocess command construction, and nonce replay tests."""

from __future__ import annotations

import hashlib
import hmac
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

COLLECTOR_DIR = Path(__file__).resolve().parents[1]
if str(COLLECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(COLLECTOR_DIR))

from kavach_collector.agentless_runner import (  # noqa: E402
    NUCLEI_EXCLUDED_INTRUSIVE_TAGS,
    ScannerExecutionError,
    build_nmap_command,
    build_nuclei_command,
    build_trivy_commands,
    run_authorized_scan_job,
)
from kavach_collector.buffer import DiskBuffer  # noqa: E402
from kavach_collector.scope_guard import (  # noqa: E402
    _canonicalize_scan_job_payload,
    verify_and_authorize_job,
)


def _sign_job(envelope: dict[str, object], key: str) -> dict[str, object]:
    copy = dict(envelope)
    canonical = _canonicalize_scan_job_payload(copy)
    sig = hmac.new(key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    copy["algorithm"] = "hmac-sha256"
    copy["signature"] = f"sha256={sig}"
    return copy


def _base_job_envelope(now: datetime) -> dict[str, object]:
    return {
        "job_id": "job-0001",
        "tenant_id": "tenant-1",
        "collector_id": "collector-1",
        "scope_id": "scope-1",
        "engine": "nmap",
        "targets": {
            "cidrs": ["10.20.0.0/25"],
            "hostnames": ["app-prod-01.internal"],
            "container_images": [],
            "filesystem_paths": [],
        },
        "options": {"ports": "22,443"},
        "allow_intrusive": False,
        "rate_limit_rps": 50,
        "concurrency": 8,
        "scope_policy": {
            "scope_id": "scope-1",
            "status": "approved",
            "authorization_statement": "Approved by CISO under CHG-4418",
            "cidrs": ["10.20.0.0/24"],
            "hostnames": ["app-prod-01.internal"],
            "container_images": [],
            "filesystem_paths": [],
            "allowlist_cidrs": [],
            "denylist_cidrs": ["10.20.0.250/32"],
            "allowlist_hostnames": [],
            "denylist_hostnames": ["vault-core.internal"],
            "allow_public_targets": False,
            "public_ownership_attestation": None,
            "allowed_engines": ["nmap", "nuclei"],
            "allow_intrusive_nuclei": False,
            "max_rate_limit_rps": 25,
            "max_concurrency": 5,
            "scan_window": {"always_open": True},
        },
        "job_nonce": "nonce_1234567890",
        "issued_at": now.replace(microsecond=0).isoformat(),
        "expires_at": (now + timedelta(hours=2)).replace(microsecond=0).isoformat(),
    }


class CollectorScopeGuardAndRunnerTests(unittest.TestCase):
    KEY = "collector-hmac-verification-secret-key"

    def test_verify_accepts_valid_signed_job_and_clamps_rates(self) -> None:
        now = datetime(2026, 12, 19, 3, 0, tzinfo=UTC)
        signed = _sign_job(_base_job_envelope(now), self.KEY)
        res = verify_and_authorize_job(
            signed,
            expected_collector_id="collector-1",
            expected_tenant_id="tenant-1",
            config_verification_key=self.KEY,
            now_utc=now,
        )
        self.assertTrue(res.allowed)
        self.assertEqual(res.effective_rate_limit_rps, 25)
        self.assertEqual(res.effective_concurrency, 5)

    def test_refuses_unsigned_tampered_expired_replayed_killswitched_and_wrong_identity(self) -> None:
        now = datetime(2026, 12, 19, 3, 0, tzinfo=UTC)
        unsigned = _base_job_envelope(now)
        res_unsigned = verify_and_authorize_job(
            unsigned,
            expected_collector_id="collector-1",
            expected_tenant_id="tenant-1",
            config_verification_key=self.KEY,
            now_utc=now,
        )
        self.assertFalse(res_unsigned.allowed)
        self.assertEqual(res_unsigned.reason_code, "INVALID_JOB_SIGNATURE")

        signed = _sign_job(_base_job_envelope(now), self.KEY)
        # Tamper targets post-signing
        tampered = dict(signed)
        tampered["targets"] = {"cidrs": ["10.99.0.0/24"], "hostnames": []}
        res_tampered = verify_and_authorize_job(
            tampered,
            expected_collector_id="collector-1",
            expected_tenant_id="tenant-1",
            config_verification_key=self.KEY,
            now_utc=now,
        )
        self.assertFalse(res_tampered.allowed)
        self.assertEqual(res_tampered.reason_code, "TAMPERED_JOB_SIGNATURE")

        # Kill switch active
        res_ks = verify_and_authorize_job(
            signed,
            expected_collector_id="collector-1",
            expected_tenant_id="tenant-1",
            config_verification_key=self.KEY,
            kill_switch_active=True,
            now_utc=now,
        )
        self.assertFalse(res_ks.allowed)
        self.assertEqual(res_ks.reason_code, "COLLECTOR_KILL_SWITCH_ACTIVE")

        # Expired job
        res_exp = verify_and_authorize_job(
            signed,
            expected_collector_id="collector-1",
            expected_tenant_id="tenant-1",
            config_verification_key=self.KEY,
            now_utc=now + timedelta(hours=3),
        )
        self.assertFalse(res_exp.allowed)
        self.assertEqual(res_exp.reason_code, "JOB_EXPIRED")

        # Replayed nonce
        res_replay = verify_and_authorize_job(
            signed,
            expected_collector_id="collector-1",
            expected_tenant_id="tenant-1",
            config_verification_key=self.KEY,
            seen_nonces={"nonce_1234567890"},
            now_utc=now,
        )
        self.assertFalse(res_replay.allowed)
        self.assertEqual(res_replay.reason_code, "REPLAYED_JOB_NONCE")

        # Wrong collector
        res_wrong = verify_and_authorize_job(
            signed,
            expected_collector_id="collector-other",
            expected_tenant_id="tenant-1",
            config_verification_key=self.KEY,
            now_utc=now,
        )
        self.assertFalse(res_wrong.allowed)
        self.assertEqual(res_wrong.reason_code, "COLLECTOR_MISMATCH")

    def test_refuses_imds_unattested_public_ip_out_of_scope_and_intrusive_nuclei(self) -> None:
        now = datetime(2026, 12, 19, 3, 0, tzinfo=UTC)

        # Even if signed with malicious scope_policy allowing 169.254.169.254, collector blocks ALWAYS_FORBIDDEN
        env_imds = _base_job_envelope(now)
        env_imds["targets"] = {"cidrs": ["169.254.169.254/32"], "hostnames": []}
        env_imds["scope_policy"]["cidrs"] = ["169.254.0.0/16"]  # type: ignore[index]
        res_imds = verify_and_authorize_job(
            _sign_job(env_imds, self.KEY),
            expected_collector_id="collector-1",
            expected_tenant_id="tenant-1",
            config_verification_key=self.KEY,
            now_utc=now,
        )
        self.assertFalse(res_imds.allowed)
        self.assertEqual(res_imds.reason_code, "RESERVED_RANGE_FORBIDDEN")

        # Public range without attestation
        env_pub = _base_job_envelope(now)
        env_pub["targets"] = {"cidrs": ["8.8.8.8/32"], "hostnames": []}
        env_pub["scope_policy"]["cidrs"] = ["8.8.8.0/24"]  # type: ignore[index]
        res_pub = verify_and_authorize_job(
            _sign_job(env_pub, self.KEY),
            expected_collector_id="collector-1",
            expected_tenant_id="tenant-1",
            config_verification_key=self.KEY,
            now_utc=now,
        )
        self.assertFalse(res_pub.allowed)
        self.assertEqual(res_pub.reason_code, "PUBLIC_RANGE_NOT_AUTHORIZED")

        # Out-of-scope target
        env_oos = _base_job_envelope(now)
        env_oos["targets"] = {"cidrs": ["10.99.0.1/32"], "hostnames": []}
        res_oos = verify_and_authorize_job(
            _sign_job(env_oos, self.KEY),
            expected_collector_id="collector-1",
            expected_tenant_id="tenant-1",
            config_verification_key=self.KEY,
            now_utc=now,
        )
        self.assertFalse(res_oos.allowed)
        self.assertEqual(res_oos.reason_code, "TARGET_OUT_OF_SCOPE")

        # Intrusive Nuclei refused when scope forbids it
        env_nuc = _base_job_envelope(now)
        env_nuc["engine"] = "nuclei"
        env_nuc["allow_intrusive"] = True
        res_nuc = verify_and_authorize_job(
            _sign_job(env_nuc, self.KEY),
            expected_collector_id="collector-1",
            expected_tenant_id="tenant-1",
            config_verification_key=self.KEY,
            now_utc=now,
        )
        self.assertFalse(res_nuc.allowed)
        self.assertEqual(res_nuc.reason_code, "INTRUSIVE_TEMPLATES_FORBIDDEN")

    def test_command_builders_and_output_cap_enforcement(self) -> None:
        nmap_cmd = build_nmap_command(
            {"cidrs": ["10.20.0.0/24"], "hostnames": []},
            rate_limit_rps=20,
            options={"ports": "22,443"},
        )
        self.assertIn("-sT", nmap_cmd)
        self.assertIn("-oX", nmap_cmd)

        nuclei_default = build_nuclei_command(
            {"cidrs": [], "hostnames": ["app-prod-01.internal"]},
            rate_limit_rps=15,
            concurrency=3,
            allow_intrusive=False,
        )
        self.assertIn("-exclude-tags", nuclei_default)
        self.assertIn(NUCLEI_EXCLUDED_INTRUSIVE_TAGS, nuclei_default)

        nuclei_optin = build_nuclei_command(
            {"cidrs": [], "hostnames": ["app-prod-01.internal"]},
            rate_limit_rps=15,
            concurrency=3,
            allow_intrusive=True,
        )
        self.assertNotIn("-exclude-tags", nuclei_optin)

        trivy_cmds = build_trivy_commands(
            {"container_images": ["ghcr.io/org/app:1.0"], "filesystem_paths": ["/opt/app"]}
        )
        self.assertEqual(len(trivy_cmds), 2)
        self.assertEqual(trivy_cmds[0][:3], ["trivy", "image", "--format"])
        self.assertEqual(trivy_cmds[1][:3], ["trivy", "fs", "--format"])

        # Fake runner exceeding max_output_bytes raises ScannerExecutionError
        def oversized_runner(argv: list[str], *, timeout_seconds: int) -> subprocess.CompletedProcess[bytes]:
            return subprocess.CompletedProcess(argv, 0, stdout=b"<nmaprun/>" + b"X" * 2048, stderr=b"")

        with self.assertRaises(ScannerExecutionError):
            run_authorized_scan_job(
                engine="nmap",
                normalized_targets={"cidrs": ["10.20.0.0/24"], "hostnames": []},
                rate_limit_rps=10,
                concurrency=2,
                max_output_bytes=512,
                runner=oversized_runner,
            )

    def test_disk_buffer_persists_seen_nonces(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            buf = DiskBuffer(Path(tmpdir) / "spool.db")
            self.assertFalse(buf.has_seen_nonce("n-123"))
            buf.record_seen_nonce("n-123")
            self.assertTrue(buf.has_seen_nonce("n-123"))
            self.assertIn("n-123", buf.seen_nonces_set())
            payload = json.dumps({"ok": True}).encode("utf-8")
            self.assertTrue(buf.enqueue(endpoint="/api/v1/collectors/jobs/1/result", idempotency_key="k1", payload_bytes=payload))
            self.assertFalse(buf.enqueue(endpoint="/api/v1/collectors/jobs/1/result", idempotency_key="k1", payload_bytes=payload))


if __name__ == "__main__":
    unittest.main()
