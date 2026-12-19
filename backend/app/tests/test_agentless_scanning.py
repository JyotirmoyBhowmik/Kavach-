"""Tests for agentless scanning governance, signing, Nmap XML parsing, RBAC, and deduplication."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.agentless.authorization import (  # noqa: E402
    ScopePolicySpec,
    TargetsSpec,
    authorize_scan_request,
    is_within_scan_window,
)
from app.services.agentless.signer import (  # noqa: E402
    build_signed_scan_job_envelope,
    verify_signed_scan_job_envelope,
)

_HAS_DEFUSEDXML = importlib.util.find_spec("defusedxml") is not None
_HAS_FASTAPI = importlib.util.find_spec("fastapi") is not None


def _approved_scope(**overrides: object) -> ScopePolicySpec:
    base = dict(
        scope_id=str(uuid4()),
        status="approved",
        cidrs=("10.20.0.0/24",),
        hostnames=("app-prod-01.internal", "*.svc.internal"),
        container_images=("ghcr.io/northstar/worker",),
        filesystem_paths=("/opt/app",),
        allowlist_cidrs=(),
        denylist_cidrs=("10.20.0.250/32",),
        allowlist_hostnames=(),
        denylist_hostnames=("db-secret.svc.internal",),
        allow_public_targets=False,
        public_ownership_attestation=None,
        allowed_engines=("nmap", "nuclei", "trivy"),
        allow_intrusive_nuclei=False,
        max_rate_limit_rps=25,
        max_concurrency=5,
        scan_window={
            "always_open": False,
            "allowed_days": [0, 1, 2, 3, 4, 5, 6],
            "start_utc_hhmm": "01:00",
            "end_utc_hhmm": "05:00",
        },
        authorization_statement="Approved by tenant_admin under CHG-4418",
    )
    base.update(overrides)
    return ScopePolicySpec(**base)  # type: ignore[arg-type]


class AgentlessAuthorizationAndSigningTests(unittest.TestCase):
    def test_requires_tenant_admin_approval_and_authorization_statement(self) -> None:
        pending = _approved_scope(status="pending_approval")
        dec = authorize_scan_request(
            scope=pending,
            engine="nmap",
            targets=TargetsSpec(cidrs=("10.20.0.0/24",)),
            requested_rate_limit_rps=10,
            requested_concurrency=2,
            enforce_window=False,
        )
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.reason_code, "SCOPE_NOT_APPROVED")

        missing_stmt = _approved_scope(authorization_statement="   ")
        dec2 = authorize_scan_request(
            scope=missing_stmt,
            engine="nmap",
            targets=TargetsSpec(cidrs=("10.20.0.0/24",)),
            requested_rate_limit_rps=10,
            requested_concurrency=2,
            enforce_window=False,
        )
        self.assertFalse(dec2.allowed)
        self.assertEqual(dec2.reason_code, "MISSING_AUTHORIZATION_STATEMENT")

    def test_blocks_imds_loopback_denylist_out_of_scope_and_unattested_public_ips(self) -> None:
        # Unconditionally blocks IMDS 169.254.169.254 even if configured in scope
        imds_scope = _approved_scope(cidrs=("169.254.0.0/16",))
        dec_imds = authorize_scan_request(
            scope=imds_scope,
            engine="nmap",
            targets=TargetsSpec(cidrs=("169.254.169.254/32",)),
            requested_rate_limit_rps=10,
            requested_concurrency=2,
            enforce_window=False,
        )
        self.assertFalse(dec_imds.allowed)
        self.assertEqual(dec_imds.reason_code, "RESERVED_RANGE_FORBIDDEN")

        # Loopback blocked
        lo_scope = _approved_scope(cidrs=("127.0.0.0/16",))
        dec_lo = authorize_scan_request(
            scope=lo_scope,
            engine="nmap",
            targets=TargetsSpec(cidrs=("127.0.0.1/32",)),
            requested_rate_limit_rps=10,
            requested_concurrency=2,
            enforce_window=False,
        )
        self.assertFalse(dec_lo.allowed)
        self.assertEqual(dec_lo.reason_code, "RESERVED_RANGE_FORBIDDEN")

        # Public range blocked without explicit attestation + allowlist
        pub_scope = _approved_scope(cidrs=("198.51.100.0/24",), allow_public_targets=False)
        dec_pub = authorize_scan_request(
            scope=pub_scope,
            engine="nmap",
            targets=TargetsSpec(cidrs=("198.51.100.10/32",)),
            requested_rate_limit_rps=10,
            requested_concurrency=2,
            enforce_window=False,
        )
        self.assertFalse(dec_pub.allowed)
        self.assertEqual(dec_pub.reason_code, "PUBLIC_RANGE_NOT_AUTHORIZED")

        # Public range allowed ONLY when attested AND present in allowlist_cidrs
        pub_ok_scope = _approved_scope(
            cidrs=("198.51.100.0/24",),
            allowlist_cidrs=("198.51.100.10/32",),
            allow_public_targets=True,
            public_ownership_attestation="AS64500 owned edge NAT IP per DNS TXT",
        )
        dec_pub_ok = authorize_scan_request(
            scope=pub_ok_scope,
            engine="nmap",
            targets=TargetsSpec(cidrs=("198.51.100.10/32",)),
            requested_rate_limit_rps=10,
            requested_concurrency=2,
            enforce_window=False,
        )
        self.assertTrue(dec_pub_ok.allowed)

        # Out-of-scope CIDR & hostname & container image & path
        scope = _approved_scope()
        self.assertEqual(
            authorize_scan_request(
                scope=scope,
                engine="nmap",
                targets=TargetsSpec(cidrs=("10.99.0.0/24",)),
                requested_rate_limit_rps=10,
                requested_concurrency=2,
                enforce_window=False,
            ).reason_code,
            "TARGET_OUT_OF_SCOPE",
        )
        self.assertEqual(
            authorize_scan_request(
                scope=scope,
                engine="nmap",
                targets=TargetsSpec(cidrs=("10.20.0.250/32",)),
                requested_rate_limit_rps=10,
                requested_concurrency=2,
                enforce_window=False,
            ).reason_code,
            "TARGET_DENYLISTED",
        )
        self.assertEqual(
            authorize_scan_request(
                scope=scope,
                engine="nuclei",
                targets=TargetsSpec(hostnames=("db-secret.svc.internal",)),
                requested_rate_limit_rps=10,
                requested_concurrency=2,
                enforce_window=False,
            ).reason_code,
            "TARGET_DENYLISTED",
        )
        self.assertEqual(
            authorize_scan_request(
                scope=scope,
                engine="trivy",
                targets=TargetsSpec(container_images=("docker.io/library/alpine:latest",)),
                requested_rate_limit_rps=10,
                requested_concurrency=2,
                enforce_window=False,
            ).reason_code,
            "TARGET_OUT_OF_SCOPE",
        )

    def test_scan_window_kill_switch_intrusive_gate_and_rate_clamping(self) -> None:
        scope = _approved_scope()
        inside_time = datetime(2026, 12, 19, 3, 30, tzinfo=UTC)
        outside_time = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)

        ok, _ = is_within_scan_window(scope.scan_window, now_utc=inside_time)
        self.assertTrue(ok)
        ok_out, _ = is_within_scan_window(scope.scan_window, now_utc=outside_time)
        self.assertFalse(ok_out)

        dec_out = authorize_scan_request(
            scope=scope,
            engine="nmap",
            targets=TargetsSpec(cidrs=("10.20.0.0/24",)),
            requested_rate_limit_rps=10,
            requested_concurrency=2,
            now_utc=outside_time,
        )
        self.assertFalse(dec_out.allowed)
        self.assertEqual(dec_out.reason_code, "OUTSIDE_SCAN_WINDOW")

        # Global & tenant kill switches
        dec_gks = authorize_scan_request(
            scope=scope,
            engine="nmap",
            targets=TargetsSpec(cidrs=("10.20.0.0/24",)),
            requested_rate_limit_rps=10,
            requested_concurrency=2,
            global_kill_switch=True,
            now_utc=inside_time,
        )
        self.assertEqual(dec_gks.reason_code, "GLOBAL_KILL_SWITCH_ACTIVE")

        dec_tks = authorize_scan_request(
            scope=scope,
            engine="nmap",
            targets=TargetsSpec(cidrs=("10.20.0.0/24",)),
            requested_rate_limit_rps=10,
            requested_concurrency=2,
            tenant_kill_switch=True,
            now_utc=inside_time,
        )
        self.assertEqual(dec_tks.reason_code, "TENANT_KILL_SWITCH_ACTIVE")

        # Nuclei intrusive disabled by default
        dec_int = authorize_scan_request(
            scope=scope,
            engine="nuclei",
            targets=TargetsSpec(hostnames=("api.svc.internal",)),
            requested_rate_limit_rps=10,
            requested_concurrency=2,
            allow_intrusive=True,
            now_utc=inside_time,
        )
        self.assertEqual(dec_int.reason_code, "INTRUSIVE_TEMPLATES_FORBIDDEN")

        # Valid dispatch clamps RPS & concurrency to scope maximums
        dec_ok = authorize_scan_request(
            scope=scope,
            engine="nuclei",
            targets=TargetsSpec(hostnames=("api.svc.internal",)),
            requested_rate_limit_rps=999,
            requested_concurrency=99,
            allow_intrusive=False,
            now_utc=inside_time,
        )
        self.assertTrue(dec_ok.allowed)
        self.assertEqual(dec_ok.effective_rate_limit_rps, 25)
        self.assertEqual(dec_ok.effective_concurrency, 5)

    def test_hmac_scan_job_envelope_sign_and_tamper_detection(self) -> None:
        now = datetime(2026, 12, 19, 3, 0, tzinfo=UTC)
        env = build_signed_scan_job_envelope(
            config_verification_key="derived-key-01",
            job_id="job-1",
            tenant_id="tenant-1",
            collector_id="col-1",
            scope_id="scope-1",
            engine="nmap",
            targets={"cidrs": ["10.20.0.0/24"]},
            options={},
            allow_intrusive=False,
            rate_limit_rps=20,
            concurrency=4,
            scope_policy={"status": "approved"},
            job_nonce="job_nonce_abc12345",
            issued_at=now,
            expires_at=now + timedelta(hours=2),
        )
        ok, err = verify_signed_scan_job_envelope(
            env,
            config_verification_key="derived-key-01",
            expected_collector_id="col-1",
            expected_tenant_id="tenant-1",
        )
        self.assertTrue(ok, err)

        tampered = dict(env)
        tampered["allow_intrusive"] = True
        ok_bad, err_bad = verify_signed_scan_job_envelope(
            tampered,
            config_verification_key="derived-key-01",
            expected_collector_id="col-1",
            expected_tenant_id="tenant-1",
        )
        self.assertFalse(ok_bad)
        self.assertIn("signature", (err_bad or "").lower())


@unittest.skipUnless(_HAS_DEFUSEDXML, "defusedxml required for NmapXmlScanParser integration tests")
class NmapParserIntegrationTests(unittest.TestCase):
    def test_nmap_parser_rejects_xxe_and_parses_services_and_cves(self) -> None:
        from app.core.errors import KavachError
        from app.services.parsers.nmap_parser import NmapXmlScanParser

        parser = NmapXmlScanParser()
        xxe = b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nmaprun><host/></nmaprun>'
        with self.assertRaises(KavachError):
            parser.parse(xxe)

        with self.assertRaises(KavachError):
            parser.parse(b"<wrongroot/>")

        xml_bytes = b"""<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="10.20.0.15" addrtype="ipv4"/>
    <hostnames><hostname name="app-prod-01.internal"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="9.2p1"/>
        <script id="vulners" output="CVE-2024-6387 8.1"/>
      </port>
      <port protocol="tcp" portid="23">
        <state state="open"/>
        <service name="telnet" product="Linux telnetd"/>
      </port>
    </ports>
  </host>
</nmaprun>"""
        parsed = parser.parse(xml_bytes)
        self.assertEqual(len(parsed.scanned_assets), 1)
        self.assertEqual(len(parsed.findings), 2)
        self.assertEqual(parsed.findings[0].vulnerability_external_id, "CVE-2024-6387")
        self.assertEqual(parsed.findings[1].severity.value, "medium")


@unittest.skipUnless(_HAS_FASTAPI, "fastapi/sqlalchemy/pydantic required for RBAC & deduplication tests")
class AgentlessDeduplicationAndRbacTests(unittest.TestCase):
    def test_identity_engine_deduplicates_agent_and_agentless_findings(self) -> None:
        from app.services.identity_engine import (
            DEFAULT_SOURCE_PRIORITY,
            FindingObservation,
            canonicalize_finding_observations,
        )

        self.assertIn("nmap", DEFAULT_SOURCE_PRIORITY)
        now = datetime.now(UTC)
        asset_id = uuid4()
        obs = [
            FindingObservation(
                tenant_id=uuid4(),
                asset_id=asset_id,
                canonical_vuln_key="CVE-2024-6387",
                source="kavach_matcher",
                source_finding_id="pkg-openssh-server",
                title="OpenSSH regreSSHion",
                severity="high",
                status="open",
                risk_score=82,
                cvss_score=8.1,
                epss_score=0.42,
                is_kev=False,
                observed_at=now,
            ),
            FindingObservation(
                tenant_id=uuid4(),
                asset_id=asset_id,
                canonical_vuln_key="CVE-2024-6387",
                source="nmap",
                source_finding_id="tcp-22-ssh",
                title="CVE-2024-6387 detected on ssh (22/tcp)",
                severity="high",
                status="open",
                risk_score=80,
                cvss_score=8.1,
                epss_score=0.42,
                is_kev=False,
                observed_at=now,
            ),
            FindingObservation(
                tenant_id=uuid4(),
                asset_id=asset_id,
                canonical_vuln_key="CVE-2024-6387",
                source="nuclei",
                source_finding_id="openssh-regresshion-check",
                title="OpenSSH CVE-2024-6387 template match",
                severity="high",
                status="open",
                risk_score=85,
                cvss_score=8.1,
                epss_score=0.42,
                is_kev=False,
                observed_at=now,
            ),
        ]
        deduped = canonicalize_finding_observations(obs)
        self.assertEqual(len(deduped), 1)
        self.assertEqual(set(deduped[0].seen_sources), {"kavach_matcher", "nmap", "nuclei"})


if __name__ == "__main__":
    unittest.main()
