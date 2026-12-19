#!/usr/bin/env python3
"""
Generate or Ed25519-sign Kavach agent release manifests from GoReleaser checksums.

Matches backend/app/core/agent_release_signing.py and
agent/internal/updater/manifest.go canonical JSON signing format bit-for-bit.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

_ARTIFACT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^kavach-agent_[^_]+_(linux|windows)_(amd64|arm64)\.tar\.gz$"), "tar.gz"),
    (re.compile(r"^kavach-agent_[^_]+_(linux|windows)_(amd64|arm64)\.zip$"), "zip"),
    (re.compile(r"^kavach-agent_[^_]+_(linux)_(amd64|arm64)\.deb$"), "deb"),
    (re.compile(r"^kavach-agent_[^_]+_(linux)_(amd64|arm64)\.rpm$"), "rpm"),
    (re.compile(r"^kavach-agent-[^-]+-(amd64|arm64)\.msi$"), "msi"),
]


def _decode_seed(raw: str) -> bytes:
    cleaned = raw.strip()
    if len(cleaned) == 64:
        try:
            return bytes.fromhex(cleaned)
        except ValueError:
            pass
    padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
    raw_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
    if len(raw_bytes) == 32:
        return raw_bytes
    if len(raw_bytes) == 64:
        return raw_bytes[:32]
    raise ValueError("Ed25519 private key seed must be 32 bytes (64 hex chars or base64url)")


def _key_metadata(priv: ed25519.Ed25519PrivateKey) -> tuple[str, str]:
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_b64 = base64.urlsafe_b64encode(pub_bytes).rstrip(b"=").decode("ascii")
    kid = "rel-" + hashlib.sha256(pub_bytes).hexdigest()[:12]
    return kid, pub_b64


def cmd_keygen() -> int:
    priv = ed25519.Ed25519PrivateKey.generate()
    seed = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    kid, pub_b64 = _key_metadata(priv)
    out = {
        "key_id": kid,
        "public_key_base64": pub_b64,
        "private_key_seed_hex": seed.hex(),
        "backend_env": f"AGENT_RELEASE_SIGNING_PUBLIC_KEYS=[\"{kid}:{pub_b64}\"]",
        "goreleaser_env": {
            "KAVACH_RELEASE_KEY_ID": kid,
            "KAVACH_RELEASE_PUBLIC_KEY_B64": pub_b64,
        },
    }
    print(json.dumps(out, indent=2))
    return 0


def parse_checksums(checksum_path: Path, dist_dir: Path, base_url: str) -> list[dict[str, Any]]:
    artifacts: list[dict[str, Any]] = []
    base = base_url.rstrip("/")
    for line in checksum_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        sha_hex, raw_name = parts[0].lower(), Path(parts[1]).name
        if len(sha_hex) != 64:
            continue

        matched_os = None
        matched_arch = None
        pkg_type = None
        for pattern, ptype in _ARTIFACT_PATTERNS:
            m = pattern.fullmatch(raw_name)
            if not m:
                continue
            pkg_type = ptype
            if ptype == "msi":
                matched_os = "windows"
                matched_arch = m.group(1).lower()
            else:
                matched_os = m.group(1).lower()
                matched_arch = m.group(2).lower()
            break
        if not pkg_type or not matched_os or not matched_arch:
            continue

        artifact_file = dist_dir / raw_name
        if not artifact_file.is_file():
            raise FileNotFoundError(f"Artifact listed in checksums.txt not found: {artifact_file}")

        cosign_bundle = dist_dir / f"{raw_name}.sigstore.json"
        artifacts.append(
            {
                "os": matched_os,
                "arch": matched_arch,
                "package_type": pkg_type,
                "download_url": f"{base}/{raw_name}",
                "sha256": sha_hex,
                "size_bytes": artifact_file.stat().st_size,
                "cosign_bundle_url": f"{base}/{cosign_bundle.name}" if cosign_bundle.is_file() else None,
            }
        )
    if not artifacts:
        raise ValueError(f"No recognized release artifacts found in {checksum_path}")
    return artifacts


def sign_manifest(
    *,
    priv: ed25519.Ed25519PrivateKey,
    version: str,
    channel: str,
    min_supported_version: str | None,
    rollout_percent: int,
    ttl_days: int,
    artifacts: list[dict[str, Any]],
) -> dict[str, Any]:
    kid, pub_b64 = _key_metadata(priv)
    now = datetime.now(UTC).replace(microsecond=0)
    expires_at = now + timedelta(days=ttl_days)

    signed_artifacts: list[dict[str, Any]] = []
    canonical_artifacts: list[dict[str, Any]] = []
    for item in artifacts:
        msg = (
            f"kavach-agent-artifact-v1:{version}:{item['os']}:{item['arch']}:"
            f"{item['package_type']}:{int(item['size_bytes'])}:{item['sha256']}"
        ).encode("utf-8")
        art_sig = base64.urlsafe_b64encode(priv.sign(msg)).rstrip(b"=").decode("ascii")
        signed_item = dict(item)
        signed_item["signature"] = art_sig
        signed_artifacts.append(signed_item)
        canonical_artifacts.append(
            {
                "os": item["os"],
                "arch": item["arch"],
                "package_type": item["package_type"],
                "download_url": item["download_url"],
                "sha256": item["sha256"],
                "size_bytes": int(item["size_bytes"]),
                "signature": art_sig,
            }
        )

    canonical_artifacts.sort(key=lambda a: (a["os"], a["arch"], a["package_type"]))
    canonical = {
        "schema_version": "1.0",
        "version": version,
        "channel": channel,
        "min_supported_version": min_supported_version,
        "issued_at": now.isoformat(),
        "expires_at": expires_at.isoformat(),
        "algorithm": "ed25519",
        "key_id": kid,
        "artifacts": canonical_artifacts,
    }
    raw_canonical = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    manifest_sig = base64.urlsafe_b64encode(priv.sign(raw_canonical)).rstrip(b"=").decode("ascii")

    return {
        "version": version,
        "channel": channel,
        "min_supported_version": min_supported_version,
        "rollout_percent": rollout_percent,
        "target_group_ids": [],
        "artifacts": signed_artifacts,
        "issued_at": now.isoformat(),
        "expires_at": expires_at.isoformat(),
        "key_id": kid,
        "public_key_base64": pub_b64,
        "manifest_signature": manifest_sig,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Kavach agent release manifest Ed25519 signer")
    parser.add_argument("--keygen", action="store_true", help="Generate a fresh offline Ed25519 release keypair")
    parser.add_argument("--version", help="Release SemVer without leading v (e.g. 1.2.0)")
    parser.add_argument("--channel", default="stable", choices=["canary", "early", "stable"])
    parser.add_argument("--min-supported-version", default=None)
    parser.add_argument("--rollout-percent", type=int, default=10)
    parser.add_argument("--ttl-days", type=int, default=180)
    parser.add_argument("--dist-dir", type=Path, default=Path("dist"))
    parser.add_argument("--checksums", type=Path, default=None)
    parser.add_argument("--download-base-url", help="HTTPS CDN / GitHub release download base URL")
    parser.add_argument("--private-key-env", default="KAVACH_RELEASE_SIGNING_PRIVATE_KEY")
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()

    if args.keygen:
        return cmd_keygen()

    if not args.version or not args.download_base_url:
        parser.error("--version and --download-base-url are required unless --keygen is used")

    raw_priv = os.environ.get(args.private_key_env, "").strip()
    if not raw_priv:
        print(f"Error: environment variable {args.private_key_env} is not set", file=sys.stderr)
        return 1

    priv = ed25519.Ed25519PrivateKey.from_private_bytes(_decode_seed(raw_priv))
    checksums_path = args.checksums or (args.dist_dir / "checksums.txt")
    clean_ver = args.version.lstrip("v")
    artifacts = parse_checksums(checksums_path, args.dist_dir, args.download_base_url)
    payload = sign_manifest(
        priv=priv,
        version=clean_ver,
        channel=args.channel,
        min_supported_version=args.min_supported_version,
        rollout_percent=args.rollout_percent,
        ttl_days=args.ttl_days,
        artifacts=artifacts,
    )
    out_path = args.output or (args.dist_dir / f"release-manifest-{clean_ver}.json")
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote signed release manifest ({payload['key_id']}) to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
