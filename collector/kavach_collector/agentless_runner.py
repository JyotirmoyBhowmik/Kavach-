"""Safe subprocess orchestration for Nmap, Nuclei (non-intrusive default), and Trivy.

Never invokes a shell (`shell=False` always), strictly bounds output bytes and
wall-clock duration, and emits zero custom exploit or probing packets.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import Any, Callable

MAX_SCANNER_OUTPUT_BYTES: int = 2 * 1024 * 1024  # 2 MiB hard output ceiling
DEFAULT_SCAN_TIMEOUT_SECONDS: int = 300
NUCLEI_EXCLUDED_INTRUSIVE_TAGS = "intrusive,dos,fuzz,bruteforce,exploit,rce"

_SAFE_PORTS_RE = re.compile(r"^[0-9,-]{1,64}$")
_SAFE_SEVERITIES_RE = re.compile(r"^[a-z,]{1,64}$")


class ScannerExecutionError(RuntimeError):
    """Raised when an open-source scanner engine is missing, times out, or exceeds output limits."""


@dataclass(frozen=True, slots=True)
class ExecutedScanOutput:
    engine: str
    output_format: str  # nmap_xml | nuclei_jsonl | trivy_json
    raw_bytes: bytes
    command_preview: tuple[str, ...]


def build_nmap_command(
    targets: dict[str, list[str]],
    *,
    rate_limit_rps: int,
    options: dict[str, Any] | None = None,
) -> list[str]:
    """Construct a safe Nmap discovery + version detection argv (TCP connect -sT, XML to stdout)."""
    opts = options or {}
    network_targets = list(targets.get("cidrs") or []) + list(targets.get("hostnames") or [])
    if not network_targets:
        raise ValueError("Nmap requires at least one CIDR or hostname target.")

    bounded_rate = max(1, min(int(rate_limit_rps), 1000))
    argv: list[str] = [
        "nmap",
        "-sT",  # Unprivileged TCP connect scan (safe inside non-root container)
        "-sV",  # Service & version detection
        "--version-intensity",
        "5",
        "-Pn",
        "--open",
        "--max-rate",
        str(bounded_rate),
        "-oX",
        "-",
    ]
    ports = str(opts.get("ports") or "").strip()
    if ports:
        if not _SAFE_PORTS_RE.match(ports):
            raise ValueError(f"Unsafe Nmap ports specification '{ports}'.")
        argv.extend(["-p", ports])
    else:
        argv.extend(["--top-ports", "1000"])

    # Never allow arbitrary Nmap scripts from untrusted options; only optional safe banner/vulners read-only script
    if bool(opts.get("enable_vulners_script", False)):
        argv.extend(["--script", "vulners"])

    argv.extend(network_targets)
    return argv


def build_nuclei_command(
    targets: dict[str, list[str]],
    *,
    rate_limit_rps: int,
    concurrency: int,
    allow_intrusive: bool = False,
    options: dict[str, Any] | None = None,
) -> list[str]:
    """Construct a Nuclei argv defaulting strictly to non-intrusive templates."""
    opts = options or {}
    network_targets = list(targets.get("cidrs") or []) + list(targets.get("hostnames") or [])
    if not network_targets:
        raise ValueError("Nuclei requires at least one hostname or CIDR target.")

    bounded_rate = max(1, min(int(rate_limit_rps), 500))
    bounded_conc = max(1, min(int(concurrency), 50))
    argv: list[str] = [
        "nuclei",
        "-jsonl",
        "-silent",
        "-no-interactsh",
        "-rate-limit",
        str(bounded_rate),
        "-c",
        str(bounded_conc),
    ]
    if not allow_intrusive:
        argv.extend(["-exclude-tags", NUCLEI_EXCLUDED_INTRUSIVE_TAGS])

    severities = str(opts.get("severity") or "").strip().lower()
    if severities:
        if not _SAFE_SEVERITIES_RE.match(severities):
            raise ValueError(f"Unsafe Nuclei severity filter '{severities}'.")
        argv.extend(["-severity", severities])

    for target in network_targets:
        argv.extend(["-u", target])
    return argv


def build_trivy_commands(
    targets: dict[str, list[str]],
    *,
    options: dict[str, Any] | None = None,
) -> list[list[str]]:
    """Construct one Trivy JSON argv per container image or filesystem target."""
    opts = options or {}
    images = list(targets.get("container_images") or [])
    paths = list(targets.get("filesystem_paths") or [])
    if not (images or paths):
        raise ValueError("Trivy requires at least one container image or filesystem path.")

    scanners = "vuln,misconfig" if bool(opts.get("include_misconfig", True)) else "vuln"
    commands: list[list[str]] = []
    for image in images:
        commands.append(
            ["trivy", "image", "--format", "json", "--quiet", "--scanners", scanners, image]
        )
    for fs_path in paths:
        commands.append(
            ["trivy", "fs", "--format", "json", "--quiet", "--scanners", scanners, fs_path]
        )
    return commands


def _default_subprocess_runner(
    argv: list[str],
    *,
    timeout_seconds: int,
) -> subprocess.CompletedProcess[bytes]:
    binary = shutil.which(argv[0])
    if not binary:
        raise ScannerExecutionError(
            f"Scanner binary '{argv[0]}' is not installed on this Kavach Collector host."
        )
    resolved_argv = [binary, *argv[1:]]
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "LANG": "C.UTF-8",
    }
    return subprocess.run(
        resolved_argv,
        shell=False,
        capture_output=True,
        timeout=timeout_seconds,
        env=env,
        check=False,
    )


def _merge_trivy_reports(raw_reports: list[bytes]) -> bytes:
    """Combine multiple per-target Trivy JSON outputs into a single canonical Trivy SchemaVersion 2 doc."""
    if len(raw_reports) == 1:
        return raw_reports[0]
    merged_results: list[dict[str, Any]] = []
    for raw in raw_reports:
        parsed = json.loads(raw.decode("utf-8"))
        if isinstance(parsed, dict) and isinstance(parsed.get("Results"), list):
            for entry in parsed["Results"]:
                if isinstance(entry, dict):
                    merged_results.append(entry)
    return json.dumps({"SchemaVersion": 2, "Results": merged_results}).encode("utf-8")


def run_authorized_scan_job(
    *,
    engine: str,
    normalized_targets: dict[str, list[str]],
    rate_limit_rps: int,
    concurrency: int,
    allow_intrusive: bool = False,
    options: dict[str, Any] | None = None,
    max_output_bytes: int = MAX_SCANNER_OUTPUT_BYTES,
    timeout_seconds: int = DEFAULT_SCAN_TIMEOUT_SECONDS,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] | None = None,
) -> ExecutedScanOutput:
    """Execute an already-authorized scan job using `shell=False` and enforce strict output limits."""
    exec_fn = runner or _default_subprocess_runner
    cleaned_engine = engine.strip().lower()

    if cleaned_engine == "nmap":
        argv = build_nmap_command(
            normalized_targets, rate_limit_rps=rate_limit_rps, options=options
        )
        proc = exec_fn(argv, timeout_seconds=timeout_seconds)
        if proc.returncode != 0:
            stderr_msg = proc.stderr.decode("utf-8", errors="replace").strip()[:400]
            raise ScannerExecutionError(f"Nmap exited with code {proc.returncode}: {stderr_msg}")
        out_bytes = proc.stdout
        if len(out_bytes) > max_output_bytes:
            raise ScannerExecutionError(
                f"Nmap XML output ({len(out_bytes)} bytes) exceeds max limit of {max_output_bytes} bytes."
            )
        if b"<nmaprun" not in out_bytes[:2048]:
            raise ScannerExecutionError("Nmap did not return a valid <nmaprun> XML document.")
        return ExecutedScanOutput(
            engine="nmap",
            output_format="nmap_xml",
            raw_bytes=out_bytes,
            command_preview=tuple(argv[:10]),
        )

    if cleaned_engine == "nuclei":
        argv = build_nuclei_command(
            normalized_targets,
            rate_limit_rps=rate_limit_rps,
            concurrency=concurrency,
            allow_intrusive=allow_intrusive,
            options=options,
        )
        proc = exec_fn(argv, timeout_seconds=timeout_seconds)
        if proc.returncode != 0:
            stderr_msg = proc.stderr.decode("utf-8", errors="replace").strip()[:400]
            raise ScannerExecutionError(f"Nuclei exited with code {proc.returncode}: {stderr_msg}")
        out_bytes = proc.stdout or b""
        if len(out_bytes) > max_output_bytes:
            raise ScannerExecutionError(
                f"Nuclei output ({len(out_bytes)} bytes) exceeds max limit of {max_output_bytes} bytes."
            )
        return ExecutedScanOutput(
            engine="nuclei",
            output_format="nuclei_jsonl",
            raw_bytes=out_bytes,
            command_preview=tuple(argv[:10]),
        )

    if cleaned_engine == "trivy":
        commands = build_trivy_commands(normalized_targets, options=options)
        raw_reports: list[bytes] = []
        total_len = 0
        for argv in commands:
            proc = exec_fn(argv, timeout_seconds=timeout_seconds)
            if proc.returncode != 0:
                stderr_msg = proc.stderr.decode("utf-8", errors="replace").strip()[:400]
                raise ScannerExecutionError(f"Trivy exited with code {proc.returncode}: {stderr_msg}")
            if len(proc.stdout) > max_output_bytes:
                raise ScannerExecutionError("Trivy JSON output exceeds maximum allowed bytes.")
            total_len += len(proc.stdout)
            if total_len > max_output_bytes:
                raise ScannerExecutionError("Combined Trivy output exceeds maximum allowed bytes.")
            raw_reports.append(proc.stdout)
        merged = _merge_trivy_reports(raw_reports)
        if len(merged) > max_output_bytes:
            raise ScannerExecutionError("Merged Trivy output exceeds maximum allowed bytes.")
        return ExecutedScanOutput(
            engine="trivy",
            output_format="trivy_json",
            raw_bytes=merged,
            command_preview=tuple(commands[0][:8]),
        )

    raise ScannerExecutionError(f"Unsupported agentless engine '{engine}'.")
