"""Container image scanning (Syft/Trivy subprocesses) & read-only Kubernetes inventory.

Licensing:
- Syft (Anchore): Apache-2.0
- Trivy (Aqua Security): Apache-2.0

Both tools are invoked strictly as separate read-only subprocesses with ``shell=False``.
No findings are ever fabricated when a scanner binary is absent or fails.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from typing import Any

APPROVED_SCANNER_LICENSES: dict[str, str] = {
    "syft": "Apache-2.0",
    "trivy": "Apache-2.0",
}


@dataclass(frozen=True)
class ContainerBinding:
    """Links a running container image digest to the host asset running it."""

    host_asset_id: str
    container_id: str
    container_name: str
    image_ref: str
    image_digest: str | None = None
    namespace: str | None = None
    workload_kind: str | None = None
    workload_name: str | None = None


def scan_image_with_syft(image_ref: str, *, timeout: int = 180) -> dict[str, Any]:
    """Run ``syft`` as an isolated subprocess returning CycloneDX JSON."""
    syft_bin = shutil.which("syft")
    if not syft_bin:
        return {"ok": False, "error": "syft binary not found on PATH", "license": "Apache-2.0"}
    ref = image_ref.strip()
    if not ref or ref.startswith("-"):
        return {"ok": False, "error": "invalid image reference"}
    try:
        proc = subprocess.run(  # noqa: S603
            [syft_bin, ref, "-o", "cyclonedx-json", "--quiet"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": str(exc)}
    if proc.returncode != 0:
        return {"ok": False, "error": proc.stderr.strip() or f"syft exited {proc.returncode}"}
    try:
        return {
            "ok": True,
            "sbom": json.loads(proc.stdout),
            "tool": "syft",
            "license": "Apache-2.0",
        }
    except ValueError as exc:
        return {"ok": False, "error": f"invalid syft JSON: {exc}"}


def scan_image_with_trivy(image_ref: str, *, timeout: int = 180) -> dict[str, Any]:
    """Run ``trivy image`` as an isolated subprocess returning JSON findings."""
    trivy_bin = shutil.which("trivy")
    if not trivy_bin:
        return {"ok": False, "error": "trivy binary not found on PATH", "license": "Apache-2.0"}
    ref = image_ref.strip()
    if not ref or ref.startswith("-"):
        return {"ok": False, "error": "invalid image reference"}
    try:
        proc = subprocess.run(  # noqa: S603
            [trivy_bin, "image", "--format", "json", "--quiet", ref],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": str(exc)}
    if proc.returncode != 0:
        return {"ok": False, "error": proc.stderr.strip() or f"trivy exited {proc.returncode}"}
    try:
        report = json.loads(proc.stdout)
        return {"ok": True, "report": report, "tool": "trivy", "license": "Apache-2.0"}
    except ValueError as exc:
        return {"ok": False, "error": f"invalid trivy JSON: {exc}"}


def parse_k8s_workload_inventory(resources: list[dict[str, Any]]) -> list[ContainerBinding]:
    """Extract read-only container image & digest bindings from Kubernetes API resource dicts."""
    bindings: list[ContainerBinding] = []
    for res in resources:
        kind = str(res.get("kind") or "")
        if kind not in ("Pod", "Deployment", "StatefulSet", "DaemonSet", "CronJob", "Job"):
            continue
        raw_meta = res.get("metadata")
        meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
        namespace = str(meta.get("namespace") or "default")
        name = str(meta.get("name") or "unknown")
        raw_spec = res.get("spec")
        spec: dict[str, Any] = raw_spec if isinstance(raw_spec, dict) else {}

        if kind == "Pod":
            pod_spec = spec
            raw_pod_status = res.get("status")
            pod_status: dict[str, Any] = raw_pod_status if isinstance(raw_pod_status, dict) else {}
            host_id = str(pod_spec.get("nodeName") or namespace)
            statuses = {
                str(s.get("name") or ""): s
                for s in (pod_status.get("containerStatuses") or [])
                if isinstance(s, dict)
            }
            for ctr in pod_spec.get("containers") or []:
                if not isinstance(ctr, dict):
                    continue
                cname = str(ctr.get("name") or "")
                image = str(ctr.get("image") or "")
                st = statuses.get(cname, {})
                image_id = str(st.get("imageID") or "")
                digest = image_id.split("@", 1)[1] if "@" in image_id else None
                bindings.append(
                    ContainerBinding(
                        host_asset_id=host_id,
                        container_id=str(st.get("containerID") or f"{namespace}/{name}/{cname}"),
                        container_name=cname,
                        image_ref=image,
                        image_digest=digest,
                        namespace=namespace,
                        workload_kind=kind,
                        workload_name=name,
                    )
                )
        else:
            raw_tmpl = spec.get("template")
            tmpl: dict[str, Any] = raw_tmpl if isinstance(raw_tmpl, dict) else {}
            if kind == "CronJob":
                raw_jt = spec.get("jobTemplate")
                jt: dict[str, Any] = raw_jt if isinstance(raw_jt, dict) else {}
                raw_js = jt.get("spec")
                js: dict[str, Any] = raw_js if isinstance(raw_js, dict) else {}
                raw_jt_tmpl = js.get("template")
                tmpl = raw_jt_tmpl if isinstance(raw_jt_tmpl, dict) else {}
            raw_t_spec = tmpl.get("spec")
            t_spec: dict[str, Any] = raw_t_spec if isinstance(raw_t_spec, dict) else {}
            for ctr in t_spec.get("containers") or []:
                if not isinstance(ctr, dict):
                    continue
                cname = str(ctr.get("name") or "")
                image = str(ctr.get("image") or "")
                digest = image.split("@", 1)[1] if "@" in image else None
                bindings.append(
                    ContainerBinding(
                        host_asset_id=str(t_spec.get("nodeName") or f"k8s:{namespace}"),
                        container_id=f"{namespace}/{kind}/{name}/{cname}",
                        container_name=cname,
                        image_ref=image,
                        image_digest=digest,
                        namespace=namespace,
                        workload_kind=kind,
                        workload_name=name,
                    )
                )
    return bindings
