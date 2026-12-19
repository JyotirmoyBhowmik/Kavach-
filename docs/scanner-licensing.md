# Agentless Scanner Licensing & Architecture Boundaries

Kavach performs agentless network, web/service, and container scanning **exclusively by orchestrating established open-source / source-available scanners** inside the customer-hosted Kavach Collector. Kavach contains **zero custom exploit or intrusive probing code**.

Each integrated engine is invoked out-of-process over a hardened `execve` (`shell=False`) boundary. This document records each scanner's current license, redistribution terms, and operational safeguards.

---

## 1. Engine License Matrix

| Engine | Upstream Project | Current License | OSI Status | Redistribution & Deployment Boundary |
| :--- | :--- | :--- | :--- | :--- |
| **Nmap** | `nmap/nmap` | **Nmap Public Source License (NPSL)** (modified GPLv2) | Source-available (commercial/OEM restrictions) | Do **not** embed, statically link, or redistribute Nmap binaries inside proprietary commercial distributions without an Nmap OEM License. Customer environments install Nmap from their OS vendor package (`apt`/`apk`) or an external customer-managed container layer; Kavach Collector invokes the CLI out-of-process and parses XML output. |
| **Nuclei** | `projectdiscovery/nuclei` & `nuclei-templates` | **MIT License** | OSI-approved permissive | Permissive commercial and container redistribution allowed with copyright and license notice preserved. Default runs exclude intrusive template tags (`intrusive,dos,fuzz,bruteforce,exploit,rce`) unless explicitly opted in per scan on an approved scope. |
| **Trivy** | `aquasecurity/trivy` | **Apache License 2.0** | OSI-approved permissive | Permissive commercial and container redistribution allowed with `NOTICE` attribution preserved. Used strictly for read-only container image (`trivy image`) and filesystem (`trivy fs`) SBOM/vulnerability/misconfiguration analysis. |
| **Greenbone / OpenVAS** *(Optional Future)* | `greenbone/openvas-scanner`, `gvmd`, `gvm-libs` | **GNU GPL-2.0-or-later** | OSI-approved strong copyleft | Must run in a **completely separate container/process** isolated behind GMP or signed report handoff so GPLv2 copyleft does not propagate to Kavach's control plane or collector binary. Separate feed terms apply for Greenbone Community vs. Enterprise feeds. |

---

## 2. Operational Safety Guardrails

1. **Tenant-Admin Scope Approval & Attestation**: Every network CIDR, hostname, container image prefix, or filesystem path must be explicitly approved by a `tenant_admin` (or `platform_admin`) with a recorded Statement of Authorization before any job can be dispatched.
2. **Allowlist, Deny-List & Public IP Guard**:
   - Unconditionally blocked reserved/metadata ranges: `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16` (cloud IMDS), `224.0.0.0/4`, `240.0.0.0/4`, `::1/128`, `fe80::/10`, `ff00::/8`.
   - Public IP ranges are **blocked by default** and require explicit `allow_public_targets` opt-in, an ownership attestation string, and exact allowlist coverage.
   - Any match against tenant-level or scope-level deny-lists rejects the target on both server and collector.
3. **Cryptographically Signed Jobs**: Every scan job is serialized canonically and signed by the server with HMAC-SHA256 (`expires_at`, monotonic `job_nonce`, clamped `rate_limit_rps`, `scan_window`, and scope policy). The collector verifies the signature and independently re-validates every target before launching any subprocess.
4. **Global & Tenant Kill Switches**: Platform admins can halt all agentless scanning globally across all tenants; tenant admins can halt all scanning within their tenant immediately. Queued/dispatched jobs are cancelled and collectors refuse execution while a kill switch is active.
5. **Non-Intrusive Nuclei Defaults**: Nuclei runs with `-exclude-tags intrusive,dos,fuzz,bruteforce,exploit,rce` by default. Intrusive template tags require both scope-level policy enablement by a `tenant_admin` and explicit per-scan opt-in.
6. **Hardened Subprocess & Parsing Limits**: Commands invoke `shell=False` argument vectors only, enforce timeouts and bounded output sizes, and parse XML with `defusedxml` (`forbid_dtd=True`, `forbid_entities=True`, `forbid_external=True`).
