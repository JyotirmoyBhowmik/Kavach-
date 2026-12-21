# Kavach Local Demonstration & Test Lab

This directory provides an isolated, local-only Docker lab so you can demonstrate, evaluate, and test Kavach end-to-end **without touching real production or external systems**.

> **Authorization & Acceptable Use Notice**
>
> Real-world use of Kavach requires **systems you own** and **explicit written authorization** from the asset owner before installing agents, collecting inventory, or assessing vulnerabilities. Never run Kavach or enroll agents against hosts, networks, or cloud accounts without documented permission.
>
> This lab is strictly defensive: it contains **no exploit code**, **no attack payloads**, and **no intentionally malicious software**.

---

## What's Inside

| Service | Hostname | Pinned Base Image | Purpose |
| :--- | :--- | :--- | :--- |
| `lab-debian12` | `lab-debian-12` | `debian:12.4-slim` | Debian 12 (bookworm) target with older base packages (`dpkg`) |
| `lab-ubuntu2204` | `lab-ubuntu-2204` | `ubuntu:jammy-20240125` | Ubuntu 22.04 (jammy) target with older base packages (`dpkg`) |
| `lab-rocky9` | `lab-rocky-9` | `rockylinux:9.3.20231119-minimal` | Rocky Linux 9.3 minimal target with older base packages (`rpm`) |
| `lab-alpine318` | `lab-alpine-318` | `alpine:3.18.4` | Alpine Linux 3.18.4 target with older base packages (`apk`) |

Each container:
- Builds and runs only the **read-only** `kavach-agent` binary from `./agent` (no remote command execution, no inbound listening ports).
- Deliberately skips OS package upgrades during image build so the pinned older package versions stay intact for repeatable matching demonstrations.
- Exposes **no host ports** and runs with `security_opt: ["no-new-privileges:true"]` on the existing Compose network (`kavach_edge`).
- Uses `allow_insecure_http_for_dev: true` strictly for talking to `http://api:8000` inside the local Compose network. Do **not** use plaintext HTTP in real deployments.

---

## Fixture Feeds (`lab/fixtures/lab_seed_bundle.json`)

The offline fixture bundle requires **no internet access** and includes:
- **NVD CVE 2.0** records with verified CVSS v3.1 scores and vectors (`CVE-2024-0727`, `CVE-2023-6129`, `CVE-2023-38545`, `CVE-2023-45853`).
- **CISA KEV** catalog entry (`CVE-2023-38545`) to demonstrate KEV prioritization.
- **FIRST EPSS** CSV scores for the fixture CVEs.
- **Debian Security Tracker** (`bookworm`), **Ubuntu OVAL XML** (`jammy`), **Rocky Linux CSAF v2** (`RLSA-2024:1234`), and **Alpine SecDB** (`v3.18`) advisories.
- One advisory (`CVE-2023-5363` in Debian) intentionally omitted from the fixture NVD records so you can verify **`CVSS pending`** display with distro severity kept separate.

---

## Quick Start

1. **Start the Kavach stack with the lab overlay** (from the repository root):

   ```bash
   docker compose -f docker-compose.yml -f docker-compose.lab.yml up -d --build
   ```

2. **Preview the lab runner workflow (optional dry run)**:

   ```bash
   python3 lab/run_lab.py --dry-run
   ```

3. **Enroll the lab containers, import fixture feeds, run matching, and print the CVSS summary**:

   ```bash
   python3 lab/run_lab.py \
     --api-url http://localhost:8000 \
     --email <platform-admin-email> \
     --password <platform-admin-password> \
     --tenant-slug <tenant-slug>
   ```

   Pass `--totp-secret <BASE32_SECRET>` (or set `KAVACH_LAB_TOTP_SECRET`) if MFA is enabled on the admin account. You can also supply credentials via `KAVACH_LAB_EMAIL`, `KAVACH_LAB_PASSWORD`, and `KAVACH_LAB_TENANT_SLUG` so secrets stay out of shell history.

4. **Explore the results in the UI**:
   Open `http://localhost:5173` and inspect **Agents**, **Assets**, **Findings** (CVSS scores, vector breakdowns, `CVSS pending` vs distro severity, KEV/EPSS), and the **Patch Plan** tab.

5. **Tear down the lab cleanly**:

   ```bash
   docker compose -f docker-compose.yml -f docker-compose.lab.yml down -v
   ```

---

## Notes on Role Requirements & Security

- Importing the offline fixture bundle (`POST /api/v1/kb/seed-bundle`) requires a `platform_admin` account.
- Each enrollment token created by `lab/run_lab.py` is single-use (`max_uses: 1`), short-lived (30 minutes), and written with `0600` permissions inside each container; the agent shreds the token file immediately after enrolling.
- Only run this lab on an isolated local workstation or dedicated test environment — never expose the lab containers or dev credentials to untrusted networks.
