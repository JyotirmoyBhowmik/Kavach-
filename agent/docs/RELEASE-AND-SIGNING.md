# Kavach Agent Release, Code Signing & Auto-Update Guide

## 1. Reproducible Builds & Tag-Triggered Release (`GoReleaser v2`)

All official `kavach-agent` releases in `JyotirmoyBhowmik/Kavach-` (configured in the backend via `AGENT_RELEASE_REPO`) are built by `.github/workflows/agent-release.yml` and `agent/.goreleaser.yaml`.

To cut and publish an official release:

```bash
git tag agent-v1.0.0
git push origin agent-v1.0.0
```

Pushing any `agent-v*` tag triggers CI to run `go test` / `go vet`, build the Windows installer, run GoReleaser, generate SBOMs and Cosign bundles, and attach all assets to the GitHub Release:

- **Targets**: `linux/amd64`, `linux/arm64`, `windows/amd64`, `windows/arm64`.
- **Static & Zero-Dependency**: `CGO_ENABLED=0`, `GOFLAGS=-mod=readonly`, pure Go standard library.
- **Reproducibility Flags**:
  - `-trimpath` strips local filesystem paths.
  - `-ldflags="-s -w -buildid= ..."` omits Go build IDs and injects pinned `AgentVersion`, commit, date, and release Ed25519 key metadata.
  - `SOURCE_DATE_EPOCH` and GoReleaser `mod_timestamp` / `nfpms.mtime` pin archive and package timestamps to the git commit timestamp.
- **Packages & Artifacts Produced**:
  - `.tar.gz` (Linux `amd64` / `arm64`) and `.zip` (Windows)
  - `.deb` and `.rpm` (Linux `systemd` packages installing binary to `/usr/local/lib/kavach-agent/kavach-agent` + symlink `/usr/local/bin/kavach-agent`)
  - `.msi` (Windows WiX v4 silent installer via `agent/packaging/windows/build-msi.ps1`)
  - `checksums.txt` (SHA-256)
  - `*.sbom.spdx.json` (SPDX SBOM generated with `syft`)
  - `*.sigstore.json` (Cosign blob signature bundles)
  - `release-manifest-<version>.json` (Ed25519-signed auto-update manifest)

The API exposes `GET /api/v1/agent/downloads/{asset}` (`windows-msi`, `linux-deb`, `linux-rpm`, `linux-tar-amd64`, `linux-tar-arm64`, `checksums`, `install-ps1`, `install-sh`), caching GitHub Releases metadata for 10 minutes and issuing `302` redirects directly to the release assets.

Run locally (dry snapshot without publishing):

```bash
cd agent
export KAVACH_RELEASE_KEY_ID="rel-..."
export KAVACH_RELEASE_PUBLIC_KEY_B64="..."
goreleaser release --snapshot --clean
```

---

## 2. Offline Ed25519 Release Signing & Key Rotation

Auto-update verification keys are strictly separate from runtime mTLS and config-signing keys.

1. **Generate an offline release keypair**:
   ```bash
   python3 agent/scripts/sign-release-manifest.py --keygen
   ```
2. **Pin the public key in binaries and backend config**:
   - GitHub Actions repository variables: `KAVACH_RELEASE_KEY_ID`, `KAVACH_RELEASE_PUBLIC_KEY_B64` (compiled into `updater.EmbeddedReleaseKeyID` / `EmbeddedReleasePublicKeyB64` via `-ldflags`).
   - Backend environment: `AGENT_RELEASE_SIGNING_PUBLIC_KEYS=["<key_id>:<public_key_base64>"]`.
   - Store `private_key_seed_hex` in your hardware/vault secret (`KAVACH_RELEASE_SIGNING_PRIVATE_KEY` for release workflow only).
3. **Key Rotation**:
   - Add the new public key to `agent.conf` (`release_public_keys`) and backend `AGENT_RELEASE_SIGNING_PUBLIC_KEYS` first while shipping a release that embeds both keys or transitions after agents update past a `min_supported_version` milestone.

---

## 3. Obtaining & Configuring Windows Authenticode Signing

If `WINDOWS_CODESIGN_PFX_BASE64` is not set in GitHub Actions secrets, the release workflow still builds and uploads the MSI unsigned. **An unsigned MSI displays a Microsoft Defender SmartScreen warning when launched interactively and is rejected by `agent/scripts/install.ps1` (`Get-AuthenticodeSignature`) unless `-AllowUnsignedForDev` is explicitly passed.** Use `-AllowUnsignedForDev` only in your own isolated test lab—never in production fleet rollouts.

### GitHub Secrets Required for CI Authenticode Signing

In `.github/workflows/agent-release.yml`, configure the following repository secrets to automatically Authenticode-sign both `kavach-agent-amd64.exe` and `kavach-agent-<version>-amd64.msi`:

- `WINDOWS_CODESIGN_PFX_BASE64`: Base64-encoded PKCS#12 (`.pfx`) code-signing certificate and private key (`[Convert]::ToBase64String([IO.File]::ReadAllBytes("codesign.pfx"))`).
- `WINDOWS_CODESIGN_PFX_PASSWORD`: Passphrase decrypting `WINDOWS_CODESIGN_PFX_BASE64`.
- *(Optional for signed update manifests)* `KAVACH_RELEASE_SIGNING_PRIVATE_KEY`: Ed25519 private seed used by `agent/scripts/sign-release-manifest.py`.

### Option A: Microsoft Azure Trusted Signing (Recommended for Production CI/CD)
1. Create an Azure Trusted Signing Account and Identity Validation profile (Organization Validation requires ~1–3 business days with DUNS/company registration docs).
2. Assign the **Trusted Signing Certificate Profile Signer** role to a dedicated GitHub Actions OIDC Federated Identity (App Registration).
3. Replace the `signtool` step in `.github/workflows/agent-release.yml` with `azure/trusted-signing-action` pointing at `agent\dist-win\kavach-agent-amd64.exe` and `agent\dist-win\kavach-agent-<ver>-amd64.msi`. No `.pfx` private key ever leaves Azure HSM.

### Option B: Hardware-Backed OV / EV Certificate (DigiCert, Sectigo, GlobalSign)
1. Purchase an **Organization Validation (OV)** or **Extended Validation (EV)** Code Signing certificate from DigiCert (KeyLocker cloud HSM), Sectigo, or GlobalSign. Since June 2023 (CA/Browser Forum baseline), private keys must reside on a FIPS 140-2 Level 2+ HSM or cloud KMS—plain `.pfx` export is disallowed for new public CAs.
   - *SmartScreen note*: EV certificates or Azure Trusted Signing establish Microsoft SmartScreen reputation immediately; OV certificates accumulate reputation across signed downloads.
2. For cloud HSM providers (e.g., DigiCert KeyLocker or Azure Key Vault + `AzureSignTool`), authenticate via API token/OIDC in CI and sign both:
   - First: `kavach-agent-amd64.exe` (with `/fd SHA256 /tr http://timestamp.digicert.com /td SHA256`)
   - Second: `kavach-agent-<version>-amd64.msi` (rebuilt using `-PrebuiltExe` so the signed executable is embedded inside the signed MSI).
3. For internal enterprise PKI / lab testing, export a `.pfx` signed by your Active Directory CS Enterprise Root CA into GitHub Secrets (`WINDOWS_CODESIGN_PFX_BASE64` + `WINDOWS_CODESIGN_PFX_PASSWORD`).

---

## 4. Staged Rollout & Minimum Supported Version Policy

Admins publish and control rollouts from the Kavach control plane (`POST /api/v1/agents/releases`, `PATCH /api/v1/agents/releases/{id}`, `POST /api/v1/agents/releases/{id}/halt`):

1. **Cohort Assignment**: Every agent deterministically maps to bucket `0..99` via `sha256(agent_id:version) % 100`. Increasing `rollout_percent` from `5` -> `25` -> `100` monotonically expands the fleet without churn.
2. **Group & Channel Targeting**: Releases target `canary`, `early`, or `stable` channels (or `pinned_version`), optionally restricted to `target_group_ids`.
3. **Minimum Supported Version (`min_supported_version`)**:
   - Releases older than `min_supported_version` are refused by both server config validation and agent manifest verification (`VerifyManifest`).
   - Out-of-date agents polling `GET /agent/v1/update-manifest` receive `update_required: true` and upgrade directly to the eligible manifest.
4. **Atomic Swap & Automatic Rollback**:
   - Before overwriting disk binaries, the agent verifies Ed25519 manifest & artifact signatures, anti-downgrade SemVer precedence, host allowlist (`allowed_download_hosts`), exact byte size, SHA-256 digest, and runs `<staged> --self-check`.
   - `SwapBinary` writes a `.prev` backup and performs an atomic same-volume rename, exiting with status `42` (`RestartForceExitStatus=42` in systemd / failure-restart in Windows SCM).
   - If the new binary crashes (`BootAttempts > 2`), fails startup `--self-check`, or misses its first healthy `/agent/v1/heartbeat` within `health_check_timeout_seconds` (default `120s`), the agent automatically restores `.prev`, suppresses the broken version in `update_state.json`, and reports `update_status.state = "rolled_back"`.

---

## 5. Verifiable Installation

### Linux (SHA-256 + Optional Cosign Signature Verification)

```bash
curl -fsSL --proto '=https' --tlsv1.2 "https://api.kavach.jyotirmoyb.com/api/v1/agent/downloads/install-sh" \
  | sudo sh -s -- \
      --server-url "https://api.kavach.jyotirmoyb.com" \
      --enrollment-token "kvt_live_..." \
      --expected-checksums-sha256 "<SHA256_OF_CHECKSUMS_TXT>" \
      --require-cosign
```

To verify artifacts on disk without modifying the system first:

```bash
sh agent/scripts/install.sh --version 1.0.0 --verify-only --require-cosign
```

### Windows (PowerShell + SHA-256 + Authenticode Verification)

```powershell
# Signed production release:
Invoke-WebRequest -UseBasicParsing -Uri "https://api.kavach.jyotirmoyb.com/api/v1/agent/downloads/install-ps1" -OutFile "$env:TEMP\kavach-install.ps1"
& "$env:TEMP\kavach-install.ps1" `
  -ServerUrl "https://api.kavach.jyotirmoyb.com" `
  -EnrollmentToken "kvt_live_..." `
  -ExpectedChecksumsSha256 "<SHA256_OF_CHECKSUMS_TXT>"

# Lab-only bypass if using an unsigned MSI (SmartScreen warns interactively):
& "$env:TEMP\kavach-install.ps1" -ServerUrl "https://api.kavach.jyotirmoyb.com" -EnrollmentToken "kvt_live_..." -AllowUnsignedForDev
```
