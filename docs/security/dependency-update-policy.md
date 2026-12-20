# Kavach Dependency Update & Supply Chain Policy

**Last Reviewed:** 2026-12-20  
**Owner:** Platform Engineering & Security Engineering  
**Automation:** `.github/dependabot.yml`, `.github/workflows/ci.yml` (`security-scans`), `.github/workflows/sbom-and-sign.yml`

---

## 1. Pinning & Reproducibility Rules

| Component | Lock / Pin File | Install Command in CI / Docker |
|---|---|---|
| **Backend (`backend/`)** | `backend/requirements.txt` (exact `==` pins) | `pip install -r requirements.txt && pip install --no-deps .` |
| **Collector (`collector/`)** | `collector/requirements.txt` (exact `==` pins) | `pip install --no-index --find-links=/wheels -r requirements.txt` |
| **Frontend (`frontend/`)** | `frontend/package-lock.json` | `npm ci --no-audit --no-fund` |
| **Endpoint Agent (`agent/`)** | `agent/go.mod` / `agent/go.sum` | Go stdlib-only runtime; verified module checksums |
| **CI Workflows (`.github/workflows/`)** | Version-pinned actions (SHA-pinning encouraged for high-risk release workflows) | Dependabot `github-actions` weekly PRs |

- Unpinned floating ranges (`*`, `>=`, `latest`) are **prohibited** in production runtime manifests and Docker `FROM` lines.
- Every pull request touching dependencies must pass `pip-audit --strict`, `npm audit --audit-level=high`, `Trivy`, and `Gitleaks` checks in `.github/workflows/ci.yml`.

---

## 2. Update Cadence & Security Patching SLAs

| Classification | Detection Source | Target Merge & Deploy SLA | Approvers |
|---|---|---|---|
| **Critical / KEV-listed CVE** | Trivy, `pip-audit`, `npm audit`, Dependabot security alert | **<= 48 hours** (emergency hotfix release) | 1 Security + 1 Code Owner |
| **High Severity (CVSS 7.0–8.9)** | CI gate / Dependabot alert | **<= 7 calendar days** | 1 Code Owner |
| **Medium Severity (CVSS 4.0–6.9)** | Weekly Dependabot PR | **<= 30 calendar days** | 1 Code Owner |
| **Low / Routine Minor & Patch** | Weekly Dependabot PR | **Monthly batch** (or next release) | 1 Engineer |
| **Major Version Upgrades** | Quarterly maintenance ticket | Scheduled with migration plan & staging soak | Engineering Lead + Security |

---

## 3. Exception & Risk Acceptance Process

When a reported CVE has no fixed upstream version or is demonstrably unreachable in Kavach:

1. Document the CVE ID, affected package/version, reachability analysis, and compensating control in a PR comment or security ticket.
2. Time-box any temporary suppression (`.trivyignore` or allowlist) to **maximum 30 days** with an explicit expiry date and owner.
3. Require **4-eyes approval** (requester cannot self-approve).
4. Re-evaluate automatically during the next weekly security scan.

---

## 4. SBOM & Artifact Signing Verification

Every release tag (`v*` or `agent-v*`) and manual workflow run executes `.github/workflows/sbom-and-sign.yml` to produce:

- **CycloneDX JSON & SPDX JSON SBOMs** for `backend`, `frontend`, `collector`, and `agent` using Anchore Syft.
- **Keyless Sigstore Cosign signatures & Rekor transparency log entries** for container images and SBOM/checksum release bundles.
- **Agent offline Ed25519 release manifests** (`.github/workflows/agent-release.yml`) verified by `kavach-agent` prior to applying any A/B update.

### Verify a Container Image

```bash
cosign verify \
  --certificate-identity-regexp='^https://github\.com/.*/\.github/workflows/(sbom-and-sign|deploy-production)\.yml@.*$' \
  --certificate-oidc-issuer='https://token.actions.githubusercontent.com' \
  ghcr.io/<org>/kavach-backend:<tag>@sha256:<digest>
```

### Verify a Release Artifact / SBOM Bundle

```bash
cosign verify-blob \
  --bundle kavach-backend.sbom.cdx.json.sigstore.json \
  --certificate-identity-regexp='^https://github\.com/.*/\.github/workflows/sbom-and-sign\.yml@.*$' \
  --certificate-oidc-issuer='https://token.actions.githubusercontent.com' \
  kavach-backend.sbom.cdx.json
```
