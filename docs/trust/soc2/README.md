# SOC 2 Type I Readiness — Control Mapping & Auditor Folder Structure

## Folder Structure
- `docs/trust/soc2/README.md` — control matrix (this file)
- `docs/trust/soc2/evidence-collection.sh` — read-only evidence capture checklist script
- `docs/security/vulnerability-disclosure-policy.md` — VDP & bug-bounty-ready scope
- `docs/security/incident-response-plan.md` — IR plan & customer notification templates
- `docs/legal/dpa-and-subprocessors.md` — DPA template, data residency, subprocessors & data transparency
- `docs/security/pentest-package.md` — penetration test scope, architecture & remediation tracker

## Trust Services Criteria Mapping

| TSC | Control | Kavach Implementation | Evidence Artifact |
| --- | --- | --- | --- |
| CC6.1 | Logical Access & MFA | RBAC + TOTP MFA + rotating refresh tokens + PostgreSQL RLS (`kavach_app`) | `test_rls_kavach_app_integration.py`, `0022`–`0042` |
| CC6.2 | Access Reviews & Provisioning | Tenant invites, SCIM/SSO JIT mapping, custom roles | `0041_enterprise_mssp_governance.py` |
| CC6.6 | Boundary Protection | Strict CORS, CSP, rate limiting, IP allow-lists, SSRF guards | `app/core/`, `test_enterprise_mssp.py` |
| CC6.7 | Encryption in Transit & Rest | TLS 1.2+/1.3, field-level encryption, CMK ref, Keychain/Keystore | `app/core/crypto.py`, `mobile/` |
| CC7.1 | Vulnerability & Config Mgmt | Accuracy Lab gate, Dependabot, Trivy, Gitleaks, pip-audit | `.github/workflows/ci.yml` |
| CC7.2 | Security Monitoring & Audit | Append-only `audit_logs`, HMAC-signed SIEM streaming | `0002_auth_iam_audit.py`, `enterprise_mssp.py` |
| CC8.1 | Change Management | Protected `main`, mandatory PR checks, signed release workflow | `.github/workflows/release-supply-chain.yml` |
| A1.2 | Availability & Recovery | SLOs, error budgets, PITR DR rehearsal runbook | `docs/slo-and-dr-runbook.md` |

## Access Review & Vendor List Cadence
- Quarterly access review exported per tenant from `/api/v1/iam/users` and archived with reviewer sign-off.
- Subprocessor & vendor list maintained in `docs/legal/dpa-and-subprocessors.md`.
