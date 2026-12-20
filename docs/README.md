# Kavach VMS Documentation

Welcome to the Kavach Vulnerability Management System (VMS) documentation set.

## Architecture & Engineering
- [Architecture Overview & Diagrams](./architecture.md) — system context, multi-tenant RLS boundary, agent/collector ingest flow, matching & verification loop, and deployment topology.
- [Architecture Decision Records (ADRs)](./adr/README.md) — foundational design decisions (`ADR-0001` through `ADR-0006`).
- [Production Infrastructure & ADR-0007](./infrastructure.md) — Vercel + AWS ECS Fargate architecture, cost estimates, Terraform IaC, zero-downtime deploys, and full env-var checklist.
- [Agent Protocol](./agent-protocol.md) — enrollment, mTLS / PoP-JWT auth, heartbeat, delta/snapshot sync, and signed auto-update specification.
- [Vulnerability KB Sources](./vulnerability-kb-sources.md) — upstream advisory feeds (OSV, NVD, KEV, EPSS, distro feeds, MSRC).
- [Threat Model (STRIDE)](./threat-model.md) — platform security threats, mitigations, and automated security tests.
- [Scanner Licensing](./scanner-licensing.md) — open-source licensing verification for collector engines (Nmap, Nuclei, Trivy).
- [Performance & Load Testing](./performance-and-load-testing.md) — benchmark baselines and k6 methodology.

## API Reference
- [REST API Reference](./api/API-REFERENCE.md) — endpoints, schemas, auth, pagination, and error envelopes.
- [Versioning & Deprecation Policy](./api/VERSIONING-AND-DEPRECATION.md) — `X-API-Version`, `Deprecation`, and `Sunset` contracts.

## Guides
- [Administrator Guide](./guides/admin-guide.md) — onboarding, RBAC hierarchy, connectors, SLA, retention policy, and governance.
- [User Guide by Role](./guides/user-guide-by-role.md) — workflows for `tenant_admin`, `analyst`, `remediator`, `auditor`, and `executive`.
- [Agent Deployment Guide (Linux & Windows)](./guides/agent-deployment-guide.md) — install, silent Intune/GPO/systemd deploy, proxy & CA pinning, and clean uninstall.
- [Connector Setup Guides](./guides/connector-setup-guides.md) — least-privilege read-only credentials for Tenable, AWS Inspector2, Microsoft Defender, and CrowdStrike.

## Compliance & Privacy
- [Agent Data-Collection Transparency](./compliance/data-collection-transparency.md) — exact field-by-field inventory of what `kavach-agent` collects and what it never collects.
- [DPDP Act (2023) Compliance Checklist](./compliance/dpdp-act-compliance-checklist.md) — data inventory, lawful basis, retention, breach notification, and DSR handling.
- [ISO 27001 Annex A & SOC 2 Control Mapping](./compliance/iso27001-soc2-control-mapping.md) — control-to-evidence crosswalk.
- [Data Processing Agreement (DPA) Template Outline](./compliance/dpa-template.md) — contractual clauses aligned to DPDP Act and GDPR Art. 28.
- [Subprocessor List](./compliance/subprocessors.md) — infrastructure, observability, backup, and delivery vendors (and customer-controlled connectors).

## Security & Penetration Test Readiness
- [Vulnerability Disclosure Policy (`SECURITY.md`)](../SECURITY.md) — coordinated disclosure, safe harbor, response SLAs, and artifact verification.
- [OWASP ASVS 4.0.3 Level 2 Self-Assessment](./security/owasp-asvs-l2-self-assessment.md) — requirement-by-requirement matrix with pass/fail status and fixes.
- [Dependency Update & Supply Chain Policy](./security/dependency-update-policy.md) — pinning rules, Dependabot cadence, patching SLAs, SBOM, and Cosign verification.
- [Penetration Test Scope & Brief](./security/pentest-scope-and-brief.md) — seeded multi-tenant environment, rules of engagement, architecture diagram, and 5 high-risk focus areas.
- [Penetration Test Remediation Tracker](./security/pentest-remediation-tracker.md) — findings tracker template, SLAs, retest protocol, and release sign-off.

## Operations & Runbooks
- [Observability, Metrics, Tracing & Uptime](./ops/observability-and-uptime.md)
- [Backup & Restore (with Rehearsed Restore Log)](./ops/backup-and-restore.md)
- [Disaster Recovery Runbook (RPO & RTO)](./ops/disaster-recovery-runbook.md)
- [Secrets Rotation Runbook](./ops/secrets-rotation-runbook.md)
- [Incident Response Checklist & Severity Matrix](./ops/incident-response-checklist.md)
- [Branch Protection & Quality Gates](./ops/branch-protection-and-quality-gates.md)
- [Free-Tier Scaling Guide](./ops/free-tier-scaling-guide.md)
