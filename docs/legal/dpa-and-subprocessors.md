# Data Collection Transparency, Subprocessor List & DPA Template

## Data Collection Transparency (What the Agent Collects)
The Kavach agent runs strictly **read-only**:
- **Collected:** OS release/build, installed OS & language package metadata (name, version, arch, purl), running service names, listening ports, local security posture booleans (FileVault, SIP, Gatekeeper, firewall, BitLocker, SMBv1, Defender), and configured compliance check results.
- **NEVER collected:** User documents, source code bodies, browser history, keystrokes, email content, or plaintext secrets/passwords.

## Subprocessor List
| Subprocessor | Purpose | Region | Data Processed |
| --- | --- | --- | --- |
| Vercel | Web UI & API hosting | Configurable / Global Edge | Encrypted HTTP requests & responses |
| Neon (PostgreSQL 16) | Primary database & PITR backups | Tenant-selected region | Tenant inventory, findings, audit logs |
| GitHub | CI/CD & release provenance | US/EU | Source code & public advisory metadata |

## Data Processing Addendum (DPA) Key Commitments
- Customer retains 100% ownership of tenant data; Kavach processes data strictly on customer instructions.
- Tenant isolation enforced at database level via PostgreSQL Row-Level Security (`FORCE RLS`).
- No training of AI models on customer data (zero-data-training DPA required for optional AI Assistant).
- DPDP Act 2023 & GDPR rights supported via tenant export and verified deletion with SHA-256 receipt.
- Breach notification without undue delay and within **72 hours** of confirmation.
