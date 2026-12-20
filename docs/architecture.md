# Kavach VMS Architecture Overview

Kavach VMS is a multi-tenant Vulnerability Management System designed as a **security-first modular monolith**: a static React SPA (`frontend/`) backed by an asynchronous FastAPI service (`backend/`), PostgreSQL 16 with `FORCE ROW LEVEL SECURITY`, Redis 7 for caching and distributed rate limiting, a zero-dependency Go endpoint agent (`agent/`), and an outbound-only private network collector (`collector/`).

---

## 1. High-Level System Context

```mermaid
flowchart LR
    Users["Security Teams, Admins,<br/>Auditors & Executives"] -->|HTTPS| SPA["React SPA (Vercel CDN)"]
    SPA -->|REST API + HttpOnly Cookie| API["Kavach API (FastAPI)"]
    Mobile["Mobile Clients"] -->|JWT + API Version Header| API

    Agents["Endpoint Agents<br/>(Linux / Windows, Go)"] -->|Outbound HTTPS<br/>mTLS / PoP-JWT| API
    Collectors["Private Collectors<br/>(Nmap, Nuclei, Trivy)"] -->|Outbound HTTPS<br/>Signed Jobs| API

    API --> DB[("PostgreSQL 16<br/>FORCE ROW LEVEL SECURITY")]
    API --> Redis[("Redis 7 (TLS)<br/>Cache & Rate Limits")]
    API --> ExtConnectors["Customer Read-Only Connectors<br/>(Tenable, AWS Inspector2,<br/>Defender, CrowdStrike)"]
    API --> KBFeeds["Public Threat Intel Feeds<br/>(OSV, NVD, CISA KEV,<br/>EPSS, Distro, MSRC)"]
    API --> Integrations["Ticketing & Alerts<br/>(Jira, ServiceNow, Slack, SMTP, Webhooks)"]
    API --> Obs["Observability<br/>(Prometheus /metrics, Sentry, OTLP)"]
```

### Core Architectural Principles
1. **Modular Monolith**: Clear domain boundaries inside `backend/app/` (`api/` → `services/` → `repositories/` → `models/`) avoid premature microservice complexity while keeping background workers cleanly separable.
2. **Database-Enforced Multi-Tenancy**: Every tenant-scoped table carries `tenant_id` with `ENABLE` + `FORCE ROW LEVEL SECURITY`, executed under the non-owner `kavach_app` role (`NOBYPASSRLS`).
3. **Outbound-Only Collection**: Neither the Go endpoint agent nor the private collector opens inbound listening ports inside customer networks.
4. **Evidence-Driven Risk & Remediation**: Findings store full provenance (installed version, fixed version, advisory ID, confidence, source list) and feed a closed-loop fix → verify → reopen workflow.

---

## 2. Multi-Tenant Isolation & Request Lifecycle

```mermaid
sequenceDiagram
    participant C as Client / Browser
    participant MW as Middleware Stack
    participant Auth as Auth & RBAC
    participant DB as PostgreSQL (kavach_app)

    C->>MW: HTTPS Request (Authorization / Cookie, X-Request-ID, traceparent)
    MW->>MW: Assign request_id & trace_id<br/>Enforce body-size limits<br/>Attach security headers + CORS
    MW->>Auth: Verify JWT / API Key / mTLS + MFA
    Auth->>Auth: Bind actor_id_ctx & tenant_id_ctx<br/>Check Role + Group scope
    Auth->>DB: SET LOCAL app.tenant_id = '<tenant_uuid>'
    DB->>DB: FORCE ROW LEVEL SECURITY evaluates every SELECT/INSERT/UPDATE/DELETE
    DB-->>Auth: Strictly tenant-scoped rows only
    Auth-->>MW: Response + ETag / X-API-Version
    MW-->>C: JSON response + X-Request-ID + traceparent + redacted structured log + /metrics
```

**Defense-in-Depth Layers:**
- **Layer 1 (Edge)**: CloudFront + AWS WAFv2 managed rules and per-IP rate limiting (auth/enrollment tightened).
- **Layer 2 (Application)**: Constant-time secret checks (`X-Kavach-Proxy-Secret`, `INTERNAL_JOB_SECRET`, `METRICS_AUTH_TOKEN`), strict Pydantic v2 validation (`extra="forbid"`), RBAC + group scoping, and 4-eyes exception approval checks.
- **Layer 3 (Database)**: Composite `(tenant_id, id)` foreign keys preventing cross-tenant references plus PostgreSQL `FORCE ROW LEVEL SECURITY` policies on every tenant table.
- **Layer 4 (Crypto)**: Argon2id password hashes, Fernet-encrypted MFA secrets, AES-256-GCM envelope encryption for connector/integration secrets (`ENCRYPTION_KEY` with key-rotation `ENCRYPTION_PREVIOUS_KEYS`), and SHA-256 hashed API keys/tokens.

---

## 3. Data Ingestion & Asset Reconciliation Pipeline

```mermaid
flowchart TB
    subgraph Sources["Telemetry Sources"]
        A["kavach-agent<br/>(OS, Packages, Ports, Services, CIS Checks)"]
        B["Kavach Collector<br/>(Nmap, Nuclei, Trivy)"]
        C["SaaS Connectors<br/>(Tenable, Inspector2, Defender, CrowdStrike)"]
        D["Manual Uploads<br/>(Nessus, Trivy, Nuclei, SARIF, CSV)"]
    end

    A --> Ingest["Ingest Validation & Dedup<br/>(Idempotency-Key, SHA-256 digest, gzip limits)"]
    B --> Parse["Safe Parsers<br/>(defusedxml, strict JSON, signed job check)"]
    C --> Sync["Resumable Sync Engine<br/>(40s budget, cursor JSONB, PG advisory lock)"]
    D --> Parse

    Ingest --> ID["Identity Reconciliation Engine<br/>(asset_identifiers: machine_id, cloud ID, FQDN, IP, MAC)"]
    Parse --> ID
    Sync --> ID

    ID --> Assets[("Canonical Assets &<br/>Package Inventory")]
    ID --> SourcesTbl[("finding_sources<br/>(Multi-source dedup per asset + CVE)")]
```

---

## 4. Vulnerability Matching, Risk Scoring & Closed-Loop Remediation

```mermaid
flowchart LR
    Inv["Asset Packages & OS/Kernel"] --> Matcher["Matching Engine<br/>(dpkg, rpm, apk, semver/PEP440/npm, Windows KB)"]
    KB["Vulnerability KB<br/>(Distro Advisories FIRST → OSV/NVD fallback)"] --> Matcher

    Matcher --> VEX["Suppressions & Statuses<br/>(not_affected, wont_fix, VEX)"]
    VEX --> Findings["Canonical Findings<br/>(Evidence + High/Med/Low Confidence)"]
    Findings --> Score["0–100 Risk Scoring<br/>(CVSS + EPSS + KEV + Criticality + Exposure)"]
    Score --> SLA["SLA Clock & Triage<br/>(open → assigned → in_progress → fixed)"]
    SLA --> Verify["Automated Verification<br/>(Next inventory or targeted rescan)"]
    Verify -->|Evidence gone| Verified["verified"]
    Verify -->|Evidence returns| Reopen["Reopened (Regression)"]
```

- **Distro-First Priority**: Debian/Ubuntu/RHEL/Rocky/Alpine/MSRC advisories are evaluated *before* upstream OSV/NVD ranges to avoid backport false positives. Upstream-only fallback matches are explicitly tagged with lower confidence.
- **Incremental Re-Matching**: New advisory feeds and inventory changes re-match affected ecosystems/assets automatically without requiring host rescans.

---

## 5. Production Deployment Topology

For full Terraform IaC, monthly cost estimates, environment separation (`staging` vs `production`), and zero-downtime migration workflows, see [`docs/infrastructure.md`](./infrastructure.md).

- **Frontend**: Static SPA on Vercel Global CDN (`frontend/vercel.json`).
- **Backend Compute**: AWS ECS Fargate (`api` autoscaled behind ALB + CloudFront/WAF, `worker`, single-writer `scheduler`, and one-shot `migrations` task).
- **Data Tier**: RDS PostgreSQL 16 (Multi-AZ, KMS, 35-day PITR, forced TLS) and ElastiCache Redis 7 (Multi-AZ failover, TLS, auth token).
- **Observability**: Protected Prometheus `/metrics`, W3C `traceparent` + optional OpenTelemetry OTLP traces, redacted JSON logs with `request_id`/`tenant_id`/`trace_id`, Sentry error tracking, and four Grafana dashboards under `infra/monitoring/`.

---

## 6. Related Documents
- [ADR-0001: Modular Monolith](./adr/0001-modular-monolith.md)
- [ADR-0003: PostgreSQL RLS Multi-Tenancy](./adr/0003-postgresql-rls-multitenancy.md)
- [Agent Protocol](./agent-protocol.md)
- [Data-Collection Transparency](./compliance/data-collection-transparency.md)
- [Infrastructure & Zero-Downtime Deploys](./infrastructure.md)
