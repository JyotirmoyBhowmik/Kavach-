# Architecture Decision Records (ADRs)

This directory captures the foundational architectural decisions behind Kavach VMS.

| ADR | Decision | Status |
| --- | --- | --- |
| [ADR-0001](./0001-modular-monolith.md) | Modular Monolith Architecture | Accepted |
| [ADR-0002](./0002-fastapi-async-python.md) | FastAPI with Pydantic v2 and Async SQLAlchemy | Accepted |
| [ADR-0003](./0003-postgresql-rls-multitenancy.md) | Shared-Schema Multi-Tenancy with PostgreSQL `FORCE ROW LEVEL SECURITY` | Accepted |
| [ADR-0004](./0004-connector-framework.md) | Pluggable Connector & Outbound-Only Private Collector Framework | Accepted |
| [ADR-0005](./0005-serverless-scheduling.md) | Serverless Job Scheduling via Signed `/internal/jobs/run` & Advisory Locks | Accepted |
| [ADR-0006](./0006-authentication-and-rbac.md) | Hybrid Local (Argon2id + TOTP MFA) & OIDC PKCE Authentication with Layered RBAC | Accepted |
