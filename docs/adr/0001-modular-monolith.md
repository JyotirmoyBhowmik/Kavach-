# ADR-0001: Modular Monolith Architecture

- **Status**: Accepted
- **Date**: 2026-11-10

## Context
Kavach VMS combines multiple domains—IAM/multi-tenancy, asset inventory, scan parsing, cloud/endpoint connector syncs, identity resolution, threat-intelligence enrichment, risk scoring, remediation workflow, ticketing integrations, and executive reporting—while targeting zero-cost serverless operation on the free tier (Vercel Hobby, Neon Free, Upstash Free, GitHub Actions).

Splitting these capabilities into microservices early would introduce network serialization hops, distributed transactions across tenant boundaries, multiple deployment pipelines, higher cold-start latency, and operational cost incompatible with free-tier constraints.

## Decision
Build the backend as a **strictly layered modular monolith** inside `backend/app/`:
- **`api/`**: Thin FastAPI routers handling HTTP transport, Pydantic validation, auth dependencies, and response status codes.
- **`services/`**: Pure domain logic (state machines, risk scoring, identity resolution, connectors, reporting metrics) orchestrated across repositories.
- **`repositories/`**: Tenant-scoped SQLAlchemy data access enforcing `tenant_id` predicates alongside PostgreSQL RLS.
- **`models/` & `schemas/`**: Clear separation between ORM persistence models and API contracts.

Two clean extraction seams remain intentionally isolated:
1. **`collector/`**: Outbound-only customer-hosted Docker agent communicating exclusively over versioned REST endpoints.
2. **Optional async workers (`JOBS_MODE=celery`)**: Heavy scan/connector workloads can be moved off serverless HTTP requests onto a Celery worker without rewriting domain services.

## Consequences
- **Positive**: Atomic PostgreSQL ACID transactions across ingestion, deduplication, risk scoring, and immutable audit logging; single CI/CD artifact; sub-millisecond in-process domain calls; trivial local onboarding via Docker Compose.
- **Negative**: All domains share the same Python runtime and Vercel serverless memory/timeout ceiling (mitigated by strict 40s invocation budgets and the `JOBS_MODE=celery` escape hatch).
