# ADR-0002: FastAPI with Pydantic v2 and Async SQLAlchemy

- **Status**: Accepted
- **Date**: 2026-11-10

## Context
Kavach requires high-throughput async I/O (concurrently polling Tenable, AWS Inspector, Microsoft Defender, CrowdStrike, NVD, CISA KEV, FIRST EPSS, and PostgreSQL/Redis), strict input validation against hostile scan/webhook payloads, first-class OpenAPI documentation for web and mobile clients, and mature Python security libraries (`argon2-cffi`, `cryptography`, `defusedxml`, `pyotp`, `PyJWT`).

## Decision
Standardize the backend API on **FastAPI (`0.115.x`)**, **Pydantic v2 (`2.10.x`)**, and **SQLAlchemy 2.0 Async (`asyncpg`)** running on Python 3.12+.

Key conventions:
- Every request/response contract is a typed Pydantic v2 model (`ConfigDict(extra="forbid")` on security-sensitive inputs).
- Deterministic OpenAPI 3.1 schema export (`backend/scripts/export_openapi.py`) and stable `operationId` generation (`generate_stable_operation_id`).
- Async connection pooling tuned for Neon PgBouncer (`ssl=require`, bounded timeouts, `NullPool` option in short-lived serverless environments).
- Pure ASGI request body size limiting (`RequestBodyLimitMiddleware`) executed before body buffering to enforce Vercel's 4.5 MB ceiling safely.

## Consequences
- **Positive**: Native async concurrency for connector I/O; automatic request validation and OpenAPI generation; strict static type checking via `mypy`; rich Python security ecosystem; works identically in Vercel Python Serverless (`backend/api/index.py`) and Uvicorn Docker containers.
- **Negative**: CPU-bound XML/PDF parsing must stay memory- and size-bounded inside the event loop (`SCAN_MAX_UPLOAD_BYTES <= 4 MiB`, lightweight PDF generation) until offloaded to Celery workers on paid tiers.
