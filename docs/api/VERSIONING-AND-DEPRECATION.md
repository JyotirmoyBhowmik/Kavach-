# Kavach API Versioning & Deprecation Policy

## 1. URI Versioning (`/api/v1`)

All Kavach product, tenant, security, ingestion, and reporting endpoints are strictly versioned under `/api/v1`:

- **Business & Integration APIs**: `/api/v1/*` (configured via `Settings.api_v1_prefix`, mounted through `app.api.v1.router.api_v1_router`).
- **Operational Probes (Unversioned)**: `/live`, `/health`, and `/ready` remain mounted at root for container orchestrators, load balancers, and readiness checks.
- **Internal Signed Cron Endpoint**: `/internal/jobs/run` is reserved for HMAC-authenticated serverless scheduler invocations.

Every HTTP response—including `2xx`, `304 Not Modified`, and `4xx`/`5xx` error responses—includes:

- `X-API-Version: 2026-12-01` (date-stamped contract release identifier)
- `X-Request-ID: <uuid>` (correlation identifier echoed or generated server-side)

## 2. Single Source of Truth (OpenAPI 3.1)

The FastAPI OpenAPI 3.1 document (`backend/openapi.json`) is the single authoritative contract for all HTTP clients:

- **Export / Check**: `python3 backend/scripts/export_openapi.py --output backend/openapi.json`
- **Frontend Client Generation**: `npm --prefix frontend run api:generate` runs `openapi-typescript` against `backend/openapi.json` to regenerate `frontend/src/api/schema.d.ts`, consumed by `openapi-fetch`.
- **CI Drift Gate**: Pull requests and pushes fail if `backend/openapi.json` or generated TypeScript types drift from the FastAPI routes and Pydantic schemas.

## 3. Standard Error Format (RFC 9457 `application/problem+json`)

All non-2xx responses use `Content-Type: application/problem+json` and conform to `ProblemDetails`:

```json
{
  "type": "https://api.kavach.jyotirmoyb.com/problems/validation-error",
  "title": "Validation Failed",
  "status": 422,
  "detail": "Request validation failed.",
  "instance": "/api/v1/assets",
  "code": "VALIDATION_ERROR",
  "request_id": "6f7d9f20-4f93-4e11-94c8-2c13b72f2950",
  "errors": [
    {
      "field": "name",
      "loc": ["body", "name"],
      "message": "String should have at least 1 character",
      "code": "string_too_short"
    }
  ]
}
```

- `code` is drawn from the canonical `ErrorCode` enum exported in OpenAPI.
- `request_id` correlates every client-visible failure with structured JSON server logs.
- `errors` provides deterministic field-level validation (`field`, `loc`, `message`, `code`) or dependency probe details.

## 4. Backward-Compatible vs. Breaking Changes

### Non-Breaking (Allowed within `/api/v1`)
- Adding new endpoints under `/api/v1/*`.
- Adding new optional request query parameters or optional JSON request fields with safe defaults.
- Adding new response object properties or new `ErrorCode` enum values (clients must handle unknown enum strings gracefully).
- Tightening security controls that preserve documented contract types.

### Breaking (Requires `/api/v2` or Deprecation Cycle)
- Removing or renaming an endpoint path, HTTP method, or required query/path/body field.
- Changing the JSON type or requiredness of an existing response field.
- Removing an `ErrorCode` or changing error payload structure away from RFC 9457 `ProblemDetails`.
- Changing authentication scheme requirements incompatibly for existing clients.

## 5. Deprecation & Sunset Policy

When an endpoint, field, or major API version (`/api/v1`) is scheduled for retirement:

1. **Minimum Notice Window**:
   - Individual endpoints or fields: **90 days** minimum between deprecation announcement and removal (or until `/api/v2` cutover).
   - Entire major version (`/api/v1`): **180 days** minimum overlap with the successor version (`/api/v2`).
2. **OpenAPI & Code Marking**:
   - Mark the FastAPI route with `deprecated=True` (reflected directly in `backend/openapi.json` and generated TypeScript JSDoc warnings).
3. **Runtime HTTP Headers (RFC 8594)**:
   - `ApiVersionMiddleware` automatically attaches:
     - `Deprecation: true`
     - `Sunset: <RFC 1123 GMT date>` (when configured)
     - `Link: <https://kavach.jyotirmoyb.com/docs/api/versioning-and-deprecation>; rel="deprecation"`
4. **Removal Criteria**:
   - Telemetry confirms zero active production clients (or all registered API-key/collector integrations have migrated), and the announced `Sunset` timestamp has elapsed.
