# Kavach API Changelog & Deprecation Policy

## Versioning & Deprecation Policy
- Base path: `/api/v1` (OpenAPI 3.1 contract at `backend/openapi.json`).
- Breaking changes require a new major version (`/api/v2`) and a minimum **6-month deprecation window**.
- Deprecated endpoints emit standard HTTP headers: `Deprecation`, `Sunset`, and `Link`.
- API keys support **scoped permissions**, **expiry timestamps**, and **per-key rate limits**
  (emitting `Retry-After` on HTTP `429`).

## Changelog
### 2026-12-31
- Added **Accuracy Lab**: `/findings/{id}/false-positive`, `/accuracy/feedback`, `/accuracy/scorecard`.
- Added **Onboarding & TTFV**: `/onboarding/status`, `/onboarding/demo-tenant`, `/platform/onboarding-metrics`.
- Added **SBOM & VEX**: `/sbom/import`, `/sbom/export`, `/vex/import`, `/vex/export`.
- Added **Fleet Coverage & Compliance**: `/assets/coverage-report`, `/compliance/catalog`, `/compliance/dashboard`, `/compliance/export`.
- Added **Exposure Discovery**: `/exposure/cloud-policies`, `/exposure/domains`, `/exposure/domains/{id}/verify`, `/exposure/domains/{id}/kill-switch`.
- Added **Programmable Kavach**: `/remediation/*`, `/rules/evaluate`, `/webhooks/event-types`.
