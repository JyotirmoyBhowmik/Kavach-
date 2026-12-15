# Kavach VMS — Auto-Generated REST API Reference

> **Auto-generated** from FastAPI routers in `backend/app/api/*.py` by `backend/scripts/generate_api_docs.py`.
> For the full OpenAPI 3.1 JSON schema (for Swagger UI, ReDoc, or typed SDK generation), run:
> ```bash
> python3 backend/scripts/export_openapi.py --output backend/openapi.json
> ```
> Interactive Swagger UI (`/api/v1/docs`) and ReDoc (`/api/v1/redoc`) are enabled in non-production environments (or when `ENABLE_API_DOCS=true`).

## Global Conventions

- **Base URL**: `https://api.<your-domain>` (versioned routes under `/api/v1`; probes at `/live`, `/health`, `/ready`; signed scheduler at `/internal/jobs/run`).
- **Authentication**: `Authorization: Bearer <jwt>` (web/mobile), `X-API-Key: kvk_...` (scoped automation keys), or `HttpOnly` refresh cookie + `X-CSRF-Token` + `X-Requested-With` on `/api/v1/auth/refresh` and `/api/v1/auth/logout`.
- **Tenant Isolation**: Every tenant-scoped endpoint derives `tenant_id` strictly from the verified JWT/API key principal and binds PostgreSQL RLS via `SET LOCAL app.tenant_id`.
- **Standard Headers**: `X-API-Version`, `X-Request-ID`, `Retry-After` (on HTTP `429`), `ETag` (conditional `304` responses), and strict OWASP security headers.
- **Error Envelope**: Non-2xx responses return `{ "error": { "code": "...", "message": "...", "request_id": "...", "details": [...] } }`.

Total endpoints documented: **161** across **18** router groups.

## assets

| Method | Endpoint | Auth / Scope | Summary |
| --- | --- | --- | --- |
| `GET` | `/api/v1/assets` | Public / Signed Webhook | List active tenant assets with cursor/page pagination, filtering, sorting, and search |
| `POST` | `/api/v1/assets` | Public / Signed Webhook | Create a new technical asset inside the caller's tenant |
| `POST` | `/api/v1/assets/bulk-delete` | Public / Signed Webhook | Bulk soft-delete assets strictly within the caller's tenant and group scope |
| `POST` | `/api/v1/assets/import` | Public / Signed Webhook | Bulk import assets from a UTF-8 CSV file strictly inside the caller's tenant |
| `DELETE` | `/api/v1/assets/{asset_id}` | Public / Signed Webhook | Soft-delete an asset inside the caller's tenant |
| `GET` | `/api/v1/assets/{asset_id}` | Public / Signed Webhook | Retrieve an active asset with strict tenant and group authorization |
| `PATCH` | `/api/v1/assets/{asset_id}` | Public / Signed Webhook | Update asset fields inside the caller's tenant and append an audit diff entry |

## authentication

| Method | Endpoint | Auth / Scope | Summary |
| --- | --- | --- | --- |
| `POST` | `/api/v1/auth/change-password` | JWT / API Key | Change authenticated user's password and revoke all active device sessions |
| `POST` | `/api/v1/auth/invites/accept` | Public / Signed Webhook | Redeem a tenant onboarding invitation link and activate the initial user account |
| `POST` | `/api/v1/auth/login` | Public / Signed Webhook | Sign in with email and password (web httpOnly cookie or mobile response-body refresh token) |
| `POST` | `/api/v1/auth/logout` | Public / Signed Webhook | Revoke refresh token family, mark device session revoked, and clear httpOnly cookie for web |
| `GET` | `/api/v1/auth/me` | JWT / API Key | Return the authenticated user's profile, tenant, role, and domain/group memberships |
| `POST` | `/api/v1/auth/mfa/confirm` | JWT / API Key | Confirm TOTP enrollment with a valid 6-digit authenticator code |
| `POST` | `/api/v1/auth/mfa/enroll` | JWT / API Key | Initiate TOTP MFA enrollment and generate single-use recovery codes |
| `POST` | `/api/v1/auth/mfa/verify` | Public / Signed Webhook | Complete MFA login step using 6-digit TOTP or single-use recovery code |
| `POST` | `/api/v1/auth/oidc/pkce/exchange` | Public / Signed Webhook | Exchange an OIDC authorization code and PKCE S256 verifier for Kavach tokens |
| `POST` | `/api/v1/auth/oidc/pkce/start` | Public / Signed Webhook | Begin an OIDC Authorization Code flow with PKCE (S256) for mobile or web clients |
| `POST` | `/api/v1/auth/refresh` | Public / Signed Webhook | Rotate refresh token (web httpOnly cookie or mobile JSON body) with reuse detection |
| `GET` | `/api/v1/auth/session` | JWT / API Key | Return the current authenticated user, tenant, and roles for frontend page loads |

## collectors

| Method | Endpoint | Auth / Scope | Summary |
| --- | --- | --- | --- |
| `GET` | `/api/v1/collectors` | RBAC (analyst, auditor) | List tenant-scoped Kavach Collectors with cursor pagination and ETag support |
| `POST` | `/api/v1/collectors` | RBAC | Register a Kavach Collector and mint a one-time enrollment token (admin only) |
| `GET` | `/api/v1/collectors/alerts` | RBAC (analyst, auditor) | List active offline-collector alerts for the authenticated tenant |
| `POST` | `/api/v1/collectors/enroll` | Public / Signed Webhook | Exchange a one-time enrollment token for scoped, rotating collector credentials |
| `POST` | `/api/v1/collectors/heartbeat` | HMAC-SHA256 + Nonce | Receive signed collector heartbeat with version, host info, and disk queue depth |
| `POST` | `/api/v1/collectors/ingest/batch` | HMAC-SHA256 + Nonce | Ingest a signed, idempotent normalized findings batch from a private-network collector |
| `POST` | `/api/v1/collectors/ingest/scan` | HMAC-SHA256 + Nonce | Ingest a signed, idempotent scan file (Nessus, Trivy, Nuclei, SARIF, CSV) from a collector |
| `POST` | `/api/v1/collectors/rotate` | HMAC-SHA256 + Nonce | Rotate collector API key and HMAC signing secret with zero-downtime grace period |
| `GET` | `/api/v1/collectors/{collector_id}` | RBAC (analyst, auditor) | Retrieve a single Kavach Collector in the active tenant |
| `PATCH` | `/api/v1/collectors/{collector_id}` | RBAC | Update a Kavach Collector's config, rate limit, or mTLS pin (admin only) |
| `POST` | `/api/v1/collectors/{collector_id}/revoke` | RBAC | Revoke a Kavach Collector and immediately invalidate all credentials (admin only) |

## connectors

| Method | Endpoint | Auth / Scope | Summary |
| --- | --- | --- | --- |
| `GET` | `/api/v1/connectors` | Public / Signed Webhook | List tenant connectors with cursor pagination (credentials never returned) |
| `POST` | `/api/v1/connectors` | Public / Signed Webhook | Create a tenant-scoped connector with write-only encrypted credentials |
| `GET` | `/api/v1/connectors/alerts` | Public / Signed Webhook | List tenant-scoped connector repeated-failure and stuck-run alerts |
| `POST` | `/api/v1/connectors/alerts/{alert_id}/acknowledge` | Public / Signed Webhook | Acknowledge an open connector failure or stuck-run alert (tenant admin only) |
| `POST` | `/api/v1/connectors/generic/preview` | Public / Signed Webhook | Dry-run a safe JSONPath generic connector mapping against sample JSON or CSV data |
| `GET` | `/api/v1/connectors/mapping-templates` | Public / Signed Webhook | List tenant-scoped reusable generic connector mapping templates |
| `POST` | `/api/v1/connectors/mapping-templates` | Public / Signed Webhook | Save a tenant-scoped generic connector mapping template |
| `POST` | `/api/v1/connectors/mapping-templates/import` | Public / Signed Webhook | Import a portable credential-free generic mapping template into the active tenant |
| `DELETE` | `/api/v1/connectors/mapping-templates/{template_id}` | Public / Signed Webhook | Delete a tenant-scoped generic mapping template |
| `GET` | `/api/v1/connectors/mapping-templates/{template_id}/export` | Public / Signed Webhook | Export a tenant-scoped generic mapping template as portable JSON (strictly without credentials) |
| `POST` | `/api/v1/connectors/rotate-keys` | Public / Signed Webhook | Re-encrypt tenant connector credentials under the active ENCRYPTION_KEY |
| `GET` | `/api/v1/connectors/types` | Public / Signed Webhook | List registered connector types and read-only configuration guidance |
| `GET` | `/api/v1/connectors/{connector_id}` | Public / Signed Webhook | Get a single connector's non-secret metadata |
| `PATCH` | `/api/v1/connectors/{connector_id}` | Public / Signed Webhook | Update connector metadata, schedule, or replace write-only credentials |
| `POST` | `/api/v1/connectors/{connector_id}/disable` | Public / Signed Webhook | Disable a connector so scheduled and manual sync runs are blocked |
| `POST` | `/api/v1/connectors/{connector_id}/enable` | Public / Signed Webhook | Re-enable a previously disabled connector |
| `GET` | `/api/v1/connectors/{connector_id}/runs` | Public / Signed Webhook | List cursor-paginated sync history with counts and error summaries |
| `POST` | `/api/v1/connectors/{connector_id}/runs` | Public / Signed Webhook | Run or resume an idempotent connector sync within the serverless time budget |
| `GET` | `/api/v1/connectors/{connector_id}/runs/{run_id}` | Public / Signed Webhook | Inspect a single sync run including resumable cursor state and counts |
| `POST` | `/api/v1/connectors/{connector_id}/test` | Public / Signed Webhook | Validate read-only connector credentials without mutating vendor state |

## dashboards-and-reporting

| Method | Endpoint | Auth / Scope | Summary |
| --- | --- | --- | --- |
| `GET` | `/api/v1/dashboards/by-group` | Public / Signed Webhook | Open findings grouped by owning group (Redis-cached, keyed by tenant) |
| `GET` | `/api/v1/dashboards/connector-health` | Public / Signed Webhook | Connector and collector operational health summary (Redis-cached, keyed by tenant) |
| `GET` | `/api/v1/dashboards/metrics` | Public / Signed Webhook | Fetch Redis-cached tenant security posture and analyst operations dashboard metrics |
| `GET` | `/api/v1/dashboards/mttr` | Public / Signed Webhook | Mean Time To Remediate (MTTR) by severity (Redis-cached, keyed by tenant) |
| `GET` | `/api/v1/dashboards/open-by-severity` | Public / Signed Webhook | Open findings grouped by severity (Redis-cached, keyed by tenant) |
| `GET` | `/api/v1/dashboards/open-kev` | Public / Signed Webhook | Open CISA KEV findings summary (Redis-cached, keyed by tenant) |
| `GET` | `/api/v1/dashboards/sla` | Public / Signed Webhook | SLA compliance percentage and overdue finding count (Redis-cached, keyed by tenant) |
| `GET` | `/api/v1/dashboards/source-coverage` | Public / Signed Webhook | Asset and finding coverage by scanner/connector source (Redis-cached, keyed by tenant) |
| `GET` | `/api/v1/dashboards/top-risky-assets` | Public / Signed Webhook | Top 10 risky assets ranked by aggregate open risk score (Redis-cached, keyed by tenant) |
| `GET` | `/api/v1/dashboards/trend-90d` | Public / Signed Webhook | 90-day new vs closed findings trend (Redis-cached, keyed by tenant) |
| `GET` | `/api/v1/reports` | Public / Signed Webhook | List CSV/PDF report exports requested by the current authenticated user |
| `POST` | `/api/v1/reports` | Public / Signed Webhook | Generate a requester-only CSV or compact PDF dashboard report |
| `GET` | `/api/v1/reports/stream.csv` | Public / Signed Webhook | Stream a security posture dashboard CSV report within serverless execution limits |
| `GET` | `/api/v1/reports/{report_id}/download` | Public / Signed Webhook | Download a generated CSV or PDF report (strictly restricted to the original requester) |

## findings

| Method | Endpoint | Auth / Scope | Summary |
| --- | --- | --- | --- |
| `GET` | `/api/v1/findings` | Public / Signed Webhook | List tenant- and group-scoped findings with remediation metadata and SLA status |
| `POST` | `/api/v1/findings/bulk` | Public / Signed Webhook | Perform bulk status transition or assignment across findings |
| `GET` | `/api/v1/findings/saved-filters` | Public / Signed Webhook | List personal and shared saved filter presets for findings |
| `POST` | `/api/v1/findings/saved-filters` | Public / Signed Webhook | Save a findings filter preset |
| `DELETE` | `/api/v1/findings/saved-filters/{filter_id}` | Public / Signed Webhook | Delete a saved findings filter preset |
| `GET` | `/api/v1/findings/sla-policy` | Public / Signed Webhook | Get tenant remediation SLA windows by severity |
| `PUT` | `/api/v1/findings/sla-policy` | Public / Signed Webhook | Update tenant remediation SLA policy by severity and recompute SLA deadlines (tenant_admin) |
| `POST` | `/api/v1/findings/sweep-sla-exceptions` | Public / Signed Webhook | Run SLA approaching/breach and expired-exception auto-reopen sweep for the tenant (tenant_admin) |
| `GET` | `/api/v1/findings/{finding_id}` | Public / Signed Webhook | Get full remediation detail, timeline, sources, comments, attachments, and exceptions for a finding |
| `POST` | `/api/v1/findings/{finding_id}/assign` | Public / Signed Webhook | Assign or unassign a finding to a tenant user or group |
| `POST` | `/api/v1/findings/{finding_id}/attachments` | Public / Signed Webhook | Upload size-limited remediation evidence attachment (<= 2 MiB) |
| `GET` | `/api/v1/findings/{finding_id}/attachments/{attachment_id}/download` | Public / Signed Webhook | Download an evidence attachment with safe attachment disposition headers |
| `POST` | `/api/v1/findings/{finding_id}/comments` | Public / Signed Webhook | Post a remediation comment on a finding |
| `POST` | `/api/v1/findings/{finding_id}/exceptions` | Public / Signed Webhook | Request a time-bound risk_accepted or false_positive exception |
| `POST` | `/api/v1/findings/{finding_id}/exceptions/{exception_id}/decide` | Public / Signed Webhook | Approve or reject a finding exception (enforces 4-eyes approver != requester) |
| `POST` | `/api/v1/findings/{finding_id}/transition` | Public / Signed Webhook | Transition a finding through the server-enforced remediation state machine |

## iam

| Method | Endpoint | Auth / Scope | Summary |
| --- | --- | --- | --- |
| `GET` | `/api/v1/audit-logs` | Public / Signed Webhook | Query append-only tenant-scoped audit_logs with cursor pagination (tenant_admin and auditor only) |
| `GET` | `/api/v1/teams` | Public / Signed Webhook | List groups/teams visible to caller inside their tenant |
| `POST` | `/api/v1/teams` | Public / Signed Webhook | Create a group/team inside the caller's tenant (tenant_admin only) |
| `GET` | `/api/v1/teams/{team_id}` | Public / Signed Webhook | Retrieve a group/team with strict tenant and group object-level authorization |
| `POST` | `/api/v1/teams/{team_id}/members` | Public / Signed Webhook | Assign a tenant user to a group/team with a per-membership role (tenant_admin only) |
| `GET` | `/api/v1/users` | Public / Signed Webhook | List tenant users (tenant_admin/auditor tenant-wide; analyst/remediator group-scoped) |
| `POST` | `/api/v1/users` | Public / Signed Webhook | Create a new user inside the caller's tenant (tenant_admin only) |
| `PATCH` | `/api/v1/users/{user_id}/role` | Public / Signed Webhook | Update a user's RBAC role inside the caller's tenant (tenant_admin only) |
| `PATCH` | `/api/v1/users/{user_id}/status` | Public / Signed Webhook | Activate or deactivate a user inside the caller's tenant (tenant_admin only) |

## identity

| Method | Endpoint | Auth / Scope | Summary |
| --- | --- | --- | --- |
| `POST` | `/api/v1/identity/assets/merge` | Public / Signed Webhook | Manually merge one or more assets into a target asset with full audit logging |
| `GET` | `/api/v1/identity/assets/{asset_id}/identifiers` | Public / Signed Webhook | List canonical cross-source asset_identifiers linked to an asset |
| `POST` | `/api/v1/identity/assets/{asset_id}/split` | Public / Signed Webhook | Split selected identifiers and sources off an asset into a new distinct asset |
| `GET` | `/api/v1/identity/findings` | Public / Signed Webhook | List deduplicated findings per (asset, vulnerability) with source attribution and conflicts |
| `GET` | `/api/v1/identity/findings/{finding_id}` | Public / Signed Webhook | Inspect a single canonical finding with all finding_sources provenance and conflicts |
| `GET` | `/api/v1/identity/match-candidates` | Public / Signed Webhook | List low-confidence asset match candidates flagged for manual merge review |
| `POST` | `/api/v1/identity/match-candidates/{candidate_id}/resolve` | Public / Signed Webhook | Approve (merge) or dismiss a flagged low-confidence asset match candidate |
| `GET` | `/api/v1/identity/merge-events` | Public / Signed Webhook | List tenant-scoped asset merge and split lineage events |
| `GET` | `/api/v1/identity/source-priority` | Public / Signed Webhook | Retrieve the tenant's configured source priority order for finding deduplication |
| `PUT` | `/api/v1/identity/source-priority` | Public / Signed Webhook | Update the tenant's source priority order and re-reconcile deduplicated findings (admin only) |

## integrations

| Method | Endpoint | Auth / Scope | Summary |
| --- | --- | --- | --- |
| `GET` | `/api/v1/integrations/api-keys` | Public / Signed Webhook | List scoped automation API keys (key hashes and plaintext secrets are never exposed) |
| `POST` | `/api/v1/integrations/api-keys` | Public / Signed Webhook | Create a scoped automation API key (plaintext key returned once) |
| `POST` | `/api/v1/integrations/api-keys/{key_id}/revoke` | Public / Signed Webhook | Revoke an automation API key immediately |
| `GET` | `/api/v1/integrations/findings/{finding_id}/tickets` | Public / Signed Webhook | List Jira and ServiceNow tickets linked to a finding |
| `POST` | `/api/v1/integrations/findings/{finding_id}/tickets` | Public / Signed Webhook | Create a linked Jira issue or ServiceNow ticket from a finding |
| `GET` | `/api/v1/integrations/ticketing` | Public / Signed Webhook | List configured Jira and ServiceNow integrations (secrets are never returned) |
| `DELETE` | `/api/v1/integrations/ticketing/{provider}` | Public / Signed Webhook | Remove a configured Jira or ServiceNow integration |
| `PUT` | `/api/v1/integrations/ticketing/{provider}` | Public / Signed Webhook | Configure or update Jira / ServiceNow integration (encrypts secrets at rest) |
| `GET` | `/api/v1/integrations/webhooks` | Public / Signed Webhook | List tenant outbound webhooks (signing secrets are encrypted at rest and never returned) |
| `POST` | `/api/v1/integrations/webhooks` | Public / Signed Webhook | Create an SSRF-validated outbound HMAC-SHA256 webhook subscription |
| `DELETE` | `/api/v1/integrations/webhooks/{webhook_id}` | Public / Signed Webhook | Delete an outbound webhook subscription |
| `PATCH` | `/api/v1/integrations/webhooks/{webhook_id}` | Public / Signed Webhook | Update or rotate signing secret for an outbound webhook |
| `GET` | `/api/v1/integrations/webhooks/{webhook_id}/deliveries` | Public / Signed Webhook | Inspect recent delivery attempts and retry states for an outbound webhook |
| `POST` | `/api/v1/integrations/webhooks/{webhook_id}/deliveries/{delivery_id}/retry` | Public / Signed Webhook | Manually retry a failed or dead-lettered outbound webhook delivery |
| `POST` | `/api/v1/integrations/webhooks/{webhook_id}/test` | Public / Signed Webhook | Dispatch a signed test delivery event to an outbound webhook |

## internal

| Method | Endpoint | Auth / Scope | Summary |
| --- | --- | --- | --- |
| `POST` | `/internal/jobs/run` | HMAC-SHA256 + Nonce | Execute one time-budgeted serverless sync scheduler tick (HMAC-SHA256 + timestamp + replay nonce required) |

## notifications

| Method | Endpoint | Auth / Scope | Summary |
| --- | --- | --- | --- |
| `GET` | `/api/v1/notifications/channels` | JWT / API Key | Read tenant-wide remediation notification channels (in-app, email, Slack webhook) |
| `PUT` | `/api/v1/notifications/channels` | JWT / API Key | Update tenant remediation notification channels and encrypted Slack webhook URL (tenant_admin) |
| `POST` | `/api/v1/notifications/channels/test-slack` | JWT / API Key | Send a test alert to the configured tenant Slack incoming webhook (tenant_admin) |
| `GET` | `/api/v1/notifications/in-app` | JWT / API Key | List in-app remediation notifications for the current user |
| `POST` | `/api/v1/notifications/in-app/read-all` | JWT / API Key | Mark all visible in-app notifications as read |
| `POST` | `/api/v1/notifications/in-app/{notification_id}/read` | JWT / API Key | Mark a single in-app notification as read |
| `GET` | `/api/v1/notifications/preferences` | JWT / API Key | Retrieve notification preferences for the authenticated user |
| `PATCH` | `/api/v1/notifications/preferences` | JWT / API Key | Update notification channels, alert filters, digest cadence, and quiet hours |
| `GET` | `/api/v1/notifications/push-tokens` | JWT / API Key | List registered push notification tokens for the authenticated user |
| `POST` | `/api/v1/notifications/push-tokens` | JWT / API Key | Register or refresh a mobile/web push notification token (storage only; no sending yet) |
| `DELETE` | `/api/v1/notifications/push-tokens/{token_id}` | JWT / API Key | Remove a registered push notification token |

## probes

| Method | Endpoint | Auth / Scope | Summary |
| --- | --- | --- | --- |
| `GET` | `/health` | Public / Signed Webhook | Health probe (verifies PostgreSQL quickly) |
| `GET` | `/live` | Public / Signed Webhook | Liveness probe (zero-dependency) |
| `GET` | `/ready` | Public / Signed Webhook | Readiness probe |

## scans

| Method | Endpoint | Auth / Scope | Summary |
| --- | --- | --- | --- |
| `GET` | `/api/v1/scans` | Public / Signed Webhook | List tenant scan ingestion history with cursor/page pagination and filters |
| `POST` | `/api/v1/scans/upload` | Public / Signed Webhook | Upload and ingest a vulnerability scan report inside the caller's tenant |
| `GET` | `/api/v1/scans/{scan_id}` | Public / Signed Webhook | Retrieve scan ingestion status, counts, and error log inside the caller's tenant |
| `GET` | `/api/v1/scans/{scan_id}/findings` | Public / Signed Webhook | List deduplicated findings created or updated by a scan inside the caller's tenant |

## sessions

| Method | Endpoint | Auth / Scope | Summary |
| --- | --- | --- | --- |
| `GET` | `/api/v1/sessions` | JWT / API Key | List active or historical web and mobile device sessions |
| `POST` | `/api/v1/sessions/revoke-others` | JWT / API Key | Revoke all other active device sessions for the authenticated user |
| `DELETE` | `/api/v1/sessions/{session_id}` | JWT / API Key | Revoke a single device session, its refresh token family, and linked push tokens |

## system

| Method | Endpoint | Auth / Scope | Summary |
| --- | --- | --- | --- |
| `GET` | `/api/v1/system/organizations/{organization_id}/status` | RBAC (admin, analyst, auditor) | Tenant-scoped system status |

## tenants

| Method | Endpoint | Auth / Scope | Summary |
| --- | --- | --- | --- |
| `GET` | `/api/v1/domains` | Public / Signed Webhook | List business-unit domains visible within the caller's tenant |
| `POST` | `/api/v1/domains` | Public / Signed Webhook | Create a business-unit domain inside the caller's tenant (tenant_admin only) |
| `GET` | `/api/v1/domains/{domain_id}` | Public / Signed Webhook | Retrieve a business-unit domain inside the caller's tenant |
| `POST` | `/api/v1/domains/{domain_id}/members` | Public / Signed Webhook | Assign a tenant user to a domain with a per-membership role (tenant_admin only) |
| `GET` | `/api/v1/groups` | Public / Signed Webhook | List groups visible within the caller's tenant and domain/group scope |
| `POST` | `/api/v1/groups` | Public / Signed Webhook | Create a group inside a domain in the caller's tenant (tenant_admin only) |
| `GET` | `/api/v1/groups/{group_id}` | Public / Signed Webhook | Retrieve a group inside the caller's tenant |
| `POST` | `/api/v1/groups/{group_id}/members` | Public / Signed Webhook | Assign a tenant user to a group with a per-membership role (tenant_admin only) |
| `GET` | `/api/v1/tenants` | Public / Signed Webhook | List all tenants (platform_admin only) |
| `POST` | `/api/v1/tenants` | Public / Signed Webhook | Onboard a new tenant, default domain/group, and initial tenant_admin invite link |
| `POST` | `/api/v1/tenants/current/invites` | Public / Signed Webhook | Invite a user into the caller's own tenant using FRONTEND_URL |
| `GET` | `/api/v1/tenants/current/settings` | Public / Signed Webhook | Retrieve settings for the authenticated caller's tenant |
| `PATCH` | `/api/v1/tenants/current/settings` | Public / Signed Webhook | Update settings for the authenticated caller's tenant (tenant_admin only) |
| `POST` | `/api/v1/tenants/{tenant_id}/invites` | Public / Signed Webhook | Issue an onboarding invite link built from FRONTEND_URL (platform_admin only) |

## vulnerabilities

| Method | Endpoint | Auth / Scope | Summary |
| --- | --- | --- | --- |
| `GET` | `/api/v1/vulnerabilities` | Public / Signed Webhook | List tenant vulnerabilities enriched with NVD, CISA KEV, EPSS, and max finding risk scores |
| `GET` | `/api/v1/vulnerabilities/enrichment/status` | Public / Signed Webhook | Inspect last-sync state and cursors for NVD, CISA KEV, and FIRST EPSS enrichment feeds |
| `POST` | `/api/v1/vulnerabilities/enrichment/sync` | Public / Signed Webhook | Trigger an on-demand NVD, CISA KEV, or EPSS enrichment sync and recompute findings (tenant_admin only) |
| `GET` | `/api/v1/vulnerabilities/risk-scoring/config` | Public / Signed Webhook | Get the tenant's risk scoring weights and SLA thresholds |
| `PUT` | `/api/v1/vulnerabilities/risk-scoring/config` | Public / Signed Webhook | Update tenant risk scoring weights & SLA thresholds and recompute all findings (tenant_admin only) |
| `GET` | `/api/v1/vulnerabilities/{vulnerability_id}` | Public / Signed Webhook | Get full vulnerability detail with NVD/KEV/EPSS metadata and per-finding 0-100 risk score breakdowns |

## webhooks

| Method | Endpoint | Auth / Scope | Summary |
| --- | --- | --- | --- |
| `POST` | `/api/v1/webhooks/aws-inspector/{tenant_id}/{connector_id}` | HMAC-SHA256 + Nonce | Ingest a signed AWS EventBridge Inspector2 Finding push event |
| `POST` | `/api/v1/webhooks/generic/{tenant_id}/{connector_id}` | HMAC-SHA256 + Nonce | Ingest a signed generic connector webhook payload (single finding or batch) |
| `POST` | `/api/v1/webhooks/jira/{tenant_id}/{integration_id}` | HMAC-SHA256 + Nonce | Receive signed Jira issue status change webhook for two-way finding sync |
| `POST` | `/api/v1/webhooks/servicenow/{tenant_id}/{integration_id}` | HMAC-SHA256 + Nonce | Receive signed ServiceNow ticket status change webhook for two-way finding sync |
