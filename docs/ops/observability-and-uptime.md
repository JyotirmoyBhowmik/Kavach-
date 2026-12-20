# Observability, Structured Logging, Sentry & Uptime Monitoring (Free Tier)

Kavach VMS is instrumented for zero-cost production observability on **Vercel Hobby + Neon Free + Upstash Free + Sentry Developer + Better Stack / UptimeRobot Free**.

---

## 1. Health, Liveness & Readiness Endpoints

All probe endpoints emit `Cache-Control: no-store` and never expose secrets, connection strings, or internal hostnames.

| Endpoint | Checks Performed | HTTP 200 Meaning | HTTP 503 Meaning | Intended Caller |
| --- | --- | --- | --- | --- |
| `GET /live` | Process alive only (zero DB/Redis I/O) | FastAPI worker responsive; returns `service`, `version`, `release`, `uptime_seconds` | Worker/runtime crash | High-frequency uptime ping (does **not** wake Neon compute) |
| `GET /health` | Bounded `SELECT 1` against Neon PostgreSQL (`READINESS_TIMEOUT_SECONDS=2.0`) | API + Postgres healthy (stays 200 even if Redis is briefly unreachable) | Postgres unreachable or timed out | Primary availability monitor & post-deploy smoke test |
| `GET /ready` | Concurrent `SELECT 1` (Postgres) + `PING` (Upstash Redis) | Both Postgres and Redis ready (`status: "ready"`) | Postgres or Redis degraded (`status: "degraded"`) | Full dependency check & incident triage |
| `GET /api/v1/system/organizations/{id}/status` | Authenticated tenant-scoped readiness (RBAC: `admin`, `analyst`, `auditor`) | Returns non-raising readiness snapshot | 401/403 if unauthorized | Authenticated admin diagnostics |

---

## 2. Structured JSON Logging

Configured in `backend/app/core/logging.py` (`JsonLogFormatter` + `ContextFilter`):

- Every log line is emitted to `stdout` as single-line JSON (ingested automatically by Vercel Runtime Logs):
  ```json
  {
    "timestamp": "2026-12-15T03:35:00.123456+00:00",
    "level": "INFO",
    "service": "Kavach",
    "environment": "production",
    "logger": "kavach.http",
    "message": "HTTP request completed",
    "request_id": "7f3a1c8e-...",
    "tenant_id": "2c8b9e10-...",
    "actor_id": "9a1f20b1-...",
    "method": "GET",
    "path": "/api/v1/findings",
    "status_code": 200,
    "duration_ms": 18.42
  }
  ```
- **Automatic Redaction**: `scrub_sensitive_value()` recursively redacts keys containing `password`, `secret`, `token`, `authorization`, `cookie`, `api_key`, `private_key`, `dsn`, `database_url`, `redis_url`, and regex-scrubs `Bearer ...`, `kvk_...`, and `postgresql://user:pass@` URIs.
- **Free-Tier Log Retention Note**: Vercel Hobby retains runtime logs for **1 hour** (non-persistent). For searchable 30-day retention, configure a free **Better Stack Logs** or **Axiom** log drain (requires Vercel Pro for native Log Drains, or rely on Sentry for error events + PostgreSQL `audit_logs` for immutable security/audit trails on Hobby).

---

## 3. Sentry Integration (Sentry Developer Free Tier)

Sentry is wired in `backend/app/core/observability.py` and initialized automatically in `create_app()` whenever `SENTRY_DSN` is set.

### Free-Tier Quota Discipline (5,000 errors / 10,000 performance units per month)
1. **Expected 4xx filtering**: `sanitize_sentry_event()` drops expected HTTP `400`, `401`, `403`, `404`, `405`, `422`, and `429` exceptions so credential-stuffing or scanner bots never exhaust monthly quota.
2. **Low trace sampling**: Default `SENTRY_TRACES_SAMPLE_RATE=0.05` (5% of requests) and `SENTRY_PROFILES_SAMPLE_RATE=0.0`.
3. **Strict PII & secret scrubbing**: `send_default_pii=False`, sensitive headers (`Authorization`, `Cookie`, `X-API-Key`, `X-CSRF-Token`, webhook HMAC headers) are replaced with `[REDACTED]`, and user email/IP fields are stripped—only opaque `user.id`, `tenant_id`, and `request_id` tags are attached.

### Setup Steps
1. Create a Sentry project (Platform: **FastAPI**) on the free **Developer** plan.
2. Copy the DSN into Vercel Backend Project → **Settings → Environment Variables**:
   - `SENTRY_DSN` = `https://<key>@o<org>.ingest.sentry.io/<project>` (Production & Preview)
   - `SENTRY_ENVIRONMENT` = `production` (Production) / `staging` (Preview)
   - `SENTRY_TRACES_SAMPLE_RATE` = `0.05`
3. In Sentry → **Alerts**, create two alert rules routed to Slack/email:
   - **New Unhandled 5xx Issue** (immediate alert).
   - **Error Spike**: > 10 events in 5 minutes (immediate alert).

---

## 4. Uptime Monitoring Instructions (Free Tier)

Use **UptimeRobot Free** (50 monitors, 5-minute interval) or **Better Stack Uptime Free** (10 monitors, 3-minute interval + free status page).

### Recommended Monitor Configuration

> **Important Neon Free-Tier Compute Budget Tip:** Neon Free provides **100 CU-hours/month** (with automatic scale-to-zero after 5 minutes of inactivity). Polling `/health` every 60 seconds keeps Neon awake 24/7 (~180 CU-hours/month at 0.25 CU), which will **exhaust** Neon Free compute! Use the staggered cadence below:

| Monitor Name | URL | Interval | Expected Status & Body | Timeout | Alert After |
| --- | --- | --- | --- | --- | --- |
| **API Liveness** | `https://api.<domain>/live` | **Every 5 min** | `200` + JSON contains `"status":"ok"` | 10 s | 2 consecutive failures |
| **API + DB Health** | `https://api.<domain>/health` | **Every 15 min** (allows Neon auto-suspend between checks!) | `200` + `"status":"ok"` | 15 s (covers cold wake) | 2 consecutive failures |
| **Full Readiness (DB+Redis)** | `https://api.<domain>/ready` | **Every 30 min** | `200` + `"status":"ready"` | 15 s | 2 consecutive failures |
| **Frontend Availability** | `https://<domain>/` | **Every 5 min** | `200` + contains `<title>Kavach` | 10 s | 2 consecutive failures |
| **TLS Certificate Expiry** | `https://api.<domain>` & `https://<domain>` | Daily | Valid cert > 14 days remaining | — | 14 days before expiry |

### Alert Routing
1. Connect UptimeRobot / Better Stack to your **#kavach-ops** Slack channel and on-call email.
2. Configure a **Heartbeat / Dead-Man's Switch** monitor (Better Stack Heartbeat or Healthchecks.io free tier) pinged at the end of `.github/workflows/nightly-db-backup.yml` (expected every 24h, grace 2h) so a silently disabled backup cron alerts immediately.

---

## 5. Production Observability Stack (Prometheus, Tracing, Grafana & Alerts)

### Prometheus Metrics (`GET /metrics`)
- Served by `backend/app/api/metrics.py` using the thread-safe, bounded-cardinality registry in `backend/app/core/metrics.py`.
- Protected via constant-time token verification (`METRICS_AUTH_TOKEN` via `Authorization: Bearer <token>` or `X-Metrics-Token`). Fails closed in production (`503` if unset, `403` if invalid).
- Key metrics: `kavach_http_requests_total`, `kavach_http_request_duration_seconds`, `kavach_ingest_events_total`, `kavach_ingest_lag_seconds`, `kavach_matching_runs_total`, `kavach_matching_duration_seconds`, `kavach_matching_findings_processed_total`, `kavach_sync_runs_total`, `kavach_queue_depth`, `kavach_agents_total`, `kavach_agents_online`, `kavach_agents_offline`, `kavach_db_pool_size`, `kavach_db_pool_checked_out`, and `kavach_tls_cert_expiry_seconds`.

### Distributed Tracing
- `backend/app/core/tracing.py` validates and propagates W3C `traceparent` headers on every request, attaching `trace_id` and `span_id` to structured JSON logs, response headers, and Sentry tags.
- Set `OTEL_EXPORTER_OTLP_ENDPOINT` (and install OpenTelemetry exporter packages) to export full OTLP traces to Tempo, Jaeger, Honeycomb, Datadog, or Grafana Cloud.

### Dashboards & Alert Rules
- **Grafana dashboards** (`infra/monitoring/grafana/dashboards/`):
  - `api-health.json` — uptime, RPS, 5xx rate, p50/p95/p99 latency, DB pool saturation, slowest routes.
  - `ingest-pipeline.json` — throughput and lag p95 by kind, deduplicated/replayed rates, queue depth, 413/429 rejections.
  - `matching-engine.json` — matching runs/min, p95 duration, findings processed, connector & KB sync failures.
  - `agent-fleet.json` — total/online/offline agents, endpoint p95 latency, TLS and agent CA expiry countdown.
- **Prometheus alerts** (`infra/monitoring/prometheus/alerts.yml`) + **Alertmanager routing** (`infra/monitoring/alertmanager/alertmanager.yml`):
  - API error rate (`>1%` SEV-2, `>5%` SEV-1) & latency p95 (`>500ms` SEV-3)
  - Ingest lag (`>30s` SEV-2, `>120s` SEV-1)
  - Connector sync & matching failures (SEV-2)
  - Bulk offline agents (`>10%` drop in 10m SEV-2, `>25%` SEV-1)
  - Queue depth (`>500` SEV-2, `>2000` SEV-1)
  - Database pool saturation (`>80%` SEV-2, `>95%` SEV-1) & Postgres down (SEV-1)
  - Certificate expiry (`<30d` SEV-3, `<14d` SEV-1, agent mTLS `<14d` SEV-2)
