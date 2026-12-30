# Kavach Service Level Objectives (SLOs) & Disaster Recovery Runbook

## SLO Targets & Error Budgets

| Service Objective | Target | Window | Error Budget | Alert Burn Trigger |
| --- | --- | --- | --- | --- |
| API Availability | `99.9%` | 30d | `43.2 min` | > 2x burn rate (1h) |
| Agent Ingest Lag (p95) | `< 30s` | 24h | `0.1%` delayed | > 60s for 10m |
| Vulnerability Matching Latency (p95) | `< 5m` | 24h | `1%` delayed | > 10m for 15m |
| Report Generation Latency (p95) | `< 60s` | 24h | `1%` delayed | > 120s for 10m |

## Disaster-Recovery Targets (Awaiting Live Rehearsal Measurement)
- **Target RPO**: `<= 5 minutes` (continuous WAL / PITR backup on PostgreSQL 16 / Neon).
- **Target RTO**: `<= 30 minutes` (restore to new branch/instance + point API env + smoke verify).
- **Measured RPO / RTO**: `awaiting_live_rehearsal` — do not record estimates as measured facts.

## DR Rehearsal Procedure
1. Create a fresh restore branch/instance from the latest PITR timestamp.
2. Verify `alembic current` matches head (`0042_scale_indexes_and_rollups`).
3. Run `pytest -m pg` against the restored database as non-owner `kavach_app`.
4. Verify `/healthz` and `/readyz` on staging API pointing at the restored DB.
5. Record exact elapsed **RPO** and **RTO** timestamps in the audit log.
