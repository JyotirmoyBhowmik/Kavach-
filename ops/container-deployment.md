# Container Deployment & Zero-Downtime Autoscaling Blueprint

Move API, background workers, and scheduler from serverless to autoscaled containers:

- **API (`kavach-api`)**: stateless FastAPI container behind load balancer, HPA 2–20 replicas (CPU > 65% or p95 > 400ms).
- **Workers (`kavach-worker`)**: queue consumers sharded across 16 tenant partitions (`assign_tenant_shard`), fair round-robin drain (`FairTenantScheduler`).
- **Scheduler (`kavach-scheduler`)**: single-leader instance using PostgreSQL advisory locks.
- **Database**: Primary PostgreSQL 16 (writes + RLS) + Read Replica (`READ_DATABASE_URL`) for dashboards, exports, and reporting.
- **Zero-Downtime Migrations (Expand / Contract)**:
  1. **Expand**: add nullable columns / new tables / concurrent indexes.
  2. **Deploy**: roll out new containers supporting both old and new schemas.
  3. **Backfill**: run resumable batched backfill job.
  4. **Contract**: drop legacy columns only in a subsequent release.

## EXPLAIN Verification (Run in Staging with 5M Findings)

```sql
EXPLAIN (ANALYZE, BUFFERS)
SELECT id, status, risk_score
FROM findings
WHERE tenant_id = '<tenant-uuid>' AND status = 'open'
ORDER BY risk_score DESC
LIMIT 50;
```
Expected plan after migration `0042`: Index Scan using `ix_findings_tenant_status_risk`.
