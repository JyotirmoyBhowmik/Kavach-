# Secrets Rotation Runbook

Standard rotation cadence: **every 90 days** for static platform secrets, **immediately** upon suspected exposure or personnel offboarding. Generate all new secrets using a CSPRNG:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
```

Never paste secrets into Slack, tickets, git commits, or shell history (prefix sensitive shell commands with a leading space or load via file/env).

---

## 1. `ENCRYPTION_KEY` (Field-Level Credential Encryption — Zero Downtime)

Kavach encrypts connector credentials, ticketing credentials, Slack webhook URLs, and outbound webhook signing secrets using **versioned key IDs** (`<key_id>:<secret>`, e.g., `v1:<48-byte-secret>`). Zero-downtime rotation uses `ENCRYPTION_PREVIOUS_KEYS`.

### Procedure
1. **Generate a new versioned key** (incrementing the prefix, e.g., `v2`):
   ```bash
   echo "v2:$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
   ```
2. **Stage overlap in Vercel Backend Production Environment Variables**:
   - Move the current `ENCRYPTION_KEY` value (`v1:...`) into `ENCRYPTION_PREVIOUS_KEYS` (append comma-separated if rotating again).
   - Set `ENCRYPTION_KEY` to the new `v2:...` value.
3. **Redeploy Vercel Backend Production** and verify `/ready` returns `200`.
   - New writes now encrypt with `v2`; existing `v1` ciphertexts continue decrypting transparently via `ENCRYPTION_PREVIOUS_KEYS`.
4. **Re-encrypt stored rows onto `v2`** using the operational CLI:
   ```bash
   # Preview candidate rows first
   python3 backend/scripts/rotate_secrets.py rotate-encryption-key --dry-run
   # Commit re-encrypted ciphertexts onto v2
   python3 backend/scripts/rotate_secrets.py rotate-encryption-key --apply
   ```
   (Or call `POST /api/v1/connectors/rotate-credentials` per tenant via the Admin UI/API until `SELECT COUNT(*) FROM connectors WHERE credentials_key_id <> 'v2'` is `0`.)
5. **Retire old key**:
   - Once zero rows reference `v1`, remove `v1:...` from `ENCRYPTION_PREVIOUS_KEYS` in Vercel Production and redeploy.
   - Verify a connector sync succeeds end-to-end.

---

## 2. `SECRET_KEY` (JWT Access Tokens, MFA Secrets & Collector Config Signing)

> **Blast Radius Warning:** Rotating `SECRET_KEY` immediately invalidates all active 15-minute JWT access tokens and changes the Fernet key derived for `users.mfa_secret_encrypted` (unless MFA secrets are re-encrypted first). Schedule a brief maintenance notice or run the re-encryption step before cutting over.

### Procedure
1. **Set dedicated `COLLECTOR_CONFIG_SIGNING_KEY`** (if not already set) so collector config signatures remain decoupled from `SECRET_KEY`.
2. **Re-encrypt TOTP MFA secrets** (`users.mfa_secret_encrypted`) from old `SECRET_KEY` to new `SECRET_KEY` atomically:
   ```bash
   OLD_SECRET_KEY="<current>" NEW_SECRET_KEY="<new>" \
     python3 backend/scripts/rotate_secrets.py rotate-mfa-key --dry-run
   OLD_SECRET_KEY="<current>" NEW_SECRET_KEY="<new>" \
     python3 backend/scripts/rotate_secrets.py rotate-mfa-key --apply
   ```
   - *Emergency compromise fallback:* If you must rotate immediately without re-encrypting, set `mfa_enrollment_required = true, mfa_enabled = false, mfa_secret_encrypted = NULL` so users re-enroll TOTP on next login.
3. **Update `SECRET_KEY` in Vercel Production** (minimum 48 random URL-safe chars) and trigger **Production Redeploy**.
4. **Revoke active refresh tokens** (mandatory on suspected compromise; optional on routine rotation):
   ```sql
   SET app.bypass_rls = 'on';
   UPDATE refresh_tokens SET revoked_at = NOW() WHERE revoked_at IS NULL;
   ```
5. **Verify**: Sign in with password + TOTP MFA on production and confirm `/api/v1/auth/me` and `/api/v1/auth/refresh` succeed.

---

## 3. `INTERNAL_JOB_SECRET` (Serverless Scheduler `/internal/jobs/run`)

Used for HMAC-SHA256 request signing between `.github/workflows/sync-scheduler.yml` and `POST /internal/jobs/run`.

### Procedure
1. Generate a new 48-byte URL-safe secret.
2. **Pause or wait between 15-minute scheduler ticks** (`:00`, `:15`, `:30`, `:45` UTC) so no run is mid-flight.
3. Update `INTERNAL_JOB_SECRET` in **Vercel Backend Production** and trigger **Production Redeploy**.
4. Immediately update `INTERNAL_JOB_SECRET` in **GitHub Repository → Settings → Secrets and variables → Actions**.
5. Manually trigger `.github/workflows/sync-scheduler.yml` via `workflow_dispatch` and confirm HTTP `200` (not `401`/`403`) in the Action logs.

---

## 4. Database Passwords (`kavach_app` and `neondb_owner`)

Kavach separates runtime (`kavach_app`, `NOBYPASSRLS`) from migrations/backups (`neondb_owner` / `kavach_backup`). Rotate them independently:

### Rotating `kavach_app` (Runtime Application Role)
1. **Zero-downtime dual-role swap (recommended)** or quick Neon password reset (< 30s blip):
   - *Zero-downtime*: Create `kavach_app_v2` with identical `NOBYPASSRLS` privileges and table `GRANT`s, update `DATABASE_URL` in Vercel Production to `kavach_app_v2`, redeploy, verify `/health`, then `REVOKE ALL` and `DROP ROLE kavach_app` (or swap back on next cycle).
   - *Fast reset*: In Neon Console → **Roles → `kavach_app` → Reset password**, copy the new pooled connection string (`-pooler...sslmode=require`), update `DATABASE_URL` in Vercel Production, and redeploy immediately.
2. Verify `GET /health` and `GET /ready` return HTTP `200`.

### Rotating `neondb_owner` / `PROD_BACKUP_DATABASE_URL`
1. Reset the role password in Neon Console.
2. Update `PROD_MIGRATION_DATABASE_URL` and `PROD_BACKUP_DATABASE_URL` in **GitHub Actions Secrets** (use direct non-pooled Neon URI with `sslmode=require`).
3. Verify by triggering `nightly-db-backup.yml` via `workflow_dispatch` (`run_restore_drill=false`) and confirming backup upload succeeds.

---

## 5. Vendor & Third-Party Keys

| Secret / Credential | Where Stored | Rotation Steps | Verification |
| --- | --- | --- | --- |
| **Upstash `REDIS_URL`** | Vercel Backend Env | Upstash Console → Reset password (or create new DB + swap URL) → update `REDIS_URL` in Vercel → redeploy | `GET /ready` shows `redis: ok` |
| **Vercel `VERCEL_TOKEN`** | GitHub Actions Secrets | Vercel Account Settings → Tokens → Create scoped token → update GitHub secret → revoke old token | Re-run CI deploy |
| **Neon `NEON_API_KEY`** | GitHub Actions Secrets | Neon Account Settings → API Keys → Create new key → update GitHub secret → delete old key | Open test PR to verify branch action |
| **Sentry `SENTRY_DSN`** | Vercel Backend/Frontend Env | Sentry Project → Client Keys (DSN) → Create new key → update Vercel → redeploy → disable old key | Trigger test exception in staging |
| **Cloudflare R2 / S3 Backup Keys** | GitHub Actions (`backup-writer`, `backup-restore-drill`) | Create new bucket-scoped R2 API token → update GitHub env secrets → delete old token | Run `nightly-db-backup.yml` manually |
| **Backup `age` Keypair** | Offline Vault + GitHub Env | Generate new `age-keygen` pair → update `BACKUP_AGE_PUBLIC_KEY` (and `BACKUP_AGE_PRIVATE_KEY` in `backup-restore-drill`) → archive old private key until 30-day old dumps expire | Run `verify-latest` drill |
| **Platform `NVD_API_KEY` / `SMTP_PASSWORD` / `AWS_SECRET_ACCESS_KEY`** | Vercel Backend / AWS Secrets Manager | Rotate at provider (NVD / SMTP relay / AWS IAM new access key) → update secret → redeploy → deactivate old key | Trigger enrichment / test email / AWS connector test |
| **`TRUSTED_MTLS_PROXY_SECRET`** | AWS Secrets Manager + CloudFront Origin Header | Generate ≥32-byte random secret → update both Secrets Manager and CloudFront custom header (`X-Kavach-Proxy-Secret`) → force ECS reload | Verify `/agent/v1/heartbeat` and `/collectors/heartbeat` return 200 |
| **`METRICS_AUTH_TOKEN`** | AWS Secrets Manager + Prometheus secret file | Generate ≥32-byte token → update Secrets Manager → reload ECS → update Prometheus `credentials_file` | Verify `GET /metrics` returns 200 with new token and 403 with old |
| **`AGENT_CONFIG_SIGNING_KEY` / `COLLECTOR_CONFIG_SIGNING_KEY`** | AWS Secrets Manager | Rotate on planned 180-day window (or immediately on compromise); redeploy API so next poll serves re-signed envelopes | Verify agent/collector config poll verifies signature |
| **`AGENT_RELEASE_SIGNING_PRIVATE_KEY`** | Offline HSM / GitHub `agent-release` env ONLY | Generate new Ed25519 keypair with new `<kid>` → append public key to `AGENT_RELEASE_SIGNING_PUBLIC_KEYS` → roll out fleet → sign future releases with new `<kid>` → retire old pubkey | Verify agent auto-update manifest signature check passes |
| **Tenant Connector / Jira / ServiceNow / Slack Secrets** | Encrypted in Postgres (`ENCRYPTION_KEY`) | Rotate at vendor portal → update in Kavach **Connectors** or **Integrations** Admin UI → click **Test Connection** → revoke old vendor key | Connector test & manual sync pass |
