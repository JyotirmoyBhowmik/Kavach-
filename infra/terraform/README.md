# Kavach Terraform Infrastructure

Production and staging infrastructure for Kavach (AWS ECS Fargate, RDS PostgreSQL 16 with PITR, ElastiCache Redis 7, CloudFront + AWS WAFv2, Secrets Manager + KMS). See [`docs/infrastructure.md`](../../docs/infrastructure.md) for architecture decisions, cost estimates, zero-downtime deployment design, and the full configuration checklist.

## Layout

```text
infra/terraform/
├── modules/
│   ├── networking/   # VPC, public/private/isolated subnets, NAT, SGs, flow logs, VPC endpoints
│   ├── secrets/      # Per-env KMS CMK, Secrets Manager containers, least-privilege IAM policies
│   ├── database/     # RDS PostgreSQL 16 (gp3, Multi-AZ prod, PITR, forced TLS, KMS)
│   ├── redis/        # ElastiCache Redis 7 (TLS, KMS, AUTH token, Multi-AZ failover prod)
│   ├── compute/      # ECR, ECS Fargate (api, worker, scheduler, migrations), ALB, autoscaling
│   └── waf_cdn/      # CloudFront + AWS WAFv2 (CRS, SQLi, IP Reputation, rate limits, headers)
└── environments/
    ├── staging/      # Isolated staging account/VPC (10.20.0.0/16), single-AZ paid DB, 14d PITR
    └── production/   # Isolated production account/VPC (10.10.0.0/16), Multi-AZ DB/Redis, 35d PITR
```

## Bootstrap Prerequisites

1. **Separate AWS accounts** (strongly recommended) or distinct IAM boundaries for `staging` and `production`.
2. Create an encrypted **S3 state bucket** (versioning enabled, public access blocked, SSE-KMS) and a **DynamoDB lock table** per environment.
3. Request **ACM certificates** covering your API domain:
   - One in the primary region (`ap-southeast-1`) for the ALB.
   - One in `us-east-1` for CloudFront.
4. Copy `terraform.tfvars.example` to `terraform.tfvars` (git-ignored) and fill in non-secret domain/certificate values.
5. Export the origin proxy header secret **out-of-band** (never commit it):
   ```bash
   export TF_VAR_origin_proxy_secret="$(openssl rand -base64 36)"
   ```

## Apply Workflow

```bash
cd infra/terraform/environments/staging # or production
terraform init -backend-config="bucket=<your-tfstate-bucket>"
terraform fmt -check -recursive ../../
terraform validate
terraform plan -out=tfplan
terraform apply tfplan
```

## Post-Apply Secret Population (Required Before First Deploy)

Terraform intentionally creates **empty secret containers** so credentials never enter source control or Terraform outputs. Populate each secret in AWS Secrets Manager (`kavach-staging/*` or `kavach-prod/*`):

- `secret-key` (`python3 -c "import secrets; print(secrets.token_urlsafe(48))"`)
- `encryption-key` (`k1:<48-byte-secret>`)
- `encryption-previous-keys` (empty string initially)
- `database-app-url` (`postgresql://kavach_app:<password>@<rds_endpoint>:5432/kavach?sslmode=require` — create the `kavach_app` `NOBYPASSRLS` role first!)
- `migration-database-url` (`postgresql://kavach_owner:<master_secret>@<rds_endpoint>:5432/kavach?sslmode=require`)
- `redis-url` (`rediss://:<redis_auth_token>@<redis_primary_endpoint>:6379/0`)
- `internal-job-secret` (`>= 32` random bytes)
- `trusted-mtls-proxy-secret` (must match `TF_VAR_origin_proxy_secret` sent by CloudFront)
- `collector-config-signing-key`, `agent-config-signing-key`, `nvd-api-key`, `smtp-username`, `smtp-password`, `sentry-dsn`

> **Security Note:** Never store `AGENT_RELEASE_SIGNING_PRIVATE_KEY` in Secrets Manager for the API runtime; keep it offline in CI (`agent-release` environment) only.
