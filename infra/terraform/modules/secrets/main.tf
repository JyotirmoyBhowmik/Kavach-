# Dedicated KMS CMK per environment (never shared between staging and production).
resource "aws_kms_key" "env" {
  description             = "Kavach ${var.name_prefix} encryption key for RDS, Redis, Secrets Manager, and logs"
  enable_key_rotation     = true
  deletion_window_in_days = var.kms_deletion_window_days
  tags                    = merge(var.tags, { Name = "${var.name_prefix}-cmk" })
}

resource "aws_kms_alias" "env" {
  name          = "alias/${var.name_prefix}-cmk"
  target_key_id = aws_kms_key.env.key_id
}

# Secret containers ONLY — values are populated out-of-band via AWS CLI / Vault / CI
# so plaintext credentials never enter Terraform state or source control.
locals {
  runtime_secret_names = toset([
    "secret-key",
    "encryption-key",
    "encryption-previous-keys",
    "database-app-url",
    "redis-url",
    "internal-job-secret",
    "trusted-mtls-proxy-secret",
    "collector-config-signing-key",
    "agent-config-signing-key",
    "nvd-api-key",
    "smtp-username",
    "smtp-password",
    "sentry-dsn",
  ])

  migration_secret_names = toset([
    "migration-database-url",
  ])
}

resource "aws_secretsmanager_secret" "runtime" {
  for_each                = local.runtime_secret_names
  name                    = "${var.name_prefix}/${each.key}"
  description             = "Kavach runtime secret (${each.key}) for ${var.name_prefix}"
  kms_key_id              = aws_kms_key.env.arn
  recovery_window_in_days = var.recovery_window_in_days

  tags = merge(var.tags, {
    Name  = "${var.name_prefix}-${each.key}"
    Scope = "runtime"
  })
}

resource "aws_secretsmanager_secret" "migration" {
  for_each                = local.migration_secret_names
  name                    = "${var.name_prefix}/${each.key}"
  description             = "Kavach DDL migration secret (${each.key}) for ${var.name_prefix} (migrations task ONLY)"
  kms_key_id              = aws_kms_key.env.arn
  recovery_window_in_days = var.recovery_window_in_days

  tags = merge(var.tags, {
    Name  = "${var.name_prefix}-${each.key}"
    Scope = "migration-only"
  })
}

# Separate secret for CloudFront -> ALB origin verification header (X-Kavach-Proxy-Secret)
# and Redis auth token.
resource "aws_secretsmanager_secret" "redis_auth_token" {
  name                    = "${var.name_prefix}/redis-auth-token"
  description             = "ElastiCache Redis AUTH token for ${var.name_prefix}"
  kms_key_id              = aws_kms_key.env.arn
  recovery_window_in_days = var.recovery_window_in_days
  tags                    = merge(var.tags, { Name = "${var.name_prefix}-redis-auth-token" })
}

# Least-privilege IAM policy: runtime ECS execution role can read runtime secrets ONLY
# (explicitly CANNOT read migration-database-url).
resource "aws_iam_policy" "read_runtime_secrets" {
  name        = "${var.name_prefix}-read-runtime-secrets"
  description = "Allow ECS runtime services to read runtime Secrets Manager secrets only."
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = [for s in aws_secretsmanager_secret.runtime : s.arn]
      },
      {
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = [aws_kms_key.env.arn]
        Condition = {
          StringEquals = {
            "kms:ViaService" = "secretsmanager.*.amazonaws.com"
          }
        }
      }
    ]
  })
  tags = var.tags
}

# Dedicated IAM policy: migrations one-shot task execution role can read migration-database-url.
resource "aws_iam_policy" "read_migration_secrets" {
  name        = "${var.name_prefix}-read-migration-secrets"
  description = "Allow one-shot migration ECS task to read DDL migration secret."
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = [for s in aws_secretsmanager_secret.migration : s.arn]
      },
      {
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = [aws_kms_key.env.arn]
        Condition = {
          StringEquals = {
            "kms:ViaService" = "secretsmanager.*.amazonaws.com"
          }
        }
      }
    ]
  })
  tags = var.tags
}
