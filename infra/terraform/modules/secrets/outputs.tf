output "kms_key_arn" {
  value = aws_kms_key.env.arn
}

output "runtime_secret_arns" {
  value = { for k, s in aws_secretsmanager_secret.runtime : k => s.arn }
}

output "migration_secret_arns" {
  value = { for k, s in aws_secretsmanager_secret.migration : k => s.arn }
}

output "redis_auth_token_secret_arn" {
  value = aws_secretsmanager_secret.redis_auth_token.arn
}

output "read_runtime_secrets_policy_arn" {
  value = aws_iam_policy.read_runtime_secrets.arn
}

output "read_migration_secrets_policy_arn" {
  value = aws_iam_policy.read_migration_secrets.arn
}
