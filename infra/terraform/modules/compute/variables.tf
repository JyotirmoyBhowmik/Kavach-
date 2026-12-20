variable "name_prefix" {
  description = "Resource naming prefix including environment."
  type        = string
}

variable "environment" {
  description = "Environment label (staging or production)."
  type        = string
}

variable "vpc_id" {
  description = "VPC ID."
  type        = string
}

variable "public_subnet_ids" {
  description = "Public subnet IDs for the ALB."
  type        = list(string)
}

variable "private_subnet_ids" {
  description = "Private subnet IDs for ECS Fargate tasks."
  type        = list(string)
}

variable "alb_security_group_id" {
  description = "ALB security group ID."
  type        = string
}

variable "ecs_security_group_id" {
  description = "ECS task security group ID."
  type        = string
}

variable "alb_acm_certificate_arn" {
  description = "Regional ACM certificate ARN for ALB HTTPS listener."
  type        = string
}

variable "kms_key_arn" {
  description = "KMS CMK ARN for ECR and CloudWatch log encryption."
  type        = string
}

variable "runtime_secret_arns" {
  description = "Map of runtime Secrets Manager secret ARNs."
  type        = map(string)
}

variable "migration_secret_arns" {
  description = "Map of migration-only Secrets Manager secret ARNs."
  type        = map(string)
}

variable "read_runtime_secrets_policy_arn" {
  description = "IAM policy ARN granting read access to runtime secrets only."
  type        = string
}

variable "read_migration_secrets_policy_arn" {
  description = "IAM policy ARN granting read access to DDL migration secrets."
  type        = string
}

variable "image_tag" {
  description = "Immutable container image tag deployed to ECS services."
  type        = string
  default     = "initial"
}

variable "app_port" {
  description = "Container port exposed by FastAPI."
  type        = number
  default     = 8000
}

variable "cors_origins" {
  description = "Comma-separated HTTPS CORS origins."
  type        = string
}

variable "frontend_url" {
  description = "Public HTTPS frontend URL."
  type        = string
}

variable "api_base_url" {
  description = "Public HTTPS API origin URL used by scheduler loop."
  type        = string
}

variable "jobs_mode" {
  description = "Job execution mode (inline or celery)."
  type        = string
  default     = "inline"
}

variable "api_cpu" {
  description = "Fargate CPU units for API task (256, 512, 1024, ...)."
  type        = number
  default     = 512
}

variable "api_memory" {
  description = "Fargate memory (MiB) for API task."
  type        = number
  default     = 1024
}

variable "api_min_capacity" {
  description = "Minimum API task count."
  type        = number
  default     = 2
}

variable "api_max_capacity" {
  description = "Maximum API task count."
  type        = number
  default     = 10
}

variable "worker_cpu" {
  description = "Fargate CPU units for worker task."
  type        = number
  default     = 512
}

variable "worker_memory" {
  description = "Fargate memory (MiB) for worker task."
  type        = number
  default     = 1024
}

variable "worker_min_capacity" {
  description = "Minimum worker task count."
  type        = number
  default     = 1
}

variable "worker_max_capacity" {
  description = "Maximum worker task count."
  type        = number
  default     = 6
}

variable "log_retention_days" {
  description = "CloudWatch log retention in days (30 staging, 90+ production)."
  type        = number
  default     = 90
}

variable "enable_execute_command" {
  description = "Allow ECS Exec interactive shells (keep false in production)."
  type        = bool
  default     = false
}

variable "aws_sts_region" {
  description = "AWS region for cross-account STS assume role."
  type        = string
  default     = "ap-southeast-1"
}

variable "agent_release_public_keys" {
  description = "Comma-separated Ed25519 public keys (<kid>:<base64url_pubkey>) for agent release verification."
  type        = string
  default     = ""
}

variable "agent_release_allowed_hosts" {
  description = "Comma-separated HTTPS download host allowlist for agent updates."
  type        = string
  default     = "github.com,objects.githubusercontent.com"
}

variable "tags" {
  description = "Common tags applied to compute resources."
  type        = map(string)
  default     = {}
}
