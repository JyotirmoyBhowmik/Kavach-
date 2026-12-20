variable "name_prefix" {
  description = "Resource naming prefix including environment."
  type        = string
}

variable "subnet_ids" {
  description = "Isolated subnet IDs for the ElastiCache subnet group."
  type        = list(string)
}

variable "security_group_id" {
  description = "Security group restricting Redis TLS port 6379 to ECS tasks."
  type        = string
}

variable "kms_key_arn" {
  description = "KMS CMK ARN for encryption at rest."
  type        = string
}

variable "auth_token_secret_arn" {
  description = "Secrets Manager secret ARN where the generated Redis AUTH token is stored."
  type        = string
}

variable "node_type" {
  description = "ElastiCache node type (e.g. cache.t4g.small staging, cache.t4g.medium prod)."
  type        = string
}

variable "num_cache_clusters" {
  description = "Number of cache nodes (1 for staging, 2+ for Multi-AZ failover in prod)."
  type        = number
  default     = 1
}

variable "automatic_failover_enabled" {
  description = "Enable Multi-AZ automatic failover (requires num_cache_clusters >= 2)."
  type        = bool
  default     = false
}

variable "multi_az_enabled" {
  description = "Spread replicas across multiple AZs (requires automatic_failover_enabled = true)."
  type        = bool
  default     = false
}

variable "snapshot_retention_limit" {
  description = "Number of daily Redis snapshots to retain."
  type        = number
  default     = 7
}

variable "engine_version" {
  description = "Redis engine version."
  type        = string
  default     = "7.1"
}

variable "tags" {
  description = "Common tags applied to Redis resources."
  type        = map(string)
  default     = {}
}
