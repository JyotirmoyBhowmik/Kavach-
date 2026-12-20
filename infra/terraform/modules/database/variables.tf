variable "name_prefix" {
  description = "Resource naming prefix including environment."
  type        = string
}

variable "subnet_ids" {
  description = "Isolated subnet IDs for the RDS DB subnet group."
  type        = list(string)
}

variable "security_group_id" {
  description = "Security group restricting PostgreSQL port 5432 to ECS tasks."
  type        = string
}

variable "kms_key_arn" {
  description = "KMS CMK ARN for encryption at rest and Performance Insights."
  type        = string
}

variable "engine_version" {
  description = "PostgreSQL major/minor version."
  type        = string
  default     = "16.4"
}

variable "instance_class" {
  description = "Paid RDS instance class (e.g. db.t4g.small staging, db.r6g.large prod)."
  type        = string
}

variable "allocated_storage" {
  description = "Initial gp3 storage in GiB."
  type        = number
  default     = 50
}

variable "max_allocated_storage" {
  description = "Storage autoscaling ceiling in GiB."
  type        = number
  default     = 200
}

variable "multi_az" {
  description = "Enable Multi-AZ standby failover (true in production)."
  type        = bool
  default     = false
}

variable "backup_retention_period" {
  description = "Automated PITR backup retention in days (14 staging, 35 production)."
  type        = number
  default     = 14
}

variable "deletion_protection" {
  description = "Block accidental DB deletion (true in production)."
  type        = bool
  default     = true
}

variable "skip_final_snapshot" {
  description = "Skip final snapshot on destroy (must be false in production)."
  type        = bool
  default     = false
}

variable "database_name" {
  description = "Initial PostgreSQL database name."
  type        = string
  default     = "kavach"
}

variable "master_username" {
  description = "Master/DDL username (application runtime must use separate kavach_app NOBYPASSRLS role)."
  type        = string
  default     = "kavach_owner"
}

variable "performance_insights_enabled" {
  description = "Enable RDS Performance Insights."
  type        = bool
  default     = true
}

variable "tags" {
  description = "Common tags applied to database resources."
  type        = map(string)
  default     = {}
}
