variable "name_prefix" {
  description = "Resource naming prefix including environment (e.g. kavach-staging, kavach-prod)."
  type        = string
}

variable "kms_deletion_window_days" {
  description = "Waiting period in days before KMS CMK deletion."
  type        = number
  default     = 30
}

variable "recovery_window_in_days" {
  description = "Secrets Manager recovery window in days (0 for ephemeral, 30 for production)."
  type        = number
  default     = 30
}

variable "tags" {
  description = "Common tags applied to KMS and Secrets Manager resources."
  type        = map(string)
  default     = {}
}
