# Kavach Terraform Provider Scaffold
#
# Manages declarative Kavach resources:
#   - kavach_tenant
#   - kavach_group
#   - kavach_connector
#   - kavach_enrollment_token

terraform {
  required_version = ">= 1.5.0"
}

variable "kavach_api_url" {
  type        = string
  description = "Base URL of your Kavach API server"
}

variable "kavach_api_key" {
  type        = string
  sensitive   = true
  description = "Scoped Kavach API key (pass via TF_VAR_kavach_api_key)"
}

output "api_endpoint" {
  value = var.kavach_api_url
}
