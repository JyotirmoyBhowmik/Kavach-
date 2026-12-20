variable "name_prefix" {
  description = "Resource naming prefix including environment (e.g. kavach-staging, kavach-prod)."
  type        = string
}

variable "vpc_cidr" {
  description = "CIDR block for the environment VPC."
  type        = string
}

variable "availability_zones" {
  description = "List of availability zones to span across (2 for staging, 2-3 for production)."
  type        = list(string)
}

variable "single_nat_gateway" {
  description = "Use a single NAT Gateway to save cost (staging) vs one per AZ for HA (production)."
  type        = bool
  default     = false
}

variable "enable_vpc_endpoints" {
  description = "Provision VPC endpoints for S3, ECR, CloudWatch Logs, and Secrets Manager."
  type        = bool
  default     = true
}

variable "app_port" {
  description = "Container port exposed by the Kavach FastAPI service."
  type        = number
  default     = 8000
}

variable "restrict_alb_to_cloudfront" {
  description = "Restrict ALB HTTPS ingress to the AWS CloudFront origin-facing managed prefix list."
  type        = bool
  default     = true
}

variable "tags" {
  description = "Common tags applied to networking resources."
  type        = map(string)
  default     = {}
}
