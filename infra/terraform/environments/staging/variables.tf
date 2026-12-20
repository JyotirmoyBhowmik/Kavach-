variable "aws_region" {
  description = "Primary AWS region for staging."
  type        = string
  default     = "ap-southeast-1"
}

variable "availability_zones" {
  description = "Two AZs for staging subnets."
  type        = list(string)
  default     = ["ap-southeast-1a", "ap-southeast-1b"]
}

variable "vpc_cidr" {
  description = "Isolated VPC CIDR for staging (non-overlapping with production)."
  type        = string
  default     = "10.20.0.0/16"
}

variable "api_domain_name" {
  description = "Custom HTTPS API domain for staging."
  type        = string
}

variable "frontend_url" {
  description = "Public HTTPS frontend URL for staging."
  type        = string
}

variable "cors_origins" {
  description = "Comma-separated HTTPS CORS origins for staging."
  type        = string
}

variable "alb_acm_certificate_arn" {
  description = "Regional ACM certificate ARN covering api_domain_name."
  type        = string
}

variable "cloudfront_acm_certificate_arn" {
  description = "us-east-1 ACM certificate ARN covering api_domain_name."
  type        = string
}

variable "origin_proxy_secret" {
  description = "Sensitive shared secret sent as X-Kavach-Proxy-Secret (pass via TF_VAR_origin_proxy_secret)."
  type        = string
  sensitive   = true
}

variable "image_tag" {
  description = "Immutable backend image tag."
  type        = string
  default     = "initial"
}

variable "agent_release_public_keys" {
  description = "Ed25519 public keys for verifying signed agent update manifests."
  type        = string
  default     = ""
}
