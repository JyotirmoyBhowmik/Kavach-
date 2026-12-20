variable "name_prefix" {
  description = "Resource naming prefix including environment."
  type        = string
}

variable "alb_dns_name" {
  description = "Origin ALB DNS name."
  type        = string
}

variable "api_domain_name" {
  description = "Custom domain alias for the CloudFront API distribution (e.g. api.kavach.example.com)."
  type        = string
}

variable "cloudfront_acm_certificate_arn" {
  description = "ACM certificate ARN in us-east-1 covering api_domain_name."
  type        = string
}

variable "origin_proxy_secret" {
  description = "Sensitive shared secret sent as X-Kavach-Proxy-Secret from CloudFront to ALB (supplied via TF_VAR/CI, never committed)."
  type        = string
  sensitive   = true
}

variable "waf_rate_limit_general" {
  description = "Per-IP 5-minute rate limit for general API traffic."
  type        = number
  default     = 2000
}

variable "waf_rate_limit_auth" {
  description = "Per-IP 5-minute rate limit for /api/v1/auth/* and /agent/v1/enroll."
  type        = number
  default     = 100
}

variable "tags" {
  description = "Common tags applied to CloudFront and WAF resources."
  type        = map(string)
  default     = {}
}
