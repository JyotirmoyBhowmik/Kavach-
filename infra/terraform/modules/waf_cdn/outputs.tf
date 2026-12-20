output "web_acl_arn" {
  value = aws_wafv2_web_acl.this.arn
}

output "cloudfront_distribution_id" {
  value = aws_cloudfront_distribution.api.id
}

output "cloudfront_domain_name" {
  value = aws_cloudfront_distribution.api.domain_name
}

output "cloudfront_hosted_zone_id" {
  value = aws_cloudfront_distribution.api.hosted_zone_id
}
