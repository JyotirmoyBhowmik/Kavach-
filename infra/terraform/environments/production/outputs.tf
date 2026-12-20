output "cloudfront_domain_name" {
  value = module.waf_cdn.cloudfront_domain_name
}

output "ecr_repository_url" {
  value = module.compute.ecr_repository_url
}

output "ecs_cluster_name" {
  value = module.compute.ecs_cluster_name
}

output "rds_endpoint" {
  value = module.database.endpoint
}

output "redis_primary_endpoint" {
  value = module.redis.primary_endpoint_address
}

output "app_task_role_arn" {
  value = module.compute.app_task_role_arn
}

output "nat_public_ips" {
  value = module.networking.nat_public_ips
}
