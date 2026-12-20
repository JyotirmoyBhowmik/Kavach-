locals {
  name_prefix = "kavach-prod"
  tags = {
    Project     = "kavach"
    Environment = "production"
    ManagedBy   = "terraform"
  }
}

module "networking" {
  source = "../../modules/networking"

  name_prefix                = local.name_prefix
  vpc_cidr                   = var.vpc_cidr
  availability_zones         = var.availability_zones
  single_nat_gateway         = false
  enable_vpc_endpoints       = true
  restrict_alb_to_cloudfront = true
  tags                       = local.tags
}

module "secrets" {
  source = "../../modules/secrets"

  name_prefix              = local.name_prefix
  kms_deletion_window_days = 30
  recovery_window_in_days  = 30
  tags                     = local.tags
}

module "database" {
  source = "../../modules/database"

  name_prefix                  = local.name_prefix
  subnet_ids                   = module.networking.isolated_subnet_ids
  security_group_id            = module.networking.database_security_group_id
  kms_key_arn                  = module.secrets.kms_key_arn
  instance_class               = "db.r6g.large"
  allocated_storage            = 200
  max_allocated_storage        = 1000
  multi_az                     = true
  backup_retention_period      = 35
  deletion_protection          = true
  skip_final_snapshot          = false
  performance_insights_enabled = true
  tags                         = local.tags
}

module "redis" {
  source = "../../modules/redis"

  name_prefix                = local.name_prefix
  subnet_ids                 = module.networking.isolated_subnet_ids
  security_group_id          = module.networking.redis_security_group_id
  kms_key_arn                = module.secrets.kms_key_arn
  auth_token_secret_arn      = module.secrets.redis_auth_token_secret_arn
  node_type                  = "cache.t4g.medium"
  num_cache_clusters         = 2
  automatic_failover_enabled = true
  multi_az_enabled           = true
  snapshot_retention_limit   = 7
  tags                       = local.tags
}

module "compute" {
  source = "../../modules/compute"

  name_prefix                       = local.name_prefix
  environment                       = "production"
  vpc_id                            = module.networking.vpc_id
  public_subnet_ids                 = module.networking.public_subnet_ids
  private_subnet_ids                = module.networking.private_subnet_ids
  alb_security_group_id             = module.networking.alb_security_group_id
  ecs_security_group_id             = module.networking.ecs_security_group_id
  alb_acm_certificate_arn           = var.alb_acm_certificate_arn
  kms_key_arn                       = module.secrets.kms_key_arn
  runtime_secret_arns               = module.secrets.runtime_secret_arns
  migration_secret_arns             = module.secrets.migration_secret_arns
  read_runtime_secrets_policy_arn   = module.secrets.read_runtime_secrets_policy_arn
  read_migration_secrets_policy_arn = module.secrets.read_migration_secrets_policy_arn
  image_tag                         = var.image_tag
  cors_origins                      = var.cors_origins
  frontend_url                      = var.frontend_url
  api_base_url                      = "https://${var.api_domain_name}"
  api_cpu                           = 512
  api_memory                        = 1024
  api_min_capacity                  = 2
  api_max_capacity                  = 10
  worker_cpu                        = 512
  worker_memory                     = 1024
  worker_min_capacity               = 2
  worker_max_capacity               = 6
  log_retention_days                = 90
  enable_execute_command            = false
  aws_sts_region                    = var.aws_region
  agent_release_public_keys         = var.agent_release_public_keys
  tags                              = local.tags
}

module "waf_cdn" {
  source = "../../modules/waf_cdn"
  providers = {
    aws.us_east_1 = aws.us_east_1
  }

  name_prefix                    = local.name_prefix
  alb_dns_name                   = module.compute.alb_dns_name
  api_domain_name                = var.api_domain_name
  cloudfront_acm_certificate_arn = var.cloudfront_acm_certificate_arn
  origin_proxy_secret            = var.origin_proxy_secret
  waf_rate_limit_general         = 2000
  waf_rate_limit_auth            = 100
  tags                           = local.tags
}
