data "aws_region" "current" {}

locals {
  image_uri = "${aws_ecr_repository.backend.repository_url}:${var.image_tag}"

  common_env = [
    { name = "APP_ENV", value = var.environment },
    { name = "LOG_LEVEL", value = "INFO" },
    { name = "ENABLE_API_DOCS", value = "false" },
    { name = "TRUST_PROXY_HEADERS", value = "true" },
    { name = "REFRESH_COOKIE_SECURE", value = "true" },
    { name = "REFRESH_COOKIE_SAMESITE", value = "lax" },
    { name = "CORS_ORIGINS", value = var.cors_origins },
    { name = "FRONTEND_URL", value = var.frontend_url },
    { name = "JOBS_MODE", value = var.jobs_mode },
    { name = "AWS_STS_DEFAULT_REGION", value = var.aws_sts_region },
    { name = "AGENT_RELEASE_SIGNING_PUBLIC_KEYS", value = var.agent_release_public_keys },
    { name = "AGENT_RELEASE_ALLOWED_DOWNLOAD_HOSTS", value = var.agent_release_allowed_hosts },
    { name = "SENTRY_ENVIRONMENT", value = var.environment },
    { name = "SENTRY_RELEASE", value = var.image_tag },
    { name = "KAVACH_API_BASE_URL", value = var.api_base_url },
  ]

  runtime_secrets = [
    { name = "SECRET_KEY", valueFrom = var.runtime_secret_arns["secret-key"] },
    { name = "ENCRYPTION_KEY", valueFrom = var.runtime_secret_arns["encryption-key"] },
    { name = "ENCRYPTION_PREVIOUS_KEYS", valueFrom = var.runtime_secret_arns["encryption-previous-keys"] },
    { name = "DATABASE_URL", valueFrom = var.runtime_secret_arns["database-app-url"] },
    { name = "REDIS_URL", valueFrom = var.runtime_secret_arns["redis-url"] },
    { name = "INTERNAL_JOB_SECRET", valueFrom = var.runtime_secret_arns["internal-job-secret"] },
    { name = "TRUSTED_MTLS_PROXY_SECRET", valueFrom = var.runtime_secret_arns["trusted-mtls-proxy-secret"] },
    { name = "COLLECTOR_CONFIG_SIGNING_KEY", valueFrom = var.runtime_secret_arns["collector-config-signing-key"] },
    { name = "AGENT_CONFIG_SIGNING_KEY", valueFrom = var.runtime_secret_arns["agent-config-signing-key"] },
    { name = "NVD_API_KEY", valueFrom = var.runtime_secret_arns["nvd-api-key"] },
    { name = "SMTP_USERNAME", valueFrom = var.runtime_secret_arns["smtp-username"] },
    { name = "SMTP_PASSWORD", valueFrom = var.runtime_secret_arns["smtp-password"] },
    { name = "SENTRY_DSN", valueFrom = var.runtime_secret_arns["sentry-dsn"] },
  ]
}

# Immutable ECR repository with push scanning and lifecycle pruning.
resource "aws_ecr_repository" "backend" {
  name                 = "${var.name_prefix}-backend"
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = var.kms_key_arn
  }

  tags = var.tags
}

resource "aws_ecr_lifecycle_policy" "backend" {
  repository = aws_ecr_repository.backend.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Retain last 30 images for rapid rollback"
      selection = {
        tagStatus   = "any"
        countType   = "imageCountMoreThan"
        countNumber = 30
      }
      action = { type = "expire" }
    }]
  })
}

# CloudWatch Log Groups (encrypted with environment CMK).
resource "aws_cloudwatch_log_group" "api" {
  name              = "/ecs/${var.name_prefix}/api"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn
  tags              = var.tags
}

resource "aws_cloudwatch_log_group" "worker" {
  name              = "/ecs/${var.name_prefix}/worker"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn
  tags              = var.tags
}

resource "aws_cloudwatch_log_group" "scheduler" {
  name              = "/ecs/${var.name_prefix}/scheduler"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn
  tags              = var.tags
}

resource "aws_cloudwatch_log_group" "migrations" {
  name              = "/ecs/${var.name_prefix}/migrations"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn
  tags              = var.tags
}

# ECS Fargate Cluster with Container Insights enabled.
resource "aws_ecs_cluster" "this" {
  name = "${var.name_prefix}-cluster"

  setting {
    name  = "containerInsights"
    value = "enabled"
  }

  tags = var.tags
}

resource "aws_ecs_cluster_capacity_providers" "this" {
  cluster_name       = aws_ecs_cluster.this.name
  capacity_providers = ["FARGATE", "FARGATE_SPOT"]

  default_capacity_provider_strategy {
    capacity_provider = "FARGATE"
    weight            = 1
    base              = 1
  }
}

# IAM Roles
resource "aws_iam_role" "runtime_execution" {
  name = "${var.name_prefix}-ecs-exec-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = var.tags
}

resource "aws_iam_role_policy_attachment" "runtime_execution_base" {
  role       = aws_iam_role.runtime_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role_policy_attachment" "runtime_execution_secrets" {
  role       = aws_iam_role.runtime_execution.name
  policy_arn = var.read_runtime_secrets_policy_arn
}

# Separate execution role for one-shot migrations (only role permitted to read DDL URL).
resource "aws_iam_role" "migration_execution" {
  name = "${var.name_prefix}-ecs-migration-exec-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = var.tags
}

resource "aws_iam_role_policy_attachment" "migration_execution_base" {
  role       = aws_iam_role.migration_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role_policy_attachment" "migration_execution_secrets" {
  role       = aws_iam_role.migration_execution.name
  policy_arn = var.read_migration_secrets_policy_arn
}

# Application task role (no static AWS keys; assumes customer roles only with ExternalId).
resource "aws_iam_role" "app_task" {
  name = "${var.name_prefix}-ecs-task-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = var.tags
}

resource "aws_iam_role_policy" "app_task_sts" {
  name = "${var.name_prefix}-cross-account-sts"
  role = aws_iam_role.app_task.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["sts:AssumeRole"]
      Resource = "arn:aws:iam::*:role/KavachReadOnly*"
      Condition = {
        StringLike = {
          "sts:ExternalId" = "kavach-*"
        }
      }
    }]
  })
}

# Application Load Balancer (HTTPS only, HTTP redirects to HTTPS).
resource "aws_lb" "api" {
  name                       = "${var.name_prefix}-alb"
  internal                   = false
  load_balancer_type         = "application"
  security_groups            = [var.alb_security_group_id]
  subnets                    = var.public_subnet_ids
  drop_invalid_header_fields = true
  idle_timeout               = 120
  enable_deletion_protection = var.environment == "production"

  tags = var.tags
}

resource "aws_lb_target_group" "api" {
  name                 = "${var.name_prefix}-api-tg"
  port                 = var.app_port
  protocol             = "HTTP"
  vpc_id               = var.vpc_id
  target_type          = "ip"
  deregistration_delay = 30

  # Fast DB-backed health check (keeps API draining decoupled from transient Redis blips).
  health_check {
    enabled             = true
    path                = "/health"
    protocol            = "HTTP"
    matcher             = "200"
    interval            = 15
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }

  tags = var.tags
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.api.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.api.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.alb_acm_certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.api.arn
  }
}

# Task Definitions
resource "aws_ecs_task_definition" "api" {
  family                   = "${var.name_prefix}-api"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = var.api_cpu
  memory                   = var.api_memory
  execution_role_arn       = aws_iam_role.runtime_execution.arn
  task_role_arn            = aws_iam_role.app_task.arn

  container_definitions = jsonencode([{
    name                   = "api"
    image                  = local.image_uri
    essential              = true
    readonlyRootFilesystem = true
    portMappings = [{
      containerPort = var.app_port
      hostPort      = var.app_port
      protocol      = "tcp"
    }]
    command = [
      "uvicorn", "app.main:app",
      "--host", "0.0.0.0",
      "--port", tostring(var.app_port),
      "--proxy-headers",
      "--forwarded-allow-ips", "*",
      "--timeout-graceful-shutdown", "30"
    ]
    environment = local.common_env
    secrets     = local.runtime_secrets
    mountPoints = [{
      sourceVolume  = "tmp"
      containerPath = "/tmp"
      readOnly      = false
    }]
    healthCheck = {
      command     = ["CMD-SHELL", "python -c \"import urllib.request; urllib.request.urlopen('http://127.0.0.1:${var.app_port}/live', timeout=3)\""]
      interval    = 30
      timeout     = 5
      retries     = 3
      startPeriod = 20
    }
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = aws_cloudwatch_log_group.api.name
        "awslogs-region"        = data.aws_region.current.name
        "awslogs-stream-prefix" = "api"
      }
    }
  }])

  volume {
    name = "tmp"
  }

  tags = var.tags
}

resource "aws_ecs_task_definition" "worker" {
  family                   = "${var.name_prefix}-worker"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = var.worker_cpu
  memory                   = var.worker_memory
  execution_role_arn       = aws_iam_role.runtime_execution.arn
  task_role_arn            = aws_iam_role.app_task.arn

  container_definitions = jsonencode([{
    name                   = "worker"
    image                  = local.image_uri
    essential              = true
    readonlyRootFilesystem = true
    command = var.jobs_mode == "celery" ? [
      "celery", "-A", "app.worker:celery_app", "worker", "--loglevel=INFO", "--concurrency=2"
    ] : [
      "python", "scripts/run_scheduler_loop.py", "--mode", "worker"
    ]
    environment = local.common_env
    secrets     = local.runtime_secrets
    mountPoints = [{
      sourceVolume  = "tmp"
      containerPath = "/tmp"
      readOnly      = false
    }]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = aws_cloudwatch_log_group.worker.name
        "awslogs-region"        = data.aws_region.current.name
        "awslogs-stream-prefix" = "worker"
      }
    }
  }])

  volume {
    name = "tmp"
  }

  tags = var.tags
}

resource "aws_ecs_task_definition" "scheduler" {
  family                   = "${var.name_prefix}-scheduler"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = 256
  memory                   = 512
  execution_role_arn       = aws_iam_role.runtime_execution.arn
  task_role_arn            = aws_iam_role.app_task.arn

  container_definitions = jsonencode([{
    name                   = "scheduler"
    image                  = local.image_uri
    essential              = true
    readonlyRootFilesystem = true
    command                = ["python", "scripts/run_scheduler_loop.py", "--mode", "scheduler", "--interval-seconds", "300"]
    environment            = local.common_env
    secrets                = local.runtime_secrets
    mountPoints = [{
      sourceVolume  = "tmp"
      containerPath = "/tmp"
      readOnly      = false
    }]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = aws_cloudwatch_log_group.scheduler.name
        "awslogs-region"        = data.aws_region.current.name
        "awslogs-stream-prefix" = "scheduler"
      }
    }
  }])

  volume {
    name = "tmp"
  }

  tags = var.tags
}

# One-shot migrations task definition (never runs as a persistent service).
resource "aws_ecs_task_definition" "migrations" {
  family                   = "${var.name_prefix}-migrations"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = aws_iam_role.migration_execution.arn
  task_role_arn            = aws_iam_role.app_task.arn

  container_definitions = jsonencode([{
    name                   = "migrations"
    image                  = local.image_uri
    essential              = true
    readonlyRootFilesystem = true
    command                = ["sh", "scripts/run-migrations.sh"]
    environment = [
      { name = "APP_ENV", value = var.environment },
      { name = "LOG_LEVEL", value = "INFO" },
    ]
    secrets = [
      { name = "MIGRATION_DATABASE_URL", valueFrom = var.migration_secret_arns["migration-database-url"] },
    ]
    mountPoints = [{
      sourceVolume  = "tmp"
      containerPath = "/tmp"
      readOnly      = false
    }]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = aws_cloudwatch_log_group.migrations.name
        "awslogs-region"        = data.aws_region.current.name
        "awslogs-stream-prefix" = "migrations"
      }
    }
  }])

  volume {
    name = "tmp"
  }

  tags = var.tags
}

# ECS Services with zero-downtime rolling updates + circuit-breaker auto-rollback.
resource "aws_ecs_service" "api" {
  name                               = "${var.name_prefix}-api"
  cluster                            = aws_ecs_cluster.this.id
  task_definition                    = aws_ecs_task_definition.api.arn
  desired_count                      = var.api_min_capacity
  launch_type                        = "FARGATE"
  enable_execute_command             = var.enable_execute_command
  health_check_grace_period_seconds  = 60
  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 200

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  network_configuration {
    subnets          = var.private_subnet_ids
    security_groups  = [var.ecs_security_group_id]
    assign_public_ip = false
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.api.arn
    container_name   = "api"
    container_port   = var.app_port
  }

  lifecycle {
    ignore_changes = [desired_count, task_definition]
  }

  depends_on = [aws_lb_listener.https]
  tags       = var.tags
}

resource "aws_ecs_service" "worker" {
  name                               = "${var.name_prefix}-worker"
  cluster                            = aws_ecs_cluster.this.id
  task_definition                    = aws_ecs_task_definition.worker.arn
  desired_count                      = var.worker_min_capacity
  launch_type                        = "FARGATE"
  enable_execute_command             = var.enable_execute_command
  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 200

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  network_configuration {
    subnets          = var.private_subnet_ids
    security_groups  = [var.ecs_security_group_id]
    assign_public_ip = false
  }

  lifecycle {
    ignore_changes = [desired_count, task_definition]
  }

  tags = var.tags
}

# Single-writer scheduler service (0/100 prevents overlapping loops; PG advisory locks provide defense-in-depth).
resource "aws_ecs_service" "scheduler" {
  name                               = "${var.name_prefix}-scheduler"
  cluster                            = aws_ecs_cluster.this.id
  task_definition                    = aws_ecs_task_definition.scheduler.arn
  desired_count                      = 1
  launch_type                        = "FARGATE"
  enable_execute_command             = var.enable_execute_command
  deployment_minimum_healthy_percent = 0
  deployment_maximum_percent         = 100

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  network_configuration {
    subnets          = var.private_subnet_ids
    security_groups  = [var.ecs_security_group_id]
    assign_public_ip = false
  }

  lifecycle {
    ignore_changes = [task_definition]
  }

  tags = var.tags
}

# Autoscaling: API service
resource "aws_appautoscaling_target" "api" {
  max_capacity       = var.api_max_capacity
  min_capacity       = var.api_min_capacity
  resource_id        = "service/${aws_ecs_cluster.this.name}/${aws_ecs_service.api.name}"
  scalable_dimension = "ecs:service:DesiredCount"
  service_namespace  = "ecs"
}

resource "aws_appautoscaling_policy" "api_cpu" {
  name               = "${var.name_prefix}-api-cpu-scaling"
  policy_type        = "TargetTrackingScaling"
  resource_id        = aws_appautoscaling_target.api.resource_id
  scalable_dimension = aws_appautoscaling_target.api.scalable_dimension
  service_namespace  = aws_appautoscaling_target.api.service_namespace

  target_tracking_scaling_policy_configuration {
    target_value       = 65.0
    scale_in_cooldown  = 300
    scale_out_cooldown = 60
    predefined_metric_specification {
      predefined_metric_type = "ECSServiceAverageCPUUtilization"
    }
  }
}

resource "aws_appautoscaling_policy" "api_memory" {
  name               = "${var.name_prefix}-api-memory-scaling"
  policy_type        = "TargetTrackingScaling"
  resource_id        = aws_appautoscaling_target.api.resource_id
  scalable_dimension = aws_appautoscaling_target.api.scalable_dimension
  service_namespace  = aws_appautoscaling_target.api.service_namespace

  target_tracking_scaling_policy_configuration {
    target_value       = 75.0
    scale_in_cooldown  = 300
    scale_out_cooldown = 60
    predefined_metric_specification {
      predefined_metric_type = "ECSServiceAverageMemoryUtilization"
    }
  }
}

resource "aws_appautoscaling_policy" "api_alb_requests" {
  name               = "${var.name_prefix}-api-req-scaling"
  policy_type        = "TargetTrackingScaling"
  resource_id        = aws_appautoscaling_target.api.resource_id
  scalable_dimension = aws_appautoscaling_target.api.scalable_dimension
  service_namespace  = aws_appautoscaling_target.api.service_namespace

  target_tracking_scaling_policy_configuration {
    target_value       = 1000.0
    scale_in_cooldown  = 300
    scale_out_cooldown = 60
    predefined_metric_specification {
      predefined_metric_type = "ALBRequestCountPerTarget"
      resource_label         = "${aws_lb.api.arn_suffix}/${aws_lb_target_group.api.arn_suffix}"
    }
  }
}

# Autoscaling: Worker service
resource "aws_appautoscaling_target" "worker" {
  max_capacity       = var.worker_max_capacity
  min_capacity       = var.worker_min_capacity
  resource_id        = "service/${aws_ecs_cluster.this.name}/${aws_ecs_service.worker.name}"
  scalable_dimension = "ecs:service:DesiredCount"
  service_namespace  = "ecs"
}

resource "aws_appautoscaling_policy" "worker_cpu" {
  name               = "${var.name_prefix}-worker-cpu-scaling"
  policy_type        = "TargetTrackingScaling"
  resource_id        = aws_appautoscaling_target.worker.resource_id
  scalable_dimension = aws_appautoscaling_target.worker.scalable_dimension
  service_namespace  = aws_appautoscaling_target.worker.service_namespace

  target_tracking_scaling_policy_configuration {
    target_value       = 70.0
    scale_in_cooldown  = 300
    scale_out_cooldown = 120
    predefined_metric_specification {
      predefined_metric_type = "ECSServiceAverageCPUUtilization"
    }
  }
}

# CloudWatch Alarms for core service reliability.
resource "aws_cloudwatch_metric_alarm" "alb_5xx" {
  alarm_name          = "${var.name_prefix}-alb-5xx-high"
  alarm_description   = "ALB target 5XX responses elevated over 5 minutes"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  metric_name         = "HTTPCode_Target_5XX_Count"
  namespace           = "AWS/ApplicationELB"
  period              = 60
  statistic           = "Sum"
  threshold           = 10
  treat_missing_data  = "notBreaching"

  dimensions = {
    LoadBalancer = aws_lb.api.arn_suffix
    TargetGroup  = aws_lb_target_group.api.arn_suffix
  }

  tags = var.tags
}

resource "aws_cloudwatch_metric_alarm" "unhealthy_hosts" {
  alarm_name          = "${var.name_prefix}-api-unhealthy-hosts"
  alarm_description   = "One or more ECS API tasks failed /health check"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 2
  metric_name         = "UnHealthyHostCount"
  namespace           = "AWS/ApplicationELB"
  period              = 60
  statistic           = "Maximum"
  threshold           = 1

  dimensions = {
    LoadBalancer = aws_lb.api.arn_suffix
    TargetGroup  = aws_lb_target_group.api.arn_suffix
  }

  tags = var.tags
}
