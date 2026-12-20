output "ecr_repository_url" {
  value = aws_ecr_repository.backend.repository_url
}

output "ecs_cluster_name" {
  value = aws_ecs_cluster.this.name
}

output "alb_dns_name" {
  value = aws_lb.api.dns_name
}

output "api_service_name" {
  value = aws_ecs_service.api.name
}

output "worker_service_name" {
  value = aws_ecs_service.worker.name
}

output "scheduler_service_name" {
  value = aws_ecs_service.scheduler.name
}

output "migrations_task_definition_family" {
  value = aws_ecs_task_definition.migrations.family
}

output "app_task_role_arn" {
  value = aws_iam_role.app_task.arn
}
