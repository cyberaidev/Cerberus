output "vpc_id" {
  description = "Cerberus VPC id."
  value       = aws_vpc.cerberus.id
}

output "ecs_cluster_name" {
  description = "ECS cluster name."
  value       = aws_ecs_cluster.cerberus.name
}

output "ecs_service_name" {
  description = "ECS service name for the gateway."
  value       = aws_ecs_service.gateway.name
}

output "audit_table_name" {
  description = "DynamoDB audit table name."
  value       = aws_dynamodb_table.audit.name
}

output "audit_table_arn" {
  description = "DynamoDB audit table ARN."
  value       = aws_dynamodb_table.audit.arn
}
