output "function_name" {
  description = "Name of the ingest Lambda function"
  value       = aws_lambda_function.ingest.function_name
}

output "secret_arn" {
  description = "ARN of the Secrets Manager secret that holds the GreyNoise API key"
  value       = aws_secretsmanager_secret.greynoise.arn
}

output "schedule_name" {
  description = "Name of the EventBridge rule that triggers the ingest"
  value       = aws_cloudwatch_event_rule.schedule.name
}
