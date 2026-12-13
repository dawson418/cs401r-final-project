output "api_url" {
  description = "Public URL of the gateway; the demo MCP server is at <api_url>/mcp"
  value       = aws_apigatewayv2_api.gateway.api_endpoint
}

output "table_name" {
  description = "DynamoDB table holding cached decisions, live activity, rate limits, and the event log"
  value       = aws_dynamodb_table.gateway.name
}

output "function_name" {
  description = "Name of the gateway Lambda"
  value       = aws_lambda_function.gateway.function_name
}

output "token_secret_name" {
  description = "Secrets Manager secret that holds the demo bearer token"
  value       = aws_secretsmanager_secret.token.name
}

output "table_arn" {
  description = "ARN of the gateway DynamoDB table"
  value       = aws_dynamodb_table.gateway.arn
}

output "token_secret_arn" {
  description = "ARN of the Secrets Manager secret that holds the demo bearer token"
  value       = aws_secretsmanager_secret.token.arn
}
