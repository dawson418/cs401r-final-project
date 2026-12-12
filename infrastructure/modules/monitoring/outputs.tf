output "function_name" {
  description = "Name of the daily monitoring Lambda"
  value       = aws_lambda_function.monitor.function_name
}

output "alerts_topic_arn" {
  description = "SNS topic that receives new-pattern and collateral alarms"
  value       = aws_sns_topic.alerts.arn
}
