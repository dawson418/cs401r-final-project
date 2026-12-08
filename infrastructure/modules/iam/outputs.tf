output "data_engineer_role_arn" {
  description = "ARN of the DataEngineer role used by ingest, curation, and later feature jobs"
  value       = aws_iam_role.data_engineer.arn
}

output "ml_engineer_role_arn" {
  description = "ARN of the MLEngineer role used by the SageMaker domain"
  value       = aws_iam_role.ml_engineer.arn
}

output "model_monitor_role_arn" {
  description = "ARN of the ModelMonitor role for later drift observation"
  value       = aws_iam_role.model_monitor.arn
}

output "model_monitor_execution_role_arn" {
  description = "ARN of the ModelMonitorExecution role for a later monitoring job"
  value       = aws_iam_role.model_monitor_execution.arn
}
