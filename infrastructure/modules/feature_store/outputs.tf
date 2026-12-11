output "feature_group_name" {
  description = "Name of the per-IP-per-day feature group"
  value       = aws_sagemaker_feature_group.ip_daily.feature_group_name
}

output "feature_group_arn" {
  description = "ARN of the per-IP-per-day feature group"
  value       = aws_sagemaker_feature_group.ip_daily.arn
}
