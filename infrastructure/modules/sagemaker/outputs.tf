output "domain_id" {
  description = "ID of the idle SageMaker domain"
  value       = aws_sagemaker_domain.this.id
}

output "user_profile_name" {
  description = "Name of the SageMaker user profile that uses the MLEngineer role"
  value       = aws_sagemaker_user_profile.ml_engineer.user_profile_name
}
