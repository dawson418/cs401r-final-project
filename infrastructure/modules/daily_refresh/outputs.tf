output "state_machine_arn" {
  description = "Step Functions state machine that runs the nightly refresh"
  value       = aws_sfn_state_machine.refresh.arn
}

output "function_name" {
  description = "Lambda that runs the non-Glue refresh steps"
  value       = aws_lambda_function.refresh.function_name
}
