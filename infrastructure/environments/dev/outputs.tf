output "sensor_public_ips" {
  description = "Elastic IPs of the Swarm sensor hosts"
  value       = module.sensor.public_ips
}

output "sensor_instance_ids" {
  description = "Instance IDs of the Swarm sensor hosts"
  value       = module.sensor.instance_ids
}

output "sensor_private_key_path" {
  description = "Local path of the generated SSH key for the sensor hosts"
  value       = module.sensor.private_key_path
}

output "data_bucket_name" {
  description = "Name of the S3 data bucket"
  value       = module.storage.bucket_name
}

output "greynoise_secret_arn" {
  description = "ARN of the Secrets Manager secret that holds the GreyNoise API key"
  value       = module.ingest.secret_arn
}

output "ingest_function_name" {
  description = "Name of the GreyNoise ingest Lambda"
  value       = module.ingest.function_name
}

output "curation_job_name" {
  description = "Glue job that builds the clean, deduplicated MCP session table"
  value       = module.curation.job_name
}

output "curation_database_name" {
  description = "Glue Data Catalog database for curated MCP data"
  value       = module.curation.database_name
}

output "data_engineer_role_arn" {
  description = "ARN of the DataEngineer role used by ingest and curation"
  value       = module.iam.data_engineer_role_arn
}

output "ml_engineer_role_arn" {
  description = "ARN of the MLEngineer role used by the SageMaker domain"
  value       = module.iam.ml_engineer_role_arn
}

output "sagemaker_domain_id" {
  description = "ID of the idle SageMaker domain"
  value       = module.sagemaker.domain_id
}

output "curation_table_name" {
  description = "Glue Data Catalog table with one row per MCP session ID"
  value       = module.curation.table_name
}

output "next_steps" {
  description = "Manual steps remaining after terraform apply"
  value       = <<-EOT
    Infrastructure is up. Remaining steps (details in docs/RUNBOOK.md):
      1. GreyNoise Visualizer: join Project Swarm, Observe > Sensors > "I have a sensor ready", copy the install command.
      2. make install-sensor     (paste the command; note the new SSH port it prints)
      3. GreyNoise Visualizer: assign a device profile to the sensor (Default profile opens no ports).
      4. make set-key            (store your GreyNoise API key in Secrets Manager)
      5. make probe              (confirms the Sessions API works and saves a schema sample)
      6. make enable-ingest      (turns on the 15-minute schedule)
      7. make verify
  EOT
}

output "feature_group_name" {
  description = "Name of the SageMaker Feature Store group for per-IP-per-day features"
  value       = module.feature_store.feature_group_name
}

output "model_monitor_function" {
  description = "Daily model monitoring Lambda"
  value       = module.monitoring.function_name
}

output "gateway_url" {
  description = "Public URL of the demo MCP gateway; the MCP server is at <url>/mcp"
  value       = module.gateway.api_url
}

output "gateway_function" {
  description = "Gateway Lambda name"
  value       = module.gateway.function_name
}

output "gateway_table_name" {
  description = "DynamoDB table with the gateway's decisions, live activity, and event log"
  value       = module.gateway.table_name
}

output "gateway_token_secret_name" {
  description = "Secrets Manager secret holding the demo MCP bearer token"
  value       = module.gateway.token_secret_name
}

output "frontend_host_ip" {
  description = "Public IP of the demo front-end host (empty unless frontend_enabled)"
  value       = one(module.frontend_host[*].host_public_ip)
}

output "frontend_sender_ip" {
  description = "Public IP of the demo traffic sender (empty unless frontend_enabled)"
  value       = one(module.frontend_host[*].sender_public_ip)
}

output "frontend_sender_source_addresses" {
  description = "Local addresses on the sender for the simulator's --sources flag, primary first (empty unless frontend_enabled)"
  value       = one(module.frontend_host[*].sender_source_addresses)
}

output "daily_refresh_state_machine_arn" {
  description = "Step Functions state machine that runs the nightly data refresh"
  value       = module.daily_refresh.state_machine_arn
}
