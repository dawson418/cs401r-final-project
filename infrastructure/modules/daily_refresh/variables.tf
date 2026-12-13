variable "project" {
  description = "Project name, used as the first element of every resource name"
  type        = string
}

variable "environment" {
  description = "Deployment environment (dev, staging, prod)"
  type        = string
}

variable "bucket_name" {
  description = "Name of the private data bucket"
  type        = string
}

variable "bucket_arn" {
  description = "ARN of the private data bucket"
  type        = string
}

variable "source_dir" {
  description = "Path to the refresh Lambda source (src/refresh)"
  type        = string
}

variable "feature_sql_path" {
  description = "Path to the feature set v3 SQL (src/features/ip_daily_features_v3.sql), packaged with the Lambda"
  type        = string
}

variable "database" {
  description = "Glue/Athena database holding the curated and feature tables"
  type        = string
  default     = "swarmwatch_dev"
}

variable "glue_job_name" {
  description = "Glue job that rebuilds the curated MCP session table"
  type        = string
}

variable "crawler_name" {
  description = "Glue crawler that registers the curated table's partitions"
  type        = string
}

variable "feature_group_name" {
  description = "Feature Store group (feature set v3) that receives the refreshed rows"
  type        = string
}

variable "alert_topic_arn" {
  description = "SNS topic that is told when a refresh fails"
  type        = string
}

variable "expected_sensors" {
  description = "Number of allowlisted sensors the curated table must contain"
  type        = number
  default     = 2
}

variable "schedule_expression" {
  description = "When the refresh starts (UTC). It must finish before the 07:00 UTC model monitoring run."
  type        = string
  default     = "cron(0 2 * * ? *)"
}

variable "enabled" {
  description = "Whether the nightly schedule is enabled"
  type        = bool
  default     = true
}

variable "log_retention_days" {
  description = "CloudWatch log retention for the Lambda"
  type        = number
  default     = 30
}
