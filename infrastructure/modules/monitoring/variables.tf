variable "project" {
  description = "Project name, used as the first element of every resource name"
  type        = string
}

variable "environment" {
  description = "Deployment environment (dev, staging, prod)"
  type        = string
}

variable "bucket_name" {
  description = "Name of the private data bucket (features, Athena results, reports)"
  type        = string
}

variable "bucket_arn" {
  description = "ARN of the private data bucket"
  type        = string
}

variable "source_dir" {
  description = "Path to the monitoring Lambda source (src/monitoring)"
  type        = string
}

variable "database" {
  description = "Glue/Athena database holding the feature table"
  type        = string
  default     = "swarmwatch_dev"
}

variable "table" {
  description = "Feature table the model scores (feature set v3)"
  type        = string
  default     = "ip_daily_features_v3"
}

variable "features_prefix" {
  description = "Key prefix of the feature table's Parquet files in the data bucket"
  type        = string
  default     = "features/ip_daily_v3/"
}

variable "endpoint_name" {
  description = "Serverless SageMaker endpoint that serves the threat model"
  type        = string
}

variable "history_days" {
  description = "How many earlier days form the drift baseline"
  type        = number
  default     = 7
}

variable "schedule_expression" {
  description = "When the daily check runs (UTC); it scores the previous UTC day"
  type        = string
  default     = "cron(0 7 * * ? *)"
}

variable "enabled" {
  description = "Whether the daily schedule is enabled"
  type        = bool
  default     = true
}

variable "alert_email" {
  description = "Optional email for alarm notifications; empty creates no subscription"
  type        = string
  default     = ""
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention for the monitor Lambda"
  type        = number
  default     = 30
}

variable "brief_model_id" {
  description = "Bedrock inference profile ID of the Claude model that writes new-pattern campaign briefs."
  type        = string
  default     = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
}
