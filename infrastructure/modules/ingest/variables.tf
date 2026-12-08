variable "project" {
  description = "Project name, used as the first element of every resource name"
  type        = string
}

variable "environment" {
  description = "Deployment environment (dev, staging, prod)"
  type        = string
}

variable "bucket_name" {
  description = "Name of the S3 data bucket the Lambda writes to"
  type        = string
}

variable "bucket_arn" {
  description = "ARN of the S3 data bucket the Lambda writes to"
  type        = string
}

variable "role_arn" {
  description = "Execution role ARN for the ingest Lambda. The DataEngineer role supplies the ingest permissions."
  type        = string
}

variable "source_dir" {
  description = "Directory containing handler.py, zipped as the Lambda package"
  type        = string
}

variable "enabled" {
  description = "Whether the EventBridge schedule is ENABLED. Keep false until the API key is set and make probe passes"
  type        = bool
  default     = false
}

variable "schedule_expression" {
  description = "EventBridge schedule for the ingest, for example rate(15 minutes)"
  type        = string
  default     = "rate(15 minutes)"
}

variable "s3_prefix" {
  description = "S3 key prefix for raw session files"
  type        = string
  default     = "raw/greynoise/sessions"
}

variable "api_base" {
  description = "Base URL of the GreyNoise API"
  type        = string
  default     = "https://api.greynoise.io"
}

variable "api_key_header" {
  description = "HTTP header that carries the API key. The deployed project account has confirmed v3 workspace access with 'key'"
  type        = string
  default     = "key"
}

variable "scope" {
  description = "Sessions API scope: workspace (your own sensors) or demo"
  type        = string
  default     = "workspace"
}

variable "query" {
  description = "Optional Lucene query to filter sessions server-side; empty string means all sessions"
  type        = string
  default     = ""
}

variable "page_size" {
  description = "Sessions per API page (API maximum is 100)"
  type        = number
  default     = 100
}

variable "max_pages" {
  description = "Maximum pages fetched per run; a run that reaches this is flagged capped"
  type        = number
  default     = 150
}

variable "lookback_minutes" {
  description = "How far back the very first run reaches"
  type        = number
  default     = 1440
}

variable "overlap_minutes" {
  description = "Minutes each window overlaps the previous one; downstream must de-duplicate on session _id"
  type        = number
  default     = 10
}

variable "lag_minutes" {
  description = "Minutes the window end trails the current time so data has time to land"
  type        = number
  default     = 2
}

variable "window_minutes" {
  description = "Maximum time span in minutes for one GreyNoise API window"
  type        = number
  default     = 60
}

variable "max_windows_per_run" {
  description = "Maximum number of bounded windows processed per Lambda invocation"
  type        = number
  default     = 6
}

variable "log_retention_days" {
  description = "CloudWatch log retention for the Lambda"
  type        = number
  default     = 14
}
