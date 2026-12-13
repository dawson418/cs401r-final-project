variable "project" {
  description = "Project name, used as the first element of every resource name"
  type        = string
}

variable "environment" {
  description = "Deployment environment (dev, staging, prod)"
  type        = string
}

variable "source_dir" {
  description = "Path to the gateway Lambda source (src/gateway)"
  type        = string
}

variable "endpoint_name" {
  description = "Name of the SageMaker serverless endpoint that scores source IPs"
  type        = string
}

variable "scorer" {
  description = "Which scorer the gateway uses: sagemaker (the live endpoint) or fake (rule-based stand-in for testing)"
  type        = string
  default     = "sagemaker"

  validation {
    condition     = contains(["sagemaker", "fake"], var.scorer)
    error_message = "scorer must be sagemaker or fake."
  }
}

variable "allowlist_cidrs" {
  description = "Source CIDR ranges that skip scoring (research scanners and our own IPs)"
  type        = list(string)
  default     = []
}

variable "block_ttl_seconds" {
  description = "How long an automatic block is remembered"
  type        = number
  default     = 86400
}

variable "soft_ttl_seconds" {
  description = "How long a non-block decision is remembered before the IP is scored again"
  type        = number
  default     = 60
}

variable "rate_limit_per_window" {
  description = "Requests allowed per window for IPs the model rates rate_limit"
  type        = number
  default     = 20
}

variable "row_defaults_json" {
  description = "JSON object of stand-in feature values merged under the feature row built from live traffic"
  type        = string
  default     = "{}"
}

variable "throttle_rate_limit" {
  description = "API Gateway steady-state requests per second for the whole API (protects the endpoint bill)"
  type        = number
  default     = 20
}

variable "throttle_burst_limit" {
  description = "API Gateway burst capacity for the whole API"
  type        = number
  default     = 40
}

variable "log_retention_days" {
  description = "CloudWatch log retention for the gateway Lambda"
  type        = number
  default     = 30
}
