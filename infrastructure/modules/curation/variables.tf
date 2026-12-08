variable "project" {
  description = "Project name used in resource names"
  type        = string
}

variable "environment" {
  description = "Deployment environment used in resource names"
  type        = string
}

variable "bucket_name" {
  description = "S3 data-lake bucket name"
  type        = string
}

variable "bucket_arn" {
  description = "S3 data-lake bucket ARN"
  type        = string
}

variable "role_arn" {
  description = "Execution role ARN for the Glue job and crawler. The DataEngineer role supplies the curation permissions."
  type        = string
}

variable "script_path" {
  description = "Local path to the Glue curation script"
  type        = string
}

variable "mcp_sensor_ids" {
  description = "GreyNoise sensor IDs retained in the clean table"
  type        = list(string)
}

variable "mcp_profile_id" {
  description = "GreyNoise MCP Server (Vulnerable) profile ID retained in the clean table"
  type        = string
}

variable "worker_type" {
  description = "Glue worker type for the curation job"
  type        = string
  default     = "G.2X"
}

variable "number_of_workers" {
  description = "Number of Glue workers for the curation job"
  type        = number
  default     = 3
}
