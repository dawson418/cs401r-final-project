variable "project" {
  description = "Project name, used as the first element of every resource name"
  type        = string
}

variable "environment" {
  description = "Deployment environment (dev, staging, prod)"
  type        = string
}

variable "bucket_name" {
  description = "Name of the private data bucket that holds the offline store"
  type        = string
}

variable "offline_store_prefix" {
  description = "Key prefix inside the data bucket for the offline store"
  type        = string
  default     = "features/feature-store"
}

variable "role_arn" {
  description = "IAM role SageMaker assumes to write the offline store and its Glue table"
  type        = string
}

variable "enable_online_store" {
  description = "Whether to keep the latest record per IP-day in the low-latency online store"
  type        = bool
  default     = true
}
