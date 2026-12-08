variable "project" {
  description = "Project name, used as the first element of every resource name"
  type        = string
}

variable "environment" {
  description = "Deployment environment (dev, staging, prod)"
  type        = string
}

variable "bucket_arn" {
  description = "ARN of the S3 data bucket these roles may access"
  type        = string
}
