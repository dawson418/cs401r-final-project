variable "project" {
  description = "Project name, used as the first element of every resource name"
  type        = string
}

variable "environment" {
  description = "Deployment environment (dev, staging, prod)"
  type        = string
}

variable "bucket_name" {
  description = "Name of the S3 data bucket (globally unique)"
  type        = string
}

variable "prefixes" {
  description = "Top-level S3 prefixes to create in the data bucket"
  type        = list(string)
  default     = ["raw/", "state/", "curated/", "features/", "artifacts/", "datacapture/", "monitoring/"]
}

variable "force_destroy" {
  description = "Allow terraform destroy to delete the bucket even if it holds data. Keep false while real data is collected"
  type        = bool
  default     = false
}
