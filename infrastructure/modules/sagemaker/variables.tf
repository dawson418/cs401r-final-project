variable "project" {
  description = "Project name, used as the first element of every resource name"
  type        = string
}

variable "environment" {
  description = "Deployment environment (dev, staging, prod)"
  type        = string
}

variable "vpc_id" {
  description = "VPC the SageMaker domain attaches to"
  type        = string
}

variable "subnet_ids" {
  description = "Private subnets the SageMaker domain may use"
  type        = list(string)
}

variable "security_group_ids" {
  description = "Security groups attached to Studio apps inside the VPC"
  type        = list(string)
}

variable "execution_role_arn" {
  description = "IAM role Studio assumes for the domain and the MLEngineer user profile"
  type        = string
}

variable "instance_type" {
  description = "Default kernel instance type recorded on the domain. No app is launched by this module."
  type        = string
  default     = "ml.t3.medium"
}
