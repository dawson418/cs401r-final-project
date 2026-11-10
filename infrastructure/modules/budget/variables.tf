variable "project" {
  description = "Project name, used as the first element of every resource name"
  type        = string
}

variable "environment" {
  description = "Deployment environment (dev, staging, prod)"
  type        = string
}

variable "email" {
  description = "Email address that receives budget alerts; empty string disables the budget"
  type        = string
  default     = ""
}

variable "limit_usd" {
  description = "Monthly budget limit in USD"
  type        = number
  default     = 25
}

variable "thresholds_percent" {
  description = "Percentages of the limit at which an alert email is sent"
  type        = list(number)
  default     = [50, 80, 100]
}
