variable "project" {
  description = "Project name, used as the first element of every resource name"
  type        = string
  default     = "swarmwatch"
}

variable "environment" {
  description = "Deployment environment (dev, staging, prod)"
  type        = string
  default     = "dev"
}

variable "aws_region" {
  description = "AWS region for all resources"
  type        = string
  default     = "us-east-2"
}

variable "vpc_cidr" {
  description = "CIDR block for the sensor VPC"
  type        = string
  default     = "10.20.0.0/16"
}

variable "public_subnet_cidr" {
  description = "CIDR block for the public subnet that holds the sensor hosts"
  type        = string
  default     = "10.20.1.0/24"
}

variable "sensor_instance_type" {
  description = "EC2 instance type for sensor hosts (x86; ARM support is unconfirmed)"
  type        = string
  default     = "t3.small"
}

variable "sensor_count" {
  description = "Number of Swarm sensor hosts; each gets an Elastic IP and must be registered and profiled in GreyNoise"
  type        = number
  default     = 1
}

variable "sensor_root_volume_gb" {
  description = "Root volume size in GB for each sensor host"
  type        = number
  default     = 16
}

variable "ingest_enabled" {
  description = "Enable the scheduled GreyNoise ingest. Set true (make enable-ingest) after make set-key and make probe succeed"
  type        = bool
  default     = false
}

variable "ingest_schedule" {
  description = "EventBridge schedule expression for the ingest"
  type        = string
  default     = "rate(15 minutes)"
}

variable "ingest_lookback_minutes" {
  description = "How far back the first ingest run reaches"
  type        = number
  default     = 1440
}

variable "ingest_window_minutes" {
  description = "Maximum GreyNoise API time window processed at once"
  type        = number
  default     = 60
}

variable "ingest_max_windows_per_run" {
  description = "Maximum bounded windows processed by one scheduled Lambda invocation"
  type        = number
  default     = 6
}

variable "mcp_sensor_ids" {
  description = "GreyNoise sensor IDs allowed into the MCP ingestion and curation pipeline"
  type        = list(string)
  default = [
    "a7972678-652b-4df9-a106-6e4b7af5aae9",
    "5ea426e5-a90a-4700-a0b7-1a57af021f06",
  ]

  validation {
    condition     = length(var.mcp_sensor_ids) > 0 && length(distinct(var.mcp_sensor_ids)) == length(var.mcp_sensor_ids)
    error_message = "mcp_sensor_ids must contain at least one unique GreyNoise sensor ID."
  }
}

variable "mcp_profile_id" {
  description = "GreyNoise profile ID for MCP Server (Vulnerable)"
  type        = string
  default     = "f31945df-e7fa-450e-821d-303a9359e4c2"
}

variable "ingest_api_key_header" {
  description = "HTTP header carrying the GreyNoise API key. Change if make probe returns 401 with the default"
  type        = string
  default     = "key"
}

variable "budget_email" {
  description = "Email for monthly budget alerts; empty string disables the budget"
  type        = string
  default     = ""
}

variable "budget_limit_usd" {
  description = "Monthly budget limit in USD"
  type        = number
  default     = 25
}

variable "force_destroy_data" {
  description = "Let terraform destroy delete the data bucket even if it holds collected data"
  type        = bool
  default     = false
}

variable "ml_vpc_cidr" {
  description = "CIDR block for the ML VPC. Kept separate from the sensor VPC."
  type        = string
  default     = "10.30.0.0/16"
}

variable "ml_public_subnet_cidr" {
  description = "CIDR block for the public subnet in the ML VPC"
  type        = string
  default     = "10.30.0.0/24"
}

variable "ml_private_subnet_cidr" {
  description = "CIDR block for the private subnet that holds the SageMaker domain"
  type        = string
  default     = "10.30.1.0/24"
}

variable "ml_enable_nat_gateway" {
  description = "Create a NAT gateway in the ML VPC. Leave false while the SageMaker domain is idle."
  type        = bool
  default     = false
}

variable "gateway_scorer" {
  description = "Scorer the demo MCP gateway uses: sagemaker (the live threat endpoint) or fake (rule-based stand-in)"
  type        = string
  default     = "sagemaker"
}

variable "gateway_allowlist_cidrs" {
  description = "Source CIDR ranges the demo MCP gateway never scores (research scanners and our own IPs)"
  type        = list(string)
  default     = []
}

variable "frontend_enabled" {
  description = "Create the demo front-end host and traffic sender (docs/07_frontend.md). Off by default so a plain apply never creates them"
  type        = bool
  default     = false
}

variable "frontend_extra_allowed_cidrs" {
  description = "Extra source CIDR ranges allowed to reach the demo front-end host on every port. Empty keeps it reachable only from the sender"
  type        = list(string)
  default     = []
}

variable "frontend_watch_mode" {
  description = "What the demo front end does with visitors who never send a request: off, log or enforce"
  type        = string
  default     = "log"
}
