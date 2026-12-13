variable "project" {
  description = "Project name, used in resource names"
  type        = string
}

variable "environment" {
  description = "Environment name, used in resource names"
  type        = string
}

variable "availability_zone" {
  description = "Availability zone for both subnets"
  type        = string
}

variable "host_vpc_cidr" {
  description = "CIDR block of the demo host's own VPC (kept separate from the GreyNoise sensor VPC)"
  type        = string
  default     = "10.30.0.0/24"
}

variable "sender_vpc_cidr" {
  description = "CIDR block of the traffic-sender VPC (separate, so the host sees the sender's public address like any internet visitor)"
  type        = string
  default     = "10.31.0.0/24"
}

variable "instance_type" {
  description = "EC2 instance type for the host and the sender"
  type        = string
  default     = "t3.small"
}

variable "ami_ssm_parameter" {
  description = "Public SSM parameter that resolves to the Ubuntu 24.04 amd64 AMI ID (same image as the sensors)"
  type        = string
  default     = "/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id"
}

variable "extra_allowed_cidrs" {
  description = "Source CIDR ranges allowed to reach the host on every port, in addition to the sender. Empty keeps the host reachable only from the sender. Adding 0.0.0.0/0 makes it public: do that only for a short window"
  type        = list(string)
  default     = []
}

variable "listen_ports" {
  description = "Public ports nginx listens on and proxies to the front-end service (the honeypot's MCP ports)"
  type        = list(number)
  default     = [9001, 9002, 9009]
}

variable "endpoint_arn" {
  description = "ARN of the SageMaker endpoint the host may invoke, and nothing else in SageMaker"
  type        = string
}

variable "table_arn" {
  description = "ARN of the gateway's DynamoDB table (cached decisions and the event log)"
  type        = string
}

variable "table_name" {
  description = "Name of the gateway's DynamoDB table"
  type        = string
}

variable "token_secret_arn" {
  description = "ARN of the Secrets Manager secret holding the demo bearer token"
  type        = string
}

variable "artifact_bucket" {
  description = "Private bucket that holds the packaged front-end code"
  type        = string
}

variable "artifact_key" {
  description = "Object key of the packaged front-end code (tar.gz) in the artifact bucket"
  type        = string
  default     = "artifacts/frontend/frontend.tar.gz"
}

variable "endpoint_name" {
  description = "Name of the SageMaker endpoint the front end scores with"
  type        = string
}

variable "watch_mode" {
  description = "What the front end does with visitors who never send a request: off, log (record only) or enforce (also block at the host firewall)"
  type        = string
  default     = "log"

  validation {
    condition     = contains(["off", "log", "enforce"], var.watch_mode)
    error_message = "watch_mode must be off, log or enforce."
  }
}

variable "sender_ttl" {
  description = "IP TTL the sender stamps on its packets (internet visitors in the honeypot data arrive near 50 to 55 or 240 to 250)"
  type        = number
  default     = 52
}
