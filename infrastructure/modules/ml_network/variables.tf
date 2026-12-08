variable "project" {
  description = "Project name, used as the first element of every resource name"
  type        = string
}

variable "environment" {
  description = "Deployment environment (dev, staging, prod)"
  type        = string
}

variable "vpc_cidr" {
  description = "CIDR block for the ML VPC. Must not overlap the sensor VPC."
  type        = string
}

variable "public_subnet_cidr" {
  description = "CIDR block for the public subnet that can host a NAT gateway later"
  type        = string
}

variable "private_subnet_cidr" {
  description = "CIDR block for the private subnet that holds the SageMaker domain"
  type        = string
}

variable "availability_zone" {
  description = "Availability Zone for the ML subnets"
  type        = string
}

variable "enable_nat_gateway" {
  description = "Create a NAT gateway and a private default route through it. Leave false while the SageMaker domain is idle."
  type        = bool
  default     = false
}
