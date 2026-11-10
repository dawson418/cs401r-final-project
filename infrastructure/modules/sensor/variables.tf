variable "project" {
  description = "Project name, used as the first element of every resource name"
  type        = string
}

variable "environment" {
  description = "Deployment environment (dev, staging, prod)"
  type        = string
}

variable "vpc_id" {
  description = "ID of the VPC that holds the sensor hosts"
  type        = string
}

variable "subnet_id" {
  description = "ID of the public subnet for the sensor hosts"
  type        = string
}

variable "instance_type" {
  description = "EC2 instance type. Use x86 (t3); GreyNoise docs do not state ARM support"
  type        = string
  default     = "t3.small"
}

variable "sensor_count" {
  description = "Number of sensor hosts to create (each gets its own Elastic IP)"
  type        = number
  default     = 1
}

variable "root_volume_gb" {
  description = "Root volume size in GB (GreyNoise minimum is 8)"
  type        = number
  default     = 16
}

variable "ami_ssm_parameter" {
  description = "Public SSM parameter that resolves to the Ubuntu 24.04 amd64 AMI ID"
  type        = string
  default     = "/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id"
}

variable "private_key_path" {
  description = "Local path where the generated SSH private key is written (must be gitignored)"
  type        = string
}
