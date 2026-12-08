output "vpc_id" {
  description = "ID of the ML VPC"
  value       = aws_vpc.this.id
}

output "public_subnet_id" {
  description = "ID of the public subnet in the ML VPC"
  value       = aws_subnet.public.id
}

output "private_subnet_id" {
  description = "ID of the private subnet used by the SageMaker domain"
  value       = aws_subnet.private.id
}

output "security_group_id" {
  description = "ID of the SageMaker security group"
  value       = aws_security_group.this.id
}
