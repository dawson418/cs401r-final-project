output "vpc_id" {
  description = "ID of the sensor VPC"
  value       = aws_vpc.this.id
}

output "public_subnet_id" {
  description = "ID of the public subnet for sensor hosts"
  value       = aws_subnet.public.id
}
