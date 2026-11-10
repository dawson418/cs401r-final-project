output "instance_ids" {
  description = "Instance IDs of the sensor hosts"
  value       = aws_instance.sensor[*].id
}

output "public_ips" {
  description = "Elastic IPs of the sensor hosts, in the same order as instance_ids"
  value       = aws_eip.sensor[*].public_ip
}

output "private_key_path" {
  description = "Local path of the generated SSH private key"
  value       = var.private_key_path
}
