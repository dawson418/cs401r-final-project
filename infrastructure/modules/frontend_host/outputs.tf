output "host_public_ip" {
  description = "Elastic IP of the demo host (what the sender and visitors connect to)"
  value       = aws_eip.host.public_ip
}

output "host_private_ip" {
  description = "Private IP of the demo host"
  value       = aws_instance.host.private_ip
}

output "host_instance_id" {
  description = "Instance ID of the demo host (open a shell with: aws ssm start-session --target <id>)"
  value       = aws_instance.host.id
}

output "sender_public_ip" {
  description = "Elastic IP of the traffic sender; the host allows this address"
  value       = aws_eip.sender.public_ip
}

output "sender_second_public_ip" {
  description = "Elastic IP of the sender's second address; the host allows it too"
  value       = aws_eip.sender_second.public_ip
}

output "sender_source_addresses" {
  description = "Local addresses on the sender for the simulator's --sources flag (primary first)"
  value       = [local.sender_primary_ip, local.sender_second_ip]
}

output "sender_instance_id" {
  description = "Instance ID of the traffic sender (open a shell with: aws ssm start-session --target <id>)"
  value       = aws_instance.sender.id
}
