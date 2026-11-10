output "budget_name" {
  description = "Name of the monthly budget, or an empty string when disabled"
  value       = var.email == "" ? "" : "${var.project}-${var.environment}-monthly"
}
