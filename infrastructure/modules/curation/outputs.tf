output "job_name" {
  description = "Glue job that builds the clean MCP session table"
  value       = aws_glue_job.curation.name
}

output "database_name" {
  description = "Glue Data Catalog database containing the clean table"
  value       = aws_glue_catalog_database.this.name
}

output "table_name" {
  description = "Glue Data Catalog table containing unique MCP sessions"
  value       = local.table
}

output "crawler_name" {
  description = "Glue crawler that registers the curated Parquet table"
  value       = aws_glue_crawler.curated.name
}
