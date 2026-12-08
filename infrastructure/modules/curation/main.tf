locals {
  name_prefix = "${var.project}-${var.environment}"
  database    = "${var.project}_${var.environment}"
  table       = "mcp_sessions"
  job_name    = "${local.name_prefix}-build-mcp-sessions"
}

resource "aws_glue_catalog_database" "this" {
  name = local.database
}

resource "aws_s3_object" "script" {
  bucket = var.bucket_name
  key    = "artifacts/glue/${basename(var.script_path)}"
  source = var.script_path
  etag   = filemd5(var.script_path)
}

resource "aws_glue_job" "curation" {
  name              = local.job_name
  role_arn          = var.role_arn
  glue_version      = "4.0"
  worker_type       = var.worker_type
  number_of_workers = var.number_of_workers
  timeout           = 60
  max_retries       = 0

  command {
    name            = "glueetl"
    python_version  = "3"
    script_location = "s3://${var.bucket_name}/${aws_s3_object.script.key}"
  }

  default_arguments = {
    "--job-language"                     = "python"
    "--enable-glue-datacatalog"          = "true"
    "--enable-metrics"                   = "true"
    "--enable-observability-metrics"     = "true"
    "--enable-continuous-cloudwatch-log" = "true"
    "--conf"                             = "spark.sql.shuffle.partitions=200"
    "--INPUT_PATH"                       = "s3://${var.bucket_name}/raw/greynoise/sessions/"
    "--OUTPUT_PATH"                      = "s3://${var.bucket_name}/curated/greynoise/mcp_sessions/"
    "--DATABASE_NAME"                    = aws_glue_catalog_database.this.name
    "--TABLE_NAME"                       = local.table
    "--MCP_SENSOR_IDS"                   = jsonencode(var.mcp_sensor_ids)
    "--MCP_PROFILE_ID"                   = var.mcp_profile_id
    "--TempDir"                          = "s3://${var.bucket_name}/artifacts/glue/tmp/"
  }

}
resource "aws_glue_crawler" "curated" {
  name          = "${local.name_prefix}-mcp-sessions"
  database_name = aws_glue_catalog_database.this.name
  role          = var.role_arn

  s3_target {
    path = "s3://${var.bucket_name}/curated/greynoise/mcp_sessions/"
  }

  schema_change_policy {
    delete_behavior = "LOG"
    update_behavior = "UPDATE_IN_DATABASE"
  }

}
