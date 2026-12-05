locals {
  name_prefix = "${var.project}-${var.environment}"
  database    = "${var.project}_${var.environment}"
  table       = "mcp_sessions"
  job_name    = "${local.name_prefix}-build-mcp-sessions"
}

resource "aws_glue_catalog_database" "this" {
  name = local.database
}

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["glue.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "glue" {
  name               = "${local.job_name}-role"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

resource "aws_iam_role_policy_attachment" "glue_service" {
  role       = aws_iam_role.glue.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
}

data "aws_iam_policy_document" "data_lake" {
  statement {
    sid = "ListDataLake"
    actions = [
      "s3:GetBucketLocation",
      "s3:ListBucket",
    ]
    resources = [var.bucket_arn]
  }

  statement {
    sid = "ReadRawWriteCurated"
    actions = [
      "s3:DeleteObject",
      "s3:GetObject",
      "s3:PutObject",
    ]
    resources = [
      "${var.bucket_arn}/raw/*",
      "${var.bucket_arn}/curated/*",
      "${var.bucket_arn}/artifacts/glue/*",
      "${var.bucket_arn}/state/curation/*",
    ]
  }
}

resource "aws_iam_role_policy" "data_lake" {
  name   = "${local.job_name}-data-lake"
  role   = aws_iam_role.glue.id
  policy = data.aws_iam_policy_document.data_lake.json
}

resource "aws_s3_object" "script" {
  bucket = var.bucket_name
  key    = "artifacts/glue/${basename(var.script_path)}"
  source = var.script_path
  etag   = filemd5(var.script_path)
}

resource "aws_glue_job" "curation" {
  name              = local.job_name
  role_arn          = aws_iam_role.glue.arn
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

  depends_on = [
    aws_iam_role_policy.data_lake,
    aws_iam_role_policy_attachment.glue_service,
  ]
}
resource "aws_glue_crawler" "curated" {
  name          = "${local.name_prefix}-mcp-sessions"
  database_name = aws_glue_catalog_database.this.name
  role          = aws_iam_role.glue.arn

  s3_target {
    path = "s3://${var.bucket_name}/curated/greynoise/mcp_sessions/"
  }

  schema_change_policy {
    delete_behavior = "LOG"
    update_behavior = "UPDATE_IN_DATABASE"
  }

  depends_on = [
    aws_iam_role_policy.data_lake,
    aws_iam_role_policy_attachment.glue_service,
  ]
}
