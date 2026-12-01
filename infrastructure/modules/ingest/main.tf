# GreyNoise -> S3 ingest: Lambda (zipped from src/ingest, no build step),
# EventBridge schedule, and an empty Secrets Manager secret.
#
# The API key is NEVER set here, so it never reaches Terraform state. Store it
# with `make set-key`. The schedule starts DISABLED (var.enabled = false) until
# the key is set and `make probe` has confirmed API access.

terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
    archive = {
      source = "hashicorp/archive"
    }
  }
}

locals {
  function_name = "${var.project}-${var.environment}-greynoise-ingest"
}

resource "aws_secretsmanager_secret" "greynoise" {
  name                    = "${var.project}/${var.environment}/greynoise-api-key"
  description             = "GreyNoise API key for the sessions ingest. Value is set out-of-band with make set-key"
  recovery_window_in_days = 0
}

data "archive_file" "lambda" {
  type        = "zip"
  source_dir  = var.source_dir
  output_path = "${path.module}/.build/ingest.zip"
}

resource "aws_cloudwatch_log_group" "ingest" {
  name              = "/aws/lambda/${local.function_name}"
  retention_in_days = var.log_retention_days
}

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "permissions" {
  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.ingest.arn}:*"]
  }

  statement {
    sid       = "ReadApiKey"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.greynoise.arn]
  }

  statement {
    sid       = "ReadWriteRawAndState"
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["${var.bucket_arn}/raw/*", "${var.bucket_arn}/state/*"]
  }

  statement {
    sid       = "ListBucket"
    actions   = ["s3:ListBucket"]
    resources = [var.bucket_arn]
  }
}

resource "aws_iam_role" "lambda" {
  name               = "${local.function_name}-role"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

resource "aws_iam_role_policy" "lambda" {
  name   = "${local.function_name}-policy"
  role   = aws_iam_role.lambda.id
  policy = data.aws_iam_policy_document.permissions.json
}

resource "aws_lambda_function" "ingest" {
  function_name    = local.function_name
  role             = aws_iam_role.lambda.arn
  runtime          = "python3.12"
  handler          = "handler.lambda_handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = 300
  memory_size      = 512

  # A single writer keeps watermark updates ordered. EventBridge retries resume
  # from the last completed bounded window.
  reserved_concurrent_executions = 1

  environment {
    variables = {
      SECRET_ARN          = aws_secretsmanager_secret.greynoise.arn
      BUCKET              = var.bucket_name
      S3_PREFIX           = var.s3_prefix
      API_BASE            = var.api_base
      API_KEY_HEADER      = var.api_key_header
      SCOPE               = var.scope
      QUERY               = var.query
      PAGE_SIZE           = tostring(var.page_size)
      MAX_PAGES           = tostring(var.max_pages)
      LOOKBACK_MINUTES    = tostring(var.lookback_minutes)
      OVERLAP_MINUTES     = tostring(var.overlap_minutes)
      LAG_MINUTES         = tostring(var.lag_minutes)
      WINDOW_MINUTES      = tostring(var.window_minutes)
      MAX_WINDOWS_PER_RUN = tostring(var.max_windows_per_run)
    }
  }

  depends_on = [aws_cloudwatch_log_group.ingest, aws_iam_role_policy.lambda]
}

resource "aws_cloudwatch_event_rule" "schedule" {
  name                = "${local.function_name}-schedule"
  description         = "Pull new GreyNoise sessions into S3"
  schedule_expression = var.schedule_expression
  state               = var.enabled ? "ENABLED" : "DISABLED"
}

resource "aws_cloudwatch_event_target" "ingest" {
  rule = aws_cloudwatch_event_rule.schedule.name
  arn  = aws_lambda_function.ingest.arn

  retry_policy {
    maximum_event_age_in_seconds = 900
    maximum_retry_attempts       = 1
  }
}

resource "aws_lambda_permission" "events" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.ingest.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.schedule.arn
}
