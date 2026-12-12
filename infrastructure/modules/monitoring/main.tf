# Daily model monitoring: a Lambda scores yesterday's IP-days with the live
# threat endpoint, compares the attacker-group mix with the previous week
# (src/monitoring/drift.py), writes a report to S3, and publishes CloudWatch
# metrics. Alarms raise "new pattern" and "collateral above target" to an SNS
# topic (email subscription only when alert_email is set).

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

data "aws_region" "current" {}
data "aws_caller_identity" "current" {}

locals {
  name      = "${var.project}-${var.environment}-model-monitor"
  account   = data.aws_caller_identity.current.account_id
  region    = data.aws_region.current.name
  namespace = "SwarmWatch/Monitoring"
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

resource "aws_iam_role" "monitor" {
  name               = "${var.project}-${var.environment}-ModelMonitorLambda"
  assume_role_policy = data.aws_iam_policy_document.assume.json
  description        = "Daily drift / new-pattern monitor for the threat model"
}

data "aws_iam_policy_document" "monitor" {
  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.monitor.arn}:*"]
  }

  statement {
    sid       = "Athena"
    actions   = ["athena:StartQueryExecution", "athena:GetQueryExecution", "athena:GetQueryResults"]
    resources = ["arn:aws:athena:${local.region}:${local.account}:workgroup/primary"]
  }

  statement {
    sid     = "GlueCatalogRead"
    actions = ["glue:GetDatabase", "glue:GetTable", "glue:GetPartition", "glue:GetPartitions"]
    resources = [
      "arn:aws:glue:${local.region}:${local.account}:catalog",
      "arn:aws:glue:${local.region}:${local.account}:database/${var.database}",
      "arn:aws:glue:${local.region}:${local.account}:table/${var.database}/${var.table}",
    ]
  }

  statement {
    sid       = "BucketList"
    actions   = ["s3:ListBucket", "s3:GetBucketLocation"]
    resources = [var.bucket_arn]
  }

  statement {
    sid       = "ReadFeatures"
    actions   = ["s3:GetObject"]
    resources = ["${var.bucket_arn}/${var.features_prefix}*"]
  }

  statement {
    sid     = "AthenaResultsAndReports"
    actions = ["s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload"]
    resources = [
      "${var.bucket_arn}/artifacts/athena/monitoring/*",
      "${var.bucket_arn}/monitoring/daily/*",
    ]
  }

  statement {
    sid       = "ScoreWithEndpoint"
    actions   = ["sagemaker:InvokeEndpoint"]
    resources = ["arn:aws:sagemaker:${local.region}:${local.account}:endpoint/${var.endpoint_name}"]
  }

  statement {
    sid     = "CampaignBriefs"
    actions = ["bedrock:InvokeModel", "bedrock:Converse"]
    # Cross-region inference profile plus the foundation model in each Region it routes to.
    resources = [
      "arn:aws:bedrock:${local.region}:${local.account}:inference-profile/${var.brief_model_id}",
      "arn:aws:bedrock:*::foundation-model/${trimprefix(var.brief_model_id, "us.")}",
    ]
  }

  statement {
    sid       = "AlertEmails"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }

  statement {
    sid       = "Metrics"
    actions   = ["cloudwatch:PutMetricData"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "cloudwatch:namespace"
      values   = [local.namespace]
    }
  }
}

resource "aws_iam_role_policy" "monitor" {
  name   = "${local.name}-policy"
  role   = aws_iam_role.monitor.id
  policy = data.aws_iam_policy_document.monitor.json
}

data "archive_file" "lambda" {
  type        = "zip"
  source_dir  = var.source_dir
  excludes    = ["__pycache__"]
  output_path = "${path.module}/.build/monitor.zip"
}

resource "aws_cloudwatch_log_group" "monitor" {
  name              = "/aws/lambda/${local.name}"
  retention_in_days = var.log_retention_days
}

resource "aws_lambda_function" "monitor" {
  function_name                  = local.name
  role                           = aws_iam_role.monitor.arn
  runtime                        = "python3.12"
  handler                        = "handler.lambda_handler"
  filename                       = data.archive_file.lambda.output_path
  source_code_hash               = data.archive_file.lambda.output_base64sha256
  timeout                        = 900
  memory_size                    = 512
  reserved_concurrent_executions = 1

  environment {
    variables = {
      BUCKET          = var.bucket_name
      DATABASE        = var.database
      TABLE           = var.table
      ENDPOINT        = var.endpoint_name
      REPORT_PREFIX   = "monitoring/daily/"
      ATHENA_OUTPUT   = "s3://${var.bucket_name}/artifacts/athena/monitoring/"
      NAMESPACE       = local.namespace
      HISTORY_DAYS    = tostring(var.history_days)
      ALERT_TOPIC_ARN = aws_sns_topic.alerts.arn
      BRIEF_MODEL_ID  = var.brief_model_id
    }
  }

  depends_on = [aws_cloudwatch_log_group.monitor, aws_iam_role_policy.monitor]
}

resource "aws_cloudwatch_event_rule" "daily" {
  name                = "${local.name}-daily"
  description         = "Score yesterday's traffic and check for drift / new attack patterns"
  schedule_expression = var.schedule_expression
  state               = var.enabled ? "ENABLED" : "DISABLED"
}

resource "aws_cloudwatch_event_target" "daily" {
  rule = aws_cloudwatch_event_rule.daily.name
  arn  = aws_lambda_function.monitor.arn

  retry_policy {
    maximum_event_age_in_seconds = 3600
    maximum_retry_attempts       = 1
  }
}

resource "aws_lambda_permission" "events" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.monitor.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.daily.arn
}

resource "aws_sns_topic" "alerts" {
  name = "${local.name}-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_cloudwatch_metric_alarm" "new_pattern" {
  alarm_name          = "${local.name}-new-pattern"
  alarm_description   = "The attacker-group mix jumped (PSI >= 1.0 vs the 7-day median) or one group surged to >= 5% of traffic: likely a new campaign"
  namespace           = local.namespace
  metric_name         = "NewPatternAlert"
  statistic           = "Maximum"
  period              = 86400
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "collateral" {
  alarm_name          = "${local.name}-harmless-blocked"
  alarm_description   = "More than 10% of GreyNoise-benign IP-days were blocked (grading-only check on the live model)"
  namespace           = local.namespace
  metric_name         = "GreyNoiseBenignBlocked"
  statistic           = "Maximum"
  period              = 86400
  evaluation_periods  = 1
  threshold           = 0.10
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}
