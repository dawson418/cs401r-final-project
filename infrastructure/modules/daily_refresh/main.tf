# Nightly data refresh (docs/SPLIT.md task D2). A Step Functions state machine runs:
#   check ingestion -> Glue curation rebuild -> crawler -> validate curated table
#   -> rebuild feature table v3 (Athena) -> validate it -> load recent days into the Feature Store.
# Any failure sends one message to the alert topic. The Lambda holds every step that is not Glue
# (src/refresh/refresh.py). The refresh must finish before the 07:00 UTC model monitoring run.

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
  name    = "${var.project}-${var.environment}-daily-refresh"
  account = data.aws_caller_identity.current.account_id
  region  = data.aws_region.current.name
  catalog = "arn:aws:glue:${local.region}:${local.account}"
}

# ── Lambda ───────────────────────────────────────────────────────────────────
data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "lambda" {
  name               = "${var.project}-${var.environment}-DailyRefreshLambda"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  description        = "Validates the curated table and rebuilds and loads the feature table each night"
}

data "aws_iam_policy_document" "lambda" {
  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.lambda.arn}:*"]
  }

  statement {
    sid       = "Athena"
    actions   = ["athena:StartQueryExecution", "athena:GetQueryExecution", "athena:GetQueryResults"]
    resources = ["arn:aws:athena:${local.region}:${local.account}:workgroup/primary"]
  }

  statement {
    sid = "CatalogForQueriesAndCtas"
    actions = [
      "glue:GetDatabase", "glue:GetTable", "glue:GetTables", "glue:GetPartition", "glue:GetPartitions",
      "glue:BatchGetPartition", "glue:CreateTable", "glue:DeleteTable", "glue:UpdateTable",
      "glue:BatchCreatePartition", "glue:CreatePartition",
    ]
    resources = [
      "${local.catalog}:catalog",
      "${local.catalog}:database/${var.database}",
      "${local.catalog}:table/${var.database}/*",
    ]
  }

  statement {
    sid       = "BucketList"
    actions   = ["s3:ListBucket", "s3:GetBucketLocation", "s3:ListBucketMultipartUploads"]
    resources = [var.bucket_arn]
  }

  statement {
    sid       = "ReadCurated"
    actions   = ["s3:GetObject"]
    resources = ["${var.bucket_arn}/curated/greynoise/mcp_sessions/*"]
  }

  statement {
    sid       = "ReadIngestWatermark"
    actions   = ["s3:GetObject"]
    resources = ["${var.bucket_arn}/state/watermark.json"]
  }

  statement {
    sid       = "RefreshState"
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["${var.bucket_arn}/state/feature_refresh.json"]
  }

  statement {
    sid       = "FeatureTableFiles"
    actions   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"]
    resources = ["${var.bucket_arn}/features/ip_daily_v3/*"]
  }

  statement {
    sid       = "AthenaResults"
    actions   = ["s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload"]
    resources = ["${var.bucket_arn}/artifacts/athena/refresh/*"]
  }

  statement {
    sid       = "LoadFeatureStore"
    actions   = ["sagemaker:PutRecord"]
    resources = ["arn:aws:sagemaker:${local.region}:${local.account}:feature-group/${var.feature_group_name}"]
  }
}

resource "aws_iam_role_policy" "lambda" {
  name   = "${local.name}-lambda-policy"
  role   = aws_iam_role.lambda.id
  policy = data.aws_iam_policy_document.lambda.json
}

# The feature SQL is packaged beside the handler so the Lambda builds the same table as `make build-features`.
data "archive_file" "lambda" {
  type        = "zip"
  output_path = "${path.module}/.build/refresh.zip"

  source {
    content  = file("${var.source_dir}/refresh.py")
    filename = "refresh.py"
  }

  source {
    content  = file(var.feature_sql_path)
    filename = "ip_daily_features_v3.sql"
  }
}

resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${local.name}"
  retention_in_days = var.log_retention_days
}

resource "aws_lambda_function" "refresh" {
  function_name                  = local.name
  role                           = aws_iam_role.lambda.arn
  runtime                        = "python3.12"
  handler                        = "refresh.lambda_handler"
  filename                       = data.archive_file.lambda.output_path
  source_code_hash               = data.archive_file.lambda.output_base64sha256
  timeout                        = 900
  memory_size                    = 1024
  reserved_concurrent_executions = 1

  environment {
    variables = {
      BUCKET           = var.bucket_name
      DATABASE         = var.database
      FEATURE_GROUP    = var.feature_group_name
      ATHENA_OUTPUT    = "s3://${var.bucket_name}/artifacts/athena/refresh/"
      EXPECTED_SENSORS = tostring(var.expected_sensors)
    }
  }

  depends_on = [aws_cloudwatch_log_group.lambda, aws_iam_role_policy.lambda]
}

# ── State machine ────────────────────────────────────────────────────────────
data "aws_iam_policy_document" "sfn_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["states.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "sfn" {
  name               = "${var.project}-${var.environment}-DailyRefreshStateMachine"
  assume_role_policy = data.aws_iam_policy_document.sfn_assume.json
  description        = "Runs the Glue job and crawler, calls the refresh Lambda, and sends failure alerts"
}

data "aws_iam_policy_document" "sfn" {
  statement {
    sid       = "GlueJob"
    actions   = ["glue:StartJobRun", "glue:GetJobRun", "glue:GetJobRuns", "glue:BatchStopJobRun"]
    resources = ["${local.catalog}:job/${var.glue_job_name}"]
  }

  statement {
    sid       = "GlueCrawler"
    actions   = ["glue:StartCrawler", "glue:GetCrawler"]
    resources = ["${local.catalog}:crawler/${var.crawler_name}"]
  }

  statement {
    sid       = "InvokeRefreshLambda"
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.refresh.arn, "${aws_lambda_function.refresh.arn}:*"]
  }

  statement {
    sid       = "AlertOnFailure"
    actions   = ["sns:Publish"]
    resources = [var.alert_topic_arn]
  }
}

resource "aws_iam_role_policy" "sfn" {
  name   = "${local.name}-sfn-policy"
  role   = aws_iam_role.sfn.id
  policy = data.aws_iam_policy_document.sfn.json
}

locals {
  retry_lambda = [{
    ErrorEquals     = ["Lambda.ServiceException", "Lambda.AWSLambdaException", "Lambda.SdkClientException", "Lambda.TooManyRequestsException"]
    IntervalSeconds = 5
    MaxAttempts     = 3
    BackoffRate     = 2
  }]
  catch_all = [{
    ErrorEquals = ["States.ALL"]
    ResultPath  = "$.error"
    Next        = "NotifyFailure"
  }]

  # One Lambda step: the execution input is passed through with the action added.
  steps = {
    CheckIngest = {
      action = "check_ingest"
      next   = "RunCuration"
    }
    ValidateCurated = {
      action = "validate_curated"
      next   = "BuildFeatures"
    }
    BuildFeatures = {
      action = "build_features"
      next   = "ValidateFeatures"
    }
    ValidateFeatures = {
      action = "validate_features"
      next   = "LoadFeatureStore"
    }
    LoadFeatureStore = {
      action = "load_feature_store"
      next   = "Done"
    }
  }

  lambda_states = {
    for name, step in local.steps : name => {
      Type     = "Task"
      Resource = "arn:aws:states:::lambda:invoke"
      Parameters = {
        FunctionName = aws_lambda_function.refresh.arn
        "Payload.$"  = "States.JsonMerge($, States.StringToJson('{\"action\":\"${step.action}\"}'), false)"
      }
      ResultSelector = { "result.$" = "$.Payload" }
      ResultPath     = "$.steps.${step.action}"
      Retry          = local.retry_lambda
      Catch          = local.catch_all
      Next           = step.next
    }
  }

  definition = {
    Comment        = "Nightly refresh: curated table, feature table, Feature Store"
    StartAt        = "CheckIngest"
    TimeoutSeconds = 10800
    States = merge(local.lambda_states, {
      RunCuration = {
        Type       = "Task"
        Resource   = "arn:aws:states:::glue:startJobRun.sync"
        Parameters = { JobName = var.glue_job_name }
        ResultPath = "$.steps.glue"
        Catch      = local.catch_all
        Next       = "StartCrawler"
      }
      StartCrawler = {
        Type       = "Task"
        Resource   = "arn:aws:states:::aws-sdk:glue:startCrawler"
        Parameters = { Name = var.crawler_name }
        ResultPath = null
        Catch      = local.catch_all
        Next       = "WaitForCrawler"
      }
      WaitForCrawler = {
        Type    = "Wait"
        Seconds = 30
        Next    = "GetCrawler"
      }
      GetCrawler = {
        Type       = "Task"
        Resource   = "arn:aws:states:::aws-sdk:glue:getCrawler"
        Parameters = { Name = var.crawler_name }
        ResultPath = "$.crawler"
        Catch      = local.catch_all
        Next       = "CrawlerFinished"
      }
      CrawlerFinished = {
        Type = "Choice"
        Choices = [{
          Variable     = "$.crawler.Crawler.State"
          StringEquals = "READY"
          Next         = "CrawlerSucceeded"
        }]
        Default = "WaitForCrawler"
      }
      CrawlerSucceeded = {
        Type = "Choice"
        Choices = [{
          Variable     = "$.crawler.Crawler.LastCrawl.Status"
          StringEquals = "SUCCEEDED"
          Next         = "ValidateCurated"
        }]
        Default = "CrawlerFailed"
      }
      CrawlerFailed = {
        Type       = "Pass"
        Result     = { Error = "CrawlerFailed", Cause = "The curated-table crawler did not finish with status SUCCEEDED" }
        ResultPath = "$.error"
        Next       = "NotifyFailure"
      }
      NotifyFailure = {
        Type     = "Task"
        Resource = "arn:aws:states:::sns:publish"
        Parameters = {
          TopicArn    = var.alert_topic_arn
          Subject     = "SwarmWatch nightly data refresh failed"
          "Message.$" = "States.Format('The nightly refresh failed. Error: {}', States.JsonToString($.error))"
        }
        ResultPath = null
        Next       = "Failed"
      }
      Failed = {
        Type  = "Fail"
        Error = "RefreshFailed"
        Cause = "See the alert message or the execution history"
      }
      Done = {
        Type = "Succeed"
      }
    })
  }
}

resource "aws_sfn_state_machine" "refresh" {
  name       = local.name
  role_arn   = aws_iam_role.sfn.arn
  definition = jsonencode(local.definition)

  depends_on = [aws_iam_role_policy.sfn]
}

# ── Schedule ─────────────────────────────────────────────────────────────────
data "aws_iam_policy_document" "events_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "events" {
  name               = "${var.project}-${var.environment}-DailyRefreshSchedule"
  assume_role_policy = data.aws_iam_policy_document.events_assume.json
  description        = "Lets EventBridge start the nightly refresh state machine"
}

resource "aws_iam_role_policy" "events" {
  name = "${local.name}-start-policy"
  role = aws_iam_role.events.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "states:StartExecution", Resource = aws_sfn_state_machine.refresh.arn }]
  })
}

resource "aws_cloudwatch_event_rule" "nightly" {
  name                = "${local.name}-nightly"
  description         = "Start the nightly data refresh"
  schedule_expression = var.schedule_expression
  state               = var.enabled ? "ENABLED" : "DISABLED"
}

resource "aws_cloudwatch_event_target" "nightly" {
  rule     = aws_cloudwatch_event_rule.nightly.name
  arn      = aws_sfn_state_machine.refresh.arn
  role_arn = aws_iam_role.events.arn
  input    = jsonencode({})
}
