# Service roles for the data and ML path.
# DataEngineer is the execution role for the live ingest Lambda and the MCP
# Glue job. Its policy is the union of the permissions those jobs already had.
# Feature Store writes are intentionally absent until a feature group exists.

data "aws_caller_identity" "current" {}

data "aws_region" "current" {}

locals {
  ingest_function_name = "${var.project}-${var.environment}-greynoise-ingest"
  secret_arn_pattern   = "arn:aws:secretsmanager:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:secret:${var.project}/${var.environment}/greynoise-api-key-*"
  ingest_log_arn       = "arn:aws:logs:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda/${local.ingest_function_name}:*"
}

data "aws_iam_policy_document" "data_engineer_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type = "Service"
      identifiers = [
        "lambda.amazonaws.com",
        "glue.amazonaws.com",
        "sagemaker.amazonaws.com",
      ]
    }
  }
}

resource "aws_iam_role" "data_engineer" {
  name               = "${var.project}-${var.environment}-DataEngineer"
  assume_role_policy = data.aws_iam_policy_document.data_engineer_assume.json
  description        = "Placeholder execution role for ingest, curation, and later feature jobs"

  tags = {
    Name = "${var.project}-${var.environment}-DataEngineer"
  }
}

data "aws_iam_policy_document" "data_engineer" {
  statement {
    sid       = "IngestLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = [local.ingest_log_arn]
  }

  statement {
    sid       = "ReadApiKey"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [local.secret_arn_pattern]
  }

  statement {
    sid = "ReadWriteRawAndState"
    actions = [
      "s3:GetObject",
      "s3:PutObject",
    ]
    resources = [
      "${var.bucket_arn}/raw/*",
      "${var.bucket_arn}/state/*",
    ]
  }

  statement {
    sid = "GlueDataLakeObjects"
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

  statement {
    sid = "ListDataLake"
    actions = [
      "s3:GetBucketLocation",
      "s3:ListBucket",
    ]
    resources = [var.bucket_arn]
  }
}

resource "aws_iam_policy" "data_engineer" {
  name        = "${var.project}-${var.environment}-DataEngineer-policy"
  description = "Ingest and MCP curation permissions for the DataEngineer role"
  policy      = data.aws_iam_policy_document.data_engineer.json
}

resource "aws_iam_role_policy_attachment" "data_engineer" {
  role       = aws_iam_role.data_engineer.name
  policy_arn = aws_iam_policy.data_engineer.arn
}

resource "aws_iam_role_policy_attachment" "data_engineer_glue" {
  role       = aws_iam_role.data_engineer.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
}

data "aws_iam_policy_document" "sagemaker_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["sagemaker.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "ml_engineer" {
  name               = "${var.project}-${var.environment}-MLEngineer"
  assume_role_policy = data.aws_iam_policy_document.sagemaker_assume.json
  description        = "SageMaker execution role for the idle domain and later training"

  tags = {
    Name = "${var.project}-${var.environment}-MLEngineer"
  }
}

data "aws_iam_policy_document" "ml_engineer" {
  statement {
    sid = "SageMakerCore"
    actions = [
      "sagemaker:CreateTrainingJob",
      "sagemaker:DescribeTrainingJob",
      "sagemaker:StopTrainingJob",
      "sagemaker:CreateEndpoint",
      "sagemaker:DescribeEndpoint",
      "sagemaker:DeleteEndpoint",
      "sagemaker:CreateEndpointConfig",
      "sagemaker:DeleteEndpointConfig",
      "sagemaker:CreateMlflowApp",
      "sagemaker:DescribeMlflowApp",
      "sagemaker:ListMlflowApps",
      "sagemaker:CreatePresignedMlflowAppUrl",
      "sagemaker:RegisterModel",
      "sagemaker:CreateModelPackageGroup",
      "sagemaker:DescribeModelPackageGroup",
      "sagemaker:CreateModelPackage",
      "sagemaker:DescribeModelPackage",
      "sagemaker:UpdateModelPackage",
      "sagemaker:ListModelPackages",
      "sagemaker:AddTags",
      "sagemaker:ListTags",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "PassSelfToSageMaker"
    actions   = ["iam:PassRole"]
    resources = [aws_iam_role.ml_engineer.arn]

    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["sagemaker.amazonaws.com"]
    }
  }

  statement {
    sid = "StudioSelfService"
    actions = [
      "sagemaker:DescribeDomain",
      "sagemaker:ListDomains",
      "sagemaker:DescribeUserProfile",
      "sagemaker:ListUserProfiles",
      "sagemaker:DescribeSpace",
      "sagemaker:ListSpaces",
      "sagemaker:CreateSpace",
      "sagemaker:UpdateSpace",
      "sagemaker:DeleteSpace",
      "sagemaker:DescribeApp",
      "sagemaker:ListApps",
      "sagemaker:CreateApp",
      "sagemaker:DeleteApp",
      "sagemaker:CreatePresignedDomainUrl",
      "sagemaker:AddTags",
    ]
    resources = [
      "arn:aws:sagemaker:*:*:domain/*",
      "arn:aws:sagemaker:*:*:user-profile/*",
      "arn:aws:sagemaker:*:*:space/*",
      "arn:aws:sagemaker:*:*:app/*",
    ]
  }

  statement {
    sid = "S3ArtifactsAndFeatures"
    actions = [
      "s3:GetObject",
      "s3:PutObject",
      "s3:DeleteObject",
    ]
    resources = [
      "${var.bucket_arn}/artifacts/*",
      "${var.bucket_arn}/features/*",
    ]
  }

  statement {
    sid = "FeatureStoreRecords"
    actions = [
      "sagemaker:DescribeFeatureGroup",
      "sagemaker:PutRecord",
      "sagemaker:GetRecord",
      "sagemaker:BatchGetRecord",
      "sagemaker:DeleteRecord",
    ]
    resources = ["arn:aws:sagemaker:*:*:feature-group/${var.project}-${var.environment}-*"]
  }

  statement {
    sid = "PipelineJobsAndServing"
    actions = [
      "sagemaker:CreateProcessingJob",
      "sagemaker:DescribeProcessingJob",
      "sagemaker:StopProcessingJob",
      "sagemaker:CreatePipeline",
      "sagemaker:UpdatePipeline",
      "sagemaker:DescribePipeline",
      "sagemaker:StartPipelineExecution",
      "sagemaker:DescribePipelineExecution",
      "sagemaker:ListPipelineExecutionSteps",
      "sagemaker:CreateModel",
      "sagemaker:DescribeModel",
      "sagemaker:DeleteModel",
      "sagemaker:DescribeEndpointConfig",
      "sagemaker:UpdateEndpoint",
      "sagemaker:InvokeEndpoint",
    ]
    resources = ["*"]
  }

  statement {
    sid = "BedrockClusterNaming"
    actions = [
      "bedrock:InvokeModel",
      "bedrock:Converse",
    ]
    resources = [
      "arn:aws:bedrock:*::foundation-model/anthropic.*",
      "arn:aws:bedrock:*::foundation-model/amazon.nova-*",
      "arn:aws:bedrock:*:*:inference-profile/*",
    ]
  }

  statement {
    sid = "FeatureStoreOfflineS3"
    actions = [
      "s3:GetBucketAcl",
      "s3:PutObjectAcl",
    ]
    resources = [
      var.bucket_arn,
      "${var.bucket_arn}/features/*",
    ]
  }

  statement {
    sid = "FeatureStoreOfflineGlueTable"
    actions = [
      "glue:GetDatabase",
      "glue:CreateDatabase",
      "glue:GetTable",
      "glue:CreateTable",
      "glue:UpdateTable",
    ]
    resources = [
      "arn:aws:glue:*:*:catalog",
      "arn:aws:glue:*:*:database/sagemaker_featurestore",
      "arn:aws:glue:*:*:table/sagemaker_featurestore/*",
    ]
  }

  statement {
    sid = "S3DataCaptureWrite"
    actions = [
      "s3:PutObject",
      "s3:AbortMultipartUpload",
    ]
    resources = ["${var.bucket_arn}/datacapture/*"]
  }

  statement {
    sid = "S3BucketList"
    actions = [
      "s3:ListBucket",
      "s3:GetBucketLocation",
    ]
    resources = [var.bucket_arn]
  }

  statement {
    sid = "CloudWatchLogs"
    actions = [
      "logs:CreateLogGroup",
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = ["arn:aws:logs:*:*:log-group:/aws/sagemaker/*"]
  }

  statement {
    sid = "ECRRead"
    actions = [
      "ecr:GetDownloadUrlForLayer",
      "ecr:BatchGetImage",
      "ecr:GetAuthorizationToken",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "EndpointInstanceMetrics"
    actions   = ["cloudwatch:PutMetricData"]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "cloudwatch:namespace"
      values   = ["/aws/sagemaker/Endpoints"]
    }
  }
}

resource "aws_iam_policy" "ml_engineer" {
  name        = "${var.project}-${var.environment}-MLEngineer-policy"
  description = "SageMaker execution policy for the MLEngineer role"
  policy      = data.aws_iam_policy_document.ml_engineer.json
}

resource "aws_iam_role_policy_attachment" "ml_engineer" {
  role       = aws_iam_role.ml_engineer.name
  policy_arn = aws_iam_policy.ml_engineer.arn
}

resource "aws_iam_role" "model_monitor" {
  name               = "${var.project}-${var.environment}-ModelMonitor"
  assume_role_policy = data.aws_iam_policy_document.sagemaker_assume.json
  description        = "Read-only observer role for a later drift monitor"

  tags = {
    Name = "${var.project}-${var.environment}-ModelMonitor"
  }
}

data "aws_iam_policy_document" "model_monitor" {
  statement {
    sid = "CloudWatchMetrics"
    actions = [
      "cloudwatch:PutMetricData",
      "cloudwatch:GetMetricStatistics",
      "cloudwatch:PutMetricAlarm",
      "cloudwatch:DescribeAlarms",
    ]
    resources = ["*"]
  }

  statement {
    sid = "SageMakerReadDriftRuns"
    actions = [
      "sagemaker:ListProcessingJobs",
      "sagemaker:DescribeProcessingJob",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "S3ArtifactsRead"
    actions   = ["s3:GetObject"]
    resources = ["${var.bucket_arn}/artifacts/*"]
  }

  statement {
    sid       = "S3ListArtifacts"
    actions   = ["s3:ListBucket"]
    resources = [var.bucket_arn]

    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values = [
        "artifacts/*",
        "artifacts/",
      ]
    }
  }

  statement {
    sid       = "S3BucketLocation"
    actions   = ["s3:GetBucketLocation"]
    resources = [var.bucket_arn]
  }

  statement {
    sid = "CloudWatchLogs"
    actions = [
      "logs:CreateLogGroup",
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = [
      "arn:aws:logs:*:*:log-group:/aws/sagemaker/*",
      "arn:aws:logs:*:*:log-group:/aws/sagemaker/*:log-stream:*",
    ]
  }
}

resource "aws_iam_policy" "model_monitor" {
  name        = "${var.project}-${var.environment}-ModelMonitor-policy"
  description = "CloudWatch metrics and read-only access to artifacts"
  policy      = data.aws_iam_policy_document.model_monitor.json
}

resource "aws_iam_role_policy_attachment" "model_monitor" {
  role       = aws_iam_role.model_monitor.name
  policy_arn = aws_iam_policy.model_monitor.arn
}

resource "aws_iam_role" "model_monitor_execution" {
  name               = "${var.project}-${var.environment}-ModelMonitorExecution"
  assume_role_policy = data.aws_iam_policy_document.sagemaker_assume.json
  description        = "Execution role reserved for a later monitoring processing job"

  tags = {
    Name = "${var.project}-${var.environment}-ModelMonitorExecution"
  }
}

data "aws_iam_policy_document" "model_monitor_execution" {
  statement {
    sid = "ECRPullProcessingImage"
    actions = [
      "ecr:GetAuthorizationToken",
      "ecr:BatchCheckLayerAvailability",
      "ecr:GetDownloadUrlForLayer",
      "ecr:BatchGetImage",
    ]
    resources = ["*"]
  }

  statement {
    sid = "S3BucketList"
    actions = [
      "s3:ListBucket",
      "s3:GetBucketLocation",
    ]
    resources = [var.bucket_arn]
  }

  statement {
    sid     = "ReadCaptureBaselineAndCode"
    actions = ["s3:GetObject"]
    resources = [
      "${var.bucket_arn}/datacapture/*",
      "${var.bucket_arn}/monitoring/*",
    ]
  }

  statement {
    sid = "WriteMonitoringReports"
    actions = [
      "s3:PutObject",
      "s3:AbortMultipartUpload",
    ]
    resources = ["${var.bucket_arn}/monitoring/*"]
  }

  statement {
    sid = "CloudWatchLogs"
    actions = [
      "logs:CreateLogGroup",
      "logs:CreateLogStream",
      "logs:PutLogEvents",
      "logs:DescribeLogStreams",
    ]
    resources = ["arn:aws:logs:*:*:log-group:/aws/sagemaker/*"]
  }
}

resource "aws_iam_policy" "model_monitor_execution" {
  name        = "${var.project}-${var.environment}-ModelMonitorExecution-policy"
  description = "Read datacapture and monitoring prefixes and write monitoring reports"
  policy      = data.aws_iam_policy_document.model_monitor_execution.json
}

resource "aws_iam_role_policy_attachment" "model_monitor_execution" {
  role       = aws_iam_role.model_monitor_execution.name
  policy_arn = aws_iam_policy.model_monitor_execution.arn
}
