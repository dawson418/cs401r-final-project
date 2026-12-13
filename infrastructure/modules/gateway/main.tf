# The enforcement front door for the demo MCP server (docs/SPLIT.md D3-D5):
#   API Gateway (HTTP API) -> Lambda (src/gateway) -> DynamoDB state + SageMaker scoring endpoint.
# One Lambda holds the enforcement layer, the payload check, and the demo MCP server itself.
# Nothing here is deployed until someone runs terraform apply.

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
  name     = "${var.project}-${var.environment}-gateway"
  account  = data.aws_caller_identity.current.account_id
  region   = data.aws_region.current.name
  function = "${local.name}-fn"
}

# One table, partition key pk and sort key sk; see src/gateway/stores.py for the item layout.
resource "aws_dynamodb_table" "gateway" {
  name         = local.name
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"
  range_key    = "sk"

  attribute {
    name = "pk"
    type = "S"
  }

  attribute {
    name = "sk"
    type = "S"
  }

  ttl {
    attribute_name = "ttl"
    enabled        = true
  }
}

# The demo bearer token. Terraform creates only the empty secret; scripts/set-demo-token.sh fills it.
resource "aws_secretsmanager_secret" "token" {
  name                    = "${local.name}-demo-token"
  description             = "Bearer token for the SwarmWatch demo MCP server"
  recovery_window_in_days = 0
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

resource "aws_iam_role" "gateway" {
  name               = "${var.project}-${var.environment}-GatewayLambda"
  assume_role_policy = data.aws_iam_policy_document.assume.json
  description        = "Demo MCP gateway: state in DynamoDB, scoring through the threat endpoint"
}

data "aws_iam_policy_document" "gateway" {
  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.gateway.arn}:*"]
  }

  statement {
    sid       = "State"
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:Query"]
    resources = [aws_dynamodb_table.gateway.arn]
  }

  statement {
    sid       = "ScoreWithEndpoint"
    actions   = ["sagemaker:InvokeEndpoint"]
    resources = ["arn:aws:sagemaker:${local.region}:${local.account}:endpoint/${var.endpoint_name}"]
  }

  statement {
    sid       = "ReadDemoToken"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.token.arn]
  }

  # Background scoring: the function invokes itself asynchronously when the endpoint is cold.
  statement {
    sid       = "SelfInvoke"
    actions   = ["lambda:InvokeFunction"]
    resources = ["arn:aws:lambda:${local.region}:${local.account}:function:${local.function}"]
  }
}

resource "aws_iam_role_policy" "gateway" {
  name   = "${local.name}-policy"
  role   = aws_iam_role.gateway.id
  policy = data.aws_iam_policy_document.gateway.json
}

data "archive_file" "lambda" {
  type        = "zip"
  source_dir  = var.source_dir
  excludes    = ["__pycache__", "local_server.py"]
  output_path = "${path.module}/.build/gateway.zip"
}

resource "aws_cloudwatch_log_group" "gateway" {
  name              = "/aws/lambda/${local.function}"
  retention_in_days = var.log_retention_days
}

resource "aws_lambda_function" "gateway" {
  function_name    = local.function
  role             = aws_iam_role.gateway.arn
  runtime          = "python3.12"
  handler          = "gateway_handler.lambda_handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = 60
  memory_size      = 256

  environment {
    variables = {
      TABLE_NAME         = aws_dynamodb_table.gateway.name
      ENDPOINT_NAME      = var.endpoint_name
      SCORER             = var.scorer
      TOKEN_SECRET_ARN   = aws_secretsmanager_secret.token.arn
      SELF_FUNCTION_NAME = local.function
      ALLOWLIST_CIDRS    = join(",", var.allowlist_cidrs)
      BLOCK_TTL_S        = tostring(var.block_ttl_seconds)
      SOFT_TTL_S         = tostring(var.soft_ttl_seconds)
      RATE_LIMIT         = tostring(var.rate_limit_per_window)
      ROW_DEFAULTS_JSON  = var.row_defaults_json
    }
  }

  depends_on = [aws_cloudwatch_log_group.gateway, aws_iam_role_policy.gateway]
}

resource "aws_apigatewayv2_api" "gateway" {
  name          = local.name
  protocol_type = "HTTP"
  description   = "Public front door for the SwarmWatch demo MCP server"
}

resource "aws_apigatewayv2_integration" "gateway" {
  api_id                 = aws_apigatewayv2_api.gateway.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.gateway.invoke_arn
  payload_format_version = "2.0"
  timeout_milliseconds   = 29000
}

# Every path goes to the Lambda, so the recon paths (/sse, /messages/, ...) are seen and scored too.
resource "aws_apigatewayv2_route" "default" {
  api_id    = aws_apigatewayv2_api.gateway.id
  route_key = "$default"
  target    = "integrations/${aws_apigatewayv2_integration.gateway.id}"
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.gateway.id
  name        = "$default"
  auto_deploy = true

  default_route_settings {
    throttling_rate_limit  = var.throttle_rate_limit
    throttling_burst_limit = var.throttle_burst_limit
  }
}

resource "aws_lambda_permission" "apigw" {
  statement_id  = "AllowApiGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.gateway.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.gateway.execution_arn}/*/*"
}
