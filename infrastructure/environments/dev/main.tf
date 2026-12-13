# environments/dev: wires the modules together. Each module call passes
# var.project and var.environment down; nothing in modules/ hardcodes a name.

data "aws_caller_identity" "current" {}

locals {
  mcp_sensor_query = join(" OR ", [for sensor_id in var.mcp_sensor_ids : "sensor.id:${sensor_id}"])
}

data "aws_availability_zones" "available" {
  state = "available"

  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

module "network" {
  source             = "../../modules/network"
  project            = var.project
  environment        = var.environment
  vpc_cidr           = var.vpc_cidr
  public_subnet_cidr = var.public_subnet_cidr
  availability_zone  = data.aws_availability_zones.available.names[0]
}

module "sensor" {
  source           = "../../modules/sensor"
  project          = var.project
  environment      = var.environment
  vpc_id           = module.network.vpc_id
  subnet_id        = module.network.public_subnet_id
  instance_type    = var.sensor_instance_type
  sensor_count     = var.sensor_count
  root_volume_gb   = var.sensor_root_volume_gb
  private_key_path = "${path.root}/../../../.secrets/sensor.pem"

  # The Elastic IP association needs the internet gateway attached first.
  depends_on = [module.network]
}

module "storage" {
  source        = "../../modules/storage"
  project       = var.project
  environment   = var.environment
  bucket_name   = "${var.project}-${var.environment}-data-${data.aws_caller_identity.current.account_id}"
  force_destroy = var.force_destroy_data
}

module "iam" {
  source      = "../../modules/iam"
  project     = var.project
  environment = var.environment
  bucket_arn  = module.storage.bucket_arn
}

module "ml_network" {
  source              = "../../modules/ml_network"
  project             = var.project
  environment         = var.environment
  vpc_cidr            = var.ml_vpc_cidr
  public_subnet_cidr  = var.ml_public_subnet_cidr
  private_subnet_cidr = var.ml_private_subnet_cidr
  availability_zone   = data.aws_availability_zones.available.names[0]
  enable_nat_gateway  = var.ml_enable_nat_gateway
}

module "sagemaker" {
  source             = "../../modules/sagemaker"
  project            = var.project
  environment        = var.environment
  vpc_id             = module.ml_network.vpc_id
  subnet_ids         = [module.ml_network.private_subnet_id]
  security_group_ids = [module.ml_network.security_group_id]
  execution_role_arn = module.iam.ml_engineer_role_arn
}

module "feature_store" {
  source      = "../../modules/feature_store"
  project     = var.project
  environment = var.environment
  bucket_name = module.storage.bucket_name
  role_arn    = module.iam.ml_engineer_role_arn

  # The role's offline-store permissions must exist before SageMaker validates them.
  depends_on = [module.iam]
}

module "monitoring" {
  source        = "../../modules/monitoring"
  project       = var.project
  environment   = var.environment
  bucket_name   = module.storage.bucket_name
  bucket_arn    = module.storage.bucket_arn
  source_dir    = "${path.root}/../../../src/monitoring"
  endpoint_name = "${var.project}-${var.environment}-threat"
}

module "daily_refresh" {
  source             = "../../modules/daily_refresh"
  project            = var.project
  environment        = var.environment
  bucket_name        = module.storage.bucket_name
  bucket_arn         = module.storage.bucket_arn
  source_dir         = "${path.root}/../../../src/refresh"
  feature_sql_path   = "${path.root}/../../../src/features/ip_daily_features_v3.sql"
  database           = module.curation.database_name
  glue_job_name      = module.curation.job_name
  crawler_name       = module.curation.crawler_name
  feature_group_name = module.feature_store.feature_group_v3_name
  alert_topic_arn    = module.monitoring.alerts_topic_arn
}

module "gateway" {
  source          = "../../modules/gateway"
  project         = var.project
  environment     = var.environment
  source_dir      = "${path.root}/../../../src/gateway"
  endpoint_name   = "${var.project}-${var.environment}-threat"
  scorer          = var.gateway_scorer
  allowlist_cidrs = var.gateway_allowlist_cidrs
}

module "frontend_host" {
  count = var.frontend_enabled ? 1 : 0

  source              = "../../modules/frontend_host"
  project             = var.project
  environment         = var.environment
  availability_zone   = data.aws_availability_zones.available.names[0]
  endpoint_name       = "${var.project}-${var.environment}-threat"
  endpoint_arn        = "arn:aws:sagemaker:${var.aws_region}:${data.aws_caller_identity.current.account_id}:endpoint/${var.project}-${var.environment}-threat"
  table_arn           = module.gateway.table_arn
  table_name          = module.gateway.table_name
  token_secret_arn    = module.gateway.token_secret_arn
  artifact_bucket     = module.storage.bucket_name
  extra_allowed_cidrs = var.frontend_extra_allowed_cidrs
  watch_mode          = var.frontend_watch_mode
}

module "ingest" {
  source              = "../../modules/ingest"
  project             = var.project
  environment         = var.environment
  bucket_name         = module.storage.bucket_name
  bucket_arn          = module.storage.bucket_arn
  role_arn            = module.iam.data_engineer_role_arn
  source_dir          = "${path.root}/../../../src/ingest"
  enabled             = var.ingest_enabled
  schedule_expression = var.ingest_schedule
  lookback_minutes    = var.ingest_lookback_minutes
  window_minutes      = var.ingest_window_minutes
  max_windows_per_run = var.ingest_max_windows_per_run
  api_key_header      = var.ingest_api_key_header
  query               = local.mcp_sensor_query
}

module "curation" {
  source         = "../../modules/curation"
  project        = var.project
  environment    = var.environment
  bucket_name    = module.storage.bucket_name
  bucket_arn     = module.storage.bucket_arn
  script_path    = "${path.root}/../../../src/curation/build_mcp_sessions.py"
  role_arn       = module.iam.data_engineer_role_arn
  mcp_sensor_ids = var.mcp_sensor_ids
  mcp_profile_id = var.mcp_profile_id
}

module "budget" {
  source      = "../../modules/budget"
  project     = var.project
  environment = var.environment
  email       = var.budget_email
  limit_usd   = var.budget_limit_usd
}
