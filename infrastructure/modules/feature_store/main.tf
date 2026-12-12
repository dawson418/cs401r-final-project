# SageMaker Feature Store feature groups: one record per source IP per UTC day.
# ip_daily mirrors feature set v1 (src/features/ip_daily_features.sql) and
# ip_daily_v3 mirrors feature set v3 (src/features/ip_daily_features_v3.sql),
# which the threat model trains on. Change each list together with its SQL.
#
# Offline store: Parquet in the existing private data bucket under
# features/feature-store/, registered in the Glue catalog by SageMaker. Training
# reads from here. Online store: latest record per ip_day_id, for low-latency
# lookups by the scoring API.

locals {
  feature_group_name = "${var.project}-${var.environment}-ip-daily"

  string_features = [
    "ip_day_id",
    "source_ip",
    "event_time",
    "event_date",
    "ctx_asn",
    "ctx_org",
    "ctx_country_code",
    "ctx_network_type",
    "gn_classification",
    "gn_tags",
  ]

  integral_features = [
    "f_sessions",
    "f_active_hours",
    "f_active_span_s",
    "f_distinct_dst_ports",
    "f_distinct_protocol_sets",
    "f_max_packets",
    "f_total_data_bytes",
    "f_http_sessions",
    "f_tls_sessions",
    "f_ssh_sessions",
    "f_distinct_http_paths",
    "f_distinct_user_agents",
    "f_distinct_ja4t",
    "f_distinct_ja4",
    "f_mcp_sessions",
    "f_mcp_initialize",
    "f_mcp_tools_list",
    "f_mcp_tools_call",
    "ctx_is_vpn",
    "ctx_is_tor",
  ]

  fractional_features = [
    "f_port_entropy",
    "f_share_port_443",
    "f_share_web_alt_ports",
    "f_share_syn_only",
    "f_share_tcp",
    "f_share_udp",
    "f_share_icmp",
    "f_share_with_data",
    "f_mean_packets",
    "f_mean_bytes",
  ]

  # Feature set v3 = v1 plus port-family shares, source TTL, TCP fingerprint
  # parts (JA4T window/MSS/scale/option count), and source-port spread.
  v3_integral_features = concat(local.integral_features, [
    "f_tcp_window",
    "f_tcp_mss",
    "f_tcp_wscale",
    "f_tcp_options",
  ])

  v3_fractional_features = concat(local.fractional_features, [
    "f_share_telnet",
    "f_share_ssh",
    "f_share_rdp",
    "f_share_sip",
    "f_share_database",
    "f_share_mcp_ports",
    "f_share_other_ports",
    "f_mean_src_ttl",
    "f_src_port_spread",
    "f_share_low_src_port",
  ])
}

resource "aws_sagemaker_feature_group" "ip_daily" {
  feature_group_name             = local.feature_group_name
  record_identifier_feature_name = "ip_day_id"
  event_time_feature_name        = "event_time"
  role_arn                       = var.role_arn
  description                    = "SwarmWatch feature set v1: honeypot activity per source IP per UTC day"

  dynamic "feature_definition" {
    for_each = local.string_features
    content {
      feature_name = feature_definition.value
      feature_type = "String"
    }
  }

  dynamic "feature_definition" {
    for_each = local.integral_features
    content {
      feature_name = feature_definition.value
      feature_type = "Integral"
    }
  }

  dynamic "feature_definition" {
    for_each = local.fractional_features
    content {
      feature_name = feature_definition.value
      feature_type = "Fractional"
    }
  }

  offline_store_config {
    disable_glue_table_creation = false

    s3_storage_config {
      s3_uri = "s3://${var.bucket_name}/${var.offline_store_prefix}"
    }
  }

  online_store_config {
    enable_online_store = var.enable_online_store
  }

  tags = {
    Name = local.feature_group_name
  }
}

resource "aws_sagemaker_feature_group" "ip_daily_v3" {
  feature_group_name             = "${local.feature_group_name}-v3"
  record_identifier_feature_name = "ip_day_id"
  event_time_feature_name        = "event_time"
  role_arn                       = var.role_arn
  description                    = "SwarmWatch feature set v3 (model inputs): honeypot activity per source IP per UTC day"

  dynamic "feature_definition" {
    for_each = local.string_features
    content {
      feature_name = feature_definition.value
      feature_type = "String"
    }
  }

  dynamic "feature_definition" {
    for_each = local.v3_integral_features
    content {
      feature_name = feature_definition.value
      feature_type = "Integral"
    }
  }

  dynamic "feature_definition" {
    for_each = local.v3_fractional_features
    content {
      feature_name = feature_definition.value
      feature_type = "Fractional"
    }
  }

  offline_store_config {
    disable_glue_table_creation = false

    s3_storage_config {
      s3_uri = "s3://${var.bucket_name}/${var.offline_store_prefix}"
    }
  }

  online_store_config {
    enable_online_store = var.enable_online_store
  }

  tags = {
    Name = "${local.feature_group_name}-v3"
  }
}
