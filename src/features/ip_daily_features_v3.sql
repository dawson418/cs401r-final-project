-- SwarmWatch feature set v3: one row per source IP per UTC day.
--
-- v3 = v2 plus the parts of the TCP fingerprint (JA4T: window size, maximum
-- segment size, window scale, number of TCP options) and how the sender picks
-- source ports. Scanning tools and botnets have characteristic values, which
-- helps separate groups that look alike on ports and TTL alone.
--
-- Previous header (v2):
--
-- v2 = v1 plus WHICH ports an IP targets (port-family shares) and the packet
-- time-to-live it sends with. Exploration showed these separate attacker types
-- far better than port counts alone (e.g. botnets hammer telnet with low TTLs,
-- research scanners sweep random ports with high TTLs). v1 is kept unchanged in
-- ip_daily_features.sql so earlier results stay reproducible.
--
-- Source: swarmwatch_dev.mcp_sessions (curated, deduplicated MCP-profile sessions).
-- Built by scripts/build-ip-daily-features.sh, which wraps this SELECT in a CTAS.
--
-- Column naming convention:
--   f_*    model input features (numeric)
--   ctx_*  descriptive context (network owner, geography). Not model inputs by default.
--   gn_*   GreyNoise's own judgments. Evaluation/interpretation only, never model inputs.
--   ip_day_id, source_ip, event_time, event_date   identifiers / Feature Store keys
--
-- Sensor identity is intentionally excluded so models cannot learn deployment shortcuts.

WITH s AS (
  SELECT
    source_ip,
    event_date,
    event_time,
    destination_port,
    CASE
      WHEN destination_port IN (23, 2323) THEN 'telnet'
      WHEN destination_port IN (22, 2222) THEN 'ssh'
      WHEN destination_port = 3389 THEN 'rdp'
      WHEN destination_port IN (5060, 5061) THEN 'sip'
      WHEN destination_port IN (3306, 5432, 1433, 6379, 27017, 9200, 11211) THEN 'database'
      WHEN destination_port IN (9001, 9002, 9009) THEN 'mcp_ports'
      WHEN destination_port IN (443, 80, 8080, 8000, 8443, 8888, 3000, 0) THEN 'web_or_icmp'
      ELSE 'other'
    END AS port_family,
    element_at(srcttl, 1) AS src_ttl,
    source.port AS src_port,
    TRY_CAST(split_part(element_at(tcp.ja4t, 1), '_', 1) AS integer) AS tcp_window,
    TRY_CAST(split_part(element_at(tcp.ja4t, 1), '_', 3) AS integer) AS tcp_mss,
    TRY_CAST(split_part(element_at(tcp.ja4t, 1), '_', 4) AS integer) AS tcp_wscale,
    IF(element_at(tcp.ja4t, 1) IS NULL, NULL,
       cardinality(split(split_part(element_at(tcp.ja4t, 1), '_', 2), '-'))) AS tcp_options,
    COALESCE(totdatabytes, 0)    AS data_bytes,
    COALESCE(network.packets, 0) AS packets,
    COALESCE(network.bytes, 0)   AS bytes,
    contains(protocol, 'tcp')  AS is_tcp,
    contains(protocol, 'udp')  AS is_udp,
    contains(protocol, 'icmp') AS is_icmp,
    contains(protocol, 'http') AS is_http,
    contains(protocol, 'tls')  AS is_tls,
    contains(protocol, 'ssh')  AS is_ssh,
    -- A TCP probe that never completed a handshake or sent data (a port scan).
    (contains(protocol, 'tcp')
       AND COALESCE(tcpflags.syn, 0) > 0
       AND COALESCE(tcpflags.ack, 0) = 0
       AND COALESCE(totdatabytes, 0) = 0) AS is_syn_only,
    COALESCE(any_match(http.path, p -> regexp_like(p, '(?i)^/(api/)?(mcp|sse|messages)')), false)
      OR COALESCE(any_match(http.requestBody, b -> b LIKE '%jsonrpc%'), false) AS is_mcp,
    COALESCE(any_match(http.requestBody, b -> regexp_like(b, '"method"\s*:\s*"initialize"')), false) AS is_mcp_initialize,
    COALESCE(any_match(http.requestBody, b -> regexp_like(b, '"method"\s*:\s*"tools/list"')), false) AS is_mcp_tools_list,
    COALESCE(any_match(http.requestBody, b -> regexp_like(b, '"method"\s*:\s*"tools/call"')), false) AS is_mcp_tools_call,
    http.path      AS http_paths,
    http.useragent AS http_useragents,
    tcp.ja4t       AS ja4t,
    tls.ja4        AS ja4,
    protocol,
    sourcemetadata,
    classification,
    transform(tag, t -> t.name) AS gn_tag_names
  FROM swarmwatch_dev.mcp_sessions
),

port_counts AS (
  SELECT source_ip, event_date, destination_port, count(*) AS c
  FROM s
  GROUP BY 1, 2, 3
),

port_entropy AS (
  -- Shannon entropy (bits) of the destination-port distribution.
  -- 0 = one port only; higher = spread across many ports.
  SELECT source_ip, event_date,
         -sum((c * 1.0 / total) * ln(c * 1.0 / total)) / ln(2) AS f_port_entropy
  FROM (
    SELECT *, sum(c) OVER (PARTITION BY source_ip, event_date) AS total
    FROM port_counts
  )
  GROUP BY 1, 2
),

agg AS (
  SELECT
    source_ip,
    event_date,
    max(event_time) AS last_seen,

    -- Volume and timing
    count(*)                                               AS f_sessions,
    count(DISTINCT hour(event_time))                       AS f_active_hours,
    date_diff('second', min(event_time), max(event_time))  AS f_active_span_s,

    -- Targeting
    count(DISTINCT destination_port)                       AS f_distinct_dst_ports,
    avg(IF(destination_port = 443, 1.0, 0.0))              AS f_share_port_443,
    avg(IF(destination_port IN (80, 8080, 8000, 3000, 8443), 1.0, 0.0)) AS f_share_web_alt_ports,

    -- Which services it targets (v2)
    avg(IF(port_family = 'telnet', 1.0, 0.0))    AS f_share_telnet,
    avg(IF(port_family = 'ssh', 1.0, 0.0))       AS f_share_ssh,
    avg(IF(port_family = 'rdp', 1.0, 0.0))       AS f_share_rdp,
    avg(IF(port_family = 'sip', 1.0, 0.0))       AS f_share_sip,
    avg(IF(port_family = 'database', 1.0, 0.0))  AS f_share_database,
    avg(IF(port_family = 'mcp_ports', 1.0, 0.0)) AS f_share_mcp_ports,
    avg(IF(port_family = 'other', 1.0, 0.0))     AS f_share_other_ports,

    -- Sender fingerprint (v2): average IP time-to-live as received
    COALESCE(avg(src_ttl), 0) AS f_mean_src_ttl,

    -- TCP fingerprint parts and source-port behavior (v3)
    COALESCE(approx_percentile(tcp_window, 0.5), 0)  AS f_tcp_window,
    COALESCE(approx_percentile(tcp_mss, 0.5), 0)     AS f_tcp_mss,
    COALESCE(approx_percentile(tcp_wscale, 0.5), 0)  AS f_tcp_wscale,
    COALESCE(approx_percentile(tcp_options, 0.5), 0) AS f_tcp_options,
    COALESCE(stddev_samp(src_port), 0)               AS f_src_port_spread,
    avg(IF(src_port < 32768, 1.0, 0.0))              AS f_share_low_src_port,

    -- Transport and handshake behavior
    avg(IF(is_syn_only, 1.0, 0.0))  AS f_share_syn_only,
    avg(IF(is_tcp, 1.0, 0.0))       AS f_share_tcp,
    avg(IF(is_udp, 1.0, 0.0))       AS f_share_udp,
    avg(IF(is_icmp, 1.0, 0.0))      AS f_share_icmp,
    avg(IF(data_bytes > 0, 1.0, 0.0)) AS f_share_with_data,
    count(DISTINCT array_join(array_sort(protocol), '+')) AS f_distinct_protocol_sets,

    -- Size
    avg(packets)        AS f_mean_packets,
    max(packets)        AS f_max_packets,
    avg(bytes)          AS f_mean_bytes,
    sum(data_bytes)     AS f_total_data_bytes,

    -- Application layer (distinct counts are 0, not NULL, when the IP had none)
    count_if(is_http)   AS f_http_sessions,
    count_if(is_tls)    AS f_tls_sessions,
    count_if(is_ssh)    AS f_ssh_sessions,
    COALESCE(cardinality(array_distinct(flatten(array_agg(http_paths) FILTER (WHERE http_paths IS NOT NULL)))), 0)           AS f_distinct_http_paths,
    COALESCE(cardinality(array_distinct(flatten(array_agg(http_useragents) FILTER (WHERE http_useragents IS NOT NULL)))), 0) AS f_distinct_user_agents,
    COALESCE(cardinality(array_distinct(flatten(array_agg(ja4t) FILTER (WHERE ja4t IS NOT NULL)))), 0)                       AS f_distinct_ja4t,
    COALESCE(cardinality(array_distinct(flatten(array_agg(ja4) FILTER (WHERE ja4 IS NOT NULL)))), 0)                         AS f_distinct_ja4,

    -- MCP-specific behavior
    count_if(is_mcp)             AS f_mcp_sessions,
    count_if(is_mcp_initialize)  AS f_mcp_initialize,
    count_if(is_mcp_tools_list)  AS f_mcp_tools_list,
    count_if(is_mcp_tools_call)  AS f_mcp_tools_call,

    -- Context (not model inputs by default)
    arbitrary(sourcemetadata.asn)          AS ctx_asn,
    arbitrary(sourcemetadata.org)          AS ctx_org,
    arbitrary(sourcemetadata.country_code) AS ctx_country_code,
    arbitrary(sourcemetadata.type)         AS ctx_network_type,
    CAST(COALESCE(bool_or(sourcemetadata.is_vpn), false) AS integer) AS ctx_is_vpn,
    CAST(COALESCE(bool_or(sourcemetadata.is_tor), false) AS integer) AS ctx_is_tor,

    -- GreyNoise judgments (evaluation only)
    max(CASE classification
          WHEN 'malicious'  THEN 3
          WHEN 'suspicious' THEN 2
          WHEN 'benign'     THEN 1
          ELSE 0 END) AS gn_class_rank,
    array_join(array_sort(array_distinct(flatten(
      array_agg(gn_tag_names) FILTER (WHERE gn_tag_names IS NOT NULL)))), '|') AS gn_tags
  FROM s
  GROUP BY 1, 2
)

SELECT
  a.source_ip || '#' || a.event_date AS ip_day_id,
  a.source_ip,
  -- Feature Store event time: end of the observed activity, ISO-8601 UTC.
  to_iso8601(a.last_seen) || 'Z' AS event_time,
  a.f_sessions,
  a.f_active_hours,
  a.f_active_span_s,
  a.f_distinct_dst_ports,
  e.f_port_entropy,
  a.f_share_port_443,
  a.f_share_web_alt_ports,
  a.f_share_telnet,
  a.f_share_ssh,
  a.f_share_rdp,
  a.f_share_sip,
  a.f_share_database,
  a.f_share_mcp_ports,
  a.f_share_other_ports,
  a.f_mean_src_ttl,
  a.f_tcp_window,
  a.f_tcp_mss,
  a.f_tcp_wscale,
  a.f_tcp_options,
  a.f_src_port_spread,
  a.f_share_low_src_port,
  a.f_share_syn_only,
  a.f_share_tcp,
  a.f_share_udp,
  a.f_share_icmp,
  a.f_share_with_data,
  a.f_distinct_protocol_sets,
  a.f_mean_packets,
  a.f_max_packets,
  a.f_mean_bytes,
  a.f_total_data_bytes,
  a.f_http_sessions,
  a.f_tls_sessions,
  a.f_ssh_sessions,
  a.f_distinct_http_paths,
  a.f_distinct_user_agents,
  a.f_distinct_ja4t,
  a.f_distinct_ja4,
  a.f_mcp_sessions,
  a.f_mcp_initialize,
  a.f_mcp_tools_list,
  a.f_mcp_tools_call,
  a.ctx_asn,
  a.ctx_org,
  a.ctx_country_code,
  a.ctx_network_type,
  a.ctx_is_vpn,
  a.ctx_is_tor,
  CASE a.gn_class_rank
    WHEN 3 THEN 'malicious'
    WHEN 2 THEN 'suspicious'
    WHEN 1 THEN 'benign'
    ELSE 'unknown' END AS gn_classification,
  a.gn_tags,
  a.event_date
FROM agg a
JOIN port_entropy e
  ON a.source_ip = e.source_ip AND a.event_date = e.event_date
