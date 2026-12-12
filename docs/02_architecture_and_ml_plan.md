# SwarmWatch: Current Architecture and ML Decision Framework

Status: current as of December 5, 2026. This document separates deployed components from course-required future work and candidate ideas. `CLAUDE.md` defines the source-of-truth rules; `docs/01_requirements.md` records the course requirements.

## 1. Project vision

SwarmWatch aims to develop machine-learning methods that detect, analyze, and categorize malicious activity targeting Model Context Protocol (MCP) servers. Real-world sessions are collected through honeypots, then used to explore both supervised and unsupervised approaches, including whether the data exposes attack patterns that traditional detection misses.

The exact attack taxonomy, ML unit of analysis, labels, features, algorithms, evaluation design, serving architecture, and UI remain team decisions. Candidate ideas below are not approvals or implementation claims.

## 2. Confirmed data source behavior

- Two `t3.small` EC2 hosts with Elastic IPs run GreyNoise Swarm forwarders. Both are assigned GreyNoise's **MCP Server (Vulnerable)** profile.
- The EC2 instances do not run the interactive honeypot services. They forward traffic through WireGuard to GreyNoise's cloud.
- Session data is retrieved from `GET /v3/sessions` with workspace scope. The project account has working API access using the `key` authentication header.
- GreyNoise records include stable sensor UUIDs. `sensor_id` is the provenance key; destination IP and port are session attributes, not reliable sensor identity.
- Raw records contain the real response schema observed from GreyNoise. The schema should be treated as evolving rather than inferred from older documentation.
- Raw payload retention is allowed for this class research. Raw sessions, payloads, credentials, attacker identifiers, and unsanitized samples must remain out of Git and public storage.

## 3. Deployed AWS data pipeline

```text
Two EC2 Swarm forwarders
        │ WireGuard
        ▼
GreyNoise MCP honeypot profile and Sessions API
        │ every 15 minutes; explicit two-sensor query
        ▼
EventBridge ──▶ Lambda ingest ──▶ private S3 raw JSONL.gz
                                          │ on-demand full rebuild
                                          ▼
                                  Glue ETL + deduplication
                                          │
                                          ▼
                              compact date-partitioned Parquet
                                          │
                                          ▼
                         Glue crawler/catalog ──▶ Athena
```

### Ingestion

- EventBridge runs the Lambda every 15 minutes.
- Lambda queries only the two allowlisted sensor UUIDs.
- API processing uses bounded one-hour windows, a two-minute lag, a ten-minute overlap, pagination, retry handling, and reserved concurrency of one.
- The watermark lives at `state/watermark.json` in S3 and advances after every completed window. A failed or page-capped window does not advance it.
- Raw objects are gzipped JSON Lines under `raw/greynoise/sessions/dt=YYYY-MM-DD/hh=HH/`.
- Per-run metadata and catch-up tooling support audit and recovery.

### Curation

- `make build-clean-table` starts an on-demand Glue full rebuild.
- A record must match an allowlisted sensor UUID and the confirmed MCP profile UUID.
- Historical F5-profile records from sensor 1 remain in raw S3 but are excluded from the MCP table.
- Duplicate GreyNoise session `_id` values are removed globally.
- Source fields remain available; top-level names that are awkward in Athena are normalized and scalar sensor/profile/time/network helpers are added.
- Output is compact Snappy Parquet under `curated/greynoise/mcp_sessions/`, partitioned by `event_date`.
- The crawler registers `swarmwatch_dev.mcp_sessions`.
- Validation requires `count(*) = count(DISTINCT session_id)`, exactly two sensors, and exactly one profile.
- The ingest Lambda, the Glue job, and the crawler assume the `DataEngineer` role. That role carries the permissions those jobs used before the switch, including the GreyNoise secret read and the raw, state, and curated prefixes. It does not include Feature Store writes; those belong to the `MLEngineer` role.

Latest verified snapshot: 1,854,451 rows, 1,854,451 distinct session IDs, two sensors, and one MCP profile. This is a dated observation, not a fixed expected row count.

### ML platform skeleton

These resources sit beside the collector. They do not change the sensor VPC, the schedule, or the raw object layout.

- Service roles: `DataEngineer`, `MLEngineer`, `ModelMonitor`, and `ModelMonitorExecution`.
- A second VPC, `10.30.0.0/16`, with one public subnet and one private subnet. NAT is off.
- An idle SageMaker domain and an `MLEngineer` user profile in the private subnet. No Studio app is launched. Opening Studio needs NAT or VPC endpoints later.
- Empty `datacapture/` and `monitoring/` prefixes in the existing data bucket.

### Feature store (December 10, 2026)

- `make build-features` rebuilds `swarmwatch_dev.ip_daily_features` with Athena CTAS from `src/features/ip_daily_features.sql`. It writes one row per source IP per UTC day (Parquet under `features/ip_daily/`) and fails unless every `ip_day_id` is unique and no key is null.
- Terraform module `feature_store` deploys the SageMaker Feature Store group `swarmwatch-dev-ip-daily`. It is keyed on `ip_day_id` with `event_time` as the event time. The online store is enabled; the offline store is under `features/feature-store/` with an auto-created Glue table in `sagemaker_featurestore`. It runs as `MLEngineer`, which now has Feature Store record and offline-store permissions.
- `make load-feature-store` loads the feature table into the group with PutRecord.
- Column conventions: `f_*` are model features; `ctx_*` are context, not inputs by default; `gn_*` are GreyNoise judgments for evaluation only. Sensor identity is excluded.

No training job, endpoint, or monitoring schedule is deployed.

## 4. Implementation status against course requirements

| Area | Status | Current implementation or gap |
|---|---|---|
| Data collection | **Deployed** | Two EC2 Swarm forwarders with Elastic IPs and the MCP profile |
| Scheduled ingest | **Deployed** | EventBridge, Lambda on the DataEngineer role, Secrets Manager, bounded/checkpointed API windows, raw S3 |
| Data preparation | **Partially deployed** | Glue, running as DataEngineer, creates the clean session-level Parquet table; feature engineering has not started |
| Query/exploration | **Deployed** | Glue Data Catalog and Athena table |
| Feature Store or vector store | **Deployed (v1)** | SageMaker Feature Store group `swarmwatch-dev-ip-daily` (per source IP per day), online and offline stores; no vector store |
| Training pipeline | **Not built** | Idle SageMaker domain and MLEngineer role exist. No pipeline, training job, or selected algorithm |
| Model Registry | **Not built** | No model packages or approval workflow |
| Deployment/inference | **Not built** | No endpoint or scoring Lambda |
| API Gateway | **Not built** | No scoring/profile API |
| Model Monitoring | **Not built** | ModelMonitor roles and empty capture prefixes exist. No baseline or monitoring schedule |
| UI/demo application | **Not built** | Framework and analyst workflow are undecided |
| Scaling write-up | **Not final** | Candidate considerations exist below; no approved projection |
| Pricing estimate | **Not built** | No current AWS Pricing Calculator estimate |

The current Glue build is a manual full rebuild. Scheduled or incremental curation is a productionization decision, not an implemented capability.

## 5. ML discovery decisions still open

### Unit of analysis

Decided December 10, 2026 after the exploratory analysis: the main unit is one source IP per UTC day. About 96% of sessions are two-packet SYN probes, so a single session carries little signal. A session-level slice for the roughly 3,600 sessions that carried data remains an option.

### Attack taxonomy and labels

No final definition of an attack “type” exists. GreyNoise classification, tags/CVEs, Suricata fields, protocol fingerprints, and profile metadata may be useful as weak labels or evaluation aids, but their coverage and semantics must be measured in the actual table first. There is no confirmed ground-truth dataset.

### Candidate modeling approaches

These are options to compare, not selected architecture:

- Rule-based frequency/rarity baselines
- Isolation Forest or another unsupervised anomaly detector
- SageMaker Random Cut Forest, subject to fit and service constraints
- Clustering on engineered behavioral features
- Text or behavior embeddings followed by clustering
- A supervised classifier only if the exploratory analysis finds defensible labels

The project vision requires exploring supervised and unsupervised techniques; it does not predetermine a winning model.

### Evaluation

Still to decide: temporal split design, leakage controls, metrics, synthetic anomaly use, weak-label interpretation, cluster-quality measures, and a manual-review protocol. Sensor UUID should normally remain metadata rather than an input feature unless the experiment explicitly studies sensor differences.

## 6. Candidate feature families to audit

Availability and null rates must be measured before selection:

- Protocol, destination port, bytes, packets, duration, TCP flags, and timing
- HTTP method, path, host, user agent, headers, and payload-derived properties
- TLS/SSH/TCP fingerprints such as JA3/JA4/HASSH/JA4T when present
- Suricata signatures, classifications, tags, and CVEs when present
- Source geography, ASN/organization, hosting, VPN, proxy, or Tor indicators when present
- Time-window aggregates per source, such as session rate and distinct ports
- Cross-sensor observations, used carefully to avoid deployment-specific leakage

Raw payloads and credentials require explicit handling rules before becoming features.

## 7. Scaling and productionization topics

The required scaling write-up should evaluate rather than assume:

- More sensors and whether sensor allowlists should move from Terraform variables to managed metadata
- Lambda/API pagination limits and whether scheduled polling remains appropriate
- Incremental Glue partitions versus full rebuilds
- Athena partition projection and Parquet file sizing
- Offline versus online feature access
- Batch, asynchronous, serverless, or real-time inference based on the eventual UI and latency requirement
- Endpoint autoscaling, API throttling, caching, and tenant isolation only if those serving patterns are chosen
- Monitoring frequency and retraining triggers based on observed drift rather than a fixed schedule

## 8. Current risks and guardrails

| Risk | Current treatment |
|---|---|
| Overlapping API windows create duplicates | Preserve raw; globally deduplicate curated data on `_id` |
| API failures or page caps skip data | Checkpoint only completed bounded windows; retry without advancing the failed window |
| Old F5 traffic pollutes MCP analysis | Require both an allowlisted sensor UUID and the MCP profile UUID |
| Sensor identity leaks into ML conclusions | Retain `sensor_id` as metadata; decide deliberately whether any experiment uses it |
| Captured payloads expose sensitive material | Private encrypted S3; no raw data or unsanitized samples in Git |
| Full Glue rebuild becomes slow or expensive | Compact Parquet is implemented; incremental curation remains future work |
| Proposed ML services exceed account quotas | Check current quotas only after the team selects the modeling/serving design |
| Project documents overstate progress | Use `CLAUDE.md`, this status table, and live verification; label candidates and historical documents clearly |

## 9. Recommended next sequence

1. Profile the actual Athena table: schema, null rates, cardinality, time coverage, and per-sensor distributions.
2. Decide the ML unit of analysis and draft an attack taxonomy based on observed fields.
3. Build a reproducible feature dataset and leakage-safe temporal split.
4. Establish simple rule-based and unsupervised baselines.
5. Determine whether supervised learning is defensible from available labels.
6. Select the course-required Feature Store/vector store, Pipeline, Registry, serving, monitoring, and UI components based on those findings.

This ordering is technical guidance, not a course schedule; the user manages deadlines.
