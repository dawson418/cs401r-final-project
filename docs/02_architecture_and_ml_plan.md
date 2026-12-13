# SwarmWatch: Current Architecture and ML Decision Framework

Status: data pipeline sections as of December 5, 2026; ML platform and implementation-status sections updated December 12, 2026 after the ML work was merged. This document separates deployed components from course-required future work and candidate ideas. `CLAUDE.md` defines the source-of-truth rules; `docs/01_requirements.md` records the course requirements. The ML design, results and run instructions live in `docs/SPLIT.md`, `docs/04_ml_experiment_log.md`, `docs/05_evaluation.md`, `docs/06_model_card.md` and `docs/RUNBOOK.md` section 10; this file only summarizes them.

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

### ML implementation (December 11-12, 2026)

Summarized from `CLAUDE.md` and `docs/RUNBOOK.md` section 10; the sources above hold the detail and results.

- **Features:** `make build-features` builds v1 (`ip_daily_features`), v2 and v3 (`FEATURE_VERSION=v3`, the model's inputs) tables in Athena. v1 and v3 are loaded into Feature Store groups `swarmwatch-dev-ip-daily` and `swarmwatch-dev-ip-daily-v3`; v2 is not loaded.
- **Model:** two-stage k-means (60 + 30 groups), a classifier on the cluster labels, Isolation Forest unusualness, and Claude Sonnet 4.6 on Bedrock naming and rating each group. A fixed playbook maps threat level to action; an AI owner classifier gives a second opinion on threat-4 blocks.
- **Pipeline and registry:** SageMaker Pipeline `swarmwatch-dev-threat-model` (Processing job on `ml.t3.large`) reads the v3 offline store, trains, grades on the validation days, and registers only if it meets the quality bar and beats the current approved version by at least 0.01. Registry versions 1 and 2 are approved; later runs were rejected.
- **Serving:** serverless endpoint `swarmwatch-dev-threat`, deployed by `src/pipeline/deploy_endpoint.py`. It takes feature rows or a bare IP (looked up in the v3 online store).
- **Monitoring:** Lambda `swarmwatch-dev-model-monitor` runs daily at 07:00 UTC, writes a drift report to S3, publishes CloudWatch metrics, and has two alarms feeding an SNS topic. This is a custom Lambda, not SageMaker Model Monitor.
- **Not wired up:** features and the Feature Store are rebuilt by hand, so the monitor sees a new day only after someone reruns the curated, feature and Feature Store steps.

## 4. Implementation status against course requirements

| Area | Status | Current implementation or gap |
|---|---|---|
| Data collection | **Deployed** | Two EC2 Swarm forwarders with Elastic IPs and the MCP profile |
| Scheduled ingest | **Deployed** | EventBridge, Lambda on the DataEngineer role, Secrets Manager, bounded/checkpointed API windows, raw S3 |
| Data preparation | **Deployed (manual rebuilds)** | Glue creates the clean session-level Parquet table; Athena CTAS builds the per-IP-per-day feature tables. Both are run by hand |
| Query/exploration | **Deployed** | Glue Data Catalog and Athena table |
| Feature Store or vector store | **Deployed (v1 and v3 groups)** | SageMaker Feature Store, online and offline stores; no vector store |
| Training pipeline | **Built** | SageMaker Pipeline `swarmwatch-dev-threat-model`, run by `src/pipeline/run_pipeline.py` |
| Model Registry | **Built** | Group `swarmwatch-dev-threat-model`; champion-versus-challenger approval rule |
| Deployment/inference | **Built (endpoint)** | Serverless SageMaker endpoint `swarmwatch-dev-threat`; no scoring Lambda |
| API Gateway | **Not built** | No scoring/profile API in front of the endpoint |
| Model Monitoring | **Built (custom Lambda)** | Daily drift and new-pattern Lambda with CloudWatch alarms; not SageMaker Model Monitor |
| UI/demo application | **Not built** | Planned in `docs/SPLIT.md` (demo MCP server, enforcement, dashboard); nothing implemented |
| Scaling write-up | **Not final** | Candidate considerations exist below; no approved projection |
| Pricing estimate | **Not built** | No current AWS Pricing Calculator estimate |

The current Glue build is a manual full rebuild. Scheduled or incremental curation is a productionization decision, not an implemented capability.

## 5. ML discovery decisions

The ML work has since made working choices, recorded in `CLAUDE.md` ("ML decisions made") and `docs/04_ml_experiment_log.md`. The subsections below keep the original options for context; where the ML work made a choice, a "Status" line says so. Anything not marked decided remains open.

### Unit of analysis

Decided December 10, 2026 after the exploratory analysis: the main unit is one source IP per UTC day. About 96% of sessions are two-packet SYN probes, so a single session carries little signal. A session-level slice for the roughly 3,600 sessions that carried data remains an option.

### Attack taxonomy and labels

No final, human-confirmed definition of an attack “type” exists. GreyNoise classification, tags/CVEs, Suricata fields, protocol fingerprints, and profile metadata may be useful as weak labels or evaluation aids, but their coverage and semantics must be measured in the actual table first. There is no confirmed ground-truth dataset.

Status: GreyNoise labels are never used for training or decisions (user decision, December 11, 2026); they only grade results. The model uses a working set of attacker types (listed in `docs/SPLIT.md` section 6) that Claude Sonnet assigns to each cluster; the types are not a validated taxonomy.

### Modeling approaches

Status: the ML work implemented two-stage k-means, a classifier on the cluster labels, Isolation Forest unusualness, and Bedrock cluster naming. It compared HDBSCAN (kept k-means) and simple baselines (`docs/04_ml_experiment_log.md`, `docs/05_evaluation.md`). Random Cut Forest, embeddings, and a supervised classifier on real labels were not built.

The original candidate list:

- Rule-based frequency/rarity baselines
- Isolation Forest or another unsupervised anomaly detector
- SageMaker Random Cut Forest, subject to fit and service constraints
- Clustering on engineered behavioral features
- Text or behavior embeddings followed by clustering
- A supervised classifier only if the exploratory analysis finds defensible labels

The project vision requires exploring supervised and unsupervised techniques; it does not predetermine a winning model.

### Evaluation

Status: a time-ordered train / validation / test-week / unseen-days split is in use and the metrics are "malicious caught" and "harmless blocked" graded by GreyNoise (`docs/05_evaluation.md`). A manual-review protocol and cluster-quality review by a human have not been done. The original list of open questions: temporal split design, leakage controls, metrics, synthetic anomaly use, weak-label interpretation, cluster-quality measures, and a manual-review protocol. Sensor UUID should normally remain metadata rather than an input feature unless the experiment explicitly studies sensor differences.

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

## 9. Sequence and what remains

Steps 1-4 and 6 (except the UI) were worked through in the ML experiment log. Step 5 was settled by decision: GreyNoise labels are evaluation-only, so no supervised model on real labels was built.

1. Profile the actual Athena table: schema, null rates, cardinality, time coverage, and per-sensor distributions. *(done)*
2. Decide the ML unit of analysis and draft an attack taxonomy based on observed fields. *(unit decided: source IP per UTC day; taxonomy is a working set, not final)*
3. Build a reproducible feature dataset and leakage-safe temporal split. *(done)*
4. Establish simple rule-based and unsupervised baselines. *(done)*
5. Determine whether supervised learning is defensible from available labels. *(decided against using GreyNoise labels)*
6. Select the course-required Feature Store/vector store, Pipeline, Registry, serving, monitoring, and UI components based on those findings. *(Feature Store, Pipeline, Registry, endpoint, and monitoring built; UI not)*

Remaining, as planned in `docs/SPLIT.md` section 5 (Dawson's tasks D2-D8 plus the shared items): daily automated refresh of curated table, features, and Feature Store; demo MCP server; API Gateway and enforcement; payload-check backstop; attack simulator and scenario suite; dashboard; pricing estimate and scaling write-up; architecture diagram update; demo script, presentation, video, and abstract.

This ordering is technical guidance, not a course schedule; the user manages deadlines.
