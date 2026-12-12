# CS 401-R Final Project: SwarmWatch

BYU CS 401-R (F26) group project. Dawson (Jack) Martin owns the data-pipeline work. Other group members and role boundaries are not documented here; do not invent them.

## Source-of-truth rules

The user-confirmed project vision is authoritative:

- Develop a machine-learning approach to detect, analyze, and categorize malicious activity targeting Model Context Protocol (MCP) servers.
- Collect real-world attack activity with honeypots.
- Explore both supervised and unsupervised techniques to identify and classify attacks.
- Look for previously unknown patterns that traditional detection may miss.
- Use the results to improve understanding of emerging MCP security threats and threat detection.

Treat everything beyond that vision according to the categories below. Proposal-era documents contain useful options, not approved facts. If an unresolved choice would materially affect implementation, ask the user instead of selecting an option silently.

## Documents and their authority

- `docs/01_requirements.md`: course requirements extracted from `Final_Project_F26.pptx`; these are assignment constraints, not proof that a component is implemented.
- `docs/02_architecture_and_ml_plan.md`: current architecture/status summary plus an ML decision framework. It explicitly separates deployed components from unbuilt requirements and candidate approaches; do not describe candidates as selected.
- `docs/03_proposal_draft.md`: proposal-era narrative, not current implementation status.
- `docs/RUNBOOK.md`: current operating instructions for deployed ingestion and curation.
- `README.md`: current repository overview and high-level status.

The user is managing course deadlines. Do not use milestone dates from the deck to prioritize work unless the user asks.

## Confirmed deployment state

The following was confirmed from the code and live AWS/GreyNoise checks on December 5, 2026:

- AWS account resources are deployed in `us-east-2` (Ohio). The account is restricted to that Region by AWS guardrails.
- Two `t3.small` EC2 sensor hosts are running, each with an Elastic IP. Both are assigned GreyNoise's **MCP Server (Vulnerable)** profile.
- The EC2 hosts are GreyNoise Swarm forwarders. The interactive honeypot services run in GreyNoise's cloud; session data is retrieved through `GET /v3/sessions`, not from EC2 log files.
- Workspace-scope Sessions API access works with the stored API key and the `key` HTTP header. This is no longer an unverified assumption.
- The two GreyNoise sensor UUIDs are an explicit allowlist. Sensor UUID is the authoritative provenance field; do not infer sensor identity from destination IP or port.
- The scheduled EventBridge-to-Lambda ingestion pipeline is enabled every 15 minutes.
- Lambda uses bounded one-hour API windows, a two-minute ingestion lag, a ten-minute overlap, pagination, retry handling, serialized execution, and an S3 watermark checkpoint after each completed window. A page-capped or failed window does not advance the watermark.
- Raw GreyNoise sessions are stored losslessly as gzipped JSON Lines under `raw/greynoise/sessions/` in the private encrypted S3 data bucket. Raw payload retention is allowed for this class research, but raw data must never be committed to Git or made public.
- The API key is stored in AWS Secrets Manager and must never appear in code, Terraform variables, chat, logs, or Git.
- The Glue curation job is deployed. It performs an on-demand full rebuild, requires both an allowlisted sensor UUID and the MCP profile UUID, globally deduplicates on GreyNoise session `_id`, normalizes query-hostile top-level names, and writes compact Snappy Parquet partitioned by `event_date`.
- Historical F5-profile records from sensor 1 remain in the raw layer for auditability but are excluded from the MCP curated table by the profile filter.
- The Glue crawler registers `swarmwatch_dev.mcp_sessions` for Athena. Curated rows retain `sensor_id`, `sensor_name`, `profile_id`, and `profile_name` in addition to the source record fields and normalized timestamps/network fields.
- The clean-table command fails unless total rows equal distinct `session_id` values, exactly two sensors remain, and exactly one profile remains.
- Latest verification snapshot: 1,854,451 curated rows, 1,854,451 distinct session IDs, two sensors, and one MCP profile. This number will grow and is not a fixed invariant.
- Terraform reported no drift, the Lambda error metric was zero during the verification window, and the ingestion unit suite had 11 passing tests.
- A reusable AWS Budget module exists, but no Budget resource is deployed while `budget_email` is empty.

## Built now

- Terraform remote state and provider lock file
- VPC, public subnet, routing, sensor security group, two EC2 sensor hosts, two Elastic IPs, and SSH key handling
- Private encrypted/versioned S3 data lake with lifecycle rules
- Secrets Manager secret for the GreyNoise API key
- EventBridge schedule and GreyNoise-to-S3 Lambda ingestion
- Safe catch-up/backfill tooling and per-run/watermark state
- MCP-only Glue ETL job, crawler, Glue Data Catalog database/table, and Athena validation
- Optional Budget module and operational Make/script helpers
- Architecture diagram, README, and runbook for the implemented data path
- Exploratory analysis of the curated table (results in `docs/04_ml_experiment_log.md`)
- Feature set v1: `swarmwatch_dev.ip_daily_features`, one row per source IP per UTC day, built by `make build-features` from `src/features/ip_daily_features.sql`
- SageMaker Feature Store group `swarmwatch-dev-ip-daily` (Terraform module `feature_store`, online and offline stores), loaded by `make load-feature-store`
- Feature set v2 table `swarmwatch_dev.ip_daily_features_v2` (adds port-family shares and TTL), built by `FEATURE_VERSION=v2 make build-features`; not loaded into a Feature Store group
- Feature set v3 table `swarmwatch_dev.ip_daily_features_v3` (adds TCP fingerprint parts and source-port spread; the model's inputs), built by `FEATURE_VERSION=v3 make build-features`, loaded into Feature Store group `swarmwatch-dev-ip-daily-v3` by `make load-feature-store ARGS="--version v3"`
- SageMaker Pipeline `swarmwatch-dev-threat-model` (`src/pipeline/run_pipeline.py`): a Processing job trains, AI-names and grades the model on the validation week; a fixed quality bar (block coverage >= 0.70, harmless blocked <= 0.10) gates registration. It reads the `swarmwatch-dev-ip-daily-v3` Feature Store offline store (keeping the latest write per record, rows sorted so k-means is reproducible); `--source parquet` reads the plain v3 Parquet instead
- Model Registry group `swarmwatch-dev-threat-model` (versions 1 and 2 approved). Since December 12 the pipeline gate is champion versus challenger: a new model must meet the targets and beat the current approved model's score by at least 0.01 (`MinScoreMargin`) on the same validation days. Run v3 was rejected by it
- Serverless endpoint `swarmwatch-dev-threat` serving the latest approved version (`src/pipeline/deploy_endpoint.py`, `--package-version N` to roll back). It takes feature rows or bare IPs (looked up in the v3 online Feature Store) and returns the docs/SPLIT.md section 6 decision JSON. Serving code is packaged from the repo at deploy time, separately from the model
- Daily model monitoring (Terraform module `monitoring`, `src/monitoring/`): a Lambda at 07:00 UTC scores the previous day through the endpoint, compares the group mix with the 7-day median (PSI and surging groups), writes `monitoring/daily/event_date=.../report.json`, and publishes `SwarmWatch/Monitoring` metrics. Two alarms (new pattern; GreyNoise-benign blocked above 10%) go to an SNS topic with no subscriber unless `alert_email` is set. On a new-pattern alert, Claude Haiku (Bedrock) writes a plain-English brief per surging group from the model's decisions and feature rows (no GreyNoise fields, no IPs); briefs are stored in the report and emailed through the same topic by the scheduled run only (`src/monitoring/campaign.py`). It sees new days only after the curated table and v3 features are rebuilt
- Evaluation write-up `docs/05_evaluation.md` and model card `docs/06_model_card.md`
- Model code in `src/models/` (two-stage k-means, cluster-label logistic regression, Isolation Forest, Bedrock cluster naming with threat levels, group-mix drift, GreyNoise-graded evaluation)

## Course requirements still to satisfy

The course deck requires an end-to-end system through model monitoring. The final system must include a processing/training/evaluation/deployment pipeline or equivalent, a Model Registry, a Feature Store or vector store, Model Monitoring, API Gateway, at least one capability beyond the class labs, an application/UI demonstration, and a scaling write-up. It also calls for pricing, documented code, a demo script, presentation, short video, and abstract. These are requirements, not current implementation claims; see `docs/01_requirements.md` for the extracted details.

## Not built yet

Do not claim any of these are implemented:

- A session-level feature slice for the sessions that carried data, or payload embeddings/vector store
- Payload embeddings
- Final attack taxonomy, training labels, or ground-truth dataset
- Scoring Lambda
- API Gateway scoring/profile endpoints
- SageMaker Model Monitor (monitoring is the custom Lambda above, not SageMaker Model Monitor)
- Dashboard/UI, analyst workflow, demo application, or demo script
- Scheduled or incremental curation; the current Glue clean-table build is an on-demand full rebuild
- Final scaling analysis, pricing estimate, presentation, video, or abstract

## ML decisions made (December 10, 2026)

- Start unsupervised: clustering for campaigns plus anomaly scores, served through a threat-scoring API, with new-cluster alerts as monitoring. Build to the class-lab standard.
- Main unit of analysis: one source IP per UTC day.
- Sensor identity is excluded from features; GreyNoise classification/tags (`gn_*`) are evaluation-only, and context columns (`ctx_*`) are not model inputs by default.
- GreyNoise labels are never used for training or decisions (user decision, December 11, 2026); every decision must come from the models. GreyNoise only grades results.
- AWS access for this work: profile `swarmwatch-keys` (IAM user `hayden-cli`). Claude Haiku on Bedrock is enabled for the account; Claude Haiku 5.5 is not available on this Free-plan account.
- `docs/04_ml_experiment_log.md` is the plain-English, teammate-facing history: record only real decisions, experiments, and results.

## Open decisions — ask before assuming

- Whether to add a session-level unit alongside the decided source-IP-per-day unit
- What counts as an attack “type” and the target taxonomy
- Whether available GreyNoise fields provide usable supervised labels, and how weak labels should be interpreted
- Which supervised and unsupervised algorithms to implement and how to compare them
- Evaluation metrics, temporal split design, baselines, and manual-review protocol
- Feature choices, especially how to handle raw payload text, credentials, high-cardinality fingerprints, and attacker identifiers
- Retraining/curation schedule and whether to replace the full rebuild with incremental processing
- Serving architecture, UI framework, and which “beyond class” capability the team will present
- Team ownership outside Dawson's data-pipeline role

Candidate approaches in `docs/02_architecture_and_ml_plan.md`—Isolation Forest, Random Cut Forest, embeddings, HDBSCAN/UMAP, Bedrock summaries, Feature Store, API Gateway, and dashboard options—remain candidates until the user/team chooses them.

## Repository layout and commands

- Terraform: `infrastructure/environments/dev` and `infrastructure/modules/*`
- Ingestion Lambda: `src/ingest/handler.py`
- Glue curation: `src/curation/build_mcp_sessions.py`
- Tests: `tests/`
- Operational scripts: `scripts/`
- `make help`: list commands
- `make test`: ingestion unit tests
- `make catch-up-ingest`: advance a lagging watermark through bounded windows
- `make build-clean-table`: rebuild, crawl, and validate the two-sensor MCP table
- `make verify`: infrastructure/ingestion health check
- `make secrets-check`: scan history and tracked files before every push

Everything normally runs through the Docker toolbox, although local verification may use the class repository's existing Python environment when Docker is unnecessary.

## Engineering and security conventions

- Preserve raw data and make transformations reproducible; deduplicate only in the curated layer.
- Keep the two explicit gates: allowed sensor UUIDs and the MCP profile UUID. A sensor profile name alone is insufficient provenance.
- Never commit `.env`, `terraform.tfvars`, `.secrets/`, Terraform state/plan files, private keys, API keys, raw sessions, payloads, attacker credentials, or unsanitized samples.
- Keep S3 private with Block Public Access and encryption.
- Terraform modules use `var.project` / `var.environment`; variables require descriptions; `terraform fmt` and validation must pass.
- The team's real `terraform.tfvars` is not in Git. Running a plain `terraform plan/apply` without it falls back to defaults (`sensor_count = 1`, ingest disabled) and would destroy the Boring Catfish sensor and change ingest. Without the real tfvars, use only `-target` for the specific new resources and inspect the plan first.
- Avoid destructive EC2/EIP changes without explicit approval. The sensor resources currently use `count`; reducing `sensor_count` from two to one would destroy index 1 (the Boring Catfish MCP host) rather than necessarily removing the intended sensor.
- Prefer small, verifiable changes. State clearly whether a claim is user-confirmed, observed live, implemented in code, proposed, or still unknown.
