# CS 401-R Final Project: SwarmWatch

BYU CS 401-R (F26) group project. Dawson (Jack) Martin owns the data-pipeline work. `docs/SPLIT.md` (plan dated December 11, 2026) splits the remaining work: Hayden owns the ML, and Dawson owns data, enforcement, and the demo system. Chris authored the IAM roles, ML VPC, and SageMaker domain infrastructure (git history). Do not invent role boundaries beyond those documents.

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
- `docs/SPLIT.md`: team plan and work split dated December 11, 2026, including the scoring-endpoint contract. Its task tables are not updated as work completes; the status note under Hayden's table is the exception.
- `docs/04_ml_experiment_log.md`, `docs/05_evaluation.md`, `docs/06_model_card.md`: ML history, measured results and limits, and the model card. Results are measured on the data as of December 11-12, 2026.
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
- A reusable AWS Budget module exists. Since December 13 it is applied: budget `swarmwatch-dev-monthly`, $100 a month, alerts at 50, 80 and 100% to the email in the local `terraform.tfvars` (the subscription was confirmed). A separate "Monthly $10" budget not created by our Terraform already existed and is over its threshold; its subscribers are unknown.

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
- Demo MCP server, payload-check backstop, enforcement layer, Lambda handler, and attack scenario suite (`src/gateway/`, `src/simulator/`, Terraform module `infrastructure/modules/gateway`): written and unit-tested locally with a fake scorer. The API Gateway + Lambda module is validated but **not applied**. The December 12 live-endpoint pass of the scenarios came from zero-filled network values and is superseded (see the front end below)
- Custom packet-capture front end (`src/frontend/`, Terraform module `infrastructure/modules/frontend_host`; `docs/07_frontend.md`), deployed December 13: nginx on an EC2 host reads the TCP handshake (TTL, window, MSS, source ports), builds the model's 33 inputs from measured traffic, and runs the same enforcement code and demo MCP server; a scan watcher scores sources that only knock. A sender machine plays the attack scenarios through SSM. This is the demo's replacement for AWS API Gateway and is the user's framing of the "beyond the class labs" capability (user decision, December 13). Both machines were rebuilt once to prove a clean boot. All seven scenarios pass on the real host (December 13). Scenario 6 (unusual behavior goes to a person, not a block) first failed because the model blocks any unauthenticated MCP request as a known web scanner, so its stimulus is now a UDP flood to random ports: a rare shape, more unusual than 99.5% of training data, in a mild group, so the model monitors and asks for review. It is a rare shape, not an unseen group; the model and contract are unchanged Never point the simulator at the GreyNoise sensors
- Nightly refresh (`src/refresh/`, Terraform module `infrastructure/modules/daily_refresh`; `docs/08_daily_refresh.md`), deployed and run once December 13: a Step Functions state machine at 02:00 UTC checks ingest, runs Glue curation and the crawler, validates the curated table, rebuilds feature set v3 (Athena), validates it, and loads the Feature Store incrementally; any failure alerts through the monitoring SNS topic. It refreshes only feature set v3
- Dashboard (`src/dashboard/`; `make dashboard-local`), four screens, runs locally against the event table and the S3 monitoring reports; not hosted. Tested on fake and live data
- `docs/07_frontend.md`, `08_daily_refresh.md`, `09_cost_and_scaling.md` (provisional ML lines), `10_demo_script.md` and `11_abstract.md` (drafts), and a redrawn `docs/architecture-diagram.svg/.png` (`scripts/make-architecture-diagram.py`)
- Model code in `src/models/` (two-stage k-means, cluster-label logistic regression, Isolation Forest, Bedrock cluster naming with threat levels, group-mix drift, GreyNoise-graded evaluation)

## Course requirements still to satisfy

The course deck requires an end-to-end system through model monitoring. The final system must include a processing/training/evaluation/deployment pipeline or equivalent, a Model Registry, a Feature Store or vector store, Model Monitoring, API Gateway, at least one capability beyond the class labs, an application/UI demonstration, and a scaling write-up. It also calls for pricing, documented code, a demo script, presentation, short video, and abstract. These are requirements, not current implementation claims; see `docs/01_requirements.md` for the extracted details.

## Not built yet

Do not claim any of these are implemented:

- A session-level feature slice for the sessions that carried data, or payload embeddings/vector store
- A final, human-confirmed attack taxonomy, training labels, or ground-truth dataset (the model uses a working set of AI-assigned attacker types; GreyNoise only grades results)
- Scoring Lambda (the serverless SageMaker endpoint is the scorer)
- API Gateway scoring/profile endpoints deployed in AWS (the Terraform module exists but is not applied; the custom front end replaces it for the demo, so do not claim API Gateway is deployed)
- SageMaker Model Monitor (monitoring is the custom Lambda above, not SageMaker Model Monitor)
- A hosted dashboard or an analyst workflow beyond the local dashboard's review queue (approve/undo); the demo script is a draft
- A deployed AWS API Gateway endpoint (the front end and demo MCP server are deployed on EC2; see Built now)
- Incremental curation: the nightly refresh reruns the full Glue rebuild each night (about 4 minutes today); it is scheduled, not incremental
- Scheduled refresh of feature sets v1 and v2 (only v3 and its Feature Store group are refreshed nightly)
- Final scaling analysis and pricing (a provisional estimate is in `docs/09_cost_and_scaling.md`, not an AWS Pricing Calculator export), presentation, video, and a final abstract (a draft is in `docs/11_abstract.md`)

## ML decisions made (December 10, 2026)

- Start unsupervised: clustering for campaigns plus anomaly scores, served through a threat-scoring API, with new-cluster alerts as monitoring. Build to the class-lab standard.
- Main unit of analysis: one source IP per UTC day.
- Sensor identity is excluded from features; GreyNoise classification/tags (`gn_*`) are evaluation-only, and context columns (`ctx_*`) are not model inputs by default.
- GreyNoise labels are never used for training or decisions (user decision, December 11, 2026); every decision must come from the models. GreyNoise only grades results.
- AWS access for this work: profile `swarmwatch-keys` (IAM user `hayden-cli`). Claude Haiku on Bedrock is enabled for the account; Claude Haiku 5.5 is not available on this Free-plan account.
- `docs/04_ml_experiment_log.md` is the plain-English, teammate-facing history: record only real decisions, experiments, and results.

## Open decisions — ask before assuming

Items marked "implemented by the ML work" were settled in practice by the merged ML code and docs (not stated by the user in this file); they are working choices, so confirm with the user before changing or presenting them as final.

- Whether to add a session-level unit alongside the decided source-IP-per-day unit
- What counts as an attack “type” and the target taxonomy (working set in `docs/SPLIT.md` section 6, assigned by an AI model; not human-confirmed)
- Whether available GreyNoise fields provide usable supervised labels, and how weak labels should be interpreted (user decision December 11: evaluation-only, never for training or decisions)
- Which supervised and unsupervised algorithms to implement and how to compare them (implemented by the ML work: two-stage k-means, a classifier on cluster labels, Isolation Forest, Bedrock naming; HDBSCAN and simple baselines compared in `docs/04_ml_experiment_log.md`)
- Evaluation metrics, temporal split design, baselines, and manual-review protocol (metrics, split and baselines implemented by the ML work, see `docs/05_evaluation.md`; manual-review protocol still open)
- Feature choices, especially how to handle raw payload text, credentials, high-cardinality fingerprints, and attacker identifiers (feature set v3 implemented; payload text and credentials are not features)
- Retraining/curation schedule and whether to replace the full rebuild with incremental processing (still open; retraining is a manual pipeline run)
- Serving architecture, UI framework, and which “beyond class” capability the team will present (serverless SageMaker endpoint implemented; the user chose on December 13 to frame the custom packet-capture front end replacing API Gateway as the “beyond class” capability; the UI is the local dashboard; confirm with the team)
- Team ownership: `docs/SPLIT.md` assigns ML to Hayden and data/enforcement/demo to Dawson; Chris's role beyond the infrastructure commit is not documented

Isolation Forest, HDBSCAN, Bedrock summaries, and the Feature Store are implemented or tested (see above). Random Cut Forest, embeddings, UMAP, API Gateway, and dashboard options in `docs/02_architecture_and_ml_plan.md` remain candidates until the user/team chooses them.

## Repository layout and commands

- Terraform: `infrastructure/environments/dev` and `infrastructure/modules/*`
- Ingestion Lambda: `src/ingest/handler.py`
- Glue curation: `src/curation/build_mcp_sessions.py`
- Feature SQL and Feature Store loader: `src/features/`
- Model code: `src/models/`; SageMaker Pipeline and endpoint deploy: `src/pipeline/`
- Monitoring Lambda: `src/monitoring/`
- Tests: `tests/`
- Operational scripts: `scripts/`
- `make help`: list commands
- `make test`: unit tests (ingestion, monitoring, gateway, simulator)
- `make gateway-local` / `make simulate`: run the gateway locally and the attack scenario suite (`docs/RUNBOOK.md` section 11); `make set-demo-token` creates the deployed demo token
- `make build-features` / `make load-feature-store`: rebuild the per-IP-per-day feature table (`FEATURE_VERSION=v3`) and load it into the Feature Store (`ARGS="--version v3"`)
- ML run order and commands: `docs/RUNBOOK.md` section 10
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
