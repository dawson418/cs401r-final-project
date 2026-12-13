# SwarmWatch

BYU CS 401-R (F26) security-ML project using **GreyNoise Project Swarm** honeypots to study malicious activity targeting MCP servers. The data collection, clean-table, feature, Feature Store, training pipeline, Model Registry, serverless scoring endpoint, and daily monitoring stages are built. The API Gateway, enforcement layer, demo MCP server, dashboard/UI, and submission materials (pricing, scaling write-up, demo script, presentation, video, abstract) are not built yet.

A Swarm sensor is a lightweight forwarder on an EC2 host. It tunnels traffic to GreyNoise's cloud, where the honeypot services run. This repo builds two sensor hosts, continuously pulls their MCP sessions through the GreyNoise API, lands the lossless raw records in S3, and builds a deduplicated Parquet table for exploration and ML.

```
EC2 Swarm sensor ──WireGuard──▶ GreyNoise cloud (honeypot profiles)
                                      │  GET /v3/sessions
EventBridge (15 min) ─▶ Lambda ───────┘
                          │  gzipped JSONL
                          ▼
                  S3  raw/greynoise/sessions/dt=…/hh=…/
                          │
                     Glue ETL (MCP sensor + profile, dedupe on _id)
                          │
                          ▼
             Glue Catalog + Athena: swarmwatch_dev.mcp_sessions
                          │  Athena CTAS
                          ▼
              per-IP-per-day features (v1-v3 tables)
                          │
                          ▼
             SageMaker Feature Store (online + offline)
                          │
                          ▼
   SageMaker Pipeline (Processing job: train, AI-name, grade)
                          │  champion-vs-challenger gate
                          ▼
      Model Registry ─▶ serverless endpoint swarmwatch-dev-threat
                          │
                          ▼
   daily monitoring Lambda ─▶ S3 report, CloudWatch alarms, SNS

   not built yet: API Gateway + enforcement, demo MCP server, dashboard/UI
```

## Quick start

Prerequisites: Docker, and AWS credentials for the account (see `.env.example`).

For a fresh environment:

```bash
make up              # build toolbox, bootstrap remote state, terraform init + apply
```

`make up` ends by printing the manual steps that remain. Full detail is in [`docs/RUNBOOK.md`](docs/RUNBOOK.md):

1. **GreyNoise Visualizer:** join Project Swarm, then Observe → Sensors → "I have a sensor ready" and copy the install command.
2. `make install-sensor`: paste the command; note the SSH port it prints.
3. **GreyNoise Visualizer:** assign a device profile to the sensor (the Default profile opens no ports).
4. `make set-key`: store your GreyNoise API key in Secrets Manager.
5. `make probe`: confirm the Sessions API works with your key.
6. `make enable-ingest`: turn on the 15-minute schedule.
7. `make verify`: health check and record counts.

`make help` lists every target.

## Layout

```
infrastructure/
  environments/dev/     wires the modules together (variables, backend, outputs)
  modules/
    network/            isolated VPC for the sensor
    sensor/             EC2 sensor host(s), Elastic IP, SG, generated SSH key
    storage/            private encrypted S3 data bucket
    ingest/             GreyNoise->S3 Lambda, EventBridge schedule, API-key secret
    curation/           Glue ETL job, crawler, catalog database and table
    budget/             monthly cost alert
    iam/                DataEngineer, MLEngineer, ModelMonitor roles
    ml_network/         separate ML VPC (NAT off)
    sagemaker/          idle SageMaker domain
    feature_store/      SageMaker Feature Store group(s)
    monitoring/         daily model-monitor Lambda, schedule, alarms, SNS topic
src/ingest/handler.py   the ingest Lambda (stdlib + boto3, zipped by Terraform)
src/curation/           raw->deduplicated MCP-only Parquet Glue job
src/features/           Athena feature SQL (v1-v3) and the Feature Store loader
src/models/             clustering, classifier, Isolation Forest, Bedrock naming, evaluation, endpoint inference
src/pipeline/           SageMaker Pipeline runner and serverless endpoint deploy script
src/monitoring/         daily drift/new-pattern Lambda and AI campaign briefs
scripts/                bootstrap, install-sensor, set-key, probe, verify, secrets check, build features
docker/toolbox/         Dockerfile: Terraform, AWS CLI v2, Python, jq, ssh
tests/                  unit tests (make test)
docs/                   requirements, architecture + ML plan, proposal, ML log, evaluation, model card, work split, runbook
```

## Rules of the road

- **Never commit** `.env`, `terraform.tfvars`, `.secrets/`, state files, or raw session data. `make secrets-check` scans history. The GreyNoise install command embeds your API key.
- Names are built from `var.project` and `var.environment`; nothing in `modules/` hardcodes one.
- Terraform state holds the generated SSH key, so the state bucket must stay private.
- The sensor host is disposable and has no IAM role. If it misbehaves, rebuild it rather than debug it.

## Status

Deployed in the development AWS account: the EventBridge/Lambda ingest runs every 15 minutes with bounded, checkpointed API windows and a two-sensor server-side allowlist. `make catch-up-ingest` advances a lagging watermark safely. `make build-clean-table` performs a full Glue rebuild, filters to the allowed sensors and confirmed MCP profile, deduplicates on GreyNoise session `_id`, writes compact date-partitioned Parquet, refreshes the crawler, and verifies uniqueness with Athena.

The ML half is documented in [`docs/04_ml_experiment_log.md`](docs/04_ml_experiment_log.md) (history), [`docs/05_evaluation.md`](docs/05_evaluation.md) (results and limits), [`docs/06_model_card.md`](docs/06_model_card.md), and [`docs/RUNBOOK.md`](docs/RUNBOOK.md) section 10 (how to run it). [`docs/SPLIT.md`](docs/SPLIT.md) holds the overall plan and the work split.

Also deployed (December 13): a nightly Step Functions refresh of the curated table, the v3 features, and the Feature Store ([`docs/08_daily_refresh.md`](docs/08_daily_refresh.md)); and a demo protection system, a custom nginx plus packet-capture front end on EC2 that runs the enforcement code and a demo MCP server, with a sender machine that plays the attacks ([`docs/07_frontend.md`](docs/07_frontend.md)). The AWS API Gateway module is written but **not deployed**; the front end replaces it. The dashboard is built and runs on a laptop (`make dashboard-local`). Drafts: [cost and scaling](docs/09_cost_and_scaling.md), [demo script](docs/10_demo_script.md), [abstract](docs/11_abstract.md); the architecture diagram is [`docs/architecture-diagram.png`](docs/architecture-diagram.png).

Still open: scenario 6 (an unusual visitor is queued for review) fails on the real host and is being discussed with the ML owner; presentation and video; the ML lines of the scaling write-up are provisional; the feature refresh covers only feature set v3.
