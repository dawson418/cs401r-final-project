# SwarmWatch

BYU CS 401-R (F26) security-ML project using **GreyNoise Project Swarm** honeypots to study malicious activity targeting MCP servers. The data collection and clean-table stages are deployed; ML discovery and the course-required training, serving, monitoring, and UI stages are not built yet.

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
                          │
        (not built; design TBD) feature engineering ▶ training/evaluation
                          ▶ registry/store ▶ serving/API ▶ monitoring/UI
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
src/ingest/handler.py   the ingest Lambda (stdlib + boto3, zipped by Terraform)
src/curation/           raw->deduplicated MCP-only Parquet Glue job
scripts/                bootstrap, install-sensor, set-key, probe, verify, secrets check
docker/toolbox/         Dockerfile: Terraform, AWS CLI v2, Python, jq, ssh
tests/                  unit tests (make test)
docs/                   requirements, architecture + ML plan, proposal, runbook
```

## Rules of the road

- **Never commit** `.env`, `terraform.tfvars`, `.secrets/`, state files, or raw session data. `make secrets-check` scans history. The GreyNoise install command embeds your API key.
- Names are built from `var.project` and `var.environment`; nothing in `modules/` hardcodes one.
- Terraform state holds the generated SSH key, so the state bucket must stay private.
- The sensor host is disposable and has no IAM role. If it misbehaves, rebuild it rather than debug it.

## Status

Deployed in the development AWS account: the EventBridge/Lambda ingest runs every 15 minutes with bounded, checkpointed API windows and a two-sensor server-side allowlist. `make catch-up-ingest` advances a lagging watermark safely. `make build-clean-table` performs a full Glue rebuild, filters to the allowed sensors and confirmed MCP profile, deduplicates on GreyNoise session `_id`, writes compact date-partitioned Parquet, refreshes the crawler, and verifies uniqueness with Athena. The next phase is feature discovery and an incremental or scheduled curation strategy before adding the SageMaker training pipeline.
