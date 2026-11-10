# SwarmWatch

Anomaly detection and attacker profiling on a **GreyNoise Project Swarm** honeypot sensor, built end to end on AWS for BYU CS 401-R (F26).

A Swarm sensor is a lightweight forwarder on an EC2 host. It tunnels traffic to GreyNoise's cloud, where the honeypot services run. This repo builds the sensor host, pulls the captured sessions back out through the GreyNoise API, lands them in S3, and (next) runs the ML pipeline on them.

```
EC2 Swarm sensor ──WireGuard──▶ GreyNoise cloud (honeypot profiles)
                                      │  GET /v3/sessions
EventBridge (15 min) ─▶ Lambda ───────┘
                          │  gzipped JSONL
                          ▼
                  S3  raw/greynoise/sessions/dt=…/hh=…/
                          │
        (next) Glue/Processing ▶ Feature Store ▶ SageMaker Pipeline ▶ Model Registry
                          ▶ endpoint + API Gateway ▶ dashboard, with Model Monitor
```

## Quick start

Prerequisites: Docker, and AWS credentials for the account (see `.env.example`).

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
    budget/             monthly cost alert
src/ingest/handler.py   the ingest Lambda (stdlib + boto3, zipped by Terraform)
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

Built and unit-tested: the ingest Lambda (`make test`). **Not yet applied to a real AWS account:** the Terraform has not been run, so expect to fix small things on the first `make validate` / `make apply`. Planned next: Glue/Processing, Feature Store, SageMaker Pipeline, Model Registry, Model Monitor, API Gateway, dashboard (see `docs/02_architecture_and_ml_plan.md`).
