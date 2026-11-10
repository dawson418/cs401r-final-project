# Runbook

Operating SwarmWatch from zero to collecting data. All `make` commands run from the repo root and execute inside the Docker toolbox.

## 0. One-time prerequisites

- Docker Desktop running.
- AWS credentials for the project account. Do not use the root user for daily work: create an IAM user (or role) with admin rights for the project, then put the profile name or keys in `.env` (copy of `.env.example`; `make` creates it on first run).
- Turn on MFA for the root user.
- Optional but recommended: set `budget_email` in `infrastructure/environments/dev/terraform.tfvars` (created by `make bootstrap`) so you get cost alerts.

## 1. Build the infrastructure

```bash
make up
```

This builds the toolbox image, creates the remote-state bucket and lock table, runs `terraform init`, and `terraform apply` (it asks you to confirm). It creates the VPC, the sensor EC2 host with an Elastic IP, the S3 data bucket, the (disabled) ingest Lambda and schedule, and an empty Secrets Manager secret.

If you change nothing, `make plan` shows no diff afterwards.

## 2. GreyNoise steps (manual, in the Visualizer)

1. Go to the [Project Swarm page](https://www.greynoise.io/project-swarm), click "Join the Swarm", and request access. Approval time is unknown, so do this early.
2. Observe → Sensors → **"I have a sensor ready"**. Copy the install command. It contains your API key.
3. Run `make install-sensor` and paste the command when prompted (input is hidden).
   - The installer moves SSH to a non-standard port and disconnects. **Note the port it prints** (it is also on the Sensor Details page) and enter it when asked. `make ssh-sensor` uses it later.
4. Back in the Visualizer, **assign a device profile** to the sensor. A new sensor runs the Default profile, which opens no ports and collects nothing.
5. Confirm traffic is arriving in Session Explorer (it can take a while for a quiet IP).

## 3. Connect the data pipeline

```bash
make set-key        # paste your GreyNoise API key (hidden); stored in Secrets Manager only
make probe          # confirms GET /v3/sessions works and saves a schema sample
make enable-ingest  # sets ingest_enabled = true and applies
make verify         # health check; invokes the Lambda once and counts collected data
```

`make probe` is the day-one check for the biggest unknown: whether a Swarm account can read its sessions through the API.

- **HTTP 401:** wrong key or wrong header name. The header defaults to `key` (documented for API v2, unconfirmed for v3). Try `make probe ARGS="--header Authorization"`; if another name works, set `ingest_api_key_header` in `terraform.tfvars` and apply.
- **HTTP 403:** invalid key or a plan limitation (workspace scope requires the Sensors entitlement). Fallback: export sessions from Session Explorer by hand, or see the fallbacks in `docs/02_architecture_and_ml_plan.md`.
- **200 but zero records:** access works; the sensor needs a profile and time.

## 4. Where the data goes

- Records: `s3://<bucket>/raw/greynoise/sessions/dt=YYYY-MM-DD/hh=HH/sessions_<run>.jsonl.gz`
- Per-run counts: `s3://<bucket>/state/runs/<run>.json` (fields: `records`, `pages`, `capped`)
- One real record: `s3://<bucket>/state/schema_sample.json` (the GreyNoise response schema is undocumented, so inspect this first)
- Windows overlap by 10 minutes, so de-duplicate on the session `_id` downstream.
- A run with `"capped": true` hit `max_pages`; shorten the schedule or raise `max_pages`.
- Manual backfill: invoke the Lambda with `{"start_time": "2026-11-09T00:00:00Z", "end_time": "2026-11-10T00:00:00Z"}`. It does not move the watermark.

## 5. Adding sensors

Set `sensor_count = 2` (or 3) in `terraform.tfvars`, `make apply`, then `make install-sensor N=2`. Use different device profiles per sensor to compare what each attracts.

## 6. Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| Installer aborts about ports 80/443 | Something is listening; the host must be dedicated. Rebuild it: `make shell`, then `terraform -chdir=infrastructure/environments/dev apply -replace='module.sensor.aws_instance.sensor[0]'`, and re-run the install. |
| Locked out after install | SSH moved ports. Use `make ssh-sensor`; if the port is lost, read it from the Sensor Details page. |
| Sensor shows the wrong IP in the Visualizer | Re-run the installer with its `-i` / `-p` options (see the GreyNoise Sensor Installation Guide). |
| Sensor offline | UDP 45000 outbound must be open (the security group allows all egress). Check the instance is running: `make verify`. |
| Lambda error `GreyNoise secret is empty` | Run `make set-key`. |
| `make validate` complains about formatting | `make fmt`. |

## 7. Teardown

```bash
make destroy
```

The data bucket is kept unless `force_destroy_data = true`. Release leftover Elastic IPs and delete the state bucket/table by hand when the course is over. Unattached Elastic IPs still bill.

## 8. Before you submit to GitHub

`make secrets-check`. Never commit raw session data (payloads and credentials from attackers); commit aggregates or sanitized samples only.
