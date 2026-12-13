# Runbook

Operating SwarmWatch from zero to collecting data. The deployed environment has two MCP-profile sensors. All `make` commands run from the repo root and execute inside the Docker toolbox.

## 0. One-time prerequisites

- Docker Desktop running.
- AWS credentials for the project account. Do not use the root user for daily work: create an IAM user (or role) with admin rights for the project, then put the profile name or keys in `.env` (copy of `.env.example`; `make` creates it on first run).
- Turn on MFA for the root user.
- Optional but recommended: set `budget_email` in `infrastructure/environments/dev/terraform.tfvars` (created by `make bootstrap`) so you get cost alerts.

## 1. Build the infrastructure

```bash
make up
```

This builds the toolbox image, creates the remote-state bucket and lock table, runs `terraform init`, and `terraform apply` (it asks you to confirm). It creates the VPC, the configured number of sensor EC2 hosts and Elastic IPs, the S3 data bucket, the ingest Lambda and schedule, the Glue curation resources, and an empty Secrets Manager secret. A fresh environment keeps ingest disabled until its API key is configured.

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
make catch-up-ingest # repeatedly advances a historical/lapsed watermark to current
make build-clean-table # rebuilds and verifies the MCP-only Athena table
```

`make probe` validates the configured credential and Sessions API access. Workspace-scope access with the `key` header is confirmed for the deployed project account.

- **HTTP 401:** wrong/expired key or an unexpected auth configuration. The deployed account uses the `key` header. Confirm the secret before changing `ingest_api_key_header`.
- **HTTP 403:** invalid key or a plan limitation (workspace scope requires the Sensors entitlement). Fallback: export sessions from Session Explorer by hand, or see the fallbacks in `docs/02_architecture_and_ml_plan.md`.
- **200 but zero records:** access works; the sensor needs a profile and time.

## 4. Where the data goes

- Records: `s3://<bucket>/raw/greynoise/sessions/dt=YYYY-MM-DD/hh=HH/sessions_<run>.jsonl.gz`
- Per-run counts: `s3://<bucket>/state/runs/<run>.json` (fields: `records`, `pages`, `capped`)
- One real record: `s3://<bucket>/state/schema_sample.json` (the GreyNoise response schema is undocumented, so inspect this first)
- Windows overlap by 10 minutes, so de-duplicate on the session `_id` downstream.
- Scheduled runs use bounded one-hour API windows and checkpoint each completed window. A page-capped window fails without advancing its watermark, preventing silent data loss.
- Manual backfill: invoke the Lambda with `{"start_time": "2026-11-09T00:00:00Z", "end_time": "2026-11-10T00:00:00Z"}`. It does not move the watermark.

## 5. Build and query the clean MCP table

```bash
make build-clean-table
```

The Glue job reads all raw session objects, retains only the configured sensor allowlist and **MCP Server (Vulnerable)** profile, removes duplicate GreyNoise `_id` values, normalizes dotted top-level names, and writes Snappy Parquet partitioned by `event_date`. The command then runs the crawler and verifies that `count(*) = count(DISTINCT session_id)`, exactly two sensors remain, and both use one MCP profile.

- Catalog table: `swarmwatch_dev.mcp_sessions`
- Curated data: `s3://<bucket>/curated/greynoise/mcp_sessions/`
- Last build metadata: `s3://<bucket>/state/curation/latest.json`
- Curated fields: all source fields plus normalized `session_id`, `sensor_id`, `sensor_name`, `profile_id`, `profile_name`, `event_time`, source/destination scalars, and `curated_at`

Example Athena query:

```sql
SELECT event_date, count(*) AS sessions
FROM swarmwatch_dev.mcp_sessions
GROUP BY event_date
ORDER BY event_date;
```

This is currently an on-demand full rebuild. Run it after a material raw-data catch-up; scheduling or incremental partition updates is the next productionization step.

## 6. Adding sensors

Set `sensor_count` in `terraform.tfvars`, apply, and run `make install-sensor N=<number>`. Add the registered GreyNoise UUID to `mcp_sensor_ids`; assigning the MCP profile alone does not place an unlisted sensor in the pipeline.

## 7. Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| Installer aborts about ports 80/443 | Something is listening; the host must be dedicated. Rebuild it: `make shell`, then `terraform -chdir=infrastructure/environments/dev apply -replace='module.sensor.aws_instance.sensor[0]'`, and re-run the install. |
| Locked out after install | SSH moved ports. Use `make ssh-sensor`; if the port is lost, read it from the Sensor Details page. |
| Sensor shows the wrong IP in the Visualizer | Re-run the installer with its `-i` / `-p` options (see the GreyNoise Sensor Installation Guide). |
| Sensor offline | UDP 45000 outbound must be open (the security group allows all egress). Check the instance is running: `make verify`. |
| Lambda error `GreyNoise secret is empty` | Run `make set-key`. |
| Glue job loses a shuffle executor | Keep the configured G.2X workers and 200 shuffle partitions; the job uses hash deduplication and date compaction to avoid the earlier memory pressure and small-file explosion. |
| `make validate` complains about formatting | `make fmt`. |

## 8. Teardown

```bash
make destroy
```

The data bucket is kept unless `force_destroy_data = true`. Release leftover Elastic IPs and delete the state bucket/table by hand when the course is over. Unattached Elastic IPs still bill.

## 9. Before you submit to GitHub

`make secrets-check`. Never commit raw session data (payloads and credentials from attackers); commit aggregates or sanitized samples only.

## 10. ML: features, training, serving, monitoring

Use AWS credentials for the SwarmWatch account (us-east-2). The order matters: each step reads what the one before it wrote.

```bash
make build-clean-table                                   # curated table (section 5)
FEATURE_VERSION=v3 make build-features                   # swarmwatch_dev.ip_daily_features_v3
make load-feature-store ARGS="--version v3"              # online/offline group swarmwatch-dev-ip-daily-v3
python src/pipeline/run_pipeline.py --version v5         # read the Feature Store -> train -> grade -> register if it beats the champion
python src/pipeline/deploy_endpoint.py --smoke           # serve the latest approved version, send a test request
```

- **Pipeline:** `swarmwatch-dev-threat-model` runs on an `ml.t3.large` Processing job (about 15 minutes) and calls Bedrock (Claude Sonnet 4.6) to name the groups.
  - It reads its training rows from the `swarmwatch-dev-ip-daily-v3` Feature Store group's offline store (`--source parquet` reads `features/ip_daily_v3/` instead). Load the Feature Store before running it.
  - A run "fails" on purpose when the new model misses the targets or doesn't beat the current approved model by at least 0.01 (pipeline parameter `MinScoreMargin`). The failure message says so, and the old model keeps serving.
- **Rollback:** `python src/pipeline/deploy_endpoint.py --package-version 2`.
- **Endpoint:** `swarmwatch-dev-threat` is serverless, so it costs only per request.
  - `deploy_endpoint.py --delete` removes it.
  - The first request after idling can take up to a minute (cold start).
- **Monitoring:** the Lambda `swarmwatch-dev-model-monitor` runs at 07:00 UTC and checks the previous day. It finds data only after the steps above have rebuilt the features.
  - Rerun or backfill by hand: `aws lambda invoke --function-name swarmwatch-dev-model-monitor --cli-binary-format raw-in-base64-out --payload '{"date":"2026-12-11"}' out.json` (or `{"dates": [...]}`).
  - Reports are at `s3://<data bucket>/monitoring/daily/event_date=<day>/report.json`; metrics are in the CloudWatch namespace `SwarmWatch/Monitoring`.
  - Alarms go to the SNS topic `swarmwatch-dev-model-monitor-alerts`; set the module's `alert_email` to receive them.
  - On a new-pattern alert, Claude Haiku writes a short brief for each surging group (what it is, where from, what it does, how the model handles it). Briefs are saved under `campaign_briefs` in the report. The scheduled run also emails them to the topic; reruns by date don't email unless the event includes `"notify": true`.
- **Results and limits:** see `docs/05_evaluation.md` and `docs/06_model_card.md`.

## 11. Demo MCP server, gateway, and attack scenarios

Status (December 13, 2026): the API Gateway + Lambda described first is written and unit-tested but **not deployed**. What is deployed for the demo is the custom packet-capture front end (`src/frontend/`, Terraform module `infrastructure/modules/frontend_host`) running the same enforcement code on its own EC2 host; how to run and use it is in `docs/07_frontend.md`, and the demo steps are in `docs/10_demo_script.md`. Plan and task numbers (D3-D8) are in `docs/SPLIT.md`.

Correction to the December 12 live-model test below: scenarios 1-4 and 6 passed through the gateway-built row only because the row's unmeasured network values were zeros, which the model reads as ICMP/UDP traffic. On the real host, with measured values, all seven scenarios pass (December 13). Scenario 6 first failed (the model blocks any unauthenticated MCP request as a known web scanner, so nothing reached the review queue); its stimulus is now a UDP flood to random ports, which the model rates a mild group but very unusual, so it monitors and asks for review (`docs/07_frontend.md`).

What it is: one Lambda behind an API Gateway HTTP API. For every request it counts what the source IP did, asks the model for a decision (cached), applies it, runs the payload check, then hands the request to the demo MCP server, which requires a bearer token. Code: `src/gateway/` (`enforcement.py`, `payload_check.py`, `mcp_server.py`, `stores.py`, `scoring.py`, `gateway_handler.py`). Authenticated clients and allowlisted IPs skip the model; everyone still goes through the payload check.

Run it locally (no AWS needed; uses the fake scorer):

```bash
make gateway-local ARGS="--trust-demo-ip-header"   # prints a bearer token; MCP endpoint http://127.0.0.1:8765/mcp
make simulate                                      # all six SPLIT.md section 8 scenarios, in memory
make simulate ARGS="--base-url http://127.0.0.1:8765 --spoof-ip-header --token-file .secrets/demo-token"
```

`--trust-demo-ip-header` lets one machine play several attackers and is for local use only.

To run the scenarios against the live model instead of the fake (calls the serverless endpoint; costs fractions of a cent):

```bash
AWS_PROFILE=<your profile> make simulate ARGS="--scorer sagemaker --research-ip <a known scanner IP from the feature store>"
```

Deploying (not done yet; read the plan before applying, and follow the Terraform warning in `CLAUDE.md` about `terraform.tfvars`):

1. `terraform -chdir=infrastructure/environments/dev plan -target=module.gateway`, and read it.
2. Apply the same target, then `make set-demo-token` and give the token to your MCP client from `.secrets/demo-token`. Never paste it into chat or Git.
3. The MCP endpoint is `<gateway_url>/mcp` (`terraform output gateway_url`). Warm the scoring endpoint first: `python src/pipeline/deploy_endpoint.py --smoke-only`.

Known limits:
- **Features the gateway cannot see.** The deployed model's inputs include TTL, TCP fingerprint (window, MSS, options), source-port behavior, and AI-classified network owner. A request through API Gateway carries none of these, and the endpoint counts missing features as 0. `ROW_DEFAULTS_JSON` (module variable `row_defaults_json`) can supply stand-in values.
- **Live-model test through the gateway-built row (December 12, 2026, `--scorer sagemaker`, endpoint `swarmwatch-dev-threat` version 2; superseded by the correction above).** Scenarios 1-4 and 6 passed on zero-filled values; scenario 5 needs a real scanner IP and was not run through the suite.
  - Recon is blocked from gateway-built rows (group "Hydra Comms MCP Probe Campaign", threat 4) as soon as an IP has sent two or more MCP-path requests that carry a body (for example two `initialize` POSTs). MCP-path GETs alone are only "monitor". The block is driven by bodies on MCP paths, not by `initialize` or `tools/list` specifically: those counts are not model inputs. For stored honeypot rows, the gateway-built row gave the same decision as the stored full-fidelity row.
  - Everything else the gateway can build (an ordinary visit, 70 distinct paths) lands in the group "UDP ICMP Ping Sweep Probers" at "monitor", with unusualness 94-99. The name is wrong because the row has no fingerprint features; the action is harmless. A single `initialize` or `tools/call` POST is only "monitor" unless stand-in fingerprint values are supplied.
  - Known research scanners (checked with Censys) are recognized as `research_scanner` / allow in IP-lookup mode but come back as `udp_icmp_prober` / monitor from a gateway-built row, because the network-owner feature is missing. Scenario 5 needs lookup mode.
  - Of the 57 MCP-probing IP-days since December 6, 51 came from Hydra Communications Ltd, and GreyNoise rates 39 of the 57 benign. The model blocks all of them, so "all MCP probers blocked" includes GreyNoise-benign scanners.
  - The first request after idle took about 17 s (cold start), which is why the gateway falls back to "monitor" and scores in the background.
- **One source IP when deployed.** All traffic from one laptop has one address, so scenarios 2 and 5 need the local server's header or a second network.
- **Payload check is a backstop,** a few readable rules for three attack classes. It does not catch payloads that avoid those patterns.
- **Cost guards:** API Gateway throttles the whole API (default 20 requests/second, burst 40); each re-score of an IP is one endpoint call.
