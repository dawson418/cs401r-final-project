# SwarmWatch: Project Plan and Work Split

Status: agreed plan as of December 11, 2026. This document gives the overall plan, then splits the work between Hayden (ML) and Dawson (data, enforcement, and demo system). It is written to be read by a teammate *and* handed to an AI coding agent as context, so it states what is decided, what is already live, and the constraints that matter.

Read with: `CLAUDE.md` (source-of-truth rules), `docs/04_ml_experiment_log.md` (what the ML work found and decided), `docs/02_architecture_and_ml_plan.md` (architecture and status), `docs/01_requirements.md` (course requirements).

---

## 1. What we are building

**One sentence:** SwarmWatch learns what attackers do from real MCP honeypots, then automatically detects and responds to attackers going after an MCP server, and shows that the responses work.

**Why it matters:** security teams can't read millions of honeypot hits. SwarmWatch turns them into a short list of named attacker groups, decides automatically what to do about each one (allow, slow down, block, or alert a human), and stops MCP attackers at the reconnaissance stage, before they reach the actual attack.

**The ML is the main focus.** The ML makes every decision. Everything else either enforces those decisions or acts as a small backstop.

### How it works: two loops

```text
LEARNING LOOP (daily, offline)
GreyNoise honeypots -> S3 -> curated table -> per-IP-per-day features -> Feature Store
   -> cluster attackers (two stages) -> AI names each cluster -> evaluate -> register model

PROTECTION LOOP (real time)
Request to our demo MCP server -> API Gateway -> check blocklist -> score the IP with the model
   -> decision (group, confidence, action, reasons) -> enforce (allow / slow down / block / alert)
   -> log the outcome -> dashboard
```

**The key idea:** nobody has a legitimate reason to touch a honeypot. Anyone seen probing it is suspicious, so what the honeypot learns becomes intelligence that protects a real MCP server. Legitimate, authenticated clients of the real server are never blocked.

---

## 2. What we found in the data (summary)

Full details are in `docs/04_ml_experiment_log.md`. Data covers November 12 to December 5, 2026.

- About 1.85 million honeypot sessions from about 46,700 IPs in 148 countries.
- About **96% is bare port scanning**: TCP SYN probes that never connect.
- **MCP-specific activity is real but small.** 535 sessions from 234 IPs probed MCP endpoints (`/mcp`, `/api/mcp`, `/sse`, `/messages/`):
  - about 100 sent `initialize`
  - 12 sent `tools/list`
  - **none called a tool**

  Attackers are **mapping MCP servers, not exploiting them yet.**
- 74% of MCP probing came from a known research scanner (Infrawatch); the rest came from unknown or suspicious networks.
- GreyNoise could not classify 82% of traffic. There are no ready-made labels, which is why we start unsupervised.
- After the first week, **85–99% of each day's traffic comes from IPs already seen on an earlier day**, so responding to what we learned yesterday covers most of today.
- One burst (November 17–23): about 1.09M port-443 probes from about 17,700 IPs, mostly unidentified by GreyNoise.

---

## 3. Decisions made

| Topic | Decision |
|---|---|
| Learning approach | **Unsupervised first:** cluster attackers, then name (classify) the clusters. A supervised classifier trained on cluster labels plus analyst corrections is the stretch goal. |
| Unit of analysis | **One source IP per UTC day.** |
| Clustering | **Two stages.** Stage 1 clusters all IP-days (separates kinds of scanning). Stage 2 clusters only IP-days that sent data or web requests, so rare MCP probing (about 28% of web-request IP-days) can form its own groups. Default algorithm: k-means; HDBSCAN is tested as a comparison. |
| Unusualness | Isolation Forest score, as a percentile. **Unusual is not the same as malicious:** high unusualness alone goes to a human, it does not auto-block. |
| Naming clusters | **An AI summary** (Claude Haiku on Amazon Bedrock) reads each cluster's profile and writes a name and explanation, picking from our attacker types or proposing a new one. It is checked against GreyNoise's known scanners. |
| Responses | **Tiered automation.** Low-risk actions are automatic. **High-confidence malicious is auto-blocked.** Uncertain or high-impact cases go to a human. Blocks expire (default 24h). An allowlist covers research scanners and our own IPs. |
| MCP attack demo | Stop the attacker **at reconnaissance**. Stages 1–2 of the staged attack replay real recon captured by the honeypot; the later exploit attempt is simulated and is refused because the attacker is already blocked. **We only ever attack our own demo server**, never the GreyNoise honeypot or anyone else. |
| Gap: attackers who skip recon | Covered by **non-ML backstops**: the demo MCP server requires authentication, its tools are built safely, and a simple payload check sits at the gateway. Backstop catches are logged as labeled examples for the ML. |
| Quality bar | "Solid, not basic." See section 7 for what is in and out of scope. |
| Features | Sensor identity is excluded. GreyNoise classification/tags (`gn_*`) are **evaluation only**, never inputs. Context (`ctx_*`) is not an input by default. |

---

## 4. What already exists (live in AWS, `us-east-2`)

| Piece | Where |
|---|---|
| 2 GreyNoise sensors, ingest Lambda every 15 min, raw S3 | Dawson's pipeline (see `docs/RUNBOOK.md`) |
| Curated table `swarmwatch_dev.mcp_sessions` | Glue job, on-demand rebuild: `make build-clean-table` |
| Feature table `swarmwatch_dev.ip_daily_features` (about 262K rows, 40 columns) | `src/features/ip_daily_features.sql`, rebuild: `make build-features` |
| SageMaker Feature Store group `swarmwatch-dev-ip-daily` (online + offline) | Terraform module `infrastructure/modules/feature_store`; load: `make load-feature-store` |
| IAM roles DataEngineer, MLEngineer (now with Feature Store permissions), ModelMonitor | `infrastructure/modules/iam` |
| Idle SageMaker domain | `infrastructure/modules/sagemaker` |

### Constraints an agent must know

- **Terraform danger:** the team's real `terraform.tfvars` is not in Git. A plain `terraform plan/apply` without it falls back to defaults (`sensor_count = 1`, ingest off) and **would destroy the Boring Catfish sensor** and change ingest. Without the real tfvars, only ever use `-target` on the new resources, and read the plan before applying.
- **Region lock:** the account is restricted to `us-east-2`.
- **Budget:** the account is on the AWS **Free plan with about $160 of credit left**. Using it up gets the account closed unless upgraded. Current burn is about $1.34/day, mostly EC2 sensors. Rules:
  - no always-on endpoints (use **serverless**)
  - shut down Studio notebooks after use
  - keep the NAT gateway off
  - run Model Monitor daily, not hourly
- **SageMaker quotas:**
  - **Training jobs:** only GPU types (for example `ml.g5.xlarge`, spot allowed). `ml.m5.large` training is 0.
  - **Processing jobs:** `ml.t3.medium`, `ml.t3.large`, `ml.t3.xlarge` are allowed. Our sklearn training can run as a Processing job on `ml.t3.large`.
  - **Endpoints:** serverless (up to 5), `ml.t2.medium` and `ml.m5.large` are allowed.
- **Bedrock:** Claude Haiku (`us.anthropic.claude-haiku-4-5-20251001-v1:0`) and Amazon Nova Micro both work in this account (tested).
- **Credentials:** if you sign in with `aws login`, Terraform and Python's boto3 can't read that login type directly. Add a profile that uses `credential_process = aws configure export-credentials --profile <your-profile> --region us-east-2 --format process` and point `AWS_PROFILE` at it.
- **Never commit:** raw data, payloads, attacker IPs, credentials, `.env`, `terraform.tfvars`, `backend.tf`, state or plan files. Run `make secrets-check` before every push.

---

## 5. The work split

**Hayden owns the ML (the "brain"). Dawson owns data, enforcement, and the demo system (the "body").** You can work in parallel as long as both sides honor the contract in section 6.

### Hayden: ML

| # | Task | Done when |
|---|---|---|
| H1 | Two-stage clustering + Isolation Forest unusualness score, trained on early days and tested on later days | Clusters are stable on the held-out week; results are in the ML log |
| H2 | HDBSCAN comparison | A table comparing k-means and HDBSCAN on silhouette score, stability, and agreement with GreyNoise |
| H3 | AI naming of clusters (Bedrock) | Every cluster has a name, an explanation, and an attacker type; spot-checked against GreyNoise |
| H4 | Decision logic: group → action, confidence, auto-block threshold, reasons | Returns the section 6 decision for any IP |
| H5 | SageMaker Pipeline: read Feature Store → train (Processing job, `ml.t3.large`) → evaluate → register | One command runs the pipeline end to end |
| H6 | Model Registry with an approval rule: the new model is approved only if it beats the current one | Registry shows versions with their metrics |
| H7 | Serverless model endpoint that returns the decision JSON | The endpoint answers for any IP or feature row |
| H8 | Model monitoring: daily data drift + "new pattern" alert | A daily job writes a drift report and raises the alert on a test case |
| H9 | Evaluation write-up + half-page model card | In `docs/` |

**Status (December 12, 2026): H1–H9 are built and running.** Results: `docs/05_evaluation.md`. Model card: `docs/06_model_card.md`. How to run it: `docs/RUNBOOK.md` section 10. Differences from the plan above:
- H8 monitoring is a Lambda with CloudWatch alarms, not SageMaker Model Monitor.
- H8 sees a new day once the nightly refresh (D2, deployed December 13) has rebuilt the curated table and features; the refresh runs at 02:00 UTC and monitoring at 07:00 UTC.

### Dawson: data, enforcement, and demo system

| # | Task | Done when |
|---|---|---|
| D1 | Rebuild the curated table (data stops at December 5); investigate why sensor 1 has only 18 MCP sessions | Fresh data through today; sensor 1 explained or fixed |
| D2 | Daily schedule: curated rebuild → `make build-features` → `make load-feature-store` (or incremental) | Features refresh automatically each day |
| D3 | Demo MCP server with safe fake tools (for example read-file, run-report), **with authentication**, and tools built safely (no shell, folder-restricted files, no internal-address fetches) | A real MCP client can connect, list tools, and call them |
| D4 | API Gateway in front of the demo server, plus enforcement: on each request, check the blocklist (for example DynamoDB with expiry), call the scoring endpoint, apply allow / slow down / block, honor the allowlist | A blocked IP gets refused within seconds |
| D5 | Payload-check backstop at the gateway (a few simple rules, or AWS WAF managed rules if the budget allows); log catches as labeled examples | Obvious command-injection, `../`, and internal-IP payloads are refused and logged |
| D6 | Attack simulator and scenario test suite (section 8), replaying the real recon sequence | A results table of expected vs actual outcomes for each scenario |
| D7 | Dashboard (four screens, section 9) | Shows decisions and impact live during the demo |
| D8 | Cost estimate (AWS Pricing Calculator) and scaling write-up | In `docs/` |

**Status (December 13, 2026): all of Dawson's tasks D1-D8 are done or drafted, and all seven attack scenarios pass on the real host. The one exception is the AWS API Gateway in D4, which is written but not deployed; a custom packet-capture front end replaces it in the demo.**

| # | Status | What exists | Where |
|---|---|---|---|
| D1 | Done | Curated table and features run through December 13. The "data stops at December 5" note was out of date, and the "18 sessions" for sensor 1 was an older snapshot: that sensor ran the F5 profile until December 5, which the MCP filter excludes. About 85% of curated sessions come from the other sensor | `docs/07_frontend.md` (data check) |
| D2 | Done, deployed | Nightly Step Functions refresh at 02:00 UTC: check ingest, Glue curation and crawler, validate, rebuild feature set v3, validate, load the Feature Store incrementally; any failure alerts through the monitoring SNS topic. Run once by hand on December 13 (8 min 16 s, succeeded). Refreshes only v3 | `docs/08_daily_refresh.md`, `src/refresh/`, module `daily_refresh` |
| D3 | Done, deployed | Demo MCP server with safe fake tools and token authentication (no shell, folder-restricted files, no internal-address fetches); runs on the front-end host | `src/gateway/mcp_server.py` |
| D4 | Done, with a change | Enforcement (cached decisions, activity counters, rate limits, allow / monitor / rate limit / block / review queue, allowlist, 60 s cache for non-blocks and 24 h for blocks) runs behind a custom nginx plus packet-capture front end on EC2. The front end reads the TCP handshake to supply the TTL, window, MSS and source-port values the model needs, and a scan watcher scores sources that only knock. **AWS API Gateway + Lambda is written, tested and validated but not deployed.** The cold serverless endpoint is kept warm every 4 minutes by the host | `src/frontend/`, `src/gateway/`, modules `frontend_host` and `gateway`; `docs/07_frontend.md` |
| D5 | Done, deployed | Payload check (command injection, path traversal, internal-address fetches); catches are logged as events | `src/gateway/payload_check.py` |
| D6 | Done, 7 of 7 pass | Seven-scenario suite run from a sender machine against the host over SSM; all pass (December 13). Scenario 6 (unusual behavior goes to a person) first failed because the model blocks any unauthenticated MCP request; its stimulus is now a UDP flood to random ports, a rare shape the model rates mild but very unusual, so it monitors and queues review (no retraining; a rare shape, not an unseen group). Results table is saved for the dashboard | `src/simulator/`, `scripts/run-demo-scenarios.sh` |
| D7 | Done, runs locally | Four-screen dashboard (Overview, Attacker groups, Live response with a review queue and approve/undo, Impact) on the event table and the S3 monitoring reports; tested on fake and live data. Not hosted | `src/dashboard/`, `make dashboard-local` |
| D8 | Drafted | Spend to date, monthly cost by part (about $54 a month always on, about $90 with the demo system), data volume, scaling limits in order. Not an AWS Pricing Calculator export; its ML lines are provisional until Hayden is finished | `docs/09_cost_and_scaling.md` |

Also done: a 30-capture comparison of the front end's measurements against GreyNoise's own packet captures (`docs/07_frontend.md`); the two demo machines were rebuilt once to prove a clean boot with no manual step; an AWS budget `swarmwatch-dev-monthly` ($100, alerts to Dawson's email) is applied; `scripts/demo-preflight.sh` checks the whole system before a demo.

Differences from the plan above:
- Instead of API Gateway, the demo uses the custom front end. The enforcement code is the same. The user's framing is that this is the "beyond the class labs" capability, replacing the API Gateway the course lists; the AWS API Gateway itself is not running.
- Non-block decisions are cached for 60 seconds, not 24 hours, and are scored again when the IP's MCP activity changes. A block is cached for 24 hours. Section 6 suggested one 24-hour cache; that would let a recon sequence's harmless-looking first request lock in "allow".
- The December 12 live-endpoint pass of the scenarios came from gateway-built rows whose unmeasured network values were zeros; it is superseded by the December 13 result on the real host. Details in `docs/RUNBOOK.md` section 11.
- The dashboard is local, not hosted.

### Shared

- Demo script and walkthrough: drafted in `docs/10_demo_script.md`. Open: the December 12 monitoring report re-run on the 15th before the presentation.
- Architecture diagram update: done (`docs/architecture-diagram.png`, regenerated by `scripts/make-architecture-diagram.py`).
- Half-page abstract: drafted in `docs/11_abstract.md`. Presentation and the 3-5 minute video: not started.

### Can start today (December 11; historical, all of these have been started)

- **Hayden:** H1, since the features are ready.
- **Dawson:** D1 and D3, plus D4 against a **fake scoring endpoint** that returns the section 6 JSON.

---

## 6. The contract between the two halves

**Live now (December 11, 2026):** the serverless endpoint `swarmwatch-dev-threat` in us-east-2 returns this shape. Send `{"rows": [<feature row>, ...]}` with Content-Type `application/json`, where each row has the feature set v3 columns (`f_*`, `ctx_*`, `source_ip`) from `swarmwatch_dev.ip_daily_features_v3` or the `swarmwatch-dev-ip-daily-v3` Feature Store group. Missing features count as 0. You can also send just `{"ip": "<address>"}`, optionally with `"date": "YYYY-MM-DD"`: the endpoint looks up that IP's most recent row (last 7 days) in the online Feature Store. An IP with no traffic comes back with `"found": false` and `"action": "allow"`. Up to 1,000 rows per call takes about 0.4 s. The first call after the endpoint has been idle can take longer (cold start), so retry once.

The model endpoint (H7) takes an IP's feature row (or an IP, which it looks up in the Feature Store's online store) and returns exactly this shape. Dawson's enforcement (D4) and dashboard (D7) depend only on this.

**Calling it from the gateway (D4), so requests stay fast:**

- **Cache each decision.** An IP's decision only changes when its features are rebuilt (once a day after D2), so store each decision in the blocklist table (for example DynamoDB, key = IP, with a 24-hour expiry) and call the endpoint only when the IP is not in the table. Most requests then never wait on the model.
- **Don't make a request wait on a slow call.** The serverless endpoint shuts down when idle, and its first call can take several seconds. If scoring takes more than about 2 seconds, let the request through as `monitor`, finish scoring in the background, and enforce from the cache on the next request.
- **Warm it up before the demo:** `python src/pipeline/deploy_endpoint.py --smoke-only` about a minute before going live. Always-on capacity would avoid cold starts but costs money on our plan.
- **Know where the model is strong.** Its 82% catch rate comes almost entirely from port scanners that never finish a connection, which a web gateway never sees. On traffic that does talk (data, web or MCP requests), it catches only about 11% of what GreyNoise calls malicious; MCP probing is the exception (all blocked). So at the gateway, rely on the model for MCP probers and on the D5 payload checks for everything else.
- **The demo attacker's IP won't be in the Feature Store.** IP lookups only know IPs our GreyNoise sensors saw, as of the last rebuild, so a fresh demo IP comes back `"found": false` / `allow`. For live demo traffic, send a feature row built from that traffic (the `rows` form) rather than just the IP.

```json
{
  "ip": "203.0.113.7",
  "attacker_group": "Unknown MCP reconnaissance",
  "group_summary": "Probes MCP endpoints from cloud hosts, lists tools, never authenticates",
  "attacker_type": "mcp_reconnaissance",
  "threat_level": 4,
  "confidence": 0.94,
  "unusualness": 87.5,
  "action": "block",
  "notify": "mcp_owner",
  "auto": true,
  "reasons": ["probed MCP on 3 paths", "behaves like group s2-4"],
  "model_version": "v3",
  "decided_by": "group_model"
}
```

- `action` is one of `allow`, `monitor`, `rate_limit`, `block`.
- `notify` is one of `none`, `security_team_digest`, `mcp_owner`, `analyst_review`, `security_team_page`.
- `threat_level` (1–5) comes from the AI-named group, and a human can confirm it. Actions follow it: 1 allow, 2 monitor, 3 rate_limit, 4 block (digest), 5 block (page).
- `decided_by` says which model made the final call: `group_model` (the attacker group's threat level), or `owner_model_override` (the AI owner classifier recognized a research or commercial scanner's network, so a threat-4 block became `monitor`).
- `auto` is `true` when the action should be enforced without a human. When it is `false`, the action waits in the dashboard's review queue for approval.
- `attacker_type` is one of:
  - `research_scanner`
  - `background_noise`
  - `mass_port_scanner`
  - `broad_port_sweeper`
  - `udp_icmp_prober`
  - `web_scanner`
  - `credential_bruteforce`
  - `botnet_propagation`
  - `mcp_reconnaissance`
  - `exploitation_attempt`
  - `new_pattern`

  The AI naming may add types; enforcement should treat unknown types as `analyst_review`.

**Starting response playbook** (H4 refines it):

| Attacker type | Action | Notify |
|---|---|---|
| research_scanner | allow | none |
| background_noise | monitor | none |
| mass_port_scanner | block | none |
| broad_port_sweeper | block | none |
| udp_icmp_prober | rate_limit | none |
| web_scanner | rate_limit | security_team_digest |
| mcp_reconnaissance (unknown source) | block if high confidence, else rate_limit | mcp_owner |
| mcp_reconnaissance (known research scanner) | allow | mcp_owner ("your server is publicly visible") |
| exploitation_attempt | block | security_team_page |
| new_pattern / very unusual | monitor | analyst_review |

---

## 7. Scope: "solid, not basic"

**In scope**
- automated pipeline
- registry with an approval rule
- time-based evaluation and the scenario test suite
- every decision explains itself
- a confidence threshold for auto-block
- expiring blocks and an allowlist
- daily drift and new-pattern monitoring on the dashboard
- Terraform, a few tests, and a short runbook

**Light versions**
- **Analyst feedback:** approve/undo buttons that save to a table; no retraining on it yet.
- **Model card:** half a page.
- **Rollback:** documented as "point the endpoint at the previous registered version."

**Out of scope (future-work slide)**
- shadow-mode model comparison
- automatic drift-triggered retraining
- full audit and compliance features
- live A/B blocking across the two sensors
- multiple environments

**If time runs short, the must-haves are:**
- H1, H3, H4, H7
- D3, D4, D6
- a simple D7

---

## 8. Scenario test suite (D6)

| # | Scenario | Expected result | Stopped by |
|---|---|---|---|
| 1 | Probe (real recon replay: `initialize` → `notifications/initialized` → `tools/list` on `/sse`, `/mcp`, `/messages/`) then exploit, same IP | Blocked at reconnaissance; the exploit is refused | ML |
| 2 | Probe from IP A, exploit from IP B with the same behavior and fingerprint | Blocked as the same group | ML |
| 3 | Direct exploit, never seen before | Refused | Authentication or payload check |
| 4 | Legitimate authenticated client | **Never blocked** | none |
| 5 | Known research scanner | Allowed; owner notified | ML |
| 6 | Unknown, very unusual behavior | Sent to a human | ML |

Simulated exploit payloads come from documented MCP attack classes: command injection through tool arguments, path traversal through a file tool, and SSRF to the cloud metadata address through a fetch tool. Recon replay copies the real sequences, ports (9001/9002/9009) and paths seen on the honeypot. Never send simulated attacks at the GreyNoise sensors; it would contaminate the real data.

---

## 9. Dashboard (D7)

1. **Overview:** traffic today, number of attacker groups, blocks made, attacks stopped.
2. **Attacker groups:** each cluster with its AI summary, size, typical behavior, and response.
3. **Live response feed:** decisions as they happen, the human-review queue with approve/undo, and an IP lookup.
4. **Impact:** success metrics over time (section 10).

Suggested build: one small web page backed by API Gateway + Lambda (serverless, pennies). It reads decisions and enforcement logs.

---

## 10. Success metrics

| Metric | How it's measured |
|---|---|
| Staged attack blocked within seconds | Simulator timestamps vs block time |
| Next-day malicious traffic that our earlier "block" decisions would have stopped | Replay on real honeypot data, daily |
| Harmless scanners wrongly blocked | GreyNoise benign tags as the reference |
| New-pattern alert fires | Replay history: the November 17 burst should trigger it; plus a staged new behavior |
| Analyst alerts reduced | Raw sessions vs alerts per day |
| Scenario suite pass rate | Section 8 results table |

Targets are set after the first model run. "Real time" means the protection loop (seconds). Honeypot learning is daily.
