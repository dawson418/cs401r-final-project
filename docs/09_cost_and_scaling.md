# Cost and scaling (D8)

Written December 13, 2026. A new file; no existing document changed. **The ML lines (section 5, and the model-related rows in section 6) are provisional**: they describe the model, endpoint and pipeline as they stand on December 13 and need one re-check when Hayden's part is finished. Everything else does not depend on the ML work.

## How to read the numbers

Each figure carries one of three labels:

- **Billed:** taken from this account's AWS bill (Cost Explorer, December 1 to 13, 2026). Unit rates are the rates AWS actually charged, for example `t3.small` at $0.0208 an hour.
- **List:** AWS's published price for a service we have not used enough to be billed yet (API Gateway, DynamoDB, Lambda requests). Not verified against a bill.
- **Assumed:** a number I chose, stated where it is used.

All amounts are US dollars, region us-east-2, 730 hours per month. **This is not an AWS Pricing Calculator export.** `docs/SPLIT.md` names that tool for D8; if the course needs a calculator link, the tables below give the inputs to enter.

## 1. What has been spent

| Period | Gross usage | Net charge |
|---|---|---|
| November 11 to 30 | $25.99 | $0 (credits of $26.00 applied) |
| December 1 to 13 | $48.53 | $0 (credits of $48.54 applied) |

Everything so far has been covered by AWS credits. There is no AWS Budget deployed (the module exists, but `budget_email` is empty), so nothing would warn us if spending changed.

December by service (billed):

| Service | $ | What it was |
|---|---|---|
| Bedrock (Claude Sonnet 4.6) | 27.50 | Naming and rating attacker groups. $22.38 of it on December 12 alone. |
| EC2 compute | 12.08 | Two sensors all month, the demo host from December 13 |
| Public IPv4 addresses | 2.92 | Five Elastic IPs |
| Glue (job and crawler) | 1.54 | Curation rebuilds |
| Bedrock (Claude Haiku 4.5) | 1.46 | Owner classification, earlier naming |
| SageMaker | 1.29 | Feature Store writes $1.14, pipeline processing $0.11, endpoint $0.01 |
| EBS, S3, KMS, Secrets Manager, other | 1.74 | |

**Without the Bedrock experiments** the account ran at about $1.50 a day ($45 a month), mostly before the demo machines and the nightly refresh existed.

## 2. What it costs to run, per month

Steady state, nothing else happening. The demo system is a separate line because it can be switched off.

| Part | $ a month | How it is made up | Basis |
|---|---|---|---|
| Honeypot and collection | **40.69** | 2 sensors `t3.small` 30.37; 2 Elastic IPs 7.30; 32 GB disk 2.56; ingest Lambda about 0.01; one secret 0.40; S3 about 0.05 | Billed rates |
| Nightly data refresh | **12.29** | $0.40 a night: Glue job $0.14, crawler $0.15, Feature Store writes $0.10, Athena, Lambda and Step Functions about $0.01 | Billed rates; Feature Store records assumed 3 write units each |
| Daily model monitoring | **about 1** | One Lambda run, an Athena read and about 10 scoring calls a day; one Haiku brief on alert days | Assumed |
| Scoring endpoint | **about 0** | Serverless: pay per second of scoring, nothing when idle (3 GB memory, 2 concurrent) | Billed: $0.01 so far |
| **Subtotal, always on** | **about 54** | | |
| Demo system (front-end host and attack sender) | **35.73** | `t3.small` 15.18; `t3.micro` 7.59; 3 Elastic IPs 10.95; 20 GB disk 1.60; token secret 0.40. About $1.18 a day. | Billed rates |
| **Total with the demo system** | **about 90** | | |

Things that cost nothing at idle: Lambda, Step Functions, EventBridge, DynamoDB on demand (713 items, 0.4 MB), the SageMaker domain (no apps running), and the dashboard (it runs on a laptop).

Also on the bill: 68,603 KMS requests ($0.15 so far), from encryption of the S3 data.

**Not deployed, so not in the table:** API Gateway and the gateway Lambda (the Terraform exists and is validated, never applied). They cost nothing until used; section 6 prices them per request.

## 3. Cost of one honeypot sensor

About $20.11 a month each: `t3.small` $15.18, one Elastic IP $3.65, 16 GB disk $1.28. This is the only part of the data layer that grows with how many sensors we run.

## 4. Data volume today

- **Sessions:** about 46,000 a day from the two sensors since December 6 (about 25,000 a day before one sensor was switched to the MCP profile).
- **IP-days** (the model's unit): about 9,200 a day.
- **Storage:** raw 0.79 GB, curated 0.36 GB, features 0.52 GB, artifacts 0.17 GB. At S3's price this is about five cents a month. Storage is not where the money goes at any scale we could reach.

## 5. Machine-learning costs (provisional)

- **One pipeline run:** about $2 (Claude Sonnet naming, from the experiment log) plus a `ml.t3.large` processing job of 17 to 20 minutes at about $0.10 an hour, so about $0.03. Billed rate for the instance. **The AI naming dominates, and it is a fixed cost per run, not per row of data.** It depends on how many groups the model finds and how many times it is run, not on how much traffic there is.
- **December's Bedrock bill was $28.98, almost all on December 11 and 12:** the model was being tuned and compared, run many times. That is iteration, not what a retrain costs. If retraining becomes a regular schedule, the cost is about $2 a run: $60 a month if nightly, $8 if weekly.
- **Scoring:** serverless endpoint, 3 GB, 2 concurrent calls. Today's daily monitoring is under 25 scoring calls. The model artifact is **about 0.7 MB** (versions 1 to 3 are 0.71, 0.70 and 0.71 MB; the rejected version 4 is 0.63 MB).
- **Provisional because:** the retraining schedule is an open decision, the endpoint size and concurrency may change, and any new model component Hayden adds changes the per-run cost.

## 6. Scaling

The task here is to show how the architecture would serve many users and what would have to change. Two loops scale differently.

### 6.1 Protection loop (requests to an MCP server we protect)

Each request goes through API Gateway to the gateway Lambda, which reads and updates a DynamoDB table and, only when there is no cached decision for that source, asks the model.

Cost per million requests (**list prices**, assumed shape: 256 MB Lambda billed 50 ms, 1.5 DynamoDB writes and 0.5 reads per request, a 5% cache-miss rate with 100 ms of scoring, 0.5 KB of logs):

| Item | $ per million requests |
|---|---|
| API Gateway (HTTP API) | 1.00 |
| Lambda | 0.41 |
| DynamoDB on demand | 1.00 |
| Scoring on cache misses | 0.30 |
| CloudWatch Logs | 0.25 |
| **Total** | **about 2.96** |

| Sustained rate | Requests a month | Variable cost a month |
|---|---|---|
| 1 request a second | 2.6 million | about $8 |
| 10 a second | 26 million | about $78 |
| 100 a second | 263 million | about $780 |
| 1,000 a second | 2.6 billion | about $7,800 |

These are estimates from list prices and my assumed request shape; the 5% cache-miss rate and 100 ms scoring time have not been measured on real traffic. At 1,000 requests a second the gateway Lambda would hold about 50 concurrent executions, well under the default account limit of 1,000.

**What would break first, in order:**

1. **The endpoint's concurrency.** It is set to 2 concurrent calls, enough for about 20 scores a second at 100 ms. At 1,000 requests a second with a 5% miss rate, that is 50 scores a second. Raise the endpoint's maximum concurrency (an account quota applies; not checked), or provision concurrency to avoid cold starts, which cost us failed first calls during testing.
2. **The scoring hop.** The model is tiny (0.7 MB of clustering and classifier parameters), so the scoring could be done inside the gateway Lambda and the endpoint dropped from the request path. That removes the cache-miss cost and the cold-start failure, at the price of packaging the model with the Lambda and redeploying on each new approved version. This is the biggest design change worth making before serious traffic.
3. **A single hot source.** DynamoDB handles the table's load, but one IP sending most of the traffic concentrates it on one key. The rate limit and block cache are what protect it; heavy abuse would need rate limiting at the edge (API Gateway throttling or AWS WAF) before the Lambda.
4. **Logging cost.** At 1,000 a second, logs and the event table become a real share of the bill. Sample or aggregate the "served" events and keep full records for blocks and review items.

**Many users (tenants).** The decisions are about the source address and its behavior, so the model's knowledge is shared, but each protected server needs its own authentication token, allowlist and event stream. The table already keys on source IP and day; adding a tenant id to the key and to the tokens is a small change. Not built.

**The front-end packet capture.** The demo's front end keeps per-connection state in memory on one host so it can score scanners that never send a request. That works per host and does not scale out behind a load balancer: each protected host would run its own copy, or the state would move to a shared store. For the course this is a limit to state, not a thing to fix.

### 6.2 Learning loop (the nightly pipeline)

Measured today and where each stage would stop working:

| Stage | Today | Fails or gets expensive at | Change |
|---|---|---|---|
| Ingestion (Lambda, every 15 min) | About 1,950 sessions an hour | **A window holds at most 15,000 sessions** (150 pages of 100). A window over that is rejected and the watermark stops advancing. That is about **7.7 times today's traffic.** | Shorter windows (`window_minutes`), more pages, or several ingest functions. |
| Curated rebuild (Glue, 3 workers) | 190 s, 1,142 DPU-seconds, $0.14 a night, 2.2 million rows | Cost grows in step with data: about $1.40 a night at 10 times, $14 at 100 times, with run time held down by adding workers. | Add workers; at about 100 times, rebuild only recent days instead of everything (the open full versus incremental decision). |
| Feature table (Athena) | 16 s, scans 0.36 GB, a fraction of a cent | $5 per TB scanned: $0.20 a night at 100 times | Nothing needed. |
| Feature Store load (Lambda) | 27,449 records in 169 s, about 160 a second | **The Lambda's 15 minutes allow about 146,000 records, roughly 5 times tonight's three-day load.** | Split the load across parallel Lambdas (Step Functions Map), or a Glue job. |
| Daily monitoring (Lambda) | About 22 scoring calls | About 2.2 million IP-days a day at 1,000 rows per 0.4 s | Split by batch. |
| Training (processing job) | 17 to 20 min on `ml.t3.large`, reads the whole table into memory | Memory first | A larger instance, or a mini-batch clustering method. Naming cost does not grow. |

**More sensors.** Each adds about $20 a month and about 23,000 sessions a day if it behaves like the average of today's two (assumed; one sensor has produced most of the traffic, so this is not an even split). The ingest window limit above is the first thing that stops ingestion as sensors are added.

**AWS limits not yet checked:** the Elastic IP quota is 5 per Region and we use all five (the two sensors, the demo host, and the sender's two addresses). More sensors or demo sources need a quota increase first.

### 6.3 Changes in the order we would make them

1. Deploy an AWS Budget alarm (the module exists).
2. Score inside the gateway Lambda, or raise the endpoint concurrency.
3. Edge rate limiting (throttling or WAF) in front of the gateway.
4. Shorter ingest windows before traffic passes about 5 times today's.
5. Parallelize the Feature Store load before nightly records pass about 100,000.
6. Incremental curation once the nightly rebuild passes roughly $10.
7. Tenant ids in tokens and keys when a second protected server is added.

## 7. What was not measured

- **No load test.** Every request-rate figure above is arithmetic from list prices and assumed shapes. The gateway has never carried traffic: it is not deployed to AWS.
- **Real scoring time** for one row and the real cache-miss rate under mixed traffic.
- **The first bill after the nightly refresh and the demo machines.** Billed rates are real; usage quantities for the refresh are estimated from one measured run.
- **Cold-start cost.** The endpoint fails its first calls after idle; the demo host keeps it warm every four minutes (about a cent a day). A production deployment would pay for provisioned concurrency or move scoring into the Lambda.
- **Free-plan limits.** The account is on credits and cannot use some newer Bedrock models. Costs on a paid account can differ.

## 8. What would change if Hayden's part changes

Re-check these when it is finished: the per-run naming cost (number of groups, model used), the retraining schedule, the endpoint's memory and concurrency, the pipeline instance type, the model artifact size, and anything new added to the serving path. Sections 1 to 4 and 6.1 (apart from the scoring rows) and 6.2 (apart from the training row) would not change.
