# Demo script (draft)

Draft written December 13, 2026. Everything below was run on that day against the deployed system except the parts marked **open**. Numbers in quotes are what the system showed; re-check them on the day.

**Audience:** the class and Dr. T. **What the demo has to show:** a staged MCP attack is stopped at reconnaissance, a legitimate client is never blocked, and the dashboard shows the decisions and their impact as they happen.

## Before the demo (the day before, and again an hour before)

Run these from the repository on your laptop, with `AWS_PROFILE=final_project`.

| # | Do | Why |
|---|---|---|
| 1 | `bash scripts/demo-preflight.sh` | Read-only. Checks the last nightly refresh succeeded, yesterday's monitoring report exists, the endpoint is in service, both demo machines and both sensors are running, ingestion is current. Fix any line marked CHECK first. |
| 2 | Once, on the 15th: `aws lambda invoke --function-name swarmwatch-dev-model-monitor --payload '{"dates":["2026-12-12"]}' --cli-binary-format raw-in-base64-out /dev/stdout` | Replaces the December 12 monitoring report, which was made from a partial day (decided December 13). |
| 3 | `python3 src/pipeline/deploy_endpoint.py --smoke-only`, about a minute before going live | Warms the scoring endpoint. The host also keeps it warm every four minutes, but warm it yourself, because a cold endpoint fails its first calls and the gateway lets those through. |
| 4 | `bash scripts/run-demo-scenarios.sh` | Runs all seven scenarios from the sender against our own host and saves the results to `~/swarmwatch-demo/scenario-results.json`. This is the rehearsal and also fills the dashboard's scenario table. About a minute. All seven pass (December 13). |
| 5 | `AWS_PROFILE=final_project AWS_DEFAULT_REGION=us-east-2 make dashboard-local ARGS="--source live --since now --bucket swarmwatch-dev-data-140481250451 --scenario-results $HOME/swarmwatch-demo/scenario-results.json"` then open http://127.0.0.1:8780 | The dashboard on real data, starting from a blank page: `--since now` hides every event logged before it starts (nothing is deleted), so earlier rehearsals do not show. It also hides the scenario results until you run the suite again. It needs `boto3` in the Python that `make` uses (`pip install -r requirements.txt`, or use the class environment), and the region variable, or it queries the wrong region. Start it just before you run the suite, and restart it to clear the page. |

Keep two windows ready: the dashboard in a browser, and a terminal at the repository root. Do not show the demo token, the Secrets Manager screens, raw sessions or attacker addresses on screen.

## The story, in order (about 8 minutes of live demo)

### 1. The problem, in one sentence (30 s)

> "Anyone who touches a honeypot is suspicious by definition. We run two real honeypots, turn what they see into a model every night, and use the same model to protect an MCP server in real time."

Dashboard, **Overview** tab: "visitors scored today", "attackers blocked today".

### 2. What the honeypots learned (1.5 min) — dashboard, **Attacker groups** tab

- The model sorts about 9,000 source addresses a day into named groups. Point at two or three names and the threat level next to each. The names were written by an AI model reading each group's behavior; no human named them and GreyNoise's labels were never used to train or decide.
- Open the **New-pattern briefs** card: on a surge day the AI writes a plain-English brief of what changed and who is behind it. No addresses in it.
- **Impact** tab, first two charts: "On days the model never saw, it blocked 82% of malicious traffic and 4% of harmless traffic." Say what the target lines mean: at least 70% and at most 10%.

### 3. The staged attack (3 min) — terminal and **Live response** tab

Side by side: the terminal and the dashboard's **Live response** feed (it refreshes every 8 seconds; click away and back to force it).

Run the scenarios, one at a time so each can be explained (`OUT=/tmp/one.json bash scripts/run-demo-scenarios.sh 1` and so on; the `OUT` keeps a one-scenario run from replacing the full results file the dashboard reads), or all at once and read the table. What each shows, using the December 13 run:

| Scenario | What to say | What the table showed |
|---|---|---|
| **1** Probe, then exploit | "The attacker walks the real reconnaissance sequence we saw on the honeypot, then tries to exploit. We stop it at the first probe." | Blocked at recon step 1 of 6 in about 250 ms; all exploit attempts refused (403). |
| **2** Same behavior, new address | "Blocking an address is easy to dodge. The model blocks behavior, so a fresh address that acts the same is blocked with no list entry." | All 6 recon requests from the second address got 403. |
| **3** Direct exploit, no recon | "Not everyone does recon. The backstop is boring on purpose: authentication, safe tools, and a payload check." | Command injection, path traversal and SSRF to the cloud metadata address all refused (403). |
| **7** Knock and leave | "The sneakiest scanners never send a request. They only knock. Our front end watches the packets and blocks them from the knock alone." | After 30 SYN-only probes to telnet ports and no request, the model blocked the source at threat level 5, as a botnet. |

Back on the dashboard: **Overview** now shows more blocks; **Live response** shows the events with the group and the model's decision; look up one source in the lookup box to show its cached decision and reasons.

### 4. Legitimate clients are never blocked (1 min)

| Scenario | What to say | What the table showed |
|---|---|---|
| **4** Legitimate client | "A real client with a token is never scored or blocked." | 12 requests served (200 and 202). |
| **5** Known research scanner | "A scanner from a published research network is allowed and the owner is told." | Allowed. The source was labeled as a research network by a demo call, so this is a labeled stand-in, not a real scanner. Say that. |

### 5. Unusual behavior goes to a person (1 min)

| Scenario | What to say | What the table showed |
|---|---|---|
| **6** Unusual behavior | "Unusual is not the same as malicious. When something looks unlike almost anything the model trained on, it does not block; it asks a person." | A flood of 300 UDP datagrams to random ports, no request. The model rated it monitor (threat 2) and asked for review, at 99.8% unusualness. Not blocked. |

Then open the **Live response** tab: the item is in the review queue. Walk through the card: why it is there, the group the model chose and what that group is, "What it did" (about 300 connections to about 290 different ports, all UDP, no web request), and what the gateway did (let it through, flagged it). That is what a person needs to decide. Click **Approve** or **Undo** to show a person deciding. Say plainly that this is a rare shape of a known kind of traffic, not a group the model has never seen (it was found by testing what the model's review rule reacts to; no retraining, and Hayden's model is unchanged).

Run it on its own with `OUT=/tmp/six.json bash scripts/run-demo-scenarios.sh 6`.

### 6. Close (1 min) — dashboard, **Impact** tab

Scenario table, time to block, and the daily refresh: "Every night at 02:00 UTC the whole pipeline rebuilds and checks itself, and tells us if anything fails." Mention cost: about $54 a month always on (`docs/09_cost_and_scaling.md`).

## What to say about API Gateway

The course lists API Gateway. We started from it (the Terraform and Lambda are in the repo, tested, not deployed) and replaced it with a custom packet-capture front end, because an API Gateway sees only the HTTP request, not the TCP behavior that gives scanners away, and a scanner that never sends a request is invisible to it. Say "replaced", not "deployed": the AWS API Gateway is not running.

## If something goes wrong

| Symptom | Do |
|---|---|
| Scenario 1 or 2 is not blocked | The endpoint was cold. Run step 3, wait 30 seconds, rerun. The preflight does not catch this. |
| A scenario says SKIPPED | The demo token could not be read, or the host's demo calls are not running. Check the host with the preflight; restart the front end service through Systems Manager if needed. |
| `run-demo-scenarios.sh` cannot find the machines | They are stopped or replaced. Start them in the EC2 console. Stopping them saves about $0.75 a day (the Elastic IPs still cost). Whether the services come back by themselves after a plain stop and start has not been tested. |
| The dashboard shows an error | The page keeps its last data; check AWS credentials in the terminal that started it. |
| Nothing works | Show `~/swarmwatch-demo/scenario-results.json` through the dashboard's Impact tab and the fake-data dashboard (no AWS needed). |

## Things to be ready to answer

- **"Does it work?"** 82.4% of malicious IP-days blocked and 3.6% to 4.3% of harmless ones, on 54,991 days collected after the model was finished (`docs/05_evaluation.md`). Most of that comes from port scanners that never finish a connection, which a web gateway never sees. On traffic that does send requests the model catches far less; that is why the payload check exists.
- **"Isn't this just GreyNoise's labels?"** No. GreyNoise's verdicts only grade results; every decision comes from the model.
- **"What did you not build?"** Payload embeddings, human-confirmed labels, SageMaker Model Monitor (a custom Lambda does the monitoring), the deployed AWS API Gateway.
- **"What would it take to scale?"** `docs/09_cost_and_scaling.md`: the first limits are the endpoint's concurrency and the ingestion window, and the fixes are listed in order.
