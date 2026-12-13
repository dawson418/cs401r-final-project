# Front end: measured network values for live scoring

Status (updated December 13, 2026): the front end is **deployed** on two EC2 machines (a host and a sender) in AWS
us-east-2, and the scenario suite has been run against it with the host scoring through the live endpoint. The
dashboard is built and runs on a laptop. The AWS API Gateway and its Lambda (`infrastructure/modules/gateway`) are
**not deployed**; this front end replaces them in the demo. Sections below that say "nothing deployed" describe the
December 12 state.

## Why this exists

The model takes 33 inputs per source IP per UTC day (`MODEL_FEATURES` in `src/models/swarmwatch_model.py`).
Behind API Gateway the gateway cannot see 12 of them: TTL, TCP window, MSS, window scale, TCP option count,
source-port spread, share of low source ports, distinct fingerprints, and the four owner features. The scoring
contract (`docs/SPLIT.md` section 6) says missing features count as 0. That is true for counts, but for these
measurements zero is a false value. In the honeypot data (December 6 to 11) a TCP window of 0 marks ICMP/UDP
traffic (100% of mostly-ICMP IP-days, 99.6% of mostly-UDP, 4.7% of mostly-TCP), and a TTL of 0 never occurs.
Gateway-built rows therefore told the model "this visitor sends pings", and ordinary visits came back labeled
"UDP ICMP Ping Sweep Probers". Two live scenario passes (3 and 6) depended on the zeros.

The front end replaces the gateway's counters-only row with a row built from the packets and connections the
host actually saw, in the same way the honeypot rows are built. The model, endpoint and contract are unchanged.

## What was built (`src/frontend/`)

| File | What it does |
|---|---|
| `syn_parser.py` | Reads IPv4 packets (TCP, UDP, ICMP). From a plain SYN it gives TTL, window, option kinds in order, MSS, window scale and the `window_options_mss_wscale` string. Standard library only; not JA4T code. |
| `row_builder.py` | Python copy of the aggregation in `src/features/ip_daily_features_v3.sql`: sessions in, the model's input row out. |
| `flow_tracker.py` | Turns packets into sessions (one per connection attempt), counts packets, bytes and TCP flags both ways, and joins each HTTP request to the connection it arrived on. Bounded memory. |
| `capture.py` | Linux packet-socket loop that feeds every packet to the tracker. Needs CAP_NET_RAW only. |
| `frontend_server.py` | The service behind nginx: it takes each request with the visitor's address and port (nginx sets them as headers, trusted only from loopback), joins it to the captured connection, and runs the existing `Gateway` (cache, policy, payload check, demo MCP server) on a measured row. `--behind-proxy` is the deployed shape; without it the service listens on the public ports itself (local testing). |
| `scan_watcher.py` | Scores visitors who connect and leave without sending a request, and can add them to a firewall block list. Default mode is log only. |
| `/__demo/reset` (in `frontend_server.py`) | Token-protected demo call: forgets the caller's cached decision, counters and captured flows, and can pin a stand-in organization name for it. Lets scenarios share a source address and be rerun. |
| `offline_compare.py` | Checks the row builder against the honeypot feature table (below). |
| `pcap_compare.py` | Checks the parser and tracker against GreyNoise's own packet captures of stored sessions (below). |

The one change to existing code is a `row_source` hook on `Gateway` (`src/gateway/enforcement.py`); with no
hook the gateway behaves as before. The endpoint derives the four owner inputs from a `ctx_org` string in the
row, so the front end sends the organization name and nothing else for them.

Infrastructure: `infrastructure/modules/frontend_host` (nginx on the public ports in front of the service, host in its own VPC, a Linux sender in another, SSM shell
access, no SSH, an instance role limited to one endpoint, one table, one secret and one code object). It is wired
into `environments/dev` behind `frontend_enabled = false`, so a plain apply creates nothing. It validates in a
scratch copy; it has not been planned or applied against the real state.

## Simulator against the real host

`src/simulator/run_scenarios.py` runs on the sender host, which has two source addresses (one network interface with
two private addresses and two Elastic IPs; the host's security group allows both and nothing else). To the host they
are two visitors with the same operating system's TCP fingerprint, so scenario 2 ("same behavior from a different IP")
can run for real. Details:

- `--sources a,b` sends each request from a chosen local address (the second only for the "other IP" in scenario 2).
- `/__demo/reset` is called before each scenario so one source can play several roles, and so the suite can be rerun
  (cached blocks last 24 hours). Scenario 4 does not reset, on purpose: the legitimate client must pass from an
  address the model has already blocked.
- Scenario 5 uses `--stand-in-org` (one of the 11 names the model's owner map calls a research scanner, for example
  "Censys, Inc."): the host is told to treat that source as that organization. This is a labeled stand-in for a
  real scanner, not a real one.
- New scenario 7, knock and leave: an ordinary visit from a clean source is served (the control); the source is reset;
  hand-built SYNs with a Mirai-style fingerprint go to telnet ports 23 and 2323 (`src/simulator/knock.py`, raw socket,
  root); after the scan watcher's next pass the same source's ordinary visit is expected to be blocked.
- **Elastic IP limit.** The account allows 5 per region; the two sensors use 2, the host and sender 2, the second
  sender address the last one. More source addresses need a quota increase request.
- The sender downloads the same packaged code as the host (it also gets `src/simulator`) and may read the demo token
  from Secrets Manager; it can read nothing else.

## Deployed December 13: what the real host showed

Applied with `-target=module.frontend_host` after a read plan (33 resources plus the token secret and the gateway
table it depends on; nothing existing changed). Host `t3.small` and sender `t3.micro`, shells through SSM only.
Scenario run from the sender against the host, with the host scoring through the live endpoint:

| # | Scenario | Result on the real host |
|---|---|---|
| 1 | Recon, then exploit | PASS: blocked on the first request, exploits refused |
| 2 | Same behavior, different IP | PASS: second source blocked by behavior on its first request |
| 3 | Direct exploit, never seen | PASS, with a changed expectation (below) |
| 4 | Legitimate authenticated client | PASS: 12 of 12 served |
| 5 | Known research scanner | PASS: model said block (threat 4), the owner model overrode it to monitor; the source was labeled "Censys, Inc." through the reset call, a stand-in |
| 6 | Unknown, very unusual behavior | **FAIL**: the model blocks the 70-request probe on its first request as a known web scanner |
| 7 | Knock and leave | PASS: a source that sent only SYN probes to telnet ports and never a request got block, threat 5, botnet propagation, from the scan watcher |

Findings:
- **Any unauthenticated request to an MCP port looks like an attacker to the model.** The measured row for one plain
  `GET` is a block at threat 4 ("web scanner", confidence 1.0). Changing only the MCP-port share to 0 gives monitor.
  The honeypot's traffic is attackers, so this is what it learned. It is not partial-session truncation (full-session
  packet and byte counts, tested through the endpoint, change nothing) and not the missing organization name
  (labeling the source "Amazon.com, Inc." changes nothing). Consequences: there is no "ordinary visitor" control on
  this host (legitimate clients authenticate, scenario 4); scenario 3's clean call without a token now gets 403 from
  the model before authentication can answer 401, so scenario 3 accepts either; scenario 6 needed a different stimulus (below).
- **Scenario 7 needed a different observation.** Asking the host about a source from that same source adds visits to
  the row being judged (6 of the first run's 36 sessions were the questions), which turned a block into "allow".
  The simulator now learns the probing source's public address (`/__demo/whoami`), probes from one address, and reads
  the decision (`/__demo/decision?ip=`) from the other. `/__demo/reset` can also name an address.
- **UDP and ICMP replies to the host's own requests (DNS, NTP) were being scored as visitors**, 8 of them within minutes.
  In enforce mode that could have firewalled AWS services. The tracker now ignores inbound UDP/ICMP that answers a
  packet the host sent first, and `forget` clears active connections so the rest of a reset call is ignored.

Bugs found by deploying, all fixed in the templates:
- Ubuntu 24.04 has no `awscli` apt package (boot failed at the first install); the AWS CLI now comes from snap.
- AWS rejects an apostrophe in a security-group rule description.
- `associate_public_ip_address = false` on the host made Terraform want to replace it on every plan (AWS reports `true`
  once an Elastic IP is attached); the setting is removed.
- The host's boot script ignored an empty token secret and would have started with a random token nobody knew; it
  now stops with a message. The secret is applied and filled first (`make set-demo-token`), then the rest.
- The sender receives its second private address from DHCP already; the netplan step is now conditional.

**Clean boot proven (December 13, later).** The two machines had been repaired by hand, so with approval both were
replaced from the corrected templates (plan: 2 add, 1 change, 2 destroy; addresses and network interface kept).
Both booted clean with no manual step: cloud-init `done`, the service and nginx active, all four ports listening,
sender TTL 52 with both addresses, the simulator present. The code on them has since been updated by downloading the
current package and restarting the service (the packaged code is what a new boot downloads). `LOG_ROWS=1` is gone
with the old host; add it to `/etc/swarmwatch/frontend.env` and restart to log scored rows again.

**Cold endpoint (found on the fresh machines).** The first full run failed scenarios 1 and 2 and "passed" 6: the
serverless endpoint had scaled to zero, scoring failed, and the gateway deliberately lets a request through when
scoring fails (the scan watcher logged `ScoreError`). The front end now scores one inert row at start-up (retrying)
and every 4 minutes (`--keep-warm-s`, 0 turns it off). With the endpoint warm the result is again 6 of 7 (scenario 6 was fixed later the same day, see below). Warm
the endpoint before any demo run, and read a "passed because nothing was scored" result with suspicion.

## Scenario 6 fixed (December 13, later): a stimulus the model finds unusual

Scenario 6 expects unusual behavior to be sent to a person, not blocked. The 70-`GET` stimulus failed because every
unauthenticated MCP request is a block group, and the review rule never applies to blocks. The rule in `decide()`
(`src/models/swarmwatch_model.py`): a source more unusual than 99.5% of the training data, in a mild group (threat 1-3),
gets `notify = analyst_review`; a block below 80% confidence is also held for a person. Hayden's reading was right:
the old stimulus was not new behavior, and no retraining is needed.

New stimulus (`UDP_SWEEP` in `src/simulator/knock.py`): 300 UDP datagrams of 512 bytes to random ports 20000-65000,
TTL 128, from one source, no request. Measured by pushing candidate traffic through the real tracker and scoring the
row on the live endpoint: a grid of 192 UDP sweep shapes was never blocked and 177 came back as review (30-datagram
sweeps were marginal, so 300). On the real host: "UDP ICMP Random Port Prober", threat 2, monitor,
`analyst_review`, unusualness 99.84%, and a `review_queued` event (method SCAN) that appears in the dashboard's
queue. All seven scenarios then passed.

What it shows and does not: the model asks for a person on a rare shape of a known kind of traffic, and never blocks on
unusual alone. It is not a group the model has never seen. The host's `/__demo/decision` call now also returns
`review`, `notify`, `unusualness` and `attacker_group`, which the scenario reads.

## Data check (D1 in `docs/SPLIT.md`), December 13 read-only

- The curated table and `ip_daily_features_v3` already run through December 12 (December 12 partial); the
  "data stops at December 5" note in SPLIT.md is out of date. Per-day sessions: about 22,000 to 27,000 until
  December 5, about 45,000 to 48,000 per day since (both sensors now on the MCP profile).
- Two sensor IDs, three names, one profile. The sensor that was "Boring Catfish" (1,854,433 sessions to December 5) is
  now named "Vulnerable MCP 2" and kept collecting; the other (named "Vulerable MCP 1") has MCP sessions only from
  December 5 (146,709 since), because it ran the F5 profile before, which the curation filter excludes. That explains
  the earlier "18 sessions" figure (an older snapshot) and means roughly 85% of all curated sessions come from one
  sensor.

## Dashboard (D7), December 13: built, not deployed

Code in `src/dashboard/`. One page, four screens as in `docs/SPLIT.md` section 9. Run it with `make dashboard-local` (fake data, Python only) or `make dashboard-local ARGS="--source live --bucket <data bucket>"` (reads the deployed tables, AWS credentials needed; also set `AWS_DEFAULT_REGION=us-east-2`). Add `--since now` (or an ISO time) to hide every event logged before then, for a blank page at the start of a demo; nothing is deleted, the daily reports are unaffected, and scenario results older than that are ignored until the suite is run again.

| File | What it does |
|---|---|
| `dashboard_api.py` | The numbers and screens as plain functions over two interfaces: the gateway store (`events`, `get_decision`, `delete_decision`, `log_event`) and a reports reader (`get(day)`). Also `route()`, so a Lambda could wrap it later. |
| `dashboard_server.py` | Standard-library HTTP server; serves the page and `/api/*`. `S3Reports` reads the daily monitoring reports from S3. Binds to 127.0.0.1 by default. |
| `fake_data.py` | Invented data (documentation-range addresses, made-up group names) so the page can be built and tested with no AWS. |
| `static/index.html` | The page: hand-drawn SVG charts, a table view under each chart, light and dark themes, no external scripts or fonts. |
| `tests/test_dashboard.py` | 23 tests: counts against the event log, review approve/undo, lookup, impact, token check, broken source. |

**What each screen shows and where the numbers come from**

- **Overview:** visitors scored, attackers blocked, requests refused, groups seen, legitimate requests served, and the review-queue size, all from the gateway event log for the UTC day. Hourly chart of refused versus served. A box with the latest daily honeypot report (IP-days, groups, blocked share, whether the new-pattern alert fired).
- **Attacker groups:** the latest daily report's groups, sorted by size, each with its AI name, type, threat level, and the response the playbook gives that level (1 allow, 2 and 3 monitor, 4 and 5 block; the earlier 3 = rate limit was out of date against the model's playbook). New-pattern briefs from the last 14 reports. The groups the gateway itself decided on today.
- **Live response:** the event feed (refreshes every 8 s), the human-review queue with Approve and Undo, and an IP lookup (cached decision plus recent events). Each review item is a card that says why it is there (unusual, or a block the model was not confident enough to enforce), which group the model put the source in and what that group is, what the model said and what the gateway did, how big the group was in the latest report, what the source did (connections, ports, protocol mix, web requests, TTL and window, active time, network owner) and what else the gateway saw from it today. The behavior lines come from an `evidence` field the gateway logs with each `review_queued` event (counts and shares only, no address or request text), so items queued before the gateway was updated show "not recorded". Labels are plain: Group, Description, Decision, Response, Group size, Actions, Events today. Under them is a **Sessions** table like a session export: for the newest 25 sessions from that source, time, protocol, source and destination port, TTL, TCP fingerprint, packets, bytes, TCP flags and any HTTP request (method, path, user agent, content type and size, and the first 200 characters of the body with control characters written out). The front end's flow tracker keeps these per session and the gateway logs them with the `review_queued` event. Only those fields are kept: never the Authorization header, cookies or any other header. The request bodies can contain attacker data, so they are in the private event table and the local dashboard, not in Git.
- **Impact:** share of GreyNoise-malicious IP-days blocked (target 70%), share of benign blocked (limit 10%), group-mix drift (PSI) with new-pattern alert days marked, IP-days per day, median time from a source's first logged event to its block, scenario pass rate and table, and the number of IP-days an analyst would be asked to review (the model's top 0.5% most unusual).

**Approve and Undo.** Approve keeps the model's decision and closes the item. Undo deletes the cached decision for that address so its next request is scored again. Both write a `review_approved` or `review_undone` event to the gateway table; nothing retrains on them (the "light" analyst feedback in `docs/SPLIT.md` section 7). Writes need the `X-Dashboard-Token` header when a token is set (`--token-file` or `DASHBOARD_TOKEN`); the page asks once and keeps it in memory.

**Checked.** The fake-data page was opened in the built-in browser and every tab loaded with no console errors; Approve took the queue from 3 to 2 and the lookup worked. Live mode was run read-only against the deployed DynamoDB gateway table and the S3 monitoring reports (no button was pressed, nothing was written): overview, groups and impact all filled with real data. 248 tests pass.

**Things to know**

- **Real data is thin and partly test traffic.** The gateway event table holds the scenario runs from December 12 and 13, so today's counts are mostly those. The numbers become meaningful during the staged demo. The 79 "scoring failures" shown for December 13 are the cold-endpoint failures described above.
- **The latest daily report can be a partial day.** The December 12 report covered 894 IP-days because the features table is rebuilt by hand and had only part of that day. The IP-days chart shows the drop. A daily rebuild (D2) would fix it; the dashboard does not hide it.
- **Time to block is 0.0 s on the real table** because those blocks were cached decisions logged on a source's first event. The number is measured from a source's first logged event, so a source blocked on first sight reads 0.
- **Group names can repeat.** The AI gave several groups the same name; the chart adds the group id when a name appears twice.
- **Scenario results are read from a file.** Run the suite with `--out results.json` on the sender and start the dashboard with `--scenario-results results.json`. With no file the Impact screen says so instead of showing numbers.
- **Not deployed.** It runs on a laptop. Serving it from the demo host or behind API Gateway is an open choice; until then the page and its reads are open to anyone who can reach the port, so it binds to localhost.
- **Scope kept small.** No login system, no retraining on review decisions, no historical event search beyond today and yesterday for lookups.

## What was verified

**The row builder reproduces the honeypot feature table (offline, read-only).** For 1,108 sampled IP-days
(10,594 stored sessions, December 6 to 11, up to 1,500 sessions each, with web, MCP and UDP/ICMP traffic
included on purpose), the rows built from stored sessions matched `ip_daily_features_v3` on every compared
feature for 1,107. The one difference is a 199-session IP-day where the SQL's approximate percentile returned
12,367 for the TCP window and the builder 12,097; both are values that occurred, which is the SQL's rank error.
On the 33-input level this means the definitions and aggregation math are reproduced; it does not show that a live
host measures TTL or the TCP values the way the honeypot does.

**Decisions agree.** Sending the stored row and the built row for those 1,108 IP-days to the live endpoint
gave the same action and the same group for all 1,108 (412 allow, 264 block, 432 monitor either way).

**Definitions read off the stored data** (so they are observations, not GreyNoise documentation):
- The TCP fingerprint is `window_options_mss_wscale`; `00` stands for an absent part; the window is the raw
  16-bit SYN window; the option kinds are listed in order including padding bytes (`2-1-3-1-1-8-4-0-0`).
- The SQL counts options by splitting on `-`, so "no options" and "MSS only" both count 1.
- `approx_percentile(x, 0.5)` returns the upper of the two middle values on an even count.
- A bare port scan is a SYN and a reply: `syn=1, rst=1, packets=2`. Flags are counted per packet over both
  directions, a SYN-ACK is counted separately from a plain ACK, and "SYN only" means no plain ACK and no data.
- Protocol labels in the stored data are `tcp`, `udp`, `icmp` plus application labels (`http`, `tls`, `sip`,
  `dns`, ...).

**The live model with measured values** (probes through the real endpoint, December 12; synthetic addresses):
- A staged MCP recon from a Linux-style sender (TTL 52 or 63, window 64240, options 2-4-8-1-3) is blocked on
  its first request as "Hydra Comms MCP Probe Campaign" (threat 4, confidence 1.0), as it was with stand-in
  values.
- An ordinary single visit now comes back as "AWS Hosted Web Path Scanner" at monitor, not the ping-sweep label.
- Bare scans as the capture would see them: telnet sweeps with a botnet-style fingerprint (even one SYN) are
  blocked at threat 5; SSH and RDP probes are blocked at threat 4; broad random-port sweeps and SYN probes at
  the MCP ports are **allowed** (threat 1, "research scanner"), because the model learned that most such
  traffic is research scanning. A demo scenario for knock-and-leave blocking should therefore use a
  telnet/SSH/RDP shape, which requires those ports to be reachable from the sender.
- The first call after the endpoint has been idle sometimes returns a `ModelError`; a retry works. The gateway
  lets such a request through as monitor and does not block on a scoring error.

## What GreyNoise's own packet captures showed

GreyNoise serves the raw capture of any stored session (`GET /v3/sessions/{id}/frames`, workspace scope, same key).
On December 12 I downloaded 30 captures chosen across bare scans (including retransmits), scans of open ports,
web, MCP-path, UDP and ICMP sessions (kept outside the repository; they are GreyNoise's data and hold attacker
payloads), parsed them with `syn_parser` and `flow_tracker`, and compared against the stored fields
(`pcap_compare.py`). Documented limits: GreyNoise owns the data, research use is allowed, resale and
redistribution are not, and the FAQ says history reaches back 14 days.

Matches, after the fixes listed below (29 captures with a visitor packet; one ICMP capture did not contain the
stored source address and was skipped):

| Check | Match |
|---|---|
| Packet count, inbound packet count | 29/29 |
| `bytes` = sum of IP total lengths, `src bytes` | 29/29 |
| Visitor port, destination port | 29/29 |
| TTL of the first inbound packet; the full set of TTL values | 29/29 |
| TCP fingerprint string (`window_options_mss_wscale`) from the first SYN | 22/22 |
| SYN, SYN-ACK, ACK, RST, FIN, PSH counts (22 TCP sessions) | 22/22 each |
| One stored session = one flow in our tracker | 29/29 |
| `data_bytes` | 28/29 |

What this settled:
- **TTL** in the stored fields is the TTL of the visitor's packets as captured. Our parser reads the same value, so
  the model's TTL input is reproducible from packets. Where on the path it is measured is still not documented,
  but it is the value in the capture.
- **`bytes`** is the sum of IP total lengths (headers included). **`data_bytes`** is TCP/UDP payload in both
  directions, and for ICMP the whole ICMP message. Both were wrong in the first tracker (ICMP data bytes were
  off by 8 per packet).
- **Flag counts:** SYN and SYN-ACK are separate; RST, FIN and PSH count any packet carrying the bit; ACK counts
  only packets whose sole flag is ACK. The first tracker counted a packet once under a single flag.
- **Session boundaries:** a reset does not end a session. A SYN, the reply RST-ACK and the scanner's retransmitted
  SYN a second or more later were one stored session, which the first tracker split in two. Sessions lasted
  up to 35 seconds in the sample, with a 16-second silence inside one. Across the stored data, consecutive sessions
  with the same source address, source port, destination address and port are mostly more than two minutes apart
  (4,411 of 4,837 pairs), with a thin spread of shorter gaps, so the true idle timeout is not pinned down.
  The tracker now splits only on 60 seconds of silence for TCP (30 for UDP, 5 for ICMP). That number is a guess.
- **Still unmatched:** one MCP-path HTTP session where our payload total is 1 byte higher than the stored value
  (572 against 571); cause not found (possibly how a payload edge case is counted). One ICMP capture had no packet
  from the stored source address.

This tests how GreyNoise measures things on stored sessions. It does not show that a live host and the honeypot
see the same TTL or the same visitor behavior; that needs real traffic to our host.

## Assumptions not yet confirmed

- The exact idle timeout that ends a GreyNoise session (see the captures section: 60 s is a guess).
- GreyNoise's application-protocol labels for UDP (the tracker labels UDP flows `udp` only).
- The row-builder and decision comparisons feed stored sessions straight into the builder, so they do not exercise the
  tracker (re-run December 13 after the tracker fixes: unchanged, 1,107/1,108 features, 1,108/1,108 decisions). The
  tracker is checked only by the 30-capture comparison; a larger capture sample would test it further.
- Whether a live host's TTL and TCP values match what the honeypot recorded for the same visitor. The TTL
  sensitivity test (200 IP-days, live endpoint) found no change in decisions for shifts of up to 3 hops and
  6 changes at -5. GreyNoise does not document the `srcttl` field; the stored values look like raw readings
  (Linux-style fingerprints cluster near 53, scanner fingerprints near 248).
- Port, UDP/ICMP, packet and byte inputs reflect what this host exposes and how it replies, not the honeypot's.
- The model trained on full-day totals; a live decision sees a visitor's first connections.

## Open decisions

- **Organization name source.** The endpoint maps `ctx_org` through the model's own table of 500 names; an
  unlisted name gives four zero owner inputs. The lookup that supplies names (and their spelling) is not chosen.
  A name cannot be mapped to a kind without retraining or a serving-code change.
- **Public exposure.** The host is reachable only from the sender unless CIDRs are added on purpose.
- **Blocking mode.** Default is log only; enforce mode needs an explicit choice.
- **nginx.** Decided: nginx is the public reverse proxy (`nginx_site.conf.tpl`). An earlier version of this code
  served HTTP itself, which was a substitution made without asking; the reason given (request bodies through
  `auth_request`) does not apply to a plain `proxy_pass`, which forwards bodies fine.
- **Daily refresh, dashboard, cost and scaling write-up** (D2, D7, D8) are separate and untouched here.

## Using it

```bash
# Tests (no AWS, no capture)
make test

# Compare the row builder with the honeypot feature table (read-only; the cache folder must be OUTSIDE the repo
# because it holds source IPs and request bodies)
python src/frontend/offline_compare.py --cache-dir ~/swarmwatch-compare --profile <profile> --score

# Run the front end without capture (values stay unmeasured and the gap is logged)
python src/frontend/frontend_server.py --ports 9001 --local-ip 127.0.0.1 --no-capture
```

Deploying the host is a separate step that needs approval: `make package-frontend`, then `terraform plan` with
`frontend_enabled = true` using `-target` for the new module only, read the plan, apply.
