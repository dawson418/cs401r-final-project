# SwarmWatch ML Log

A short history of what the ML work has done so far: what we decided, what we tried, and what we found. Newest entries are at the bottom.

---

## December 10, 2026: Choosing a direction

We decided to start with **unsupervised learning**. That means letting the models find patterns on their own instead of training them on labeled examples. We don't have reliable labels yet, so this is the right place to start. We may add supervised learning later if we find labels we trust.

The plan:
- Group attackers into **campaigns** by how they behave (clustering).
- Give each attacker an **unusualness score**, so the strangest activity rises to the top (anomaly detection).
- Offer both through a **threat-scoring API**: send in an IP address and get back its campaign and score.
- Raise an **alert when a new kind of attack pattern appears**, which doubles as our model monitoring.

The system is built to the standard of the class labs: a training pipeline, model registry, feature store, monitoring, and an API.

## December 10, 2026: What we found in the data

We looked through all the honeypot data collected from November 12 to December 5.

**How much there is**
- About 1.85 million connections from about 46,700 different IP addresses in 148 countries.
- Almost all of it came through one of our two sensors (Boring Catfish). The other sensor recorded only 18 connections, which needs looking into.
- No single attacker dominates. The busiest 100 IPs account for only 7% of the traffic.

**What the traffic is**
- **About 96% is port scanning.** These are machines knocking on a port to see if anything answers, without ever actually connecting or sending anything.
- Only a few thousand connections actually sent data, and about 3,000 were web requests.
- **There was a big burst from November 17 to 23.** Traffic jumped from about 25,000 to about 200,000 connections a day. It was roughly 17,700 machines all probing port 443, the standard secure-web port. GreyNoise couldn't say who most of them were.

**Attacks aimed at MCP specifically**
- 535 connections from 234 IPs went looking for MCP servers, either by requesting MCP web addresses or by speaking the MCP protocol.
- About 100 of them started an MCP conversation. 12 asked for the list of tools the server offers. **None tried to actually use a tool.**
- Most of this MCP scanning (74%) came from one known internet-scanning company (Infrawatch).
- 14 connections contained something that looked like a Linux command, a possible attempt to run code on the server.

**How much GreyNoise could already explain**
- GreyNoise couldn't classify 82% of the traffic at all.
- It marked 17% as harmless (known research scanners like Censys and Shodan) and only about 0.6% as suspicious or malicious.

**What this tells us**
- There aren't ready-made labels to train on, which confirms going unsupervised first.
- If we look at single connections, almost every one is a scan that tells us very little. The interesting behavior is rare.
- Attackers are currently **finding and mapping MCP servers, not breaking into them yet**. That matches what others have reported publicly.

## December 10, 2026: First feature set

**Decision:** we describe each **IP address on each day** as one data point, instead of each connection.
- A single connection is usually just one scan attempt and says almost nothing.
- A full day of one IP's activity says a lot: how much it scanned, which ports it targeted, what it tried, and whether it went after MCP.
- We'll look at the few thousand connections that actually sent data separately, in more detail, later.

**What we built:** a table with one row for every IP address on every day it was active. For each IP-day it records 28 measurements that the models will learn from:
- how many connections it made and over how many hours
- how many different ports it tried, and how spread out they were
- how much of its traffic was bare scanning versus real connections
- how much data it sent
- whether it used web, encrypted-web, or remote-login traffic
- how many different software fingerprints it showed
- how many MCP requests it made, and of which kinds

The table also keeps some details the models **won't** learn from:
- Who owns the IP's network and what country it's in. These help us explain results.
- GreyNoise's own verdicts. We'll use these only to check whether our results make sense, so the models can't just copy GreyNoise.
- Which of our sensors saw the traffic is left out completely, so the models can't take that shortcut.

**What it looks like**
- About 262,000 IP-days from about 46,700 IPs over 24 days.
- A typical IP shows up for only a few connections on one or two ports in a day.
- 242 IP-days include MCP activity.
- The November burst stands out clearly. During the burst, IPs sent about 70% of their traffic to port 443, compared with about 15% on normal days. That's an early sign the models will be able to tell different campaigns apart.
- All 261,972 IP-day profiles are loaded into the SageMaker Feature Store. Training can read the full history, and the scoring API can look up any IP's profile instantly.
- A quality check found that a few count features were blank instead of zero when an IP had none of that activity. We fixed it and reloaded.

## December 10, 2026: Project direction: from labels to automatic response

Feedback on the project pointed out that labeling attackers alone doesn't make anyone safer. So we decided the system must close the loop:

1. **Group** attackers automatically by behavior (unsupervised clustering).
2. **Name** each group as an attacker type, such as research scanner, mass port scanner, botnet, MCP reconnaissance, or exploitation attempt.
3. **Respond automatically** to each type: ignore, slow down, block, or alert a human.
4. **Measure** the effect of those responses as new data arrives.

For the demo we will protect a small MCP server of our own and stage a realistic attack against it. The first steps of the attack (scanning, then probing for MCP and asking for the tool list) copy what real attackers did to our honeypot. The final step (abusing a tool) is simulated, because no one has done that in our data yet. We will only ever attack our own demo server.

## December 10, 2026: How clusters get named and how responses are automated

- **Naming attacker groups:** an AI model (Claude Haiku on Amazon Bedrock) will read each cluster's behavior profile and write a short name and explanation. We chose this because it can describe new kinds of attacks that fixed rules wouldn't anticipate. We tested it and the account can use the model.
- **Automatic responses are tiered:** low-risk actions happen automatically. When the system is highly confident an attacker is malicious, it blocks automatically too. Uncertain or high-impact cases go to a person.
- The system will include a simple dashboard to see attacker groups, decisions and their impact.

## December 11, 2026: First models: clustering, AI naming, and response test

We trained on November 12–28 and tested on the following week (November 29–December 5), so every result below is on days the model never saw.

**Clustering works, and the two-stage design paid off**
- Stage 1 (all IP-days) found 5 groups. Stage 2 (only IPs that actually sent requests) found 12. Silhouette scores of 0.70 and 0.58 mean the groups are well separated.
- Stage 2 produced **two groups made entirely of MCP probers**. A single-stage model would have buried them.
- The November 17–23 burst came out as its own group (about 112,000 IP-days, almost all bare scans of port 443). It nearly vanishes in the test week, as you'd expect from a campaign that ended.
- **The groups are stable.** Refitting on the test week reproduces them closely (agreement scores of 0.92 and 0.86 out of 1.0).

**k-means beats HDBSCAN for our purpose**

| | k-means | HDBSCAN |
|---|---|---|
| Groups | 5 + 12 | 155 + 72 |
| Unassigned | 0% | 9–17% |
| Stage-1 separation (silhouette) | 0.70 | 0.46 |
| Scores new IPs live | Yes | No |

Both isolate the MCP probers perfectly. HDBSCAN separates individual research scanners better, but it makes far too many groups to name or act on.

**AI naming works, with caveats**
- Amazon Nova Pro named all 17 groups from behavior alone. GreyNoise data was withheld, so checking against it is fair. It correctly picked out both MCP groups.
- It also made a clear mistake: it called the November burst a "research scanner" even though GreyNoise marks none of its members as research. Names need a human check before they drive decisions.
- Claude Haiku needs a one-time use-case form on this AWS account before we can use it.

**The first response policy did not protect much**
- Applying each day's automatic blocks to the next day would have stopped only **3.5%** of traffic and 0.4% of GreyNoise-flagged malicious traffic.
- A simple non-ML baseline ("block every IP seen yesterday that GreyNoise doesn't call harmless") stops about **26%**.
- The reason is that most malicious IP-days are one-off visits (median: 1 connection, 1 port), and our first playbook only *monitors* that kind of light scanning.
- It also blocked 28% of harmless-but-untagged scanners, because the research-scanner allowlist was too narrow.
- An earlier figure, "85–99% of traffic comes from returning IPs," turned out to be mostly harmless research scanners. **The realistic ceiling for IP blocking is about 25%.**

**New-campaign alerts must watch the whole population, not single IPs**
- Scoring individual IPs did *not* flag the burst's first day, because each burst IP looks like an ordinary scanner on its own.
- Watching the **mix of groups** caught it instantly. One group jumped from 0% to 72% of traffic overnight, a drift score of 5.5, against 0.0 the day before.

## December 11, 2026: Teaching the model what "malicious" looks like

Feedback: the system's decisions must come from the ML model, not from hand-written rules like "block everything except harmless scanners."

**What we tried:** GreyNoise labels about 18% of IP-days as harmless or malicious and leaves the rest "unknown." We trained a second model (gradient-boosted trees) on the labeled days to predict how likely an IP-day is to be malicious. Its inputs are the behavior features plus what the clustering model says about each IP: its group, how unusual it is, and how typical it is of its group. So the unsupervised and supervised models work together, and the trained model then judges the IPs GreyNoise couldn't.

**Results on the held-out week** (days the model never saw):
- **Separates malicious from harmless very well:** a score of 0.98 out of 1.0 (ROC-AUC), and an average precision of 0.86 where random guessing would score 0.08.

  | Decision threshold | Malicious caught | Harmless wrongly flagged |
  |---|---|---|
  | 0.5 | 91% | 4.6% |
  | 0.8 | 88% | 3.1% |
  | 0.9 | 76% | 0.6% |

- It judged the 16,572 IP-days GreyNoise left "unknown" and flagged 26% of them as likely malicious. We can't check those against GreyNoise, so a sample needs a human review.
- **Blocking IPs for the following day still helps only a little** (about 13% of next-day malicious traffic), because most malicious IPs only ever visit once. The model's value is in judging an attacker **when it shows up**, not in building yesterday's blocklist.

**Caveat:** the labels come from GreyNoise, so the model learns GreyNoise's idea of malicious and inherits its blind spots.

**Decision (same day):** we will **not** train on GreyNoise's labels. Doing so would make the system copy GreyNoise instead of learning its own attacker categories, which defeats the point of unsupervised learning. The GreyNoise-trained model above stays only as a comparison point. GreyNoise's labels remain an outside check for evaluation and never feed training or decisions.

## December 11, 2026: ML-only system, first full version

Every decision now comes from our own models. GreyNoise's labels are used only afterward, to grade results. Targets were set before tuning:
- protective action on at least 70% of what GreyNoise calls malicious
- blocks on at most 10% of what it calls harmless
- a new-campaign alert that catches the November burst

**What changed**
- **Feature set v2** adds *which* services an IP targets (telnet, SSH, remote desktop, databases, VoIP, MCP ports, random ports) and the packet "time-to-live" its machine sends with. Exploration showed these separate attacker types sharply. GreyNoise-malicious traffic is 97% telnet (botnets) with low TTLs (about 50), while harmless research scanners sweep random ports with high TTLs (about 170).
- **Finer groups: 60 for bare scanners, 30 for IPs that sent requests.** With the original 13 + 16 groups, even perfect threat ratings could cover at most 45% of malicious traffic, because the groups mixed attacker types. With 60 + 30 the ceiling is 97%. *Disclosure: this one setting (the number of groups) was chosen using GreyNoise as an outside grader. The models themselves never see GreyNoise.*
- **The AI namer is now Claude Haiku.** We submitted the account's Anthropic use-case form. It gives each group a name, a summary, an attacker type and a **threat level from 1 to 5**, from behavior and network ownership only.
- **A second, supervised model learns the cluster labels** (logistic regression, one per stage). It agrees with the clustering 99.6% of the time on the held-out week, and its probability is the confidence behind auto-blocking.
- **The new-campaign alert compares each day's group mix to normal variation.** It stayed quiet on ordinary days (November 13–16) and fired on every burst day (November 17–19), and on November 12, which was also a genuine spike.

**Results on the held-out week**

| Measure | Result | Target |
|---|---|---|
| Malicious IP-days given a protective action | **37%** | 70% |
| Harmless IP-days blocked | **0.6%** | 10% or less |
| MCP-probing IP-days blocked | **50 of 50** | |
| Supervised model agrees with clustering | 99.6% | |
| New-campaign alert | Caught the burst, no false alarms on ordinary days | Catch the burst |

- **Threat levels line up with GreyNoise's grading:** threat-5 IP-days are 46–56% malicious, while threat 1–3 are about 4%.

**What's still short, and why**
- **Coverage (37%) is below the 70% target.** Almost half the malicious traffic sits in one large group: single-packet scans of random ports from cloud-hosted Linux machines. The AI keeps rating that group as low threat because it mixes attackers with ordinary cloud traffic.
- **The AI's threat ratings vary between runs** after small prompt changes, so a person should confirm each group's threat level before it drives blocking.
- **We've tuned against the test week several times,** which risks overfitting to it. Further tuning should use a separate validation week, with the test week kept for one final grade.

## December 11, 2026: Was the November burst really one campaign?

The clustering grouped about 17,700 IPs together because they *behaved* alike (bare probes of port 443). That alone doesn't prove coordination, so we checked the raw data:
- **Same start time.** 16,367 of the 17,655 IPs first appeared on November 17. Traffic jumped from about 9 probes an hour to over 5,000 at exactly 06:00 UTC.
- **Same tool.** 99.97% of the 1.09 million probes used just three TCP fingerprints, in almost exactly equal thirds. That looks like one scanning tool cycling through three settings.
- **Same origin.** 88% of the IPs are in Turkish hosting networks.
- **Same rhythm.** A typical IP sent about 53 probes over 6 days.
- **Caveat:** none of these connections completed, so the source addresses could be forged. Either way, the evidence points to a single operator, not thousands of unrelated scanners.

**Conclusion:** the model was right to single this out, but proving coordination took extra evidence (timing and tool fingerprints) that the model's features did not include.

## December 11, 2026: Can the model predict which attackers will escalate?

**Idea:** from an IP's first day of activity, predict what it will do in the following 7 days. The labels come from what each IP actually did later in our own data, not from GreyNoise or rules. We trained on IPs first seen November 12–21 and tested on IPs first seen November 22–28.

| Prediction | How common | How well the model ranks it (AUC, 0.5 = guessing) | Top 5% of IPs it flags |
|---|---|---|---|
| Will the IP come back at all? | 35% | 0.65 (weak) | 57% come back (1.6× average) |
| Will a bare scanner start sending real requests? | 1.2% | **0.83** | 7.3% do (**5.9×** average); catches 29% of them |
| Will it start probing MCP? | 0.13% | **0.84** | 1.6% do (**12.5×** average); catches 62% of them |

**What this means:** the model learns real early-warning signals. A short watchlist of the top 5% of new IPs holds most of the future MCP probers. But only 8 IPs in the test window went on to probe MCP, so that result is promising rather than proven.

## December 11, 2026: Optimizing the threat ratings, and a correction

**Changes:**
- We split the data three ways: train November 12–24, tune on November 25–28, and keep November 29–December 5 for one final grade.
- Claude now gets stronger evidence about each group, all from our own data: how many members came back on a later day, how many later escalated to real requests or MCP probing, and the share with Linux/IoT-like versus high TTLs.
- Each group is rated three times and the middle answer is used. The three votes now agree almost every time.

**At first this looked like a big win** (85% of malicious traffic covered, 0.7% of harmless traffic blocked). Checked properly, it isn't:
- Claude rated the large mixed groups "medium," which means rate-limit, and that ended up **slowing down 88% of harmless traffic**.
- Counted honestly, the result is **25% of malicious traffic blocked at 0.7% harmless blocked**. The rate-limit tier adds nothing.
- The evaluation now counts slowed-down harmless traffic as collateral damage.

**Correction to an earlier claim:** we said GreyNoise's labels rely on information our honeypot can't see. A test model trained directly on GreyNoise labels predicted them almost perfectly from our features (0.98), so **the information is in our data**. What's missing is the *judgment* of which behavior counts as malicious. The clearest example: the group where most missed malicious traffic sits and a mostly harmless group look nearly identical in behavior (both low-TTL random-port scanners on cloud hosts), yet GreyNoise rates them very differently. Without labels, some source of judgment has to decide: GreyNoise, people, or an AI model. Claude's judgment on these ambiguous groups is the limiting factor.

## December 11, 2026: A stronger AI judge (Claude Sonnet 4.6) with example members

- We switched the group namer from Claude Haiku 4.5 to **Claude Sonnet 4.6**, the strongest model this AWS account can use. Newer models, including Haiku 5.5 and Opus, are blocked for this account, most likely because of its Free plan.
- Alongside the averages, Claude now sees five example members per group, with no IP addresses.
- **Sonnet judges lookalike groups much better.** It rated the research-heavy random-port group threat 1 (Haiku had said 3) and SSH scanners threat 4.
- **The threat-1 bucket is now clean:** 11,612 IP-days, only 0.9% malicious.

**Validation week:**

| Policy | Malicious covered | Harmless affected |
|---|---|---|
| Block only threat 4–5 | 33% (up from 25%) | 2.1% |
| Also rate-limit threat 3 | 84% | 33% (target is 10% or less) |

The remaining gap is one big group: cloud-hosted, low-TTL random-port scanners that mix attackers with harmless traffic. Sonnet rates it threat 3.

A naming run with Sonnet costs about $2 of AWS credit and takes about 12 minutes.

**Follow-up: can a per-IP score fix the threat-3 group?** We tried ranking IPs inside threat-3 groups by the label-free "will escalate later" model. It ranks them almost exactly *backwards* relative to GreyNoise's malicious labels (0.19, where 0.5 is guessing). In our data, the IPs that come back and send real requests are mostly research scanners doing follow-up checks; the malicious ones probe once and disappear. **"Escalates later" is not a sign of malice here**, so we don't use it to decide blocks. The escalation predictor is still accurate at what it predicts (who will send real requests or probe MCP), but that isn't the same thing as who is malicious.

## December 11, 2026: Final grade on the untouched test week

The model trained on November 12–24 (with Sonnet threat levels) was graded **once** on November 29–December 5, data never used for training or tuning. That week has 42,485 IP-days: 1,943 that GreyNoise calls malicious and 23,970 it calls harmless.

| Response policy | Malicious caught | Harmless affected |
|---|---|---|
| **Cautious:** block threat 4–5 | **32%** | **2.0%** |
| **Aggressive:** also rate-limit threat 3 | **83%** | 32% |

- The groups rated "harmless" (threat 1) cover 20,433 IP-days and are only 1.0% malicious.
- 49 of 50 MCP-probing IP-days were blocked; the other was rate-limited.
- The supervised classifier agrees with the clustering 99.4% of the time.
- These numbers almost exactly match the validation week (33% / 2.1% and 84% / 33%), so the results hold up on new data rather than being tuned to one week.

**Which policy to use is still open.** Cautious meets the "at most 10% collateral" target; aggressive catches far more but slows a third of harmless traffic.

## December 11, 2026: Feature set v3: reading the attacker's TCP fingerprint

**Rule from here on:** the November 29–December 5 test week has been looked at once, so all further tuning uses the validation week (November 25–28). The next final grade will use fresh data collected after December 5.

**What v3 adds:** the parts of each sender's TCP fingerprint (window size, maximum segment size, window scale, number of TCP options) and how it picks source ports. Scanning tools and botnets have characteristic values. A stripped-down mass scanner sends almost no TCP options; an infected device sends a full operating-system set.

**Why it matters:** we measured the best any per-group policy could do on the validation week, if every group's threat rating were perfect:

| Features | Malicious caught at ≤2% harmless affected | At ≤10% |
|---|---|---|
| v2 | 29% | 97% |
| **v3** | **81%** | **99%** |

The fingerprint details split the group where attackers and research scanners had looked identical. Whether we actually reach that ceiling depends on the AI rating the new, purer groups correctly.

**v3 with Sonnet (validation week):** the threat-1 "harmless" bucket became very clean (10,454 IP-days, 0.3% malicious). But the main numbers barely moved. One group of single-probe scanners, mostly on Microsoft and Alibaba cloud servers (3 parts malicious to 1 harmless), was rated the same as a lookalike group on Akamai/Linode and Censys that is mostly harmless. Our behavior features were nearly identical between the two; the real difference was **who owns the network**, which the model couldn't see.

## December 11, 2026: AI-classified network owners as features

- Claude Haiku classified the 500 most common network owners (98.9% of traffic) as research scanner, cloud/hosting, ISP/telecom or business, using general knowledge. For example, Censys is a research scanner and Microsoft is a cloud provider. These are AI labels for *networks*, not GreyNoise labels.
- Each IP-day now gets owner-kind features. One known miss: Hydra Communications, home of the Infrawatch research scanner, was classified as an ISP.
- **Effect on the ceiling:** the best any per-group policy could do on the validation week rose from 81% to **87%** of malicious traffic caught at 2% harmless affected, and to 97% at 5%.

**Owner features with Sonnet (validation week):** the malicious cloud group became very pure (481 malicious against 16 harmless IP-days). But Sonnet still rated it threat 3, and a prompt rule ("low-TTL scanning from non-research networks is at least 3") spread rate-limiting to 70% of harmless traffic.

## December 11, 2026: Telling bots from research scanning tools by how they build packets

Studying the validation week's mistakes showed what separates the attacker group from harmless lookalikes that share the same cloud providers:
- **Harmless lookalikes** use purpose-built raw-packet scanning tools (ZMap/masscan style): a starting TTL around 190–243 and just 1 TCP option. That's typical of research and census scanners.
- **The attacker group** sends through a normal operating system's network stack: a TTL around 51 and about 6 TCP options. That's typical of compromised or rented machines used as attack infrastructure.

Simulated on the validation week, blocking Sonnet's threat 4–5 plus groups of "operating-system-stack bare scanners with no research owners" caught **85% of malicious traffic with only 2.6% of harmless traffic affected**. The ceiling is 87% at 2%.

We wrote this into the AI judge's guidance as networking knowledge, so Sonnet still makes the call, and removed the rule that spread rate-limiting too widely.

*Disclosure:* this pattern was found by examining validation-week errors, so a trustworthy final grade needs fresh data the model has never seen.

**Result with Sonnet making the calls (validation week):** Sonnet followed the new guidance and rated the attacker cloud group threat 4.

| Policy | Malicious caught | Harmless affected |
|---|---|---|
| **Block threat 4–5** | **85.3%** | **3.2%** |
| Also rate-limit threat 3 | 86.4% | 24.5% |

- Blocking threat 4–5 now meets both targets: at least 70% caught, at most 10% collateral.
- Threat 3 now holds almost no malicious traffic (0.3%), so threat 3 changes from "rate-limit" to "monitor and include in the daily digest."
- The threat-1 bucket (12,547 IP-days) is 0.2% malicious.
- All 58 MCP-probing IP-days were blocked.

**Progress across iterations** (block threat 4–5, validation week): 25% (Haiku) → 33% (Sonnet) → 33% (v3 features) → 33% (owner kinds) → **85%** (operating-system-stack versus raw-scanner guidance). Harmless affected stayed between 2% and 3% throughout.

## December 11, 2026: Final grade on fresh data the model never saw

Jack's curated table was rebuilt to include sessions through December 11. We graded the fingerprint-guidance model **once**, unchanged, on December 6–11: 54,991 IP-days that did not exist when the model was built or tuned.

| Policy: block threat 4–5 | Malicious caught | Harmless affected |
|---|---|---|
| Validation week (used for tuning) | 85.3% | 3.2% |
| **Fresh days, Dec 6–11** | **82.3%** | **2.7%** |

- Both targets are met on unseen data: at least 70% caught and at most 10% collateral. The drop from validation is small, so the fingerprint guidance generalized; it wasn't fit to the validation week.
- The classifier agreed with the clustering on 96.7% of fresh rows, down from about 99.5% in training, as new traffic lands nearer group boundaries.
- All 57 MCP-probing IP-days were blocked.
- Threat 1 (24,929 IP-days) was 0.3% malicious, and threat 3 was 0.4% malicious, so the threat-3 "monitor only" choice held up.

**Against GreyNoise's own verdicts on the fresh days:**

| GreyNoise said | Our threat 4–5 | Our threat 1 |
|---|---|---|
| malicious (111) | 96% | 4% |
| suspicious (2,845) | 82% | 2% |
| benign (26,948) | 3% | 70% |
| no verdict (25,087) | 39% | 24% |

Nearly half the fresh traffic had no GreyNoise verdict; the model still assigns every one of those a group, a threat level and an action.

## December 11, 2026: The model now trains, registers and serves in SageMaker

- **Pipeline:** `swarmwatch-dev-threat-model` trains the model on the v3 features, has Sonnet name and rate the groups, and grades the result on the validation week, all inside SageMaker. The model is registered only if blocking threat 4–5 catches at least 70% of malicious traffic with at most 10% of harmless traffic blocked.
- **Registry:** two runs passed the bar and are registered:

| Version | Malicious caught (validation) | Harmless blocked (validation) |
|---|---|---|
| 1 | 84.7% | 8.4% |
| 2 | 85.5% | 4.5% |

  The two runs differ only in Sonnet's threat ratings, because the votes vary a little between runs. The quality bar is what keeps a weaker run out.
- **Serving:** version 2 runs on the serverless endpoint `swarmwatch-dev-threat`, so we pay only per request. Graded through the live endpoint on the unseen December 6–11 days (54,991 IP-days in 55 calls, about 0.4 s per 1,000 rows), it **caught 82.4% of malicious traffic with 4.3% of harmless traffic blocked**. All MCP probers were blocked.
- **Feature Store:** the v3 features (319,638 IP-days through December 12) are loaded into the group `swarmwatch-dev-ip-daily-v3`.

## December 12, 2026: k-means versus HDBSCAN

We compared our two-stage k-means (60 groups of bare scanners, 30 of "talkers") with two-stage HDBSCAN on the same features. Both were fit on the training days and judged on the validation week. Stability means: fit twice on different samples and measure how much the two groupings agree (adjusted Rand index; 1 = identical). "Best possible catch" means: if each group's block/allow call were perfect, how much malicious traffic could be blocked while keeping harmless blocks at 2% or less (GreyNoise as the grader).

| Method | Groups | Left unassigned | Silhouette | Stability | Best possible catch |
|---|---|---|---|---|---|
| **k-means 60 + 30 (chosen)** | 85 | 0% | 0.53 | 0.75 | **89%** |
| k-means 60 + 30, fit on a 20K sample | 83 | 0% | 0.52 | 0.94 | 86% |
| HDBSCAN, minimum group size 100 | 62 | 18% | 0.58 | 0.90 | 73% |
| HDBSCAN, minimum group size 30 | 198 | 17% | 0.65 | 0.81 | 70% |

- HDBSCAN draws tighter groups (higher silhouette), but it labels about 1 in 6 IP-days as "noise" that belongs to no group. Those IP-days would get no group, no AI name and no threat level.
- Its groups also separate attackers from harmless traffic less well: the best possible catch is 70–73%, against 89% for k-means.
- We kept k-means.

## December 12, 2026: Does the model beat simpler approaches?

The same unseen days (December 6–11). Each simpler approach was allowed to block the same share of traffic where that applies.

| Approach | Malicious caught | Harmless blocked |
|---|---|---|
| **SwarmWatch (groups + AI threat levels)** | **82.3%** | **2.7%** |
| Random blocking, same volume | 23% | 23% |
| Most unusual IP-days (Isolation Forest alone), same volume | 27% | 20% |
| Block every bare SYN scanner | 83% | 84% |
| Block bare SYN scanners with an operating-system TTL below 100 | 82% | 35% |

The last row turns the TTL insight into a hand rule. It catches as much as the model, but it blocks 13 times more harmless traffic. Grouping, then having the AI judge each group, is what keeps the collateral low.

## December 12, 2026: Daily monitoring redesigned

The first drift check compared each day with the *average training day*. The training weeks alternate between quiet days and a huge campaign, so that average sits far from every real day. On the current model it **never fired**, not even on the November 17 burst.

The new check compares each day's group mix with the **median of the previous 7 days**. A median means one burst day in the window can't make the next burst look normal. It reads the standard PSI bands: 0.25 or more is a shift, and 1.0 or more is a new campaign. It also names any group that suddenly tripled in size.

Replayed over all 30 days:
- Quiet weeks stayed at 0.01–0.09 (stable).
- November 17 scored 4.4 and raised the new-pattern alert, naming the surging group (18% of that day's traffic).
- The campaign shifting and ending (November 22–26) also alerted.
- December 6–8 showed a mild shift (PSI 0.22–0.29) as traffic rose about 50%.

It now runs every morning as a Lambda function: it scores the previous day through the live endpoint, writes a report to S3, and publishes CloudWatch metrics with two alarms (new pattern, and harmless traffic blocked above 10%). We backfilled it over all 30 days in AWS with the deployed version-2 model:
- **November 17:** alerted, naming "Turkish Hosting HTTPS SYN Scanners" (5,310 IP-days, up from almost none).
- **December 7–8:** also alerted. An ICMP-probing cloud group and a Google Cloud port-sweeping group each tripled to about 5% of the day's traffic: a smaller new pattern the earlier check would have missed.
- **December 11 (a normal day):** PSI 0.025 (stable). The model blocked 24% of IP-days, including 81% of the ones GreyNoise calls bad and 4.1% of the ones it calls harmless.

## December 12, 2026: Champion versus challenger in the registry, and IP lookups

- **Registry rule.** A new model is registered only if it meets both targets **and** scores at least as well as the current approved model (malicious caught minus harmless blocked), graded on the same validation days inside the pipeline.
- **First test of the rule.** Run v3 caught 84.5% with 4.0% harmless blocked, a score of 0.805. The version-2 champion scored 0.810, so v3 was rejected and version 2 kept serving. (We later found the runs differed in both the groups and the AI's threat ratings; see the next entry.)
- **Serving code is now separate from the model.** The deploy step packages the endpoint's handler from the repository and runs it with whichever approved model is selected. A serving fix no longer waits for a retrain that has to win.
- **IP lookups.** The endpoint also accepts just an IP (optionally with a date) and fetches that IP's row from the v3 online Feature Store. In a check of 20 real IPs from December 11, all 20 were found and got the same group and action as sending their full rows. An IP with no traffic in the last 7 days gets `found: false` and "allow".

## December 12, 2026: Why the served model blocks more harmless traffic, and a steadier pipeline

**The gap.** On the unseen days (December 6–11), the served version 2 blocks 4.3% of harmless traffic, but our earlier local model (exp17) blocked only 2.7%. Both catch about 82% of malicious traffic. Graded on the same days with the same code:

| Model | Malicious caught | Harmless blocked |
|---|---|---|
| exp17 (local) | 82.3% | 2.7% |
| Registry version 1 | 82.1% | 7.3% |
| Registry version 2 (serving) | 82.4% | 4.3% |

**The cause.** All three were trained on the same 194,713 rows with the same settings. Two things differed:
- **The groups.** k-means depends on the order of the rows, and the pipeline read its files in a different order each run, so each run's groups came out slightly different and numbered differently (agreement between runs: ARI 0.92–0.94).
- **The AI's ratings of those groups.** For example, the group exp17's AI named "Shadowserver Random Port Census Scan" and rated 1 (allow) has a counterpart in version 2 named "Cloud-Hosted Random Port SYN Sweeper" and rated 4 (block). That one group accounts for most of version 2's extra harmless blocks.

There's no bug; this is run-to-run variation. The pipeline changes below make it smaller and stop it from swapping models on noise.

**Changes:**
- **Same groups every run.** The training step now sorts the rows before clustering. Training twice on the same data, once from each source, gave the same group for every row.
- **The pipeline reads the Feature Store.** Training rows now come from the v3 Feature Store group's offline store, as planned, instead of the plain Parquet. The two sources held identical values for all 319,638 rows.
- **A clear win is required.** A new model must now beat the approved one by at least 0.01 (one percentage point of malicious-caught minus harmless-blocked). Differences smaller than that are within run-to-run variation.

**First run under these changes (v4).** It caught 84.4% with 4.1% harmless blocked on the validation days. Its score was 0.803 against version 2's 0.810, so it was rejected and version 2 keeps serving. The remaining difference between runs comes from the AI's ratings.

## December 12, 2026: A second model for the final call, tested before adopting

We tested whether a second model could improve the final decisions, and adopted only what measured better.

**Tried and dropped: a per-IP second classifier.** We trained a gradient-boosting model to predict each IP's threat level directly from its features, using the AI's group ratings as labels. It agreed with the group model on 99.5% of IP-days. Requiring both to agree moved harmless blocked on the unseen days only from 4.31% to 4.15%. Because it learned from the group model's own labels, it couldn't correct that model's mistakes.

**What the mistakes are.** Most harmless traffic the model blocks comes from commercial and research scanners (for example Shodan, Shadowserver and Cortex Xpanse). On a given day they send the same single bare connection attempt from a cloud host as attackers do. The group model was also confident on these: only 189 of 13,508 blocks fell below its 80% confidence bar.

**Adopted: the owner model as a second opinion.** The AI owner classifier (which already labels who runs each network) now gets the last word on threat-4 blocks. If it says the network belongs to a research scanner, the block becomes "monitor". Threat 5 is never downgraded. Every decision now records `decided_by`.

| | Malicious caught | Harmless blocked |
|---|---|---|
| Validation days, before → after | 85.5% → 85.5% | 4.5% → 4.0% |
| Unseen days through the live endpoint, before → after | 82.4% → 82.4% | 4.3% → 3.6% |

On the unseen days it changed 194 decisions. All were harmless or ungraded by GreyNoise; none were malicious. MCP probers are still all blocked.

**Not built: a daily automatic blocklist.** Yesterday's blocked IPs cover only 14–24% of the next day's malicious IP-days, because attackers rotate addresses. The gateway's IP lookup already returns the same decisions from the same data. A safety cap also couldn't tell a broken model from a real campaign, since the blocked share legitimately jumps from about 22% to 79% on campaign days.

**Behavior beats IP reputation.** On December 6–11, 23% of malicious IP-days came from IPs never seen before. The model blocked 97% of those on first sight, where a blocklist of earlier IPs would catch none. The caveat: it also blocked 19% of harmless first-time IPs, higher than its overall rate. Almost all of these are port scanners, which a web gateway never sees (see the next entry).

**A serving fix.** The endpoint had been loading the copy of the model code packed inside the registered model, rather than the newer copy deployed beside it. The handler now prefers the deployed copy, so changes to the decision logic go live without a retrain.

## December 12, 2026: Gateway scoring and network blocks tested and dropped; AI campaign briefs added

**Scoring live gateway traffic: not built.** An HTTP gateway only sees IP-days that complete a connection and send something. On December 6–11 those were 19% of IP-days and 17% of malicious ones, and on them the model catches only **10.9%** of malicious IP-days (1.6% harmless blocked). Its 82% overall comes from port scanners that never finish a connection. Only 2.9% of the talking IP-days made web requests and 0.5% probed MCP: a few hundred IP-days with 6 GreyNoise "malicious" verdicts over six days, too few to build or grade a gateway-specific model. MCP probing is the exception: the model already blocks all of it.

**Blocking a campaign's whole networks: not built.** We replayed a rule that recommends blocking a surging group's networks (ASNs) when the model already blocks at least 90% of their traffic that day:
- **November 17 campaign (in-sample):** 15 Turkish networks; no gain, because the model already blocked all of their next-day traffic by behavior.
- **December 8 (unseen):** it would block all of Alibaba Cloud US for only 1–3 extra malicious IP-days a day (out of about 500), plus 13–20 ungraded ones.

**Added: AI campaign briefs.** When the monitor raises a new-pattern alert, Claude Haiku writes a short plain-English brief for each surging group: what happened against a normal day, which networks and countries, what it does, and how the model handles it. It works only from the model's decisions and the day's feature rows, with no GreyNoise verdicts and no IP addresses. It doesn't change any decision. Briefs are stored in the daily report, and the scheduled run emails them through the alert topic. Rerunning November 17 produced briefs for the three Turkish HTTPS SYN scanner groups (5,310, 3,977 and 2,978 IP-days, all blocked). December 8 produced one for an ICMP-probing group that grew from about 146 to 497 IP-days (monitored, not blocked).
