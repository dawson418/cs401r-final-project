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
