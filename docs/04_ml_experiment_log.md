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
