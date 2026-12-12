# Model card: SwarmWatch threat model

**What it does.** It groups honeypot visitors by behavior, has an AI name and rate each group, and turns the rating into an automatic response for every source IP on a given day: allow, monitor, or block, plus who to notify. It answers through the serverless endpoint `swarmwatch-dev-threat`. You can send it a feature row, or just an IP, which it looks up in the Feature Store.

**Intended use.** Deciding automatically what to do about internet traffic that reaches an exposed MCP server, and spotting new attack campaigns. It was built for a course project on two GreyNoise honeypot sensors. It is not a general intrusion detector and has not been tested on any other network.

**Inputs.** Feature set v3: one row per source IP per UTC day, built from honeypot sessions.
- Behavior: volume, timing, ports, protocols, packets, HTTP, TLS, SSH and MCP requests.
- How the packets are built: TTL and TCP options (the JA4T fingerprint).
- Network owner: the WHOIS organization, sorted into a kind by Claude Haiku (research scanner, cloud, ISP, business).

Sensor identity and GreyNoise's labels are never inputs.

**How it works.**
1. **Clustering.** Two-stage k-means: 60 groups for bare scanners and 30 for IPs that sent data or requests.
2. **Classification.** A logistic-regression classifier learned from the cluster labels assigns new rows to a group and gives the confidence.
3. **Unusualness.** An Isolation Forest scores how unusual each row is, as a percentile.
4. **Naming and rating.** Claude Sonnet 4.6 on Amazon Bedrock names and rates each group from 1 to 5. It sees behavior summaries and five example members, and takes the median of three votes.

A fixed playbook turns the rating into an action:
- threat 1 → allow
- threat 2–3 → monitor
- threat 4 → block
- threat 5 → block and page

Blocks happen automatically only when the group match is at least 80% confident. The most unusual 0.5% of IP-days are also sent for analyst review.

**Training data.** GreyNoise honeypot sessions from November 12–24, 2026 (194,713 IP-days).
- Validation: November 25–28.
- Unseen test: December 6–11.

**How it was graded.** GreyNoise's own verdicts are used only to grade results: "malicious" or "suspicious" counts as bad, and "benign" as harmless.

| | Malicious caught | Harmless blocked |
|---|---|---|
| Targets | at least 70% | at most 10% |
| Unseen days, best experiment model | 82.3% | 2.7% |
| Unseen days, deployed registry version (through the endpoint) | 82.4% | 4.3% |
| Same, with the owner-model second opinion (live) | 82.4% | 3.6% |

All MCP-probing IP-days were blocked. For comparison, blocking the same volume at random catches 23%, and a hand rule built on the TTL insight blocks 35% of harmless traffic. Details are in `docs/05_evaluation.md`.

**Limitations.**
- **Disclosed tuning.** The AI's guidance about raw-packet scanning tools was written after studying validation-week mistakes. The number of groups was chosen using GreyNoise as a grader on held-out days. Validation numbers are therefore optimistic; the unseen-days numbers are the honest ones.
- **Grader bias.** GreyNoise's verdicts are themselves imperfect, and 46% of traffic has no verdict at all, so those IP-days are ungraded.
- **Thin MCP data.** There are few real MCP attacks: 57 MCP-probing IP-days in the test window and no `tools/call` attempts.
- **Spoofable signals.** Source IPs and packet fingerprints can be spoofed or rented. A determined attacker who mimics a research scanner's packets could be allowed through.
- **Run-to-run variation.** The groups are now identical between runs on the same data, but the AI's threat ratings still vary slightly, which is why a new version must beat the current one by a clear margin before it is approved.
- **Fixed groups.** The groups are fixed until the next retrain, so a brand-new campaign is forced into the nearest existing group. The daily drift monitor exists to catch that.

**Monitoring and versions.**
- **Daily monitor.** A Lambda function scores the previous day through the endpoint and compares its group mix with the previous 7 days. It alarms on new patterns and on harmless traffic blocked above 10%.
- **Registry.** Versions live in the registry group `swarmwatch-dev-threat-model`. A new version is approved only if it clears both targets and beats the current version's score by at least 0.01 on the same validation days.
- **Rollback.** Run `src/pipeline/deploy_endpoint.py` against an earlier approved version.
