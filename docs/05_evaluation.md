# SwarmWatch model evaluation

This is how well the threat model works, how we measured it, and where it falls short. Everything here is a measured result. `docs/04_ml_experiment_log.md` has the history of how we got there; `docs/06_model_card.md` is the short summary.

## The question

Can a model learned only from honeypot behavior decide, by itself and for every source IP each day, whether to allow, monitor, or block it? It should block most malicious traffic while rarely blocking harmless traffic, and it should notice new attack campaigns.

## Data and splits

| Split | Days (UTC) | IP-days | Use |
|---|---|---|---|
| Train | Nov 12 – Nov 24 | 194,713 | fit clustering, classifier, unusualness; AI names groups |
| Validation | Nov 25 – Nov 28 | 24,774 | all tuning and model selection; the registry gate |
| Test week | Nov 29 – Dec 5 | 44,266 | graded once with an earlier model; not reused for tuning |
| **Unseen** | **Dec 6 – Dec 11** | **54,991** | **final grade; collected after the model was finished** |

- **Unit of analysis:** one source IP on one UTC day, built from GreyNoise honeypot sessions on our two MCP sensors (feature set v3).
- **Time order:** every split is later than the one before it.

## How results are graded

The model never sees GreyNoise's verdicts. We use them only as an outside grader:
- "malicious" or "suspicious" counts as **bad**; "benign" counts as **harmless**.
- 46% of unseen IP-days have no GreyNoise verdict, so they're ungraded.

| Measure | Meaning | Target |
|---|---|---|
| Malicious caught | share of bad IP-days the model blocks | at least 70% |
| Harmless blocked | share of harmless IP-days the model blocks | at most 10% |

The blocking policy is the deployed one: block threat levels 4–5, monitor 2–3, allow 1.

## Main result (unseen days, Dec 6–11)

| Model | Malicious caught | Harmless blocked | Traffic blocked |
|---|---|---|---|
| Best experiment model (graded locally) | **82.3%** | **2.7%** | 23.6% |
| Registry version 2, graded through the live endpoint | **82.4%** | **4.3%** | 24.6% |
| Version 2 + owner-model second opinion (live since Dec 12) | **82.4%** | **3.6%** | 24.2% |

- **Targets:** all three meet both targets.
- **Owner-model second opinion:** a threat-4 block from a network the AI owner classifier calls a research scanner becomes "monitor". All 194 IP-days it changed on the unseen days were harmless or ungraded; none were malicious. It was chosen on the validation days (4.5% → 4.0% harmless blocked).
- **Unseen vs validation:** unseen results are within 3 points of validation (85.3% / 3.2%), so the model wasn't overfit to the week it was tuned on.
- **MCP probing:** all 57 MCP-probing IP-days were blocked.
- **Threat 1 ("allow"):** the bucket holds 24,929 IP-days and is 0.3% bad.
- **Threat 3 ("monitor"):** 0.4% bad.
- **Classifier agreement:** the group classifier agreed with the clustering on 96.7% of unseen rows.

### Compared with simpler approaches (same unseen days)

| Approach | Malicious caught | Harmless blocked |
|---|---|---|
| **SwarmWatch** | **82.3%** | **2.7%** |
| Random blocking, same volume | 23% | 23% |
| Isolation Forest unusualness alone, same volume | 27% | 20% |
| Hand rule: block every bare SYN scanner | 83% | 84% |
| Hand rule: bare SYN scanners with TTL below 100 | 82% | 35% |

The hand rules can catch as much, but only by blocking a third or more of harmless traffic. The model's grouping plus AI judgment does the separating.

### Compared with GreyNoise's own verdicts (unseen days)

| GreyNoise said | We rated threat 4–5 | We rated threat 1 |
|---|---|---|
| malicious (111) | 96% | 4% |
| suspicious (2,845) | 82% | 2% |
| benign (26,948) | 3% | 70% |
| no verdict (25,087) | 39% | 24% |

The model gives every IP-day a group, a named attacker type, a threat level and an action, including the 46% that GreyNoise has no verdict on.

## Model choices that were tested

- **Number of groups.** Silhouette alone picks about 13 + 16 groups. At that size, groups mix attackers with harmless scanners: even perfect calls per group could catch at most 45%. With 60 + 30 groups, that ceiling rose to 97% under the looser measure used at the time. On v3 features, at the strict 2% harmless limit, it is 87–89%.
- **k-means versus HDBSCAN.** HDBSCAN has a higher silhouette, but it leaves 17–18% of IP-days unassigned. Its ceiling at 2% harmless is 70–73%, against 89% for k-means. We kept k-means (log entry of December 12).
- **AI judge.**
  - Nova Pro mislabeled the November campaign.
  - Claude Haiku 4.5 caught 25%; Sonnet 4.6 caught 33%.
  - Sonnet with packet-fingerprint guidance caught 85% (validation).
- **Features.**
  - TCP fingerprint parts (v3) raised the ceiling from 29% to 81%.
  - AI-classified network owners raised it to 87%.

## Registry gate (champion versus challenger)

Each pipeline run trains a challenger and grades it on the validation days. It also grades the current approved model (the champion) on the same days. The challenger is registered only if it:
- meets both targets, and
- beats the champion's score (malicious caught minus harmless blocked) by at least 0.01. Smaller wins are within run-to-run noise, so the champion keeps serving.

| Run | Malicious caught | Harmless blocked | Score | Result |
|---|---|---|---|---|
| v1 | 84.7% | 8.4% | 0.763 | approved (no champion yet) |
| v2 | 85.5% | 4.5% | 0.810 | approved (the gate was targets-only then) |
| v3 | 84.5% | 4.0% | 0.805 | **rejected**: 0.005 below the v2 champion |

The runs differ only through small run-to-run variation in the AI's threat ratings. The gate keeps a slightly weaker run from replacing a better one.

## Monitoring

A daily job scores the previous day through the live endpoint and compares that day's group mix with the median of the previous 7 days, using PSI plus surging groups. Replayed over the 30 days:
- **Quiet weeks:** PSI 0.01–0.09.
- **November 17 campaign start:** PSI 4.4 and a new-pattern alert, naming the group that surged to 18% of the day's traffic.
- **The campaign shifting and ending (Nov 22–26):** also flagged.
- **December 6–8:** a mild shift (PSI 0.22–0.29). On the deployed model, December 7 and 8 also raised the new-pattern alert, because an ICMP-probing cloud group and a Google Cloud sweeper group each tripled to about 5% of traffic.

The job runs every morning in AWS: a Lambda function writes the report to S3 and publishes CloudWatch metrics. Two alarms watch it: new pattern, and harmless traffic blocked above 10%.

The first design compared each day with the average training day. It never fired, because the training weeks alternate between quiet days and a burst.

## Limitations

- **Strength is in scanners, not conversations.** On unseen days, IP-days that sent data, web or MCP requests are 19% of traffic and 17% of malicious traffic. On those, the model catches only 10.9% of malicious IP-days (1.6% harmless blocked). MCP probing is the exception: all of it is blocked. An HTTP gateway only sees this talking traffic.
- **Group count chosen with GreyNoise.** The number of groups (60 + 30) was chosen using GreyNoise as an outside grader on held-out days. That is the one setting where the grader influenced the model; the models themselves never see GreyNoise.
- **Tuned guidance.** The AI's guidance about raw-packet research tools was written after studying validation errors, so validation numbers are optimistic. The unseen-days grade is the honest one.
- **Grader quality.** GreyNoise's verdicts are a proxy, not ground truth. Nearly half the traffic is ungraded.
- **Thin MCP data.** Real MCP attack data is thin: 234 probing IPs overall and no `tools/call` attempts. The MCP results show that probers get blocked; they say nothing about exploit detection.
- **Spoofable signals.** Packet fingerprints and source IPs can be spoofed or rented.
- **Fixed groups.** Groups only change at retraining. A new campaign lands in its nearest existing group until then; the drift monitor is what flags it.
- **Run-to-run variation.** AI ratings vary a little between runs. The registry gate handles this, but it means retraining doesn't always produce a new version.
