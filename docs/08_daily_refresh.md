# Daily data refresh (D2)

Written December 13, 2026. A new file, so no existing document changed. Status: **deployed December 13 (11 resources, applied with the user's approval) and run once by hand: succeeded.** The nightly schedule is enabled and has not yet fired on its own. Not committed.

## Why

`docs/SPLIT.md` task D2: the curated table, the feature table and the Feature Store are rebuilt by hand, so the daily model monitoring (07:00 UTC) only sees a new day after someone runs `make build-clean-table`, `make build-features` and `make load-feature-store`. The dashboard shows the effect: the latest daily report covered 894 IP-days on December 12 because the features had been built early in that day. The new refresh does the three steps every night, checks each one, and sends an alert when a check fails.

## What runs

A Step Functions state machine (`swarmwatch-dev-daily-refresh`) started by EventBridge at **02:00 UTC** (7 pm Mountain), well before the 07:00 UTC monitoring run:

| Step | Where | What it checks or does |
|---|---|---|
| 1. Check ingestion | Lambda | The ingestion watermark has passed the end of yesterday (UTC). If not, the run stops with a message to run `make catch-up-ingest`, rather than building a half-empty day. |
| 2. Rebuild the curated table | Glue job (existing) | The same full rebuild as `make build-clean-table`. |
| 3. Register partitions | Glue crawler (existing) | Registers the new `event_date` partitions. Polled every 30 s. |
| 4. Validate the curated table | Lambda | One row per session id, exactly the expected number of sensors (2), exactly one profile, newest day is yesterday. Same checks as the make target, plus the freshness one. |
| 5. Rebuild the feature table | Lambda (Athena) | Drops `ip_daily_features_v3`, clears its S3 prefix, recreates it from `src/features/ip_daily_features_v3.sql` (packaged with the Lambda, so it is the same SQL as `make build-features`). |
| 6. Validate the feature table | Lambda | Not empty, one row per `ip_day_id`, no null keys, rows exist for yesterday. |
| 7. Load the Feature Store | Lambda | Puts the recent days' rows into `swarmwatch-dev-ip-daily-v3` (online and offline). |

Any failure, in any step, publishes one message to the existing model-monitoring alert topic (`alert_email` on that module decides who receives it) and ends the execution as failed. Lambda calls retry a few times on service errors.

## Decisions I made (change them if you disagree)

- **Nightly full rebuild, not incremental.** The December 11 Glue run took 205 s and used 1,232 DPU-seconds, about $0.15 at list price. A full rebuild keeps the global de-duplication on session id simple and correct. This answers the open "full rebuild or incremental" question for now; it stays easy to change, and the raw data has grown to 785 MB so far.
- **Feature Store loading is incremental.** It loads from the day before the last loaded day through yesterday and records progress in `state/feature_refresh.json`. A missed night is caught up automatically (up to 14 days). Reloading the last loaded day is deliberate: the same record written again with a later `event_time` replaces the online value, and the offline store appends, which the training pipeline already resolves by keeping the latest write. The first run loads three days.
- **Only feature set v3 is refreshed.** It is the model's input and what monitoring reads. v1 and v2 tables and the v1 Feature Store group stay as they are, stale.
- **A short gap in the feature table each night.** The table is dropped and recreated, so for a few minutes after 02:00 UTC a query on it could fail. Nothing scheduled reads it then (monitoring runs at 07:00 UTC). Manual runs of the training pipeline during that window would be affected.
- **Yesterday means the previous UTC day**, taken when the run starts. A run can be pointed at another day with `make run-refresh ARGS='{"date":"2026-12-13"}'`.

## Cost (estimate at list prices, not measured end to end)

About $0.30 to $0.50 a day, roughly $10 to $15 a month: the Glue job about $0.15, the crawler under $0.15, Athena a fraction of a cent (about 350 MB scanned), Step Functions and Lambda a cent or two, and Feature Store writes on the order of 60,000 a day at about $1.25 per million online writes plus offline storage. The real number will be on the first bill after it runs.

## What was verified

- **Unit tests:** 18 in `tests/test_refresh.py` (ingestion check, each validation failure, the packaged SQL, the guard that only clears the v3 feature prefix, state and catch-up logic, a failed load not advancing the state). The full suite is 266 tests.
- **Read-only against the real account:** `check_ingest`, `validate_curated` and `validate_features` ran against the live tables and passed (2,147,270 curated rows, two sensors, 319,638 feature rows). I also pulled one day of feature rows through the loader's conversion and compared every column and value to the Feature Store group's schema: same column names, and every value parses as its declared type. No records were written.
- **State machine definition** rendered from the Terraform and accepted by the Step Functions definition validator.
- **Terraform:** `fmt` and `validate` clean; the targeted plan is 11 to add, 0 to change, 0 to destroy (EventBridge rule and target, three IAM roles with policies, the Lambda and its log group, the state machine).

## First run, December 13 (started by hand at 19:35 UTC)

The execution succeeded in **8 min 16 s**. It treated December 12 as "yesterday".

| Step | Time | Result |
|---|---|---|
| Check ingestion | 6 s | Watermark 2026-12-13 19:19Z, past the end of December 12 |
| Glue curation rebuild | 3 min 58 s | 190 s of execution, 1,142 DPU-seconds (about $0.14) |
| Crawler | about 1 min | Succeeded on the second poll |
| Validate curated | 4 s | 2,234,073 rows, one per session, two sensors, data through December 13 |
| Rebuild features (Athena) | 16 s | Cleared 124 old files and recreated the table |
| Validate features | 3 s | 336,912 rows, 9,371 for December 12 |
| Load Feature Store | 2 min 49 s | 27,449 records (December 10 to 12: 9,125, 8,953, 9,371); saved `loaded_through = 2026-12-12` |

- **December 12 is now complete:** 9,371 IP-days in the feature table, where the earlier hand-built table had 894. The December 12 monitoring report in S3 was made from the 894 and has not been regenerated, so the dashboard still shows that partial day until it is re-run.
- **December 13 is partial** (the run happened mid-day) and is in the feature table but was not loaded into the Feature Store, by design. The 02:00 UTC run on December 14 rebuilds it complete.
- **The Lambda steps are small:** the slowest used 198 MB of its 1,024 MB. The rebuild step is cheap; Glue and the Feature Store load dominate.
- **Total real cost of the run** is about $0.14 for Glue plus the crawler, Athena, Step Functions, Lambda and Feature Store writes; the daily estimate above ($0.30 to $0.50) is still unmeasured on the bill.

## Not verified

- **The 02:00 UTC schedule firing on its own** and the failure path (the alert message) have not been seen. A failed check was only exercised in unit tests.
- **The crawler race** (the crawler still reading READY just after it starts) did not occur; the 30 s wait and the freshness check in step 4 are the safeguards.
- **Offline store duplicates:** this run reloaded December 10 and 11, which were already loaded, so the offline store now holds a second copy of those rows. The training pipeline keeps the latest write per record, so results are unchanged, but the offline table grows by about two days of rows each night.

## Using it

```bash
make run-refresh                               # start one now (rebuilds the curated and feature tables)
make run-refresh ARGS='{"date":"2026-12-13"}'  # treat December 13 as "yesterday"
```

`enabled = false` on the module (`daily_refresh` in `infrastructure/environments/dev/main.tf`) creates the schedule disabled.
