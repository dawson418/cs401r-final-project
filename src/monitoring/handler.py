"""Daily model monitoring Lambda.

For one UTC day (default: yesterday) it:
  1. reads that day's feature rows from Athena (swarmwatch_dev.ip_daily_features_v3),
  2. scores them with the live serverless endpoint (1,000 rows per call),
  3. compares the day's attacker-group mix with the previous days
     (drift.check_day: PSI vs the 7-day median mix, plus surging groups),
  4. writes a JSON report to s3://<bucket>/monitoring/daily/event_date=<day>/report.json
     and publishes CloudWatch metrics that the alarms watch,
  5. on a new-pattern alert, has Claude (Bedrock) write a plain-English brief
     for each surging group (campaign.py), stores it in the report, and emails
     it through the alert SNS topic.

The report also grades the day against GreyNoise's verdicts (share of
GreyNoise-malicious IP-days blocked, share of GreyNoise-benign blocked). That
is a quality check on the deployed model only; GreyNoise never feeds a decision.

Earlier days' group counts come from their reports. If a report is missing or
was made by a different model version (group ids change between versions), the
day is re-scored with the current model and saved with history_only = true.

Event: {} for yesterday, {"date": "YYYY-MM-DD"}, or {"dates": [...]} to backfill
in order.
"""

import csv
import io
import json
import os
import time
from collections import Counter
from datetime import date, datetime, timedelta, timezone

import boto3
from botocore.config import Config

import campaign
import drift

BUCKET = os.environ.get("BUCKET", "")
DATABASE = os.environ.get("DATABASE", "swarmwatch_dev")
TABLE = os.environ.get("TABLE", "ip_daily_features_v3")
ENDPOINT = os.environ.get("ENDPOINT", "swarmwatch-dev-threat")
REPORT_PREFIX = os.environ.get("REPORT_PREFIX", "monitoring/daily/")
ATHENA_OUTPUT = os.environ.get("ATHENA_OUTPUT", "")
NAMESPACE = os.environ.get("NAMESPACE", "SwarmWatch/Monitoring")
HISTORY_DAYS = int(os.environ.get("HISTORY_DAYS", "7"))
ALERT_TOPIC_ARN = os.environ.get("ALERT_TOPIC_ARN", "")
BRIEF_MODEL_ID = os.environ.get("BRIEF_MODEL_ID", "us.anthropic.claude-haiku-4-5-20251001-v1:0")
BRIEF_MAX_GROUPS = 3
BATCH_ROWS = 1000
UNUSUAL_PCT = 99.5

athena = boto3.client("athena")
s3 = boto3.client("s3")
cloudwatch = boto3.client("cloudwatch")
runtime = boto3.client("sagemaker-runtime", config=Config(read_timeout=70, retries={"max_attempts": 4}))
bedrock = boto3.client("bedrock-runtime", config=Config(read_timeout=60, retries={"max_attempts": 4}))
sns = boto3.client("sns")


def model_input(row):
    """Feature columns only, numbers as numbers, blanks as missing."""
    out = {}
    for key, value in row.items():
        if not (key.startswith(("f_", "ctx_")) or key == "source_ip"):
            continue
        if value == "":
            out[key] = None
        elif key.startswith("f_") or key in ("ctx_is_vpn", "ctx_is_tor"):
            out[key] = float(value)
        else:
            out[key] = value
    return out


def read_day(day):
    """All feature rows for one event_date, via Athena (CSV result in S3)."""
    query = f"SELECT * FROM {TABLE} WHERE event_date = '{day.isoformat()}'"
    qid = athena.start_query_execution(
        QueryString=query, QueryExecutionContext={"Database": DATABASE},
        ResultConfiguration={"OutputLocation": ATHENA_OUTPUT},
    )["QueryExecutionId"]
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        state = status["Status"]["State"]
        if state == "SUCCEEDED":
            break
        if state in ("FAILED", "CANCELLED"):
            raise RuntimeError(f"Athena query {state}: {status['Status'].get('StateChangeReason')}")
        time.sleep(1)
    location = status["ResultConfiguration"]["OutputLocation"]
    bucket, key = location.replace("s3://", "").split("/", 1)
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode("utf-8")
    return list(csv.DictReader(io.StringIO(body)))


def score(rows):
    decisions = []
    for start in range(0, len(rows), BATCH_ROWS):
        batch = [model_input(r) for r in rows[start:start + BATCH_ROWS]]
        for attempt in range(4):
            try:
                response = runtime.invoke_endpoint(
                    EndpointName=ENDPOINT, ContentType="application/json",
                    Body=json.dumps({"rows": batch}))
                decisions.extend(json.loads(response["Body"].read())["decisions"])
                break
            except Exception:  # cold start or throttling: back off and retry
                if attempt == 3:
                    raise
                time.sleep(10 * (attempt + 1))
    return decisions


def summarize(day, rows, decisions):
    groups = Counter(d["group"] for d in decisions)
    names = {}
    for d in decisions:
        names.setdefault(d["group"], {"name": d["attacker_group"], "threat_level": d["threat_level"],
                                      "attacker_type": d["attacker_type"]})
    n = len(decisions)
    blocked = [d["action"] == "block" for d in decisions]
    gn = [r.get("gn_classification") or "unknown" for r in rows]
    bad = [g in ("malicious", "suspicious") for g in gn]
    benign = [g == "benign" for g in gn]

    def rate(mask):
        k = sum(mask)
        return round(sum(b for b, m in zip(blocked, mask) if m) / k, 4) if k else None

    return {
        "event_date": day.isoformat(),
        "model_version": decisions[0]["model_version"] if decisions else None,
        "ip_days": n,
        "group_counts": dict(groups),
        "group_names": names,
        "threat_counts": dict(Counter(str(d["threat_level"]) for d in decisions)),
        "action_counts": dict(Counter(d["action"] for d in decisions)),
        "blocked_share": round(sum(blocked) / n, 4) if n else None,
        "unusual_share": round(sum(d["unusualness"] >= UNUSUAL_PCT for d in decisions) / n, 4) if n else None,
        "mcp_ip_days": sum(1 for r in rows if float(r.get("f_mcp_sessions") or 0) > 0),
        "grading_only_greynoise": {"bad_blocked": rate(bad), "benign_blocked": rate(benign),
                                   "bad_ip_days": sum(bad), "benign_ip_days": sum(benign)},
    }


def report_key(day):
    return f"{REPORT_PREFIX}event_date={day.isoformat()}/report.json"


def load_report(day):
    try:
        return json.loads(s3.get_object(Bucket=BUCKET, Key=report_key(day))["Body"].read())
    except s3.exceptions.NoSuchKey:
        return None


def save_report(day, report):
    s3.put_object(Bucket=BUCKET, Key=report_key(day), Body=json.dumps(report, indent=1).encode(),
                  ContentType="application/json")


def history_counts(day, model_version):
    out = []
    for back in range(1, HISTORY_DAYS + 1):
        earlier = day - timedelta(days=back)
        report = load_report(earlier)
        if report is None or report.get("model_version") != model_version:
            rows = read_day(earlier)
            if not rows:
                continue
            report = summarize(earlier, rows, score(rows))
            report["history_only"] = True
            save_report(earlier, report)
        out.append(report["group_counts"])
    return out


def put_metrics(report):
    d = report["drift"]
    grade = report["grading_only_greynoise"]
    values = {
        "IPDays": report["ip_days"],
        "NewPatternAlert": 1 if d["new_pattern_alert"] else 0,
        "SurgingGroups": len(d["surges"]),
        "DriftPSI": d["psi"],
        "BlockedShare": report["blocked_share"],
        "UnusualShare": report["unusual_share"],
        "GreyNoiseBadBlocked": grade["bad_blocked"],
        "GreyNoiseBenignBlocked": grade["benign_blocked"],
    }
    stamp = datetime.combine(date.fromisoformat(report["event_date"]), datetime.min.time(), timezone.utc)
    # CloudWatch accepts timestamps up to two weeks old; older backfills keep only the S3 report.
    if datetime.now(timezone.utc) - stamp > timedelta(days=13):
        return
    cloudwatch.put_metric_data(Namespace=NAMESPACE, MetricData=[
        {"MetricName": k, "Value": float(v), "Timestamp": stamp, "Unit": "None"}
        for k, v in values.items() if v is not None
    ])


def campaign_briefs(day, rows, decisions, result):
    """Briefs for the surging groups behind a new-pattern alert (largest first)."""
    triggering = [s for s in result["surges"] if s["share"] >= drift.NEW_PATTERN_SHARE] or result["surges"]
    briefs = []
    for surge in triggering[:BRIEF_MAX_GROUPS]:
        facts = campaign.surge_facts(surge, rows, decisions)
        if facts is None:
            continue
        entry = {"facts": facts}
        try:
            entry["brief"] = campaign.write_brief(bedrock, BRIEF_MODEL_ID, day.isoformat(), facts)
            entry["brief_model"] = BRIEF_MODEL_ID
        except Exception as exc:  # a brief is a nice-to-have; never fail monitoring over it
            entry["error"] = f"{type(exc).__name__}: {exc}"[:300]
        briefs.append(entry)
    return briefs


def send_alert(day, report):
    if not ALERT_TOPIC_ARN or not report.get("campaign_briefs"):
        return False
    location = f"s3://{BUCKET}/{report_key(day)}"
    sns.publish(TopicArn=ALERT_TOPIC_ARN, Subject=f"SwarmWatch new attack pattern: {day.isoformat()}"[:100],
                Message=campaign.alert_message(day.isoformat(), report, report["campaign_briefs"], location))
    return True


def run_day(day, notify=True):
    rows = read_day(day)
    if not rows:
        report = {"event_date": day.isoformat(), "ip_days": 0, "model_version": None, "group_counts": {},
                  "blocked_share": None, "unusual_share": None,
                  "grading_only_greynoise": {"bad_blocked": None, "benign_blocked": None},
                  "drift": drift.check_day({}, [])}
        save_report(day, report)
        put_metrics(report)
        return report
    decisions = score(rows)
    report = summarize(day, rows, decisions)
    result = drift.check_day(report["group_counts"], history_counts(day, report["model_version"]))
    for s in result["surges"]:
        s.update(report["group_names"].get(s["group"], {}))
    report["drift"] = result
    report["history_only"] = False
    if result["new_pattern_alert"]:
        report["campaign_briefs"] = campaign_briefs(day, rows, decisions, result)
    save_report(day, report)
    put_metrics(report)
    # Backfills of old days rebuild briefs but don't email them.
    report["alert_sent"] = notify and send_alert(day, report)
    return report


def lambda_handler(event, context):
    event = event or {}
    if "dates" in event:
        days = [date.fromisoformat(d) for d in event["dates"]]
    elif "date" in event:
        days = [date.fromisoformat(event["date"])]
    else:
        days = [datetime.now(timezone.utc).date() - timedelta(days=1)]
    # Only the scheduled run (no dates given) emails by default; pass "notify": true to email a backfill.
    notify = bool(event.get("notify", "date" not in event and "dates" not in event))
    summary = []
    for day in days:
        r = run_day(day, notify=notify)
        d = r["drift"]
        summary.append({"date": r["event_date"], "ip_days": r["ip_days"], "status": d["status"],
                        "psi": d["psi"], "level": d["level"], "new_pattern_alert": d["new_pattern_alert"],
                        "surges": [(s["group"], s.get("name"), s["ip_days"]) for s in d["surges"][:3]],
                        "briefs": len(r.get("campaign_briefs", [])), "alert_sent": r.get("alert_sent", False)})
    print(json.dumps(summary))
    return {"days": summary}
