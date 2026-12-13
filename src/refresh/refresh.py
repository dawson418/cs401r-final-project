"""Daily data refresh (docs/SPLIT.md task D2): the steps of the nightly state machine that are not Glue.

One Lambda, one action per state-machine step (event = {"action": "<name>", ...}):

  check_ingest       the ingestion watermark must cover all of yesterday, or the day would be built half empty
  validate_curated   the curated table has one row per session, the two allowlisted sensors, one MCP profile,
                     and data through yesterday (the same checks as `make build-clean-table`)
  build_features     drop and rebuild swarmwatch_dev.ip_daily_features_v3 with Athena CTAS from the packaged SQL
  validate_features  one row per ip_day_id, no null keys, and yesterday present (as scripts/build-ip-daily-features.sh)
  load_feature_store put the recent days' rows into the v3 Feature Store group (online and offline stores)

The Glue curation job and its crawler run in between, as Step Functions service integrations
(infrastructure/modules/daily_refresh). Every step raises on a failed check, which fails the execution
and sends one alert.

Feature Store loading is incremental. State lives in s3://<bucket>/state/feature_refresh.json
({"loaded_through": "YYYY-MM-DD"}); a run loads from the day before that through yesterday, so a missed night
is caught up and the last loaded day is refreshed once more. A record is written with its own event_time (the
IP's last activity), which the online store uses to keep the newest version, and the offline store appends.
Nothing here writes to the raw layer.

Event fields (all optional): "date" (treat this as yesterday), "from" (first day to load).
"""

import csv
import io
import json
import logging
import os
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import boto3
from botocore.config import Config

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)

BUCKET = os.environ.get("BUCKET", "")
DATABASE = os.environ.get("DATABASE", "swarmwatch_dev")
CURATED_TABLE = os.environ.get("CURATED_TABLE", "mcp_sessions")
FEATURE_TABLE = os.environ.get("FEATURE_TABLE", "ip_daily_features_v3")
FEATURE_PREFIX = os.environ.get("FEATURE_PREFIX", "features/ip_daily_v3/")
FEATURE_GROUP = os.environ.get("FEATURE_GROUP", "swarmwatch-dev-ip-daily-v3")
ATHENA_OUTPUT = os.environ.get("ATHENA_OUTPUT", "")
EXPECTED_SENSORS = int(os.environ.get("EXPECTED_SENSORS", "2"))
WATERMARK_KEY = "state/watermark.json"
STATE_KEY = "state/feature_refresh.json"
FIRST_RUN_DAYS = 3
MAX_LOAD_DAYS = 14
LOAD_WORKERS = int(os.environ.get("LOAD_WORKERS", "16"))
QUERY_TIMEOUT_S = 600
SQL_NAME = "ip_daily_features_v3.sql"

_clients = {}


def client(name):
    if name not in _clients:
        config = Config(retries={"max_attempts": 10, "mode": "adaptive"}, max_pool_connections=LOAD_WORKERS * 2)
        _clients[name] = boto3.client(name, config=config)
    return _clients[name]


class RefreshError(Exception):
    """A check failed; the message says which."""


class IngestLagging(RefreshError):
    pass


# ── time ─────────────────────────────────────────────────────────────────────
def yesterday(event, now=None):
    if event.get("date"):
        return date.fromisoformat(event["date"])
    now = now or datetime.now(timezone.utc)
    return now.date() - timedelta(days=1)


# ── Athena ───────────────────────────────────────────────────────────────────
def run_query(sql, wait_s=QUERY_TIMEOUT_S, athena=None, sleep=time.sleep):
    athena = athena or client("athena")
    qid = athena.start_query_execution(QueryString=sql, QueryExecutionContext={"Database": DATABASE},
                                       ResultConfiguration={"OutputLocation": ATHENA_OUTPUT})["QueryExecutionId"]
    waited = 0
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] == "SUCCEEDED":
            return qid
        if status["State"] in ("FAILED", "CANCELLED"):
            raise RefreshError(f"Athena query {status['State']}: {status.get('StateChangeReason', '')[:300]}")
        if waited >= wait_s:
            raise RefreshError("Athena query timed out")
        sleep(3)
        waited += 3


def query_rows(sql, s3=None, athena=None, sleep=time.sleep):
    """Run a query and return its rows as dicts of strings (blank = null), reading Athena's CSV result."""
    s3 = s3 or client("s3")
    qid = run_query(sql, athena=athena, sleep=sleep)
    bucket, key = ATHENA_OUTPUT.replace("s3://", "").split("/", 1)
    body = s3.get_object(Bucket=bucket, Key=f"{key.rstrip('/')}/{qid}.csv")["Body"].read().decode("utf-8")
    return list(csv.DictReader(io.StringIO(body)))


# ── steps ────────────────────────────────────────────────────────────────────
def check_ingest(event, now=None, s3=None):
    """Yesterday must be fully ingested: the watermark has to have passed the start of today (UTC)."""
    now = now or datetime.now(timezone.utc)
    s3 = s3 or client("s3")
    mark = json.loads(s3.get_object(Bucket=BUCKET, Key=WATERMARK_KEY)["Body"].read())["last_end"]
    last_end = datetime.strptime(mark, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    day = yesterday(event, now)
    need = datetime.combine(day + timedelta(days=1), datetime.min.time(), timezone.utc)
    if last_end < need:
        raise IngestLagging(f"ingestion watermark {mark} has not passed the end of {day}; run `make catch-up-ingest`")
    return {"day": day.isoformat(), "watermark": mark}


def validate_curated(event, **kw):
    day = yesterday(event).isoformat()
    row = query_rows(f"SELECT count(*) AS rows, count(DISTINCT session_id) AS sessions, count(DISTINCT sensor_id) AS sensors, "
                     f"count(DISTINCT profile_id) AS profiles, max(event_date) AS latest FROM {DATABASE}.{CURATED_TABLE}", **kw)[0]
    rows, sessions, sensors, profiles = (int(row[k]) for k in ("rows", "sessions", "sensors", "profiles"))
    problems = []
    if rows != sessions:
        problems.append(f"{rows} rows but {sessions} distinct session ids")
    if sensors != EXPECTED_SENSORS:
        problems.append(f"{sensors} sensors, expected {EXPECTED_SENSORS}")
    if profiles != 1:
        problems.append(f"{profiles} profiles, expected 1")
    if row["latest"] < day:
        problems.append(f"newest curated day is {row['latest']}, expected {day}")
    if problems:
        raise RefreshError("curated table failed validation: " + "; ".join(problems))
    return {"rows": rows, "sensors": sensors, "latest": row["latest"]}


def feature_sql():
    for candidate in (Path(__file__).parent / SQL_NAME, Path(__file__).parent.parent / "features" / SQL_NAME):
        if candidate.exists():
            return candidate.read_text()
    raise RefreshError(f"{SQL_NAME} is not packaged with this function")


def clear_prefix(prefix, s3=None):
    """Delete every object under the feature table's prefix (CTAS needs an empty location)."""
    if prefix != "features/ip_daily_v3/":
        raise RefreshError(f"refusing to clear unexpected prefix {prefix!r}")
    s3 = s3 or client("s3")
    removed = 0
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=BUCKET, Prefix=prefix):
        keys = [{"Key": obj["Key"]} for obj in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=BUCKET, Delete={"Objects": keys, "Quiet": True})
            removed += len(keys)
    return removed


def build_features(event, **kw):
    run_query(f"DROP TABLE IF EXISTS {DATABASE}.{FEATURE_TABLE}")
    removed = clear_prefix(FEATURE_PREFIX)
    run_query(f"CREATE TABLE {DATABASE}.{FEATURE_TABLE} WITH (format = 'PARQUET', parquet_compression = 'SNAPPY', "
              f"external_location = 's3://{BUCKET}/{FEATURE_PREFIX}', partitioned_by = ARRAY['event_date']) AS\n{feature_sql()}")
    return {"cleared_objects": removed}


def validate_features(event, **kw):
    day = yesterday(event).isoformat()
    row = query_rows(f"SELECT count(*) AS rows, count(DISTINCT ip_day_id) AS ids, count_if(source_ip IS NULL OR event_time IS NULL) AS nulls, "
                     f"max(event_date) AS latest, count_if(event_date = '{day}') AS yesterday_rows FROM {DATABASE}.{FEATURE_TABLE}", **kw)[0]
    rows, ids, nulls, yesterday_rows = int(row["rows"]), int(row["ids"]), int(row["nulls"]), int(row["yesterday_rows"])
    problems = []
    if rows == 0:
        problems.append("the table is empty")
    if rows != ids:
        problems.append(f"{rows} rows but {ids} distinct ip_day_id values")
    if nulls:
        problems.append(f"{nulls} rows with a null key")
    if yesterday_rows == 0:
        problems.append(f"no rows for {day}")
    if problems:
        raise RefreshError("feature table failed validation: " + "; ".join(problems))
    return {"rows": rows, "latest": row["latest"], "yesterday_rows": yesterday_rows}


# ── Feature Store ────────────────────────────────────────────────────────────
def to_record(row):
    """Athena CSV row -> Feature Store record. Blank means missing; scientific notation is made plain."""
    record = []
    for name, text in row.items():
        if text is None or text == "":
            continue
        if "E" in text or "e" in text:
            try:
                text = repr(float(text))
            except ValueError:
                pass
        record.append({"FeatureName": name, "ValueAsString": text})
    return record


def load_state(s3=None):
    s3 = s3 or client("s3")
    try:
        return json.loads(s3.get_object(Bucket=BUCKET, Key=STATE_KEY)["Body"].read())
    except s3.exceptions.NoSuchKey:
        return {}


def days_to_load(event, state, last_day):
    if event.get("from"):
        first = date.fromisoformat(event["from"])
    elif state.get("loaded_through"):
        first = date.fromisoformat(state["loaded_through"]) - timedelta(days=1)
    else:
        first = last_day - timedelta(days=FIRST_RUN_DAYS - 1)
    first = max(first, last_day - timedelta(days=MAX_LOAD_DAYS - 1))
    return [first + timedelta(days=i) for i in range((last_day - first).days + 1)]


def put_rows(rows, runtime=None, workers=LOAD_WORKERS):
    runtime = runtime or client("sagemaker-featurestore-runtime")
    failures = []

    def put(row):
        try:
            runtime.put_record(FeatureGroupName=FEATURE_GROUP, Record=to_record(row))
            return True
        except Exception as exc:  # collect and report below
            failures.append(f"{type(exc).__name__}: {exc}"[:200])
            return False

    with ThreadPoolExecutor(max_workers=workers) as pool:
        done = sum(pool.map(put, rows))
    return done, failures


def load_feature_store(event, s3=None, runtime=None, **kw):
    last_day = yesterday(event)
    s3 = s3 or client("s3")
    state = load_state(s3)
    loaded, per_day = 0, {}
    for day in days_to_load(event, state, last_day):
        rows = query_rows(f"SELECT * FROM {DATABASE}.{FEATURE_TABLE} WHERE event_date = '{day.isoformat()}'", s3=s3, **kw)
        done, failures = put_rows(rows, runtime)
        if failures:
            raise RefreshError(f"{len(failures)} of {len(rows)} records for {day} failed to load; first: {failures[0]}")
        per_day[day.isoformat()] = done
        loaded += done
    s3.put_object(Bucket=BUCKET, Key=STATE_KEY, ContentType="application/json",
                  Body=json.dumps({"loaded_through": last_day.isoformat(), "updated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                   "records": loaded}).encode())
    return {"loaded_through": last_day.isoformat(), "records": loaded, "per_day": per_day}


ACTIONS = {
    "check_ingest": check_ingest,
    "validate_curated": validate_curated,
    "build_features": build_features,
    "validate_features": validate_features,
    "load_feature_store": load_feature_store,
}


def lambda_handler(event, context=None):
    action = event.get("action")
    if action not in ACTIONS:
        raise RefreshError(f"unknown action {action!r}")
    LOG.info("refresh step %s", action)
    result = ACTIONS[action](event)
    LOG.info("refresh step %s ok: %s", action, json.dumps(result))
    return result
