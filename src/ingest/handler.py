"""GreyNoise sessions -> S3 ingest Lambda.

Runs on an EventBridge schedule. Each run:
  1. reads the GreyNoise API key from Secrets Manager,
  2. reads the last-ingested watermark from s3://<bucket>/state/watermark.json,
  3. processes one or more bounded time windows from the watermark toward now,
  4. pages through GET /v3/sessions for each window,
  5. writes records as gzipped JSON Lines under raw/greynoise/sessions/dt=/hh=/,
  6. checkpoints the watermark after every complete window.

Design notes
  * The GreyNoise response schema is not documented, so records are stored
    exactly as returned. The first non-empty run also saves one record to
    state/schema_sample.json so the real schema can be inspected.
  * Windows overlap on purpose (OVERLAP_MINUTES) so sessions that were still
    open at the previous cut-off are not missed. Downstream code must de-duplicate
    on the session `_id` field.
  * Windows are bounded by WINDOW_MINUTES. A transient failure loses at most
    the current window; earlier windows in the same invocation are already
    checkpointed.
  * If MAX_PAGES is hit the window is rejected and the watermark does not
    advance. This intentionally prefers a retry over silent data loss.
  * Manual backfill: invoke with {"start_time": "...Z", "end_time": "...Z"}.
    A manual window does not move the watermark.

Only the standard library plus boto3 (bundled in the Lambda runtime) is used,
so Terraform can zip this directory with no build step.
"""

import gzip
import json
import logging
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)

ISO_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
STATE_KEY = "state/watermark.json"
SCHEMA_SAMPLE_KEY = "state/schema_sample.json"
RETRYABLE_STATUS = (429, 500, 502, 503, 504)


# ── small helpers ────────────────────────────────────────────────────────────
def iso(dt):
    return dt.astimezone(timezone.utc).strftime(ISO_FORMAT)


def parse_iso(value):
    return datetime.strptime(value, ISO_FORMAT).replace(tzinfo=timezone.utc)


def load_config(env=None):
    env = os.environ if env is None else env
    return {
        "secret_arn": env["SECRET_ARN"],
        "bucket": env["BUCKET"],
        "s3_prefix": env.get("S3_PREFIX", "raw/greynoise/sessions").strip("/"),
        "api_base": env.get("API_BASE", "https://api.greynoise.io").rstrip("/"),
        "api_key_header": env.get("API_KEY_HEADER", "key"),
        "scope": env.get("SCOPE", "workspace"),
        "query": env.get("QUERY", ""),
        "page_size": int(env.get("PAGE_SIZE", "100")),
        "max_pages": int(env.get("MAX_PAGES", "150")),
        "lookback_minutes": int(env.get("LOOKBACK_MINUTES", "1440")),
        "overlap_minutes": int(env.get("OVERLAP_MINUTES", "10")),
        "lag_minutes": int(env.get("LAG_MINUTES", "2")),
        "window_minutes": int(env.get("WINDOW_MINUTES", "60")),
        "max_windows_per_run": int(env.get("MAX_WINDOWS_PER_RUN", "6")),
    }


def extract_records(payload):
    """Return the list of session records from a /v3/sessions response.

    The response shape is undocumented, so accept a bare list, a known wrapper
    key, or fall back to the first list-valued field.
    """
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("sessions", "data", "results", "items", "hits"):
            value = payload.get(key)
            if isinstance(value, list):
                return value
        for value in payload.values():
            if isinstance(value, list):
                return value
    return []


def compute_window(
    now,
    last_end,
    lookback_minutes,
    overlap_minutes,
    lag_minutes,
    window_minutes=60,
):
    """Return the next bounded (start, end) window.

    The first run begins at the configured lookback. Later runs move forward
    from the last completed end time, with a deliberate overlap. `end` never
    passes the ingestion lag cutoff.
    """
    cutoff = now - timedelta(minutes=lag_minutes)
    if last_end is None:
        start = cutoff - timedelta(minutes=lookback_minutes)
        end = min(start + timedelta(minutes=window_minutes), cutoff)
    else:
        start = last_end - timedelta(minutes=overlap_minutes)
        end = min(last_end + timedelta(minutes=window_minutes), cutoff)
    if start >= end:
        start = end - timedelta(minutes=1)
    return start, end


def parse_api_key(secret_string):
    """Accept a raw key or JSON like {"api_key": "..."}."""
    text = (secret_string or "").strip()
    if not text:
        raise ValueError("GreyNoise secret is empty; run `make set-key`")
    try:
        parsed = json.loads(text)
    except ValueError:
        return text
    if isinstance(parsed, dict):
        for name in ("api_key", "key", "apiKey"):
            if parsed.get(name):
                return str(parsed[name]).strip()
        raise ValueError("secret JSON has no api_key field")
    return text


# ── GreyNoise HTTP ───────────────────────────────────────────────────────────
def http_get_json(url, headers, retries=4, sleep=time.sleep):
    """GET url and decode JSON, retrying rate limits and 5xx with backoff."""
    for attempt in range(retries):
        request = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            if err.code in RETRYABLE_STATUS and attempt < retries - 1:
                wait = 2 * (2 ** attempt)
                LOG.warning("GreyNoise HTTP %s, retrying in %ss", err.code, wait)
                sleep(wait)
                continue
            snippet = err.read()[:300].decode("utf-8", "replace")
            raise RuntimeError("GreyNoise HTTP %s: %s" % (err.code, snippet)) from err
    raise RuntimeError("GreyNoise request failed after %d attempts" % retries)


def fetch_sessions(get, cfg, headers, start, end):
    """Page through /v3/sessions. Returns (records, pages, capped)."""
    records, pages = [], 0
    for page in range(1, cfg["max_pages"] + 1):
        params = {
            "start_time": iso(start),
            "end_time": iso(end),
            "scope": cfg["scope"],
            "page": page,
            "page_size": cfg["page_size"],
            "sort_desc": "false",
        }
        if cfg["query"]:
            params["query"] = cfg["query"]
        url = "%s/v3/sessions?%s" % (cfg["api_base"], urllib.parse.urlencode(params))
        batch = extract_records(get(url, headers))
        pages += 1
        records.extend(batch)
        if len(batch) < cfg["page_size"]:
            return records, pages, False
    return records, pages, True


# ── S3 helpers ───────────────────────────────────────────────────────────────
def _is_missing(exc):
    code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
    return code in ("NoSuchKey", "404", "NotFound")


def read_json(s3, bucket, key):
    try:
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    except Exception as exc:  # botocore ClientError in AWS; fakes in tests
        if _is_missing(exc):
            return None
        raise
    return json.loads(body.decode("utf-8"))


def write_json(s3, bucket, key, obj):
    s3.put_object(
        Bucket=bucket,
        Key=key,
        Body=json.dumps(obj, indent=2, default=str).encode("utf-8"),
        ContentType="application/json",
    )


def write_jsonl_gz(s3, bucket, key, records):
    lines = "\n".join(json.dumps(r, separators=(",", ":")) for r in records) + "\n"
    s3.put_object(
        Bucket=bucket,
        Key=key,
        Body=gzip.compress(lines.encode("utf-8")),
        ContentType="application/x-ndjson",
        ContentEncoding="gzip",
    )


# ── orchestration ────────────────────────────────────────────────────────────
def process_window(cfg, s3, get, headers, start, end, now, manual=False):
    """Fetch and persist one complete API window."""
    records, pages, capped = fetch_sessions(get, cfg, headers, start, end)
    if capped:
        LOG.error(
            "MAX_PAGES reached (%d pages) for %s to %s; watermark unchanged",
            pages,
            iso(start),
            iso(end),
        )
        raise RuntimeError(
            "GreyNoise window reached MAX_PAGES; shorten WINDOW_MINUTES or raise MAX_PAGES"
        )

    run_id = "%s_%s" % (now.strftime("%Y%m%dT%H%M%SZ"), uuid.uuid4().hex[:8])
    data_key = None
    if records:
        data_key = "%s/dt=%s/hh=%s/sessions_%s.jsonl.gz" % (
            cfg["s3_prefix"], end.strftime("%Y-%m-%d"), end.strftime("%H"), run_id,
        )
        write_jsonl_gz(s3, cfg["bucket"], data_key, records)
        if read_json(s3, cfg["bucket"], SCHEMA_SAMPLE_KEY) is None:
            write_json(s3, cfg["bucket"], SCHEMA_SAMPLE_KEY, records[0])

    summary = {
        "run_id": run_id,
        "start": iso(start),
        "end": iso(end),
        "records": len(records),
        "pages": pages,
        "capped": False,
        "manual": manual,
        "data_key": data_key,
    }
    write_json(s3, cfg["bucket"], "state/runs/%s.json" % run_id, summary)
    LOG.info("ingest summary: %s", json.dumps(summary))
    return summary


def run(event, cfg, s3, secrets, get=http_get_json, now=None):
    now = now or datetime.now(timezone.utc)
    api_key = parse_api_key(
        secrets.get_secret_value(SecretId=cfg["secret_arn"]).get("SecretString")
    )
    headers = {cfg["api_key_header"]: api_key, "Accept": "application/json"}

    manual = bool(event.get("start_time") and event.get("end_time"))
    if manual:
        start, end = parse_iso(event["start_time"]), parse_iso(event["end_time"])
        return process_window(cfg, s3, get, headers, start, end, now, manual=True)

    state = read_json(s3, cfg["bucket"], STATE_KEY) or {}
    last_end = parse_iso(state["last_end"]) if state.get("last_end") else None
    cutoff = now - timedelta(minutes=cfg["lag_minutes"])
    summaries = []

    for _ in range(cfg["max_windows_per_run"]):
        if last_end is not None and last_end >= cutoff:
            break
        start, end = compute_window(
            now,
            last_end,
            cfg["lookback_minutes"],
            cfg["overlap_minutes"],
            cfg["lag_minutes"],
            cfg["window_minutes"],
        )
        summary = process_window(cfg, s3, get, headers, start, end, now)
        summaries.append(summary)
        write_json(
            s3,
            cfg["bucket"],
            STATE_KEY,
            {"last_end": iso(end), "updated": iso(now)},
        )
        last_end = end

    return {
        "windows": len(summaries),
        "records": sum(item["records"] for item in summaries),
        "start": summaries[0]["start"] if summaries else None,
        "end": summaries[-1]["end"] if summaries else iso(last_end) if last_end else None,
        "caught_up": bool(last_end and last_end >= cutoff),
        "summaries": summaries,
    }


def lambda_handler(event, context):
    import boto3  # imported here so unit tests do not need boto3

    cfg = load_config()
    return run(event or {}, cfg, boto3.client("s3"), boto3.client("secretsmanager"))
