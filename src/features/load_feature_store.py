"""Load a per-IP-per-day feature set (v1 or v3) into SageMaker Feature Store.

Reads the Parquet files written by scripts/build-ip-daily-features.sh from
s3://<data bucket>/features/ip_daily[_v3]/ and writes one Feature Store record per
row with PutRecord. Records go to both the online store (latest value per
ip_day_id) and the offline store (full history, used for training).

Re-running is safe: a record with the same ip_day_id and event_time overwrites
the online value and appends a duplicate row in the offline store, which
training queries resolve by taking the latest write per ip_day_id.

Usage:
    python src/features/load_feature_store.py [--version v1|v3] [--limit N] [--workers N]

AWS credentials come from the environment (AWS_PROFILE etc.).
"""

import argparse
import io
import math
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import boto3
import pyarrow.parquet as pq
from botocore.config import Config

REGION = "us-east-2"
FEATURE_SETS = {
    "v1": ("swarmwatch-dev-ip-daily", "features/ip_daily/"),
    "v3": ("swarmwatch-dev-ip-daily-v3", "features/ip_daily_v3/"),
}


def bucket_name(session):
    account = session.client("sts").get_caller_identity()["Account"]
    return f"swarmwatch-dev-data-{account}"


def read_feature_rows(s3, bucket, prefix):
    """Yield dict rows from every Parquet file under prefix.

    event_date is a Hive partition (event_date=YYYY-MM-DD/) rather than a
    column in the files, so it is recovered from the key.
    """
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            key = obj["Key"]
            if obj["Size"] == 0 or key.endswith("/"):
                continue
            event_date = None
            for part in key.split("/"):
                if part.startswith("event_date="):
                    event_date = part.split("=", 1)[1]
            body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            for row in pq.read_table(io.BytesIO(body)).to_pylist():
                if event_date is not None:
                    row["event_date"] = event_date
                yield row


def to_record(row):
    """Convert a row to Feature Store's [{FeatureName, ValueAsString}] form.

    Null values are omitted, which Feature Store stores as missing.
    """
    record = []
    for name, value in row.items():
        if value is None:
            continue
        if isinstance(value, float):
            if math.isnan(value):
                continue
            text = repr(value)
        elif isinstance(value, bool):
            text = str(int(value))
        else:
            text = str(value)
        record.append({"FeatureName": name, "ValueAsString": text})
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", choices=sorted(FEATURE_SETS), default="v1", help="feature set to load")
    parser.add_argument("--limit", type=int, default=None, help="load only the first N rows (smoke test)")
    parser.add_argument("--workers", type=int, default=32, help="parallel PutRecord threads")
    args = parser.parse_args()

    session = boto3.Session(region_name=REGION)
    retry = Config(retries={"max_attempts": 10, "mode": "adaptive"}, max_pool_connections=args.workers)
    s3 = session.client("s3")
    runtime = session.client("sagemaker-featurestore-runtime", config=retry)

    feature_group, prefix = FEATURE_SETS[args.version]
    bucket = bucket_name(session)
    rows = []
    for row in read_feature_rows(s3, bucket, prefix):
        rows.append(row)
        if args.limit is not None and len(rows) >= args.limit:
            break
    print(f"Read {len(rows)} feature rows from s3://{bucket}/{prefix}")

    def put(row):
        runtime.put_record(FeatureGroupName=feature_group, Record=to_record(row))

    started = time.time()
    done = failed = 0
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = [pool.submit(put, row) for row in rows]
        for future in as_completed(futures):
            try:
                future.result()
                done += 1
            except Exception as exc:  # report and keep going; summarized below
                failed += 1
                if failed <= 5:
                    print(f"PutRecord failed: {exc}", file=sys.stderr)
            if (done + failed) % 20000 == 0:
                print(f"  {done + failed}/{len(rows)} records ({time.time() - started:.0f}s)")

    print(f"Loaded {done} records into {feature_group} in {time.time() - started:.0f}s; {failed} failed")
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
