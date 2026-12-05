"""Build the deduplicated MCP session table from raw GreyNoise JSON Lines.

The raw ingest deliberately overlaps windows so late-arriving sessions are not
missed. GreyNoise can also return the same session more than once in a single
response. This job filters to the allowed MCP sensors, keeps one complete record for
each `_id`, and writes partitioned Parquet for Glue/Athena.
"""

import json
import re
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

import boto3
from awsglue.utils import getResolvedOptions
from pyspark.sql import SparkSession
from pyspark.sql import functions as F


ARGS = getResolvedOptions(
    sys.argv,
    [
        "JOB_NAME",
        "INPUT_PATH",
        "OUTPUT_PATH",
        "DATABASE_NAME",
        "TABLE_NAME",
        "MCP_SENSOR_IDS",
        "MCP_PROFILE_ID",
    ],
)


def runtime_argument(name, default="unknown"):
    """Read a Glue-provided reserved argument without registering it again."""
    flag = "--%s" % name
    try:
        return sys.argv[sys.argv.index(flag) + 1]
    except (ValueError, IndexError):
        return default


JOB_RUN_ID = runtime_argument("JOB_RUN_ID")


def quoted(name):
    return F.col("`%s`" % name.replace("`", "``"))


def safe_name(name):
    special = {
        "@timestamp": "event_timestamp_ms",
        "_id": "session_id",
        "sensor.id": "sensor_ids",
        "sensor.name": "sensor_names",
        "profile.id": "profile_ids",
        "profile.name": "profile_names",
        "workspace.id": "workspace_ids",
    }
    if name in special:
        return special[name]
    value = re.sub(r"[^A-Za-z0-9_]", "_", name).strip("_").lower()
    return value or "field"


spark = SparkSession.builder.appName(ARGS["JOB_NAME"]).enableHiveSupport().getOrCreate()
spark.conf.set("spark.sql.sources.partitionOverwriteMode", "static")
spark.conf.set("spark.sql.shuffle.partitions", "200")

raw = spark.read.option("mode", "PERMISSIVE").json(ARGS["INPUT_PATH"])

mcp_sensor_ids = json.loads(ARGS["MCP_SENSOR_IDS"])
if not isinstance(mcp_sensor_ids, list) or not mcp_sensor_ids:
    raise ValueError("MCP_SENSOR_IDS must be a non-empty JSON array")

sensor_condition = F.array_contains(quoted("sensor.id"), mcp_sensor_ids[0])
for sensor_id in mcp_sensor_ids[1:]:
    sensor_condition = sensor_condition | F.array_contains(quoted("sensor.id"), sensor_id)

mcp_condition = (
    sensor_condition
    & F.array_contains(quoted("profile.id"), ARGS["MCP_PROFILE_ID"])
    & quoted("_id").isNotNull()
)
mcp = raw.filter(mcp_condition)

# Session ID is GreyNoise's stable identity for a captured session. The API can
# repeat a session across overlapping windows and even within one response.
# dropDuplicates avoids the expensive global sort required by row_number while
# retaining the complete logical record as typed Parquet columns.
clean = mcp.dropDuplicates(["_id"])

# Dotted top-level names are awkward in Athena, so normalize them.
used = set()
for old_name in list(clean.columns):
    new_name = safe_name(old_name)
    if new_name in used:
        suffix = 2
        while "%s_%d" % (new_name, suffix) in used:
            suffix += 1
        new_name = "%s_%d" % (new_name, suffix)
    used.add(new_name)
    if new_name != old_name:
        clean = clean.withColumnRenamed(old_name, new_name)

clean = (
    clean.withColumn("sensor_id", F.element_at(F.col("sensor_ids"), 1))
    .withColumn("sensor_name", F.element_at(F.col("sensor_names"), 1))
    .withColumn("profile_id", F.element_at(F.col("profile_ids"), 1))
    .withColumn("profile_name", F.element_at(F.col("profile_names"), 1))
    .withColumn(
        "event_time",
        F.to_timestamp(F.from_unixtime(F.col("event_timestamp_ms") / F.lit(1000))),
    )
    .withColumn("event_date", F.to_date(F.col("event_time")))
    .withColumn("source_ip", F.col("source.ip"))
    .withColumn("source_port", F.col("source.port"))
    .withColumn("destination_ip", F.col("destination.ip"))
    .withColumn("destination_port", F.col("destination.port"))
    .withColumn("curated_at", F.current_timestamp())
)

database = ARGS["DATABASE_NAME"]
table = ARGS["TABLE_NAME"]
output_path = ARGS["OUTPUT_PATH"].rstrip("/") + "/"

(
    # Repartition by the physical table partition before writing. Without this,
    # every dedupe shuffle partition can emit a tiny file for every event date.
    clean.repartition(40, "event_date")
    .write.mode("overwrite")
    .format("parquet")
    .option("compression", "snappy")
    .partitionBy("event_date")
    .save(output_path)
)

metrics = {
    "job_name": ARGS["JOB_NAME"],
    "job_run_id": JOB_RUN_ID,
    "completed_at": datetime.now(timezone.utc).isoformat(),
    "input_path": ARGS["INPUT_PATH"],
    "output_path": output_path,
    "database": database,
    "table": table,
    "mcp_sensor_ids": mcp_sensor_ids,
    "mcp_profile_id": ARGS["MCP_PROFILE_ID"],
    "deduplication_key": "session_id",
    "validation": "Run the Athena uniqueness query after the Glue crawler completes.",
}

target = urlparse(output_path)
s3 = boto3.client("s3")
body = json.dumps(metrics, indent=2).encode("utf-8")
for key in (
    "state/curation/latest.json",
    "state/curation/runs/%s.json" % JOB_RUN_ID,
):
    s3.put_object(
        Bucket=target.netloc,
        Key=key,
        Body=body,
        ContentType="application/json",
        ServerSideEncryption="AES256",
    )

print(json.dumps(metrics, sort_keys=True))
