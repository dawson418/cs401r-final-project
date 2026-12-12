#!/usr/bin/env bash
# Build the per-source-IP-per-day feature table (feature set v1) from the curated
# MCP session table, then validate it.
#
# Full rebuild: drops swarmwatch_dev.ip_daily_features, clears its S3 prefix, and
# recreates it with Athena CTAS from src/features/ip_daily_features.sql.
# Output: Snappy Parquet under s3://<data bucket>/features/ip_daily/, partitioned
# by event_date. Run `make build-clean-table` first if the curated table is stale.

set -euo pipefail

REGION="${AWS_DEFAULT_REGION:-us-east-2}"
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
BUCKET="swarmwatch-dev-data-${ACCOUNT_ID}"
DATABASE="swarmwatch_dev"
# FEATURE_VERSION=v1 (default) or v2 selects the SQL, table, and S3 prefix.
FEATURE_VERSION="${FEATURE_VERSION:-v1}"
if [ "${FEATURE_VERSION}" = "v1" ]; then
  TABLE="ip_daily_features"
  PREFIX="features/ip_daily/"
  SQL_FILE="$(dirname "$0")/../src/features/ip_daily_features.sql"
else
  TABLE="ip_daily_features_${FEATURE_VERSION}"
  PREFIX="features/ip_daily_${FEATURE_VERSION}/"
  SQL_FILE="$(dirname "$0")/../src/features/ip_daily_features_${FEATURE_VERSION}.sql"
fi
RESULTS="s3://${BUCKET}/artifacts/athena/results/"

run_query() {
  local query_id state
  query_id=$(aws athena start-query-execution \
    --region "${REGION}" \
    --query-string "$1" \
    --query-execution-context "Database=${DATABASE}" \
    --result-configuration "OutputLocation=${RESULTS}" \
    --query QueryExecutionId \
    --output text)
  while true; do
    state=$(aws athena get-query-execution \
      --region "${REGION}" \
      --query-execution-id "${query_id}" \
      --query QueryExecution.Status.State \
      --output text)
    case "${state}" in
      SUCCEEDED) break ;;
      FAILED|CANCELLED)
        aws athena get-query-execution \
          --region "${REGION}" \
          --query-execution-id "${query_id}" \
          --query QueryExecution.Status \
          --output json >&2
        return 1
        ;;
    esac
    sleep 3
  done
  echo "${query_id}"
}

echo "Dropping ${DATABASE}.${TABLE} and clearing s3://${BUCKET}/${PREFIX}"
run_query "DROP TABLE IF EXISTS ${DATABASE}.${TABLE}" > /dev/null
aws s3 rm "s3://${BUCKET}/${PREFIX}" --recursive --region "${REGION}" --only-show-errors

echo "Building ${DATABASE}.${TABLE}"
CTAS="CREATE TABLE ${DATABASE}.${TABLE}
WITH (
  format = 'PARQUET',
  parquet_compression = 'SNAPPY',
  external_location = 's3://${BUCKET}/${PREFIX}',
  partitioned_by = ARRAY['event_date']
) AS
$(cat "${SQL_FILE}")"
run_query "${CTAS}" > /dev/null

echo "Validating"
VALIDATION="SELECT count(*), count(DISTINCT ip_day_id), count_if(source_ip IS NULL OR event_time IS NULL),
  count(DISTINCT source_ip), count(DISTINCT event_date)
FROM ${DATABASE}.${TABLE}"
QUERY_ID=$(run_query "${VALIDATION}")
read -r ROWS UNIQUE_KEYS NULL_KEYS IPS DAYS <<< "$(aws athena get-query-results \
  --region "${REGION}" \
  --query-execution-id "${QUERY_ID}" \
  --query 'ResultSet.Rows[1].Data[].VarCharValue' \
  --output text)"

if [ "${ROWS}" != "${UNIQUE_KEYS}" ] || [ "${NULL_KEYS}" != "0" ] || [ "${ROWS}" = "0" ]; then
  echo "Feature validation failed: rows=${ROWS}, unique_ip_days=${UNIQUE_KEYS}, null_keys=${NULL_KEYS}" >&2
  exit 1
fi

echo "Feature validation passed: ${ROWS} IP-day rows (${IPS} source IPs over ${DAYS} days), one row per ip_day_id, no null keys."
