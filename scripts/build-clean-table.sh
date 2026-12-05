#!/usr/bin/env bash
# Run the Glue curation job and verify that the resulting table has one row per
# unique GreyNoise session ID.

set -euo pipefail

REGION="${AWS_DEFAULT_REGION:-us-east-2}"
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
BUCKET="swarmwatch-dev-data-${ACCOUNT_ID}"
JOB_NAME="swarmwatch-dev-build-mcp-sessions"
DATABASE="swarmwatch_dev"
TABLE="mcp_sessions"
CRAWLER_NAME="swarmwatch-dev-mcp-sessions"
EXPECTED_SENSORS="${EXPECTED_SENSORS:-2}"

RUN_ID=$(aws glue start-job-run \
  --region "${REGION}" \
  --job-name "${JOB_NAME}" \
  --query JobRunId \
  --output text)
echo "Started Glue run ${RUN_ID}"

while true; do
  STATE=$(aws glue get-job-run \
    --region "${REGION}" \
    --job-name "${JOB_NAME}" \
    --run-id "${RUN_ID}" \
    --query JobRun.JobRunState \
    --output text)
  echo "Glue state: ${STATE}"
  case "${STATE}" in
    SUCCEEDED) break ;;
    FAILED|ERROR|STOPPED|TIMEOUT)
      aws glue get-job-run \
        --region "${REGION}" \
        --job-name "${JOB_NAME}" \
        --run-id "${RUN_ID}" \
        --query 'JobRun.{State:JobRunState,Error:ErrorMessage}' \
        --output json
      exit 1
      ;;
  esac
  sleep 15
done

aws glue start-crawler --region "${REGION}" --name "${CRAWLER_NAME}"
echo "Started crawler ${CRAWLER_NAME}"
while true; do
  CRAWLER_STATE=$(aws glue get-crawler \
    --region "${REGION}" \
    --name "${CRAWLER_NAME}" \
    --query Crawler.State \
    --output text)
  echo "Crawler state: ${CRAWLER_STATE}"
  if [ "${CRAWLER_STATE}" = "READY" ]; then
    CRAWLER_STATUS=$(aws glue get-crawler \
      --region "${REGION}" \
      --name "${CRAWLER_NAME}" \
      --query Crawler.LastCrawl.Status \
      --output text)
    if [ "${CRAWLER_STATUS}" != "SUCCEEDED" ]; then
      aws glue get-crawler \
        --region "${REGION}" \
        --name "${CRAWLER_NAME}" \
        --query Crawler.LastCrawl \
        --output json
      exit 1
    fi
    break
  fi
  sleep 10
done

QUERY="SELECT count(*) AS rows, count(DISTINCT session_id) AS unique_sessions, count(DISTINCT sensor_id) AS sensors, count(DISTINCT profile_id) AS profiles FROM ${DATABASE}.${TABLE}"
QUERY_ID=$(aws athena start-query-execution \
  --region "${REGION}" \
  --query-string "${QUERY}" \
  --query-execution-context "Database=${DATABASE}" \
  --result-configuration "OutputLocation=s3://${BUCKET}/artifacts/athena/results/" \
  --query QueryExecutionId \
  --output text)

while true; do
  QUERY_STATE=$(aws athena get-query-execution \
    --region "${REGION}" \
    --query-execution-id "${QUERY_ID}" \
    --query QueryExecution.Status.State \
    --output text)
  case "${QUERY_STATE}" in
    SUCCEEDED) break ;;
    FAILED|CANCELLED)
      aws athena get-query-execution \
        --region "${REGION}" \
        --query-execution-id "${QUERY_ID}" \
        --query QueryExecution.Status \
        --output json
      exit 1
      ;;
  esac
  sleep 3
done

aws athena get-query-results \
  --region "${REGION}" \
  --query-execution-id "${QUERY_ID}" \
  --output table

read -r ROWS UNIQUE_SESSIONS SENSORS PROFILES <<< "$(aws athena get-query-results \
  --region "${REGION}" \
  --query-execution-id "${QUERY_ID}" \
  --query 'ResultSet.Rows[1].Data[].VarCharValue' \
  --output text)"

if [ "${ROWS}" != "${UNIQUE_SESSIONS}" ] || [ "${SENSORS}" != "${EXPECTED_SENSORS}" ] || [ "${PROFILES}" != "1" ]; then
  echo "Clean-table validation failed: rows=${ROWS}, unique_sessions=${UNIQUE_SESSIONS}, sensors=${SENSORS}, profiles=${PROFILES}" >&2
  exit 1
fi

echo "Clean-table validation passed: ${ROWS} unique MCP sessions from ${SENSORS} sensors and one profile."

aws s3 cp "s3://${BUCKET}/state/curation/latest.json" -
