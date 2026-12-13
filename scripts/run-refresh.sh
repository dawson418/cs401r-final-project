#!/usr/bin/env bash
# Start the nightly data refresh state machine now and print the execution ARN.
# Optional first argument: JSON input, for example '{"date":"2026-12-13"}' (the day to treat as
# "yesterday") or '{"from":"2026-12-01"}' (first day to load into the Feature Store).
# The run rebuilds the curated table and the feature table, so run it only on purpose.

set -euo pipefail

REGION="${AWS_DEFAULT_REGION:-us-east-2}"
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
INPUT="${1:-}"
if [ -z "${INPUT}" ]; then
  INPUT='{}'
fi

aws stepfunctions start-execution \
  --region "${REGION}" \
  --state-machine-arn "arn:aws:states:${REGION}:${ACCOUNT_ID}:stateMachine:swarmwatch-dev-daily-refresh" \
  --input "${INPUT}" \
  --query executionArn --output text
