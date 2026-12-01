#!/usr/bin/env bash
# Invoke the bounded-window ingest until its watermark reaches the current lag
# cutoff. Each invocation checkpoints every completed window, so this is safe
# to interrupt and resume.

set -euo pipefail

REGION="${AWS_DEFAULT_REGION:-us-east-2}"
FUNCTION_NAME="swarmwatch-dev-greynoise-ingest"
MAX_RUNS="${1:-40}"
RESPONSE=$(mktemp)
trap 'rm -f "${RESPONSE}"' EXIT

for ((run = 1; run <= MAX_RUNS; run++)); do
  echo "Catch-up invocation ${run}/${MAX_RUNS}"
  aws lambda invoke \
    --region "${REGION}" \
    --function-name "${FUNCTION_NAME}" \
    --payload '{}' \
    --cli-binary-format raw-in-base64-out \
    "${RESPONSE}" \
    --query '{StatusCode:StatusCode,FunctionError:FunctionError}' \
    --output json

  jq '{windows, records, start, end, caught_up}' "${RESPONSE}"
  if [ "$(jq -r '.caught_up // false' "${RESPONSE}")" = "true" ]; then
    echo "Ingest watermark is caught up."
    exit 0
  fi
done

echo "Stopped after ${MAX_RUNS} invocations before reaching the current cutoff."
exit 1
