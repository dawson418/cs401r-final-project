#!/usr/bin/env bash
# Read-only check before a demo. It changes nothing: it only asks AWS what state things are in.
#
#   AWS_PROFILE=final_project bash scripts/demo-preflight.sh
#
# Prints OK or CHECK for each item, then the manual steps (each of which does change something,
# so they are printed, not run). See docs/10_demo_script.md.

set -uo pipefail

REGION="${AWS_DEFAULT_REGION:-us-east-2}"
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text 2>/dev/null) || { echo "CHECK  no AWS credentials (set AWS_PROFILE)"; exit 1; }
BUCKET="swarmwatch-dev-data-${ACCOUNT_ID}"
MACHINE="arn:aws:states:${REGION}:${ACCOUNT_ID}:stateMachine:swarmwatch-dev-daily-refresh"
YESTERDAY=$(python3 -c 'from datetime import date, timedelta; print(date.today() - timedelta(days=1))')
PROBLEMS=0

ok() { echo "OK     $1"; }
check() { echo "CHECK  $1"; PROBLEMS=$((PROBLEMS + 1)); }

# 1. The nightly refresh: the two latest executions
RUN_LIST=$(aws stepfunctions list-executions --region "${REGION}" --state-machine-arn "${MACHINE}" --max-results 2 \
  --query 'executions[].[status,startDate]' --output text 2>/dev/null | tr '\t' ' ')
if [ -z "${RUN_LIST}" ]; then
  check "the nightly refresh has not run yet"
else
  while IFS= read -r RUN; do
    case "${RUN}" in SUCCEEDED*) ok "refresh ${RUN}" ;; *) check "refresh ${RUN}" ;; esac
  done <<< "${RUN_LIST}"
fi

# 2. Yesterday's monitoring report (it is written at 07:00 UTC)
if aws s3api head-object --bucket "${BUCKET}" --key "monitoring/daily/event_date=${YESTERDAY}/report.json" --region "${REGION}" >/dev/null 2>&1; then
  ok "monitoring report for ${YESTERDAY} exists"
else
  check "no monitoring report for ${YESTERDAY} yet"
fi

# 3. The scoring endpoint
STATUS=$(aws sagemaker describe-endpoint --endpoint-name swarmwatch-dev-threat --region "${REGION}" --query EndpointStatus --output text 2>/dev/null || echo missing)
if [ "${STATUS}" = "InService" ]; then ok "endpoint swarmwatch-dev-threat is InService"; else check "endpoint is ${STATUS}"; fi

# 4. The demo machines
for NAME in frontend-host frontend-sender; do
  STATE=$(aws ec2 describe-instances --region "${REGION}" --filters "Name=tag:Name,Values=swarmwatch-dev-${NAME}" \
    --query 'Reservations[].Instances[].State.Name' --output text 2>/dev/null)
  if [ "${STATE}" = "running" ]; then ok "${NAME} is running"; else check "${NAME} is '${STATE:-not found}'"; fi
done

# 5. The honeypot sensors keep collecting
COUNT=$(aws ec2 describe-instances --region "${REGION}" --filters "Name=tag:Name,Values=swarmwatch-dev-sensor-*" "Name=instance-state-name,Values=running" \
  --query 'length(Reservations[].Instances[])' --output text 2>/dev/null)
if [ "${COUNT}" = "2" ]; then ok "both honeypot sensors are running"; else check "${COUNT:-0} of 2 sensors running"; fi

# 6. Ingestion is current
MARK=$(aws s3 cp "s3://${BUCKET}/state/watermark.json" - --region "${REGION}" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["last_end"])' 2>/dev/null)
if [ -n "${MARK}" ]; then
  AGE=$(python3 -c 'import sys; from datetime import datetime, timezone; print(int((datetime.now(timezone.utc) - datetime.strptime(sys.argv[1], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)).total_seconds() // 60))' "${MARK}")
  if [ "${AGE}" -lt 60 ]; then ok "ingestion watermark is ${AGE} minutes old"; else check "ingestion watermark is ${AGE} minutes old (run make catch-up-ingest)"; fi
else
  check "could not read the ingestion watermark"
fi

echo
if [ "${PROBLEMS}" -eq 0 ]; then echo "All checks passed."; else echo "${PROBLEMS} item(s) to look at."; fi
cat <<EOF

Steps that change something (run them yourself, on purpose):
  Warm the scoring endpoint, about a minute before going live:
      python3 src/pipeline/deploy_endpoint.py --smoke-only
  Rebuild the December 12 monitoring report (first time only, it was made from a partial day):
      aws lambda invoke --function-name swarmwatch-dev-model-monitor --payload '{"dates":["2026-12-12"]}' --cli-binary-format raw-in-base64-out /dev/stdout
  Run the attack scenarios from the sender (see docs/10_demo_script.md) and start the dashboard:
      make dashboard-local ARGS="--source live --bucket ${BUCKET} --scenario-results <results.json>"
EOF
