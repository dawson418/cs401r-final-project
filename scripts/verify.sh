#!/usr/bin/env bash
# verify.sh: end-to-end health check. Safe to run any time; changes nothing
# except invoking the ingest Lambda once.

set -uo pipefail

ENV_DIR="infrastructure/environments/dev"
out() { terraform -chdir="${ENV_DIR}" output -raw "$1" 2>/dev/null; }

echo "== AWS identity =="
aws sts get-caller-identity --query '{Account:Account,Arn:Arn}' --output table

echo; echo "== Sensor hosts =="
IDS=$(terraform -chdir="${ENV_DIR}" output -json sensor_instance_ids | jq -r '.[]')
IPS=$(terraform -chdir="${ENV_DIR}" output -json sensor_public_ips | jq -r '.[]')
echo "Elastic IPs: ${IPS}"
# shellcheck disable=SC2086
aws ec2 describe-instances --instance-ids ${IDS} \
  --query 'Reservations[].Instances[].{Id:InstanceId,State:State.Name,Type:InstanceType,IP:PublicIpAddress}' \
  --output table

echo; echo "== API key secret =="
ARN=$(out greynoise_secret_arn)
if aws secretsmanager get-secret-value --secret-id "${ARN}" >/dev/null 2>&1; then
  echo "set"
else
  echo "NOT SET: run make set-key"
fi

echo; echo "== Ingest Lambda (one manual run) =="
FN=$(out ingest_function_name)
TMP=$(mktemp)
if aws lambda invoke --function-name "${FN}" --payload '{}' --cli-binary-format raw-in-base64-out "${TMP}" \
     --query '{Status:StatusCode,Error:FunctionError}' --output table; then
  jq . "${TMP}"
fi
rm -f "${TMP}"

echo; echo "== Collected data in S3 =="
BUCKET=$(out data_bucket_name)
aws s3 ls "s3://${BUCKET}/raw/greynoise/sessions/" --recursive --summarize --human-readable | tail -5
echo
echo "Per-run record counts: aws s3 ls s3://${BUCKET}/state/runs/"
