#!/usr/bin/env bash
# bootstrap-state.sh
# One-time setup: creates the S3 bucket and DynamoDB table used for Terraform
# remote state, then writes infrastructure/environments/dev/backend.tf (and
# terraform.tfvars if missing). Safe to re-run: every step checks first.
#
# Usage: make bootstrap     (or: bash scripts/bootstrap-state.sh inside the toolbox)
# Needs AWS credentials with permission to create S3 buckets and DynamoDB tables.

set -euo pipefail

AWS_REGION="${AWS_DEFAULT_REGION:-us-east-1}"
AWS_ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
STATE_BUCKET="swarmwatch-tfstate-${AWS_ACCOUNT_ID}"
LOCK_TABLE="swarmwatch-tfstate-lock"
ENV_DIR="infrastructure/environments/dev"

echo "==> Bootstrap: Terraform remote state"
echo "    Account : ${AWS_ACCOUNT_ID}"
echo "    Region  : ${AWS_REGION}"
echo "    Bucket  : ${STATE_BUCKET}"
echo "    Lock    : ${LOCK_TABLE}"

if aws s3api head-bucket --bucket "${STATE_BUCKET}" 2>/dev/null; then
  echo "[SKIP] bucket exists"
else
  echo "[CREATE] bucket"
  if [ "${AWS_REGION}" = "us-east-1" ]; then
    aws s3api create-bucket --bucket "${STATE_BUCKET}" --region "${AWS_REGION}" >/dev/null
  else
    aws s3api create-bucket --bucket "${STATE_BUCKET}" --region "${AWS_REGION}" \
      --create-bucket-configuration LocationConstraint="${AWS_REGION}" >/dev/null
  fi
fi

aws s3api put-bucket-versioning --bucket "${STATE_BUCKET}" \
  --versioning-configuration Status=Enabled
aws s3api put-public-access-block --bucket "${STATE_BUCKET}" \
  --public-access-block-configuration \
  "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
aws s3api put-bucket-encryption --bucket "${STATE_BUCKET}" \
  --server-side-encryption-configuration \
  '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
echo "[SET] versioning, public-access block, encryption"

if aws dynamodb describe-table --table-name "${LOCK_TABLE}" --region "${AWS_REGION}" >/dev/null 2>&1; then
  echo "[SKIP] lock table exists"
else
  echo "[CREATE] lock table"
  aws dynamodb create-table --table-name "${LOCK_TABLE}" \
    --attribute-definitions AttributeName=LockID,AttributeType=S \
    --key-schema AttributeName=LockID,KeyType=HASH \
    --billing-mode PAY_PER_REQUEST --region "${AWS_REGION}" >/dev/null
  aws dynamodb wait table-exists --table-name "${LOCK_TABLE}" --region "${AWS_REGION}"
fi

BACKEND_FILE="${ENV_DIR}/backend.tf"
if [ ! -f "${BACKEND_FILE}" ]; then
  cp "${BACKEND_FILE}.example" "${BACKEND_FILE}"
  echo "[COPY] ${BACKEND_FILE}"
fi
if grep -q "YOUR_ACCOUNT_ID" "${BACKEND_FILE}"; then
  sed -i.bak "s/YOUR_ACCOUNT_ID/${AWS_ACCOUNT_ID}/g" "${BACKEND_FILE}"
  rm -f "${BACKEND_FILE}.bak"
  echo "[PATCH] ${BACKEND_FILE} now points at ${STATE_BUCKET}"
fi

if [ ! -f "${ENV_DIR}/terraform.tfvars" ]; then
  cp "${ENV_DIR}/terraform.tfvars.example" "${ENV_DIR}/terraform.tfvars"
  echo "[COPY] ${ENV_DIR}/terraform.tfvars (edit budget_email, then make plan)"
fi

echo "==> Bootstrap complete."
