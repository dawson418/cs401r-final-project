#!/usr/bin/env bash
# set-greynoise-key.sh
# Stores your GreyNoise API key in the Secrets Manager secret that Terraform
# created. The key is read with hidden input and never written to Terraform
# state, Git, or shell history. Optional: export GREYNOISE_API_KEY to skip the prompt.

set -euo pipefail

ENV_DIR="infrastructure/environments/dev"
SECRET_ARN=$(terraform -chdir="${ENV_DIR}" output -raw greynoise_secret_arn)

KEY="${GREYNOISE_API_KEY:-}"
if [ -z "${KEY}" ]; then
  read -r -s -p "GreyNoise API key (hidden): " KEY
  echo
fi
[ -n "${KEY}" ] || { echo "Empty key."; exit 1; }

umask 077
TMP=$(mktemp)
trap 'rm -f "${TMP}"' EXIT
printf '%s' "${KEY}" > "${TMP}"
aws secretsmanager put-secret-value --secret-id "${SECRET_ARN}" \
  --secret-string "file://${TMP}" >/dev/null
echo "Stored the key in ${SECRET_ARN}"
echo "Next: make probe"
