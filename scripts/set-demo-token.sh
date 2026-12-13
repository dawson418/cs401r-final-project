#!/usr/bin/env bash
# set-demo-token.sh
# Generates a random bearer token for the demo MCP server, stores it in the Secrets Manager
# secret that Terraform created, and saves a copy to .secrets/demo-token (git-ignored, mode 600)
# so the scenario suite and your MCP client can read it. The token is never printed.

set -euo pipefail

ENV_DIR="infrastructure/environments/dev"
SECRET_NAME=$(terraform -chdir="${ENV_DIR}" output -raw gateway_token_secret_name)

umask 077
mkdir -p .secrets
TOKEN=$(openssl rand -base64 33 | tr -d '\n=+/' | cut -c1-40)
printf '%s' "${TOKEN}" > .secrets/demo-token
aws secretsmanager put-secret-value --secret-id "${SECRET_NAME}" \
  --secret-string "file://.secrets/demo-token" >/dev/null
echo "Stored a new demo token in ${SECRET_NAME} and in .secrets/demo-token"
echo "Warm Lambdas cache the old token; a new one applies after about 15 minutes or on the next deploy."
