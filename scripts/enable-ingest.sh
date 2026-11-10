#!/usr/bin/env bash
# enable-ingest.sh
# Sets ingest_enabled = true in terraform.tfvars (so later applies keep it on),
# then the Makefile runs terraform apply.

set -euo pipefail

TFVARS="infrastructure/environments/dev/terraform.tfvars"
[ -f "${TFVARS}" ] || cp "${TFVARS}.example" "${TFVARS}"

if grep -q '^ingest_enabled' "${TFVARS}"; then
  sed -i.bak 's/^ingest_enabled.*/ingest_enabled          = true/' "${TFVARS}"
  rm -f "${TFVARS}.bak"
else
  echo 'ingest_enabled = true' >> "${TFVARS}"
fi
echo "ingest_enabled = true in ${TFVARS}"
