#!/usr/bin/env bash
# package-frontend.sh
# Packs the front-end code (src/frontend, the gateway modules it reuses and the attack simulator the sender runs) into one tar.gz and uploads it to the
# private data bucket, where the demo host downloads it when it starts. Tests, caches and local state are left out.
# The host and the sender each read exactly this one object (infrastructure/modules/frontend_host), so re-run this,
# then replace them (or restart the service) to pick up a change.

set -euo pipefail

ENV_DIR="infrastructure/environments/dev"
BUCKET=$(terraform -chdir="${ENV_DIR}" output -raw data_bucket_name 2>/dev/null || true)
KEY="artifacts/frontend/frontend.tar.gz"
BUCKET="${BUCKET:-${BUCKET_OVERRIDE:-}}"
if [ -z "${BUCKET}" ]; then
  echo "Could not read the data bucket name from Terraform outputs; set BUCKET_OVERRIDE=<name> and re-run." >&2
  exit 1
fi

STAGE=$(mktemp -d)
trap 'rm -rf "${STAGE}"' EXIT
mkdir -p "${STAGE}/src"
cp -R src/frontend src/gateway src/simulator "${STAGE}/src/"
find "${STAGE}" -name '__pycache__' -type d -prune -exec rm -rf {} +
rm -f "${STAGE}/src/frontend/offline_compare.py" "${STAGE}/src/frontend/pcap_compare.py"   # research-data checks, not for the hosts
COPYFILE_DISABLE=1 tar -czf "${STAGE}/frontend.tar.gz" -C "${STAGE}" src

aws s3 cp "${STAGE}/frontend.tar.gz" "s3://${BUCKET}/${KEY}"
echo "Uploaded s3://${BUCKET}/${KEY}"
