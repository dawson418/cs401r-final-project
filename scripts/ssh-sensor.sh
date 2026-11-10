#!/usr/bin/env bash
# ssh-sensor.sh [N]
# SSH into sensor host N (default 1) on the management port saved by
# install-sensor.sh. Before the installer runs, SSH is on port 22.

set -euo pipefail

ENV_DIR="infrastructure/environments/dev"
IDX="${1:-1}"
PORT_FILE=".secrets/mgmt-port-${IDX}"
PORT=22
[ -f "${PORT_FILE}" ] && PORT=$(tr -d '[:space:]' < "${PORT_FILE}")

IP=$(terraform -chdir="${ENV_DIR}" output -json sensor_public_ips | jq -r ".[$((IDX - 1))]")
install -m 600 .secrets/sensor.pem /tmp/sensor.pem
exec ssh -i /tmp/sensor.pem -p "${PORT}" -o StrictHostKeyChecking=accept-new \
  -o UserKnownHostsFile=/tmp/known_hosts "ubuntu@${IP}"
