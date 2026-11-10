#!/usr/bin/env bash
# install-sensor.sh [N]
# Runs the GreyNoise Swarm install command on sensor host N (default 1).
#
# Why this is a script and not part of terraform apply: the install command
# comes from the GreyNoise Visualizer (Observe > Sensors > "I have a sensor
# ready") and embeds your personal API key, so it must never be committed or
# end up in Terraform state.
#
# The installer moves SSH to a non-standard port and drops this session. That
# is expected. Write down the port it prints (also on the Sensor Details page).
#
# Optional: export GREYNOISE_INSTALL_CMD to skip the prompt.

set -euo pipefail

ENV_DIR="infrastructure/environments/dev"
KEY_SRC=".secrets/sensor.pem"
IDX="${1:-1}"

[ -f "${KEY_SRC}" ] || { echo "No ${KEY_SRC}. Run make apply first."; exit 1; }
IP=$(terraform -chdir="${ENV_DIR}" output -json sensor_public_ips | jq -r ".[$((IDX - 1))]")
[ -n "${IP}" ] && [ "${IP}" != "null" ] || { echo "No sensor #${IDX} in terraform output."; exit 1; }

# Copy the key inside the container so ssh accepts its permissions even on a mounted volume.
install -m 600 "${KEY_SRC}" /tmp/sensor.pem
SSH=(ssh -i /tmp/sensor.pem -o StrictHostKeyChecking=accept-new
     -o UserKnownHostsFile=/tmp/known_hosts -o ConnectTimeout=10 -o ServerAliveInterval=15)

echo "==> Sensor #${IDX} at ${IP}: waiting for SSH"
for _ in $(seq 1 30); do
  if "${SSH[@]}" "ubuntu@${IP}" true 2>/dev/null; then break; fi
  sleep 10
done
"${SSH[@]}" "ubuntu@${IP}" true || { echo "SSH never came up; check the security group and instance state."; exit 1; }

echo "==> Waiting for first-boot setup (cloud-init)"
"${SSH[@]}" "ubuntu@${IP}" 'sudo cloud-init status --wait' || true
echo "    kernel: $("${SSH[@]}" "ubuntu@${IP}" 'uname -r')  (GreyNoise needs >= 5.6)"

CMD="${GREYNOISE_INSTALL_CMD:-}"
if [ -z "${CMD}" ]; then
  echo
  echo "Paste the install command from the GreyNoise Visualizer (input is hidden), then press Enter:"
  read -r -s CMD
  echo
fi
case "${CMD}" in
  *greynoise*) ;;
  *) echo "That does not look like a GreyNoise install command. Aborting."; exit 1 ;;
esac

mkdir -p .secrets
LOG=".secrets/install-sensor-${IDX}.log"
echo "==> Running installer (output also saved to ${LOG}, which is gitignored)"
echo "    The connection will drop when SSH moves to a new port. That is normal."
set +e
"${SSH[@]}" "ubuntu@${IP}" "${CMD}" 2>&1 | tee "${LOG}"
set -e

echo
read -r -p "SSH management port printed above (Enter to skip): " PORT || true
if [ -n "${PORT:-}" ]; then
  echo "${PORT}" > ".secrets/mgmt-port-${IDX}"
  echo "Saved. Use: make ssh-sensor"
fi
echo
echo "Next: in the GreyNoise Visualizer, assign a device profile to this sensor."
echo "      A new sensor runs the Default profile, which opens no ports and collects nothing."
