#!/usr/bin/env bash
# Run the attack scenario suite from the demo sender machine against OUR OWN demo host, over AWS Systems Manager.
# Never point it at anything else, and never at the GreyNoise sensors (it would contaminate the real data).
#
#   AWS_PROFILE=final_project bash scripts/run-demo-scenarios.sh            # all scenarios
#   AWS_PROFILE=final_project bash scripts/run-demo-scenarios.sh 1,2,3,7    # just these
#
# Prints the results table and saves the results JSON (no secrets, no addresses) to
#   ${OUT:-$HOME/swarmwatch-demo/scenario-results.json}
# which the dashboard reads: make dashboard-local ARGS="--source live --bucket <bucket> --scenario-results <that file>"
# The demo token is read on the sender from Secrets Manager into an environment variable; it is never printed or saved.
# Exit status is 1 when a scenario fails (scenario 6 is a known failure, see docs/07_frontend.md).

set -uo pipefail

REGION="${AWS_DEFAULT_REGION:-us-east-2}"
OUT="${OUT:-$HOME/swarmwatch-demo/scenario-results.json}"
SCENARIOS="${1:-}"
STAND_IN_ORG="${STAND_IN_ORG:-Censys, Inc.}"
SECRET="swarmwatch-dev-gateway-demo-token"

lookup() {  # instance field by Name tag
  aws ec2 describe-instances --region "${REGION}" --filters "Name=tag:Name,Values=swarmwatch-dev-$1" "Name=instance-state-name,Values=running" --query "$2" --output text
}
SENDER=$(lookup frontend-sender 'Reservations[].Instances[].InstanceId')
HOST_IP=$(lookup frontend-host 'Reservations[].Instances[].PublicIpAddress')
SOURCES=$(lookup frontend-sender 'Reservations[].Instances[].NetworkInterfaces[0].PrivateIpAddresses[].PrivateIpAddress' | tr '\t' ',')
if [ -z "${SENDER}" ] || [ -z "${HOST_IP}" ] || [ -z "${SOURCES}" ]; then
  echo "Could not find the running sender and host (are both machines up?)" >&2
  exit 2
fi

ONLY=""
if [ -n "${SCENARIOS}" ]; then ONLY="--scenarios ${SCENARIOS}"; fi
REMOTE='export PATH=$PATH:/snap/bin; DEMO_TOKEN=$(aws secretsmanager get-secret-value --region '"${REGION}"' --secret-id '"${SECRET}"' --query SecretString --output text); export DEMO_TOKEN; cd /opt/swarmwatch/src/simulator && python3 run_scenarios.py --base-url http://'"${HOST_IP}"':9001 --sources '"${SOURCES}"' --stand-in-org "'"${STAND_IN_ORG}"'" --knock-target '"${HOST_IP}"' --knock-wait 30 '"${ONLY}"' --out /tmp/scenario-results.json 2>&1'

run_remote() {  # $1 = command, $2 = seconds to wait; prints stdout, returns the remote status in $STATUS
  local params id i
  params=$(python3 -c 'import json,sys; print(json.dumps({"commands":[sys.argv[1]],"executionTimeout":["600"]}))' "$1")
  id=$(aws ssm send-command --region "${REGION}" --instance-ids "${SENDER}" --document-name AWS-RunShellScript --parameters "${params}" --query Command.CommandId --output text) || return 1
  for i in $(seq 1 $(($2 / 3))); do
    STATUS=$(aws ssm get-command-invocation --region "${REGION}" --command-id "${id}" --instance-id "${SENDER}" --query Status --output text 2>/dev/null)
    case "${STATUS}" in Success|Failed|Cancelled|TimedOut) break ;; esac
    sleep 3
  done
  aws ssm get-command-invocation --region "${REGION}" --command-id "${id}" --instance-id "${SENDER}" --query StandardOutputContent --output text
}

echo "Running the scenarios from the sender against our host ${HOST_IP} (takes about a minute)..."
run_remote "${REMOTE}" 450
SUITE_STATUS="${STATUS:-unknown}"

mkdir -p "$(dirname "${OUT}")"
run_remote 'cat /tmp/scenario-results.json' 60 > "${OUT}.tmp"
if python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "${OUT}.tmp" 2>/dev/null; then
  mv "${OUT}.tmp" "${OUT}"
  echo
  echo "Saved results to ${OUT}"
else
  rm -f "${OUT}.tmp"
  echo "Could not read the results file back from the sender." >&2
  exit 2
fi
[ "${SUITE_STATUS}" = "Success" ]
