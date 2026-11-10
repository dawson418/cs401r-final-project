#!/bin/bash
# Minimal first-boot setup for a GreyNoise Swarm sensor host.
# Deliberately does NOT upgrade packages (a kernel upgrade could force a reboot
# and the sensor needs kernel >= 5.6; Ubuntu 24.04 ships 6.x) and does NOT start
# any listener on ports 80/443 (the GreyNoise installer aborts if they are busy).
set -euxo pipefail
export DEBIAN_FRONTEND=noninteractive

apt-get update -y
apt-get install -y ca-certificates curl

uname -r > /var/log/swarmwatch-kernel
date -u +%Y-%m-%dT%H:%M:%SZ > /var/log/swarmwatch-ready
