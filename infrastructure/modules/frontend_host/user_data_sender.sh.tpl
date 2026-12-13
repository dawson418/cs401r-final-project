#!/bin/bash
# Traffic sender for the demo: a plain Linux machine with a realistic TTL. It only ever targets our own host.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y python3 curl nmap
# Ubuntu 24.04 has no awscli package; the AWS CLI comes from snap.
snap wait system seed.loaded
snap install aws-cli --classic
export PATH="$PATH:/snap/bin"

# The simulator and the gateway modules it imports (packaged by scripts/package-frontend.sh).
mkdir -p /opt/swarmwatch
aws s3 cp "s3://${artifact_bucket}/${artifact_key}" /opt/swarmwatch/frontend.tar.gz --region ${region}
tar -xzf /opt/swarmwatch/frontend.tar.gz -C /opt/swarmwatch
echo "net.ipv4.ip_default_ttl=${sender_ttl}" > /etc/sysctl.d/90-swarmwatch-sender.conf
sysctl --system

# Second source address, so the host sees two visitors of the same operating system.
IFACE=$(ip -o route get 1.1.1.1 | awk '{for (i = 1; i <= NF; i++) if ($i == "dev") print $(i + 1)}')
if ! ip -4 addr show dev "$IFACE" | grep -q " ${second_ip}/"; then   # the DHCP lease may already carry it
cat > /etc/netplan/60-swarmwatch-second-ip.yaml <<NETPLAN
network:
  version: 2
  ethernets:
    $IFACE:
      addresses: ["${second_ip}/${prefix}"]
NETPLAN
chmod 600 /etc/netplan/60-swarmwatch-second-ip.yaml
netplan apply
fi
