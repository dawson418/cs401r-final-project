#!/bin/bash
# Installs and starts the SwarmWatch front end. Rendered by Terraform; no secrets are written here.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y python3 python3-boto3 nftables nginx
# Ubuntu 24.04 has no awscli package; the AWS CLI comes from snap.
snap wait system seed.loaded
snap install aws-cli --classic
export PATH="$PATH:/snap/bin"

useradd --system --home /opt/swarmwatch --shell /usr/sbin/nologin swarm || true
mkdir -p /opt/swarmwatch /etc/swarmwatch
aws s3 cp "s3://${artifact_bucket}/${artifact_key}" /opt/swarmwatch/frontend.tar.gz --region ${region}
tar -xzf /opt/swarmwatch/frontend.tar.gz -C /opt/swarmwatch
chown -R root:root /opt/swarmwatch

TOKEN=$(curl -s -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 60")
PRIVATE_IP=$(curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/local-ipv4)

# The demo bearer token is fetched into a root-only file; the service reads it, nothing prints it.
umask 077
# Stop here if the secret has no value yet (run `make set-demo-token`, then reboot this host), rather than
# starting a service whose token nobody knows.
DEMO_TOKEN_VALUE=$(aws secretsmanager get-secret-value --secret-id ${token_secret_arn} --region ${region} --query SecretString --output text) || {
  echo "The demo token secret has no value; run make set-demo-token and reboot." >&2
  exit 1
}
{
  echo "DEMO_TOKEN=$DEMO_TOKEN_VALUE"
  echo "SCORER=sagemaker"
  echo "ENDPOINT_NAME=${endpoint_name}"
  echo "TABLE_NAME=${table_name}"
  echo "AWS_DEFAULT_REGION=${region}"
} > /etc/swarmwatch/frontend.env
chown root:swarm /etc/swarmwatch/frontend.env
chmod 0640 /etc/swarmwatch/frontend.env

CAPS="CAP_NET_RAW"
if [ "${watch_mode}" = "enforce" ]; then CAPS="CAP_NET_RAW CAP_NET_ADMIN"; fi

cat > /etc/systemd/system/swarmwatch-frontend.service <<UNIT
[Unit]
Description=SwarmWatch front end (capture, scoring, demo MCP server)
After=network-online.target

[Service]
User=swarm
EnvironmentFile=/etc/swarmwatch/frontend.env
ExecStart=/usr/bin/python3 /opt/swarmwatch/src/frontend/frontend_server.py --behind-proxy --ports 8080 --local-ip $PRIVATE_IP --watch-mode ${watch_mode}
AmbientCapabilities=$CAPS
CapabilityBoundingSet=$CAPS
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT

# nginx is the public side; it forwards every request to the service above.
rm -f /etc/nginx/sites-enabled/default
cat > /etc/nginx/sites-available/swarmwatch <<'NGINX'
${nginx_conf}
NGINX
ln -sf /etc/nginx/sites-available/swarmwatch /etc/nginx/sites-enabled/swarmwatch
nginx -t

systemctl daemon-reload
systemctl enable --now swarmwatch-frontend
systemctl enable nginx
systemctl restart nginx
