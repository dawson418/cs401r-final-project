# Demo front-end host and traffic sender (docs/07_frontend.md).
#
# nginx is the public reverse proxy. Behind it, one service runs the capture, the row builder and the demo MCP
# server, so the model is scored on the TTL, TCP values and connection behavior this machine actually sees.
# API Gateway cannot show those.
#
# Security posture:
#   * its own VPC, separate from the GreyNoise sensors and from the SageMaker network;
#   * inbound only from the sender (and any CIDRs added on purpose); no SSH, shells go through SSM Session Manager;
#   * the instance role can invoke one endpoint, use one table, read one secret and one code object, and nothing
#     else, so a compromised host cannot reach the data lake;
#   * IMDSv2 required, encrypted volumes;
#   * the service runs as an unprivileged user with CAP_NET_RAW only (plus CAP_NET_ADMIN in enforce mode).

terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
  }
}

data "aws_ssm_parameter" "ubuntu_ami" {
  name = var.ami_ssm_parameter
}

data "aws_region" "current" {}

locals {
  name = "${var.project}-${var.environment}"

  # Fixed addresses on the sender so its start-up script can add the second one (AWS reserves .0 to .3).
  sender_primary_ip = cidrhost(var.sender_vpc_cidr, 10)
  sender_second_ip  = cidrhost(var.sender_vpc_cidr, 11)
}

# ── networks ────────────────────────────────────────────────────────────────
resource "aws_vpc" "host" {
  cidr_block           = var.host_vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name = "${local.name}-frontend-host"
  }
}

resource "aws_internet_gateway" "host" {
  vpc_id = aws_vpc.host.id

  tags = {
    Name = "${local.name}-frontend-host"
  }
}

resource "aws_subnet" "host" {
  vpc_id                  = aws_vpc.host.id
  cidr_block              = var.host_vpc_cidr
  availability_zone       = var.availability_zone
  map_public_ip_on_launch = false

  tags = {
    Name = "${local.name}-frontend-host"
  }
}

resource "aws_route_table" "host" {
  vpc_id = aws_vpc.host.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.host.id
  }
}

resource "aws_route_table_association" "host" {
  subnet_id      = aws_subnet.host.id
  route_table_id = aws_route_table.host.id
}

resource "aws_vpc" "sender" {
  cidr_block           = var.sender_vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name = "${local.name}-frontend-sender"
  }
}

resource "aws_internet_gateway" "sender" {
  vpc_id = aws_vpc.sender.id

  tags = {
    Name = "${local.name}-frontend-sender"
  }
}

resource "aws_subnet" "sender" {
  vpc_id                  = aws_vpc.sender.id
  cidr_block              = var.sender_vpc_cidr
  availability_zone       = var.availability_zone
  map_public_ip_on_launch = false

  tags = {
    Name = "${local.name}-frontend-sender"
  }
}

resource "aws_route_table" "sender" {
  vpc_id = aws_vpc.sender.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.sender.id
  }
}

resource "aws_route_table_association" "sender" {
  subnet_id      = aws_subnet.sender.id
  route_table_id = aws_route_table.sender.id
}

# ── security groups ─────────────────────────────────────────────────────────
resource "aws_security_group" "host" {
  name        = "${local.name}-frontend-host"
  description = "Demo front end: all ports from the sender (and any CIDRs added on purpose), nothing else"
  vpc_id      = aws_vpc.host.id

  tags = {
    Name = "${local.name}-frontend-host"
  }
}

resource "aws_vpc_security_group_ingress_rule" "from_sender" {
  security_group_id = aws_security_group.host.id
  description       = "All traffic from the demo sender"
  ip_protocol       = "-1"
  cidr_ipv4         = "${aws_eip.sender.public_ip}/32"
}

resource "aws_vpc_security_group_ingress_rule" "from_sender_second" {
  security_group_id = aws_security_group.host.id
  description       = "All traffic from the second demo sender address"
  ip_protocol       = "-1"
  cidr_ipv4         = "${aws_eip.sender_second.public_ip}/32"
}

resource "aws_vpc_security_group_ingress_rule" "extra" {
  for_each = toset(var.extra_allowed_cidrs)

  security_group_id = aws_security_group.host.id
  description       = "All traffic from an explicitly added range"
  ip_protocol       = "-1"
  cidr_ipv4         = each.value
}

resource "aws_vpc_security_group_egress_rule" "host_all" {
  security_group_id = aws_security_group.host.id
  description       = "AWS APIs, package mirrors and SSM"
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_security_group" "sender" {
  name        = "${local.name}-frontend-sender"
  description = "Demo sender: no inbound, outbound to reach our own host and AWS"
  vpc_id      = aws_vpc.sender.id

  tags = {
    Name = "${local.name}-frontend-sender"
  }
}

resource "aws_vpc_security_group_egress_rule" "sender_all" {
  security_group_id = aws_security_group.sender.id
  description       = "Our own host, package mirrors and SSM"
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

# ── instance roles ──────────────────────────────────────────────────────────
data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "host" {
  name               = "${local.name}-frontend-host"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

resource "aws_iam_role_policy_attachment" "host_ssm" {
  role       = aws_iam_role.host.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

data "aws_iam_policy_document" "host" {
  statement {
    sid       = "ScoreWithTheThreatEndpointOnly"
    actions   = ["sagemaker:InvokeEndpoint"]
    resources = [var.endpoint_arn]
  }

  statement {
    sid       = "UseTheGatewayTableOnly"
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:Query"]
    resources = [var.table_arn]
  }

  statement {
    sid       = "ReadTheDemoTokenOnly"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [var.token_secret_arn]
  }

  statement {
    sid       = "ReadThePackagedCodeOnly"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::${var.artifact_bucket}/${var.artifact_key}"]
  }
}

resource "aws_iam_role_policy" "host" {
  name   = "frontend-host"
  role   = aws_iam_role.host.id
  policy = data.aws_iam_policy_document.host.json
}

resource "aws_iam_instance_profile" "host" {
  name = "${local.name}-frontend-host"
  role = aws_iam_role.host.name
}

resource "aws_iam_role" "sender" {
  name               = "${local.name}-frontend-sender"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

# The sender runs the attack simulator, so it reads the same packaged code and the demo token (to call the reset
# endpoint and to play the legitimate client), and nothing else.
data "aws_iam_policy_document" "sender" {
  statement {
    sid       = "ReadThePackagedCodeOnly"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::${var.artifact_bucket}/${var.artifact_key}"]
  }

  statement {
    sid       = "ReadTheDemoTokenOnly"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [var.token_secret_arn]
  }
}

resource "aws_iam_role_policy" "sender" {
  name   = "frontend-sender"
  role   = aws_iam_role.sender.id
  policy = data.aws_iam_policy_document.sender.json
}

resource "aws_iam_role_policy_attachment" "sender_ssm" {
  role       = aws_iam_role.sender.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "sender" {
  name = "${local.name}-frontend-sender"
  role = aws_iam_role.sender.name
}

# ── instances ───────────────────────────────────────────────────────────────
resource "aws_instance" "host" {
  ami                         = data.aws_ssm_parameter.ubuntu_ami.value
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.host.id
  vpc_security_group_ids      = [aws_security_group.host.id]
  iam_instance_profile        = aws_iam_instance_profile.host.name
  user_data_replace_on_change = true

  user_data = templatefile("${path.module}/user_data_host.sh.tpl", {
    region           = data.aws_region.current.name
    artifact_bucket  = var.artifact_bucket
    artifact_key     = var.artifact_key
    token_secret_arn = var.token_secret_arn
    endpoint_name    = var.endpoint_name
    table_name       = var.table_name
    nginx_conf       = templatefile("${path.module}/nginx_site.conf.tpl", { ports = var.listen_ports })
    watch_mode       = var.watch_mode
  })

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_size = 12
    volume_type = "gp3"
    encrypted   = true
  }

  tags = {
    Name = "${local.name}-frontend-host"
  }
}

resource "aws_eip" "host" {
  domain   = "vpc"
  instance = aws_instance.host.id

  depends_on = [aws_internet_gateway.host]

  tags = {
    Name = "${local.name}-frontend-host"
  }
}

# The sender's one network interface carries two private addresses (see the second Elastic IP below).
resource "aws_network_interface" "sender" {
  subnet_id       = aws_subnet.sender.id
  private_ips     = [local.sender_primary_ip, local.sender_second_ip]
  security_groups = [aws_security_group.sender.id]

  tags = {
    Name = "${local.name}-frontend-sender"
  }
}

resource "aws_instance" "sender" {
  ami                         = data.aws_ssm_parameter.ubuntu_ami.value
  instance_type               = "t3.micro"
  iam_instance_profile        = aws_iam_instance_profile.sender.name
  user_data_replace_on_change = true

  network_interface {
    network_interface_id = aws_network_interface.sender.id
    device_index         = 0
  }

  user_data = templatefile("${path.module}/user_data_sender.sh.tpl", {
    sender_ttl = var.sender_ttl
    second_ip  = local.sender_second_ip
    prefix     = split("/", var.sender_vpc_cidr)[1]

    artifact_bucket = var.artifact_bucket
    artifact_key    = var.artifact_key
    region          = data.aws_region.current.name
  })

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_size = 8
    volume_type = "gp3"
    encrypted   = true
  }

  tags = {
    Name = "${local.name}-frontend-sender"
  }
}

resource "aws_eip" "sender" {
  domain = "vpc"

  depends_on = [aws_internet_gateway.sender]

  tags = {
    Name = "${local.name}-frontend-sender"
  }
}

resource "aws_eip_association" "sender" {
  allocation_id        = aws_eip.sender.id
  network_interface_id = aws_network_interface.sender.id
  private_ip_address   = local.sender_primary_ip

  depends_on = [aws_instance.sender]
}

# A second address on the sender, so the host sees two different visitors of the same operating system (scenario 2
# needs "the same behavior from a different IP"). The account's Elastic IP limit is 5 and the two sensors use 2,
# so this is the last one available: more sources need a quota increase.
resource "aws_eip" "sender_second" {
  domain = "vpc"

  depends_on = [aws_internet_gateway.sender]

  tags = {
    Name = "${local.name}-frontend-sender-second"
  }
}

resource "aws_eip_association" "sender_second" {
  allocation_id        = aws_eip.sender_second.id
  network_interface_id = aws_network_interface.sender.id
  private_ip_address   = local.sender_second_ip

  depends_on = [aws_instance.sender]
}
