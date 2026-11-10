# Toolbox image: everything needed to build and operate the project so teammates
# install nothing but Docker. Terraform, AWS CLI v2, Python, jq, ssh, make.
#
#   docker compose build tools
#   docker compose run --rm tools terraform version
FROM python:3.12-slim-bookworm

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bash ca-certificates curl git jq make openssh-client unzip less \
 && rm -rf /var/lib/apt/lists/*

# AWS CLI v2. uname -m resolves to x86_64 or aarch64, matching AWS's download names,
# so this builds on Intel and Apple Silicon.
RUN ARCH="$(uname -m)" \
 && curl -fsSL "https://awscli.amazonaws.com/awscli-exe-linux-${ARCH}.zip" -o /tmp/awscliv2.zip \
 && unzip -q /tmp/awscliv2.zip -d /tmp \
 && /tmp/aws/install \
 && rm -rf /tmp/aws /tmp/awscliv2.zip

# Terraform from the official multi-arch image (pinned).
COPY --from=hashicorp/terraform:1.9.8 /bin/terraform /usr/local/bin/terraform

# Dev/test dependencies for the ingest Lambda and later ML code.
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

WORKDIR /workspace
CMD ["bash"]
