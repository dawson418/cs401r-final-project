# SwarmWatch: GreyNoise Swarm honeypot + ML on AWS
# Run from the repo root. Everything runs inside the Docker toolbox, so the only
# prerequisites are Docker and AWS credentials (see .env.example).
#
#   make up        one-shot: build toolbox, bootstrap remote state, init, apply
#   make help      list all targets

COMPOSE ?= docker compose
TOOLS    = $(COMPOSE) run --rm tools
ENV_DIR  = infrastructure/environments/dev
TF       = terraform -chdir=$(ENV_DIR)

.DEFAULT_GOAL := help
.PHONY: help env build shell bootstrap init lock fmt validate plan apply up outputs next-steps \
        install-sensor ssh-sensor set-key probe enable-ingest verify catch-up-ingest build-clean-table build-features load-feature-store set-demo-token gateway-local simulate package-frontend compare-features test secrets-check destroy dashboard-local run-refresh

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*## "}{printf "  %-16s %s\n", $$1, $$2}'

env:
	@test -f .env || { cp .env.example .env; echo "Created .env from .env.example (edit it to choose AWS credentials)"; }

build: env ## Build the Docker toolbox image
	$(COMPOSE) build tools

shell: env ## Open a shell in the toolbox
	$(TOOLS) bash

bootstrap: env ## Create the Terraform remote-state bucket + lock table (idempotent)
	$(TOOLS) bash scripts/bootstrap-state.sh

init: bootstrap ## terraform init
	$(TOOLS) $(TF) init -input=false

lock: env ## Record provider hashes for Intel and Apple Silicon (commit .terraform.lock.hcl)
	$(TOOLS) $(TF) providers lock -platform=linux_amd64 -platform=linux_arm64

fmt: env ## terraform fmt (rewrites files)
	$(TOOLS) terraform -chdir=infrastructure fmt -recursive

validate: env ## terraform fmt -check + validate
	$(TOOLS) terraform -chdir=infrastructure fmt -check -recursive
	$(TOOLS) $(TF) validate

plan: init ## terraform plan
	$(TOOLS) $(TF) plan

apply: init ## terraform apply (asks for confirmation)
	$(TOOLS) $(TF) apply

up: build apply next-steps ## Build toolbox, bootstrap state, init, apply, show remaining manual steps

outputs: env ## Show terraform outputs
	$(TOOLS) $(TF) output

next-steps: env ## Print the remaining manual (GreyNoise) steps
	@$(TOOLS) $(TF) output -raw next_steps

install-sensor: env ## Run the GreyNoise install command on sensor 1 (N=2 for sensor 2)
	$(TOOLS) bash scripts/install-sensor.sh $(N)

ssh-sensor: env ## SSH into sensor 1 on its management port (N=2 for sensor 2)
	$(TOOLS) bash scripts/ssh-sensor.sh $(N)

set-key: env ## Store your GreyNoise API key in Secrets Manager
	$(TOOLS) bash scripts/set-greynoise-key.sh

probe: env ## Test GreyNoise Sessions API access with your stored key
	$(TOOLS) python3 scripts/greynoise_probe.py $(ARGS)

enable-ingest: env ## Turn on the scheduled GreyNoise -> S3 ingest
	$(TOOLS) bash scripts/enable-ingest.sh
	$(TOOLS) $(TF) apply

verify: env ## End-to-end health check (invokes the ingest once)
	$(TOOLS) bash scripts/verify.sh

catch-up-ingest: env ## Advance the ingest watermark through bounded API windows
	$(TOOLS) bash scripts/catch-up-ingest.sh

build-clean-table: env ## Build and verify the deduplicated MCP-only Parquet table
	$(TOOLS) bash scripts/build-clean-table.sh

build-features: env ## Rebuild and validate the per-IP-per-day feature table (Athena CTAS)
	$(TOOLS) bash scripts/build-ip-daily-features.sh

load-feature-store: env ## Load the per-IP-per-day features into SageMaker Feature Store
	$(TOOLS) python3 src/features/load_feature_store.py $(ARGS)

package-frontend: env ## Pack and upload the demo front-end code (the host downloads it at start-up)
	$(TOOLS) bash scripts/package-frontend.sh

compare-features: ## Check the front end's row builder against the honeypot feature table (CACHE_DIR outside the repo, ARGS for flags)
	python3 src/frontend/offline_compare.py --cache-dir $(CACHE_DIR) $(ARGS)

set-demo-token: env ## Generate the demo MCP bearer token (Secrets Manager + .secrets/demo-token)
	$(TOOLS) bash scripts/set-demo-token.sh

gateway-local: ## Run the gateway and demo MCP server locally with the fake scorer (needs only Python)
	python3 src/gateway/local_server.py $(ARGS)

simulate: ## Run the attack scenario suite in-process (no AWS): make simulate ARGS="--scorer sagemaker" to use the live model
	python3 src/simulator/run_scenarios.py $(ARGS)

run-refresh: env ## Start the nightly data refresh now; ARGS='{"date":"2026-12-13"}' sets which day counts as yesterday
	$(TOOLS) bash scripts/run-refresh.sh '$(ARGS)'

dashboard-local: ## Run the dashboard on fake data (needs only Python); ARGS="--source live --bucket <data bucket>" reads the deployed tables
	python3 src/dashboard/dashboard_server.py $(ARGS)

test: env ## Unit tests
	$(TOOLS) python3 -m pytest -q

secrets-check: ## Scan git history for committed credentials (runs on the host)
	bash scripts/check-secrets.sh

destroy: init ## terraform destroy (data bucket survives unless force_destroy_data = true)
	$(TOOLS) $(TF) destroy
