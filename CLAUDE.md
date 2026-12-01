# CS 401-R Final Project: SwarmWatch (GreyNoise Swarm honeypot on AWS)

BYU CS 401-R (F26) final group project. Owner: Dawson (Jack) Martin. Group members and roles: [fill in].
Idea: deploy GreyNoise Project Swarm sensors on AWS EC2, ingest the captured session data via the GreyNoise API into an AWS ML pipeline, and do anomaly detection and traffic/attacker profiling.

## Read these first
- `docs/01_requirements.md`: assignment requirements, milestones, grading, deliverables (from the course slides)
- `docs/02_architecture_and_ml_plan.md`: how Swarm works, AWS architecture mapped to the requirements, ML plan, risks
- `docs/03_proposal_draft.md`: topic proposal draft (due Nov 12, 2026)
- `docs/RUNBOOK.md`: how to stand everything up and operate it
- `README.md`: repo layout and quick start

## Repo layout and commands
Everything runs in a Docker toolbox via make: `make up` (build, bootstrap state, init, apply), `make help` lists the rest. Terraform lives in `infrastructure/{environments/dev,modules/*}`; the ingest Lambda is `src/ingest/handler.py`; helper scripts are in `scripts/`; tests are in `tests/` (`make test`).

## Key facts to keep straight
- A Swarm sensor only *forwards* traffic over WireGuard to GreyNoise's cloud; honeypot services run there. Data comes back through the GreyNoise API (`/v3/sessions`), not from files on the EC2 host.
- Sensor host must be dedicated, with a static public IP, kernel >= 5.6, Ubuntu 22.04/24.04 or Debian 13. Installation moves SSH to a non-standard port and a new sensor collects nothing until a device profile is assigned.
- The GreyNoise install command embeds the user's API key: never commit it, put it in Terraform, or paste it into chat.
- The API auth header for v3 is unconfirmed (`key` is documented for v2). `make probe` tests it.
- Everything marked **[VERIFY]** in the docs is unconfirmed. Do not present it as fact.
- The Terraform has not been applied to a real account yet; treat first-run errors as expected.

## Course constraints that drive decisions
- Must include: end-to-end pipeline (ingest to monitoring), Model Registry, Feature Store (or vector store), Model Monitoring, API Gateway, a scaling write-up, and at least one service/approach beyond class.
- Deliverables due Dec 17, 2026 11:59 pm in the group GitHub: architecture + scaling, price estimates, well-documented code, demo script, presentation, 3-5 min video, 1/2-page abstract.
- Key dates: proposal Nov 12, charter Nov 19, model pipeline Nov 24, code complete Dec 10, presentation Dec 16.

## Conventions (from the class repo)
- No hardcoded names in Terraform modules: use `var.project` / `var.environment`. Every variable has a `description`. `make validate` must pass.
- AWS region us-east-2 (Ohio). The account is an AWS "project" locked to this single Region by AWS guardrails (service control policies); anything in another Region is denied. The account is new, so SageMaker/Bedrock quotas have been tight; check quotas before designing around a service.
- Never commit raw captured payloads, credentials, or attacker data; no secrets in code (Secrets Manager). Keep S3 private. Run `make secrets-check` before pushing.
- Prefer small, verifiable steps and explain tradeoffs. Be honest about what is unverified.
