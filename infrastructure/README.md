# infrastructure/

Terraform for SwarmWatch. Run it through the Makefile (`make plan`, `make apply`), which uses the Docker toolbox.

```
environments/dev/   root module: variables, backend, outputs, module wiring
modules/
  network/          isolated VPC, public subnet, IGW, route table for the sensors
  ml_network/       separate ML VPC, public and private subnets, SageMaker security group; NAT off
  sensor/           EC2 Swarm sensor(s), Elastic IP, security group, generated SSH key
  storage/          private S3 data bucket (versioned, encrypted, lifecycle)
  iam/              DataEngineer, MLEngineer, ModelMonitor, ModelMonitorExecution
  ingest/           GreyNoise->S3 Lambda, EventBridge schedule, API-key secret
  curation/         Glue ETL job, crawler, catalog database, MCP sensor/profile filters
  sagemaker/        idle Studio domain and MLEngineer user profile in the ML VPC
  budget/           monthly cost alert (skipped without an email)
```

Conventions (carried over from the class repo, and graded there):

- No hardcoded names in `modules/`: build names from `var.project` and `var.environment`.
- Every variable has a `description`.
- `terraform fmt -check -recursive` and `terraform validate` must pass (`make validate`).
- Remote state in S3 with a DynamoDB lock, created by `scripts/bootstrap-state.sh`.

Deployed data-path modules: `network`, `sensor`, `storage`, `iam`, `ingest`, `curation`, `ml_network`, and `sagemaker`. The ingest Lambda and the MCP Glue job assume `DataEngineer`. The SageMaker domain is idle in its own VPC, with NAT left off. The Budget module exists but creates no resource while its email is empty.

Not built: a Feature Store group, feature-engineering jobs, a SageMaker training or evaluation pipeline, model packages, an inference endpoint, API Gateway, a model-monitor schedule, and a dashboard. `ModelMonitor` and `ModelMonitorExecution` are roles only. Their exact designs remain team decisions.
