# infrastructure/

Terraform for SwarmWatch. Run it through the Makefile (`make plan`, `make apply`), which uses the Docker toolbox.

```
environments/dev/   root module: variables, backend, outputs, module wiring
modules/
  network/          isolated VPC, public subnet, IGW, route table
  sensor/           EC2 Swarm sensor(s), Elastic IP, security group, generated SSH key
  storage/          private S3 data bucket (versioned, encrypted, lifecycle)
  ingest/           GreyNoise->S3 Lambda, EventBridge schedule, API-key secret, IAM
  budget/           monthly cost alert (skipped without an email)
```

Conventions (carried over from the class repo, and graded there):

- No hardcoded names in `modules/`: build names from `var.project` and `var.environment`.
- Every variable has a `description`.
- `terraform fmt -check -recursive` and `terraform validate` must pass (`make validate`).
- Remote state in S3 with a DynamoDB lock, created by `scripts/bootstrap-state.sh`.

Planned modules (not written yet): `glue`/processing, `feature_store`, `sagemaker` (pipeline, registry, monitor), `api` (API Gateway + Lambda), `dashboard`.
