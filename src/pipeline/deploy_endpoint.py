"""Deploy the newest approved SwarmWatch threat model as a serverless endpoint.

Takes the latest Approved package in the model registry group
swarmwatch-dev-threat-model and points the endpoint swarmwatch-dev-threat
at it, creating the endpoint the first time and updating it afterwards.
Serverless means no always-on instance: the account pays only per request,
which keeps the project inside the Free-plan credit.

Serving code is versioned separately from the model: by default the handler
(src/models/inference.py + swarmwatch_model.py) is packaged from this
checkout, uploaded to s3://<bucket>/artifacts/serving/<hash>/sourcedir.tar.gz,
and used with the chosen model. A serving fix then ships without retraining,
and a retrain that loses to the champion doesn't hold it back.
--registered-code serves the code archived with the model package instead.

Usage (repo root, AWS credentials for the SwarmWatch account):
    python src/pipeline/deploy_endpoint.py            # deploy latest approved
    python src/pipeline/deploy_endpoint.py --smoke    # also send one test row
    python src/pipeline/deploy_endpoint.py --delete   # remove the endpoint
    python src/pipeline/deploy_endpoint.py --package-version 2   # roll back to version 2
"""

import argparse
import hashlib
import io
import json
import os
import tarfile
import time

import boto3

REGION = "us-east-2"
PROJECT = "swarmwatch-dev"
GROUP = f"{PROJECT}-threat-model"
ENDPOINT = f"{PROJECT}-threat"
MEMORY_MB = 3072
MAX_CONCURRENCY = 2
# Same values run_pipeline.py registers; repeated so older packages still serve.
SERVING_ENV = {"PIP_TARGET": "/tmp", "PYTHONPATH": "/tmp"}

# A made-up, partial bare-SYN-scanner row (documentation IP). It checks that
# the endpoint loads the model and answers in the decision format; the threat
# level it gets says nothing about model quality.
SMOKE_ROW = {
    "ip": "203.0.113.7", "f_sessions": 40, "f_active_hours": 6, "f_active_span_s": 20000,
    "f_distinct_dst_ports": 30, "f_port_entropy": 4.5, "f_share_syn_only": 1.0, "f_share_tcp": 1.0,
    "f_mean_src_ttl": 51, "f_tcp_window": 64240, "f_tcp_mss": 1460, "f_tcp_wscale": 7, "f_tcp_options": 6,
    "f_mean_packets": 1, "f_max_packets": 1, "ctx_org": "Example Hosting", "ctx_network_type": "hosting",
}


def latest_approved(sm, version=None):
    if version is not None:
        for page in sm.get_paginator("list_model_packages").paginate(ModelPackageGroupName=GROUP):
            for p in page["ModelPackageSummaryList"]:
                if p.get("ModelPackageVersion") == version:
                    return p["ModelPackageArn"]
        raise SystemExit(f"{GROUP} has no version {version}")
    packages = sm.list_model_packages(
        ModelPackageGroupName=GROUP, ModelApprovalStatus="Approved",
        SortBy="CreationTime", SortOrder="Descending", MaxResults=1,
    )["ModelPackageSummaryList"]
    if not packages:
        raise SystemExit(f"no approved model package in {GROUP}; run src/pipeline/run_pipeline.py first")
    return packages[0]["ModelPackageArn"]


REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SERVING_FILES = ["inference.py", "swarmwatch_model.py"]


def upload_serving_code(session):
    """Package the repo's serving handler; return its S3 URI (content-addressed)."""
    blobs = {name: open(os.path.join(REPO, "src", "models", name), "rb").read() for name in SERVING_FILES}
    digest = hashlib.sha256(b"".join(blobs[n] for n in SERVING_FILES)).hexdigest()[:12]
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in blobs.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    account = session.client("sts").get_caller_identity()["Account"]
    bucket, key = f"{PROJECT}-data-{account}", f"artifacts/serving/{digest}/sourcedir.tar.gz"
    session.client("s3").put_object(Bucket=bucket, Key=key, Body=buffer.getvalue())
    return f"s3://{bucket}/{key}", digest


def role_arn(session):
    account = session.client("sts").get_caller_identity()["Account"]
    return f"arn:aws:iam::{account}:role/{PROJECT}-MLEngineer"


def wait(sm):
    while True:
        status = sm.describe_endpoint(EndpointName=ENDPOINT)
        if status["EndpointStatus"] not in ("Creating", "Updating"):
            return status
        time.sleep(30)


def deploy(session, sm, version=None, registered_code=False):
    package_arn = latest_approved(sm, version)
    env = dict(SERVING_ENV)
    code_tag = "registered"
    if not registered_code:
        env["SAGEMAKER_SUBMIT_DIRECTORY"], code_tag = upload_serving_code(session)
    version = package_arn.rsplit("/", 1)[-1]
    stamp = time.strftime("%Y%m%d%H%M%S")
    model_name = f"{PROJECT}-threat-v{version}-{stamp}"
    sm.create_model(
        ModelName=model_name, ExecutionRoleArn=role_arn(session),
        # PYTHONPATH also set here so packages registered before the pipeline
        # carried it still serve (see run_pipeline.py).
        Containers=[{"ModelPackageName": package_arn, "Environment": env}],
    )
    config_name = f"{model_name}-serverless"
    sm.create_endpoint_config(
        EndpointConfigName=config_name,
        ProductionVariants=[{
            "VariantName": "AllTraffic", "ModelName": model_name,
            "ServerlessConfig": {"MemorySizeInMB": MEMORY_MB, "MaxConcurrency": MAX_CONCURRENCY},
        }],
    )
    try:
        sm.describe_endpoint(EndpointName=ENDPOINT)
        sm.update_endpoint(EndpointName=ENDPOINT, EndpointConfigName=config_name)
        print(f"updating {ENDPOINT} -> package version {version}, serving code {code_tag}")
    except sm.exceptions.ClientError:
        sm.create_endpoint(EndpointName=ENDPOINT, EndpointConfigName=config_name)
        print(f"creating {ENDPOINT} with package version {version}, serving code {code_tag}")
    status = wait(sm)
    print(ENDPOINT, status["EndpointStatus"], status.get("FailureReason", ""))
    if status["EndpointStatus"] != "InService":
        raise SystemExit(1)


def smoke(session):
    runtime = session.client("sagemaker-runtime")
    response = runtime.invoke_endpoint(
        EndpointName=ENDPOINT, ContentType="application/json", Accept="application/json",
        Body=json.dumps({"rows": [SMOKE_ROW, {"ip": SMOKE_ROW["ip"]}]}),
    )
    print(json.dumps(json.loads(response["Body"].read()), indent=1))


def delete(sm):
    config = sm.describe_endpoint(EndpointName=ENDPOINT)["EndpointConfigName"]
    sm.delete_endpoint(EndpointName=ENDPOINT)
    sm.delete_endpoint_config(EndpointConfigName=config)
    print(f"deleted {ENDPOINT} and {config}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--smoke", action="store_true", help="send one test row after deploying")
    ap.add_argument("--smoke-only", action="store_true", help="only send the test row")
    ap.add_argument("--package-version", type=int, help="registry version to serve (default: latest approved)")
    ap.add_argument("--registered-code", action="store_true", help="serve the code archived with the model package")
    ap.add_argument("--delete", action="store_true", help="delete the endpoint instead")
    args = ap.parse_args()
    session = boto3.Session(region_name=REGION)
    sm = session.client("sagemaker")
    if args.delete:
        return delete(sm)
    if not args.smoke_only:
        deploy(session, sm, args.package_version, args.registered_code)
    if args.smoke or args.smoke_only:
        smoke(session)


if __name__ == "__main__":
    main()
