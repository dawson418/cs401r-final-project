"""Define, upsert, and (optionally) run the SwarmWatch SageMaker Pipeline.

Steps:
  1. Train   - Processing job (scikit-learn 1.4 container, ml.t3.large) runs
               src/models/train_step.py: two-stage clustering, cluster-label
               classifier, unusualness model, Bedrock group naming, and grading
               on the validation week. Outputs model.tar.gz and evaluation.json.
  2. Check   - Register only if blocking threat 4-5 catches at least
               MIN_BAD_BLOCKED of GreyNoise-malicious validation traffic while
               blocking at most MAX_BENIGN_BLOCKED of harmless traffic, AND the
               new model scores at least as well as the current approved model
               (champion) on the same validation days. Otherwise the pipeline
               fails on purpose and the champion keeps serving.
  3. Register- Model package in group swarmwatch-dev-threat-model, approved,
               with the evaluation report attached as model metrics.

Training jobs are not used: this account's ml.m5.large training quota is 0,
so training runs as a Processing job (allowed on ml.t3 instances).

Usage (from the repo root, AWS credentials for the SwarmWatch account):
    python src/pipeline/run_pipeline.py            # upsert and start, wait
    python src/pipeline/run_pipeline.py --no-start # upsert only
"""

import argparse
import os

os.environ.setdefault("SAGEMAKER_SUPPRESS_V2_WARNING", "1")

import boto3  # noqa: E402
import sagemaker  # noqa: E402
from sagemaker import image_uris  # noqa: E402
from sagemaker.model import Model  # noqa: E402
from sagemaker.model_metrics import MetricsSource, ModelMetrics  # noqa: E402
from sagemaker.processing import FrameworkProcessor, ProcessingInput, ProcessingOutput  # noqa: E402
from sagemaker.sklearn.estimator import SKLearn  # noqa: E402
from sagemaker.workflow.condition_step import ConditionStep  # noqa: E402
from sagemaker.workflow.conditions import ConditionGreaterThanOrEqualTo, ConditionLessThanOrEqualTo  # noqa: E402
from sagemaker.workflow.fail_step import FailStep  # noqa: E402
from sagemaker.workflow.functions import Join, JsonGet  # noqa: E402
from sagemaker.workflow.model_step import ModelStep  # noqa: E402
from sagemaker.workflow.parameters import ParameterFloat, ParameterString  # noqa: E402
from sagemaker.workflow.pipeline import Pipeline  # noqa: E402
from sagemaker.workflow.pipeline_context import PipelineSession  # noqa: E402
from sagemaker.workflow.properties import PropertyFile  # noqa: E402
from sagemaker.workflow.steps import ProcessingStep  # noqa: E402

REGION = "us-east-2"
PROJECT = "swarmwatch-dev"
PIPELINE_NAME = f"{PROJECT}-threat-model"
MODEL_PACKAGE_GROUP = f"{PROJECT}-threat-model"
SKLEARN_VERSION = "1.4-2"
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def build(session):
    account = session.boto_session.client("sts").get_caller_identity()["Account"]
    bucket = f"{PROJECT}-data-{account}"
    role = f"arn:aws:iam::{account}:role/{PROJECT}-MLEngineer"
    psession = PipelineSession(boto_session=session.boto_session, default_bucket=bucket,
                               default_bucket_prefix="artifacts/sagemaker")

    features_uri = ParameterString("FeaturesUri", default_value=f"s3://{bucket}/features/ip_daily_v3/")
    train_end = ParameterString("TrainEnd", default_value="2026-11-24")
    val_start = ParameterString("ValStart", default_value="2026-11-25")
    val_end = ParameterString("ValEnd", default_value="2026-11-28")
    model_version = ParameterString("ModelVersion", default_value="v1")
    min_bad_blocked = ParameterFloat("MinBadBlocked", default_value=0.70)
    max_benign_blocked = ParameterFloat("MaxBenignBlocked", default_value=0.10)
    out_root = Join(on="/", values=[f"s3://{bucket}/artifacts/models", model_version])

    processor = FrameworkProcessor(
        estimator_cls=SKLearn, framework_version=SKLEARN_VERSION, role=role,
        instance_type="ml.t3.large", instance_count=1, base_job_name=f"{PROJECT}-train",
        sagemaker_session=psession,
    )
    train_args = processor.run(
        code="train_step.py",
        source_dir=os.path.join(REPO, "src", "models"),
        inputs=[ProcessingInput(source=features_uri, destination="/opt/ml/processing/input/features")],
        outputs=[
            ProcessingOutput(output_name="model", source="/opt/ml/processing/model",
                             destination=Join(on="/", values=[out_root, "model"])),
            ProcessingOutput(output_name="evaluation", source="/opt/ml/processing/evaluation",
                             destination=Join(on="/", values=[out_root, "evaluation"])),
        ],
        arguments=["--train-end", train_end, "--val-start", val_start, "--val-end", val_end,
                   "--version", model_version, "--region", REGION,
                   "--model-package-group", MODEL_PACKAGE_GROUP],
    )
    evaluation = PropertyFile(name="Evaluation", output_name="evaluation", path="evaluation.json")
    train_step = ProcessingStep(name="TrainNameEvaluate", step_args=train_args, property_files=[evaluation])

    model_uri = Join(on="/", values=[out_root, "model", "model.tar.gz"])
    source_uri = Join(on="/", values=[out_root, "model", "sourcedir.tar.gz"])
    eval_uri = Join(on="/", values=[out_root, "evaluation", "evaluation.json"])
    image = image_uris.retrieve("sklearn", region=REGION, version=SKLEARN_VERSION, instance_type="ml.t2.medium")
    model = Model(
        image_uri=image, model_data=model_uri, role=role, sagemaker_session=psession,
        env={"SAGEMAKER_PROGRAM": "inference.py", "SAGEMAKER_SUBMIT_DIRECTORY": source_uri,
             # Serverless containers can't write site-packages, so pip falls back
             # to a user folder the running server never imports from. Install
             # the handler into /tmp instead, which is on the import path.
             "PIP_TARGET": "/tmp", "PYTHONPATH": "/tmp"},
    )
    register_args = model.register(
        content_types=["application/json"], response_types=["application/json"],
        inference_instances=["ml.t2.medium", "ml.m5.large"], transform_instances=["ml.m5.large"],
        model_package_group_name=MODEL_PACKAGE_GROUP, approval_status="Approved",
        model_metrics=ModelMetrics(model_statistics=MetricsSource(s3_uri=eval_uri, content_type="application/json")),
        description="SwarmWatch threat model: two-stage clustering + AI-named threat levels",
    )
    register_step = ModelStep(name="RegisterModel", step_args=register_args)

    passes = ConditionStep(
        name="MeetsQualityBar",
        conditions=[
            ConditionGreaterThanOrEqualTo(
                left=JsonGet(step_name=train_step.name, property_file=evaluation, json_path="metrics.bad_blocked"),
                right=min_bad_blocked),
            ConditionLessThanOrEqualTo(
                left=JsonGet(step_name=train_step.name, property_file=evaluation, json_path="metrics.benign_blocked"),
                right=max_benign_blocked),
            ConditionGreaterThanOrEqualTo(
                left=JsonGet(step_name=train_step.name, property_file=evaluation,
                             json_path="comparison.score_margin"),
                right=0.0),
        ],
        if_steps=[register_step],
        else_steps=[FailStep(name="BelowQualityBar",
                             error_message="Model missed the quality bar or did not beat the current approved model; not registered.")],
    )
    pipeline = Pipeline(
        name=PIPELINE_NAME,
        parameters=[features_uri, train_end, val_start, val_end, model_version, min_bad_blocked, max_benign_blocked],
        steps=[train_step, passes], sagemaker_session=psession,
    )
    return pipeline, role


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--no-start", action="store_true")
    ap.add_argument("--version", default="v1")
    args = ap.parse_args()
    session = sagemaker.Session(boto_session=boto3.Session(region_name=REGION))
    pipeline, role = build(session)
    sm = session.boto_session.client("sagemaker")
    try:
        sm.describe_model_package_group(ModelPackageGroupName=MODEL_PACKAGE_GROUP)
    except sm.exceptions.ClientError:
        sm.create_model_package_group(ModelPackageGroupName=MODEL_PACKAGE_GROUP,
                                      ModelPackageGroupDescription="SwarmWatch attacker-group threat models")
        print(f"created model package group {MODEL_PACKAGE_GROUP}")
    pipeline.upsert(role_arn=role, description="SwarmWatch: train, evaluate, and register the threat model")
    print(f"pipeline {PIPELINE_NAME} upserted")
    if not args.no_start:
        execution = pipeline.start(parameters={"ModelVersion": args.version})
        print("started", execution.arn)
        execution.wait(delay=60, max_attempts=120)
        for step in execution.list_steps():
            print(step["StepName"], step["StepStatus"], step.get("FailureReason", ""))


if __name__ == "__main__":
    main()
