"""Define, upsert, and (optionally) run the SwarmWatch SageMaker Pipeline.

Steps:
  0. Input   - The v3 Feature Store group's offline store (feature group
               swarmwatch-dev-ip-daily-v3), read straight from its S3 folder.
               The training step keeps the latest write of each record.
  1. Train   - Processing job (scikit-learn 1.4 container, ml.t3.large) runs
               src/models/train_step.py: two-stage clustering, cluster-label
               classifier, unusualness model, Bedrock group naming, and grading
               on the validation week. Outputs model.tar.gz and evaluation.json.
  2. Check   - Register only if blocking threat 4-5 catches at least
               MIN_BAD_BLOCKED of GreyNoise-malicious validation traffic while
               blocking at most MAX_BENIGN_BLOCKED of harmless traffic, AND the
               new model beats the current approved model (champion) on the
               same validation days by at least MIN_SCORE_MARGIN (0.01, i.e. one
               point of malicious-caught minus harmless-blocked). Smaller wins
               are within run-to-run noise, so the champion keeps serving.
               Otherwise the pipeline fails on purpose.
  3. Register- Model package in group swarmwatch-dev-threat-model, approved,
               with the evaluation report attached as model metrics.

Training jobs are not used: this account's ml.m5.large training quota is 0,
so training runs as a Processing job (allowed on ml.t3 instances).

Usage (from the repo root, AWS credentials for the SwarmWatch account):
    python src/pipeline/run_pipeline.py            # upsert and start, wait
    python src/pipeline/run_pipeline.py --no-start # upsert only
    python src/pipeline/run_pipeline.py --source parquet   # read features/ip_daily_v3/ instead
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
FEATURE_GROUP = f"{PROJECT}-ip-daily-v3"
PIPELINE_NAME = f"{PROJECT}-threat-model"
MODEL_PACKAGE_GROUP = f"{PROJECT}-threat-model"
SKLEARN_VERSION = "1.4-2"
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def offline_store_uri(session):
    """S3 folder holding the feature group's offline store records."""
    sm = session.boto_session.client("sagemaker")
    group = sm.describe_feature_group(FeatureGroupName=FEATURE_GROUP)
    return group["OfflineStoreConfig"]["S3StorageConfig"]["ResolvedOutputS3Uri"].rstrip("/") + "/"


def build(session, source="featurestore"):
    account = session.boto_session.client("sts").get_caller_identity()["Account"]
    bucket = f"{PROJECT}-data-{account}"
    role = f"arn:aws:iam::{account}:role/{PROJECT}-MLEngineer"
    psession = PipelineSession(boto_session=session.boto_session, default_bucket=bucket,
                               default_bucket_prefix="artifacts/sagemaker")

    default_features = (offline_store_uri(session) if source == "featurestore"
                        else f"s3://{bucket}/features/ip_daily_v3/")
    features_uri = ParameterString("FeaturesUri", default_value=default_features)
    train_end = ParameterString("TrainEnd", default_value="2026-11-24")
    val_start = ParameterString("ValStart", default_value="2026-11-25")
    val_end = ParameterString("ValEnd", default_value="2026-11-28")
    model_version = ParameterString("ModelVersion", default_value="v1")
    min_bad_blocked = ParameterFloat("MinBadBlocked", default_value=0.70)
    max_benign_blocked = ParameterFloat("MaxBenignBlocked", default_value=0.10)
    min_score_margin = ParameterFloat("MinScoreMargin", default_value=0.01)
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
                   "--model-package-group", MODEL_PACKAGE_GROUP, "--min-margin", min_score_margin.to_string()],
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
                right=min_score_margin),
        ],
        if_steps=[register_step],
        else_steps=[FailStep(name="BelowQualityBar",
                             error_message="Model missed the quality bar or did not beat the current approved model by the required margin; not registered.")],
    )
    pipeline = Pipeline(
        name=PIPELINE_NAME,
        parameters=[features_uri, train_end, val_start, val_end, model_version, min_bad_blocked, max_benign_blocked,
                    min_score_margin],
        steps=[train_step, passes], sagemaker_session=psession,
    )
    return pipeline, role


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--no-start", action="store_true")
    ap.add_argument("--version", default="v1")
    ap.add_argument("--source", choices=["featurestore", "parquet"], default="featurestore",
                    help="read the Feature Store offline store (default) or the plain v3 Parquet folder")
    args = ap.parse_args()
    session = sagemaker.Session(boto_session=boto3.Session(region_name=REGION))
    pipeline, role = build(session, args.source)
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
        try:
            execution.wait(delay=60, max_attempts=120)
        except Exception as exc:  # a rejected model ends the run as Failed on purpose
            print(f"pipeline ended: {exc}")
        for step in execution.list_steps():
            print(step["StepName"], step["StepStatus"], step.get("FailureReason", ""))


if __name__ == "__main__":
    main()
