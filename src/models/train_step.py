"""SageMaker Processing entry point: train, name, evaluate, and package the model.

Runs inside the SageMaker scikit-learn 1.4 container as the training step of
the SwarmWatch pipeline (src/pipeline/run_pipeline.py). Inputs and outputs:

  /opt/ml/processing/input/features   feature set v3 Parquet (event_date=... folders)
  /opt/ml/processing/model            model.tar.gz (model.joblib + code/), sourcedir.tar.gz (serving code)
  /opt/ml/processing/evaluation       evaluation.json (validation-week grades)

Champion/challenger: the latest Approved model in the registry group (the
champion) is loaded and graded on the same validation days. evaluation.json
records both, and the pipeline registers the new model only if its score
(share of malicious traffic blocked minus share of harmless traffic blocked)
is at least the champion's. With no champion yet, the margin is reported as 1.

The container's own boto3 may predate the Bedrock Converse API, so it is
upgraded at start (the job has internet access; no VPC is attached).
"""

import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "--upgrade", "boto3"], check=False)

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import joblib  # noqa: E402
import pandas as pd  # noqa: E402

import evaluate as E  # noqa: E402
import name_clusters as N  # noqa: E402
import swarmwatch_model as M  # noqa: E402

FEATURES_DIR = "/opt/ml/processing/input/features"
MODEL_DIR = "/opt/ml/processing/model"
EVAL_DIR = "/opt/ml/processing/evaluation"
SERVING_CODE = ["inference.py", "swarmwatch_model.py"]


def load_features(root):
    frames = []
    for path in glob.glob(os.path.join(root, "**", "*"), recursive=True):
        if os.path.isdir(path) or os.path.getsize(path) == 0:
            continue
        part = pd.read_parquet(path)
        for piece in path.replace("\\", "/").split("/"):
            if piece.startswith("event_date="):
                part["event_date"] = piece.split("=", 1)[1]
        frames.append(part)
    return pd.concat(frames, ignore_index=True)


def score(metrics):
    """One number to rank models: malicious caught minus harmless collateral."""
    return float(metrics["bad_blocked"]) - float(metrics["benign_blocked"])


def champion_metrics(group, region, val):
    """Grade the latest approved model in the registry on this validation set."""
    import boto3
    session = boto3.Session(region_name=region)
    sm = session.client("sagemaker")
    try:
        packages = sm.list_model_packages(ModelPackageGroupName=group, ModelApprovalStatus="Approved",
                                          SortBy="CreationTime", SortOrder="Descending",
                                          MaxResults=1)["ModelPackageSummaryList"]
    except sm.exceptions.ClientError as exc:
        print(f"no champion: {exc}")
        return None
    if not packages:
        return None
    arn = packages[0]["ModelPackageArn"]
    uri = sm.describe_model_package(ModelPackageName=arn)["InferenceSpecification"]["Containers"][0]["ModelDataUrl"]
    bucket, key = uri.replace("s3://", "").split("/", 1)
    work = tempfile.mkdtemp()
    session.client("s3").download_file(bucket, key, os.path.join(work, "model.tar.gz"))
    with tarfile.open(os.path.join(work, "model.tar.gz")) as tar:
        tar.extract("model.joblib", work)
    try:
        champion = joblib.load(os.path.join(work, "model.joblib"))
        metrics = E.impact_metrics(champion, val)
    except Exception as exc:  # e.g. the model class changed incompatibly
        print(f"champion {arn} could not be graded: {exc}")
        return None
    return {"package": arn.rsplit("/", 2)[-2] + "/" + arn.rsplit("/", 1)[-1], "version": champion.version,
            "bad_blocked": metrics["bad_blocked"], "benign_blocked": metrics["benign_blocked"],
            "score": round(score(metrics), 4)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--train-end", default="2026-11-24")
    ap.add_argument("--val-start", default="2026-11-25")
    ap.add_argument("--val-end", default="2026-11-28")
    ap.add_argument("--version", default="dev")
    ap.add_argument("--region", default="us-east-2")
    ap.add_argument("--model-package-group", default="swarmwatch-dev-threat-model")
    args = ap.parse_args()

    df = load_features(FEATURES_DIR)
    train = df[df["event_date"] <= args.train_end].reset_index(drop=True)
    val = df[(df["event_date"] >= args.val_start) & (df["event_date"] <= args.val_end)].reset_index(drop=True)
    print(f"rows: all={len(df)} train={len(train)} validation={len(val)}")

    owner_kinds = json.load(open(os.path.join(HERE, "owner_kinds.json")))
    model, _ = M.train(train, version=args.version, owner_kinds=owner_kinds)
    model.names = N.name_clusters(model.profiles, region=args.region)
    fallbacks = sum(n["source"].startswith("rule") for n in model.names.values())
    print(f"groups={len(model.names)} naming_fallbacks={fallbacks}")

    metrics = E.impact_metrics(model, val)
    champion = champion_metrics(args.model_package_group, args.region, val)
    challenger_score = round(score(metrics), 4)
    margin = 1.0 if champion is None else round(challenger_score - champion["score"], 4)
    report = {
        "version": args.version,
        "train_end": args.train_end,
        "validation": [args.val_start, args.val_end],
        "groups": len(model.names),
        "naming_fallbacks": fallbacks,
        "metrics": {k: v for k, v in metrics.items() if not isinstance(v, dict)},
        "by_threat_level": {str(k): v for k, v in metrics["by_threat_level"].items()},
        "comparison": {"challenger_score": challenger_score, "champion": champion, "score_margin": margin,
                       "beats_champion": margin >= 0},
    }
    os.makedirs(EVAL_DIR, exist_ok=True)
    json.dump(report, open(os.path.join(EVAL_DIR, "evaluation.json"), "w"), indent=1, default=float)
    print(json.dumps(report["metrics"], default=float))
    print(json.dumps(report["comparison"], default=float))

    os.makedirs(MODEL_DIR, exist_ok=True)
    staging = os.path.join("/tmp", "model")
    os.makedirs(os.path.join(staging, "code"), exist_ok=True)
    joblib.dump(model, os.path.join(staging, "model.joblib"))
    for name in SERVING_CODE:
        shutil.copy(os.path.join(HERE, name), os.path.join(staging, "code", name))
    with tarfile.open(os.path.join(MODEL_DIR, "model.tar.gz"), "w:gz") as tar:
        tar.add(os.path.join(staging, "model.joblib"), arcname="model.joblib")
        tar.add(os.path.join(staging, "code"), arcname="code")
    # The scikit-learn serving container installs the handler from the source
    # archive named by SAGEMAKER_SUBMIT_DIRECTORY (an S3 URI; see run_pipeline.py).
    with tarfile.open(os.path.join(MODEL_DIR, "sourcedir.tar.gz"), "w:gz") as tar:
        for name in SERVING_CODE:
            tar.add(os.path.join(staging, "code", name), arcname=name)
    # Group names and threat levels, for the dashboard and for review.
    json.dump({"version": args.version, "names": model.names},
              open(os.path.join(MODEL_DIR, "groups.json"), "w"), indent=1, default=str)


if __name__ == "__main__":
    main()
