"""Serving handler for the SageMaker scikit-learn container (serverless endpoint).

Request (application/json): {"rows": [<feature row>, ...]} where each row has
the feature set v3 columns for one source IP and day, as stored in the Feature
Store (f_* features plus source_ip and ctx_org). A bare list of rows also works.

Response: {"decisions": [...]} in the docs/SPLIT.md section 6 format.
"""

import json
import os
import sys

import joblib
import pandas as pd


def model_fn(model_dir):
    sys.path.insert(0, os.path.join(model_dir, "code"))
    import swarmwatch_model  # noqa: F401  (needed to unpickle the model class)
    return joblib.load(os.path.join(model_dir, "model.joblib"))


def input_fn(body, content_type="application/json"):
    if content_type != "application/json":
        raise ValueError(f"unsupported content type {content_type}")
    data = json.loads(body)
    rows = data["rows"] if isinstance(data, dict) else data
    return pd.DataFrame(rows)


def predict_fn(frame, model):
    return model.decide(frame)


def output_fn(decisions, accept="application/json"):
    return json.dumps({"decisions": decisions}, default=float), "application/json"
