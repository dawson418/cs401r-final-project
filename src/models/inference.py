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
    frame = pd.DataFrame(rows)
    if "source_ip" not in frame and "ip" in frame:
        frame = frame.rename(columns={"ip": "source_ip"})
    # Callers may send only the features they have; missing ones count as 0,
    # the same as an IP-day that never showed that behavior.
    import swarmwatch_model
    base = [c for c in swarmwatch_model.MODEL_FEATURES if c not in swarmwatch_model.OWNER_FEATURES]
    for name in base + ["source_ip", "ctx_org", "ctx_network_type", "ctx_country_code"]:
        if name not in frame:
            frame[name] = None
    return frame


def predict_fn(frame, model):
    return model.decide(frame)


def output_fn(decisions, accept="application/json"):
    return json.dumps({"decisions": decisions}, default=float), "application/json"
