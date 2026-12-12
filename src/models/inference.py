"""Serving handler for the SageMaker scikit-learn container (serverless endpoint).

Request (application/json): {"rows": [...]} or a bare list. Each item is either
  * a feature row: the feature set v3 columns for one source IP and day, as
    stored in the Feature Store (f_* features plus source_ip and ctx_*);
    missing features count as 0; or
  * an IP lookup: {"ip": "<address>"} with an optional "date" (YYYY-MM-DD).
    The row is fetched from the online Feature Store group
    swarmwatch-dev-ip-daily-v3: that date, or else the most recent of the last
    LOOKUP_DAYS days. An IP with no traffic in that window gets action "allow"
    with found = false.

Response: {"decisions": [...]} in the docs/SPLIT.md section 6 format, in
request order.
"""

import json
import os
import sys
from datetime import date, datetime, timedelta, timezone

import joblib
import pandas as pd

FEATURE_GROUP = os.environ.get("FEATURE_GROUP", "swarmwatch-dev-ip-daily-v3")
LOOKUP_DAYS = int(os.environ.get("LOOKUP_DAYS", "7"))
STRING_FEATURES = {"ip_day_id", "source_ip", "event_time", "event_date", "ctx_asn", "ctx_org",
                   "ctx_country_code", "ctx_network_type", "gn_classification", "gn_tags"}
_featurestore = None


def model_fn(model_dir):
    # The model class comes from the serving code deployed next to this file,
    # so decision-logic fixes go live without a retrain. The copy packed inside
    # model.tar.gz is only a fallback for packages deployed without it.
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    sys.path.append(os.path.join(model_dir, "code"))
    import swarmwatch_model  # noqa: F401  (needed to unpickle the model class)
    return joblib.load(os.path.join(model_dir, "model.joblib"))


def _is_lookup(item):
    return isinstance(item, dict) and "ip" in item and not any(k.startswith("f_") for k in item)


def _get_record(ip, day):
    global _featurestore
    if _featurestore is None:
        import boto3
        region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-2"
        _featurestore = boto3.client("sagemaker-featurestore-runtime", region_name=region)
    response = _featurestore.get_record(FeatureGroupName=FEATURE_GROUP,
                                        RecordIdentifierValueAsString=f"{ip}#{day.isoformat()}")
    record = response.get("Record")
    if not record:
        return None
    row = {}
    for feature in record:
        name, value = feature["FeatureName"], feature["ValueAsString"]
        row[name] = value if name in STRING_FEATURES else float(value)
    # GreyNoise fields are for grading only; the model never sees them.
    row.pop("gn_classification", None)
    row.pop("gn_tags", None)
    return row


def lookup(ip, day=None):
    if day:
        days = [date.fromisoformat(day)]
    else:
        today = datetime.now(timezone.utc).date()
        days = [today - timedelta(days=n) for n in range(LOOKUP_DAYS)]
    for d in days:
        row = _get_record(ip, d)
        if row is not None:
            return row
    return None


def input_fn(body, content_type="application/json"):
    if content_type != "application/json":
        raise ValueError(f"unsupported content type {content_type}")
    data = json.loads(body)
    items = data["rows"] if isinstance(data, dict) else data
    rows, missing = [], []
    for i, item in enumerate(items):
        if _is_lookup(item):
            row = lookup(item["ip"], item.get("date"))
            if row is None:
                missing.append((i, item["ip"]))
                continue
            rows.append(row)
        else:
            row = dict(item)
            if "source_ip" not in row and "ip" in row:
                row["source_ip"] = row.pop("ip")
            rows.append(row)
    frame = pd.DataFrame(rows)
    # Callers may send only the features they have; missing ones count as 0,
    # the same as an IP-day that never showed that behavior.
    import swarmwatch_model
    base = [c for c in swarmwatch_model.MODEL_FEATURES if c not in swarmwatch_model.OWNER_FEATURES]
    for name in base + ["source_ip", "ctx_org", "ctx_network_type", "ctx_country_code", "event_date"]:
        if name not in frame:
            frame[name] = None
    return {"frame": frame, "missing": missing, "total": len(items)}


def not_seen(ip, version):
    return {"ip": ip, "found": False, "attacker_group": None, "group_summary": None, "attacker_type": None,
            "threat_level": None, "confidence": None, "unusualness": None, "action": "allow", "notify": "none",
            "auto": True, "reasons": [f"no honeypot traffic from this IP in the last {LOOKUP_DAYS} days"],
            "model_version": version, "group": None}


def predict_fn(request, model):
    frame = request["frame"]
    decided = model.decide(frame) if len(frame) else []
    for d, (_, row) in zip(decided, frame.iterrows()):
        d["found"] = True
        if isinstance(row.get("event_date"), str):
            d["event_date"] = row["event_date"]
    missing = dict(request["missing"])
    out, it = [], iter(decided)
    for i in range(request["total"]):
        out.append(not_seen(missing[i], model.version) if i in missing else next(it))
    return out


def output_fn(decisions, accept="application/json"):
    return json.dumps({"decisions": decisions}, default=float), "application/json"
