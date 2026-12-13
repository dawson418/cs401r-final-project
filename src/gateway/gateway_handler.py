"""AWS Lambda entry point for the SwarmWatch gateway (docs/SPLIT.md D4, D5, D3).

API Gateway (HTTP API, payload format 2.0) invokes this for every request to the demo MCP server.
It also runs one internal job: when the model endpoint is too slow to answer inside a request (a cold
start of the serverless endpoint), the request is let through as "monitor" and this function invokes
itself asynchronously with a `_score_job` event; the job waits for the endpoint and caches the decision
so the next request from that IP is enforced.

Environment:
  TABLE_NAME          DynamoDB table (stores.DynamoStore)
  ENDPOINT_NAME       SageMaker endpoint to score with (SCORER=sagemaker, the default)
  SCORER              "sagemaker" or "fake"
  TOKEN_SECRET_ARN    Secrets Manager secret holding the demo bearer token
  SELF_FUNCTION_NAME  this function's name, for background scoring
  ALLOWLIST_CIDRS, BLOCK_TTL_S, SOFT_TTL_S, RATE_LIMIT, RATE_WINDOW_S, ROW_DEFAULTS_JSON  (see enforcement.Settings)
"""

import base64
import json
import logging
import os

import enforcement
import scoring
import stores

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)

_state = {}


def _token():
    arn = os.environ.get("TOKEN_SECRET_ARN")
    if not arn:
        return os.environ.get("DEMO_TOKEN", "")
    if "token" not in _state:
        import boto3
        _state["token"] = boto3.client("secretsmanager").get_secret_value(SecretId=arn)["SecretString"].strip()
    return _state["token"]


def _defer(ip, row):
    import boto3
    boto3.client("lambda").invoke(FunctionName=os.environ["SELF_FUNCTION_NAME"], InvocationType="Event",
                                  Payload=json.dumps({"_score_job": {"ip": ip, "row": row}}).encode())


def _gateway():
    if "gateway" not in _state:
        settings = enforcement.Settings.from_env(_token())
        if os.environ.get("SCORER", "sagemaker") == "fake":
            scorer = scoring.FakeScorer()
        else:
            scorer = scoring.SageMakerScorer(os.environ["ENDPOINT_NAME"])
        defer = _defer if os.environ.get("SELF_FUNCTION_NAME") else None
        _state["gateway"] = enforcement.Gateway(stores.DynamoStore(os.environ["TABLE_NAME"]), scorer, settings, defer)
    return _state["gateway"]


def _run_score_job(job):
    gateway = _gateway()
    ip, row = job["ip"], job["row"]
    # The foreground scorer has a short timeout; the background job may wait for a cold start.
    patient = scoring.SageMakerScorer(os.environ["ENDPOINT_NAME"], timeout_s=55) if hasattr(gateway.scorer, "endpoint_name") else gateway.scorer
    decision = patient.score(row)
    now = gateway.clock()
    ctx = {"ip": ip, "method": "-", "path": "-", "request_id": "background", "now": now, "day": stores.utc_day(now)}
    gateway.apply_decision(ctx, decision, row)
    return {"scored": ip}


def lambda_handler(event, context):
    if "_score_job" in event:
        return _run_score_job(event["_score_job"])
    http = event["requestContext"]["http"]
    body = event.get("body") or ""
    body = base64.b64decode(body) if event.get("isBase64Encoded") else body.encode()
    response = _gateway().handle(
        ip=http["sourceIp"], method=http["method"], path=event.get("rawPath") or http["path"],
        headers=event.get("headers") or {}, body=body, request_id=event["requestContext"].get("requestId"))
    return {"statusCode": response.status, "headers": response.headers, "body": response.body.decode("utf-8", "replace")}
