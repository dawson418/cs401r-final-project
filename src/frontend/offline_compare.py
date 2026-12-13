"""Check the front end's row builder against the honeypot feature table, using stored sessions.

For a sample of IP-days it (1) pulls the stored sessions from `swarmwatch_dev.mcp_sessions`, (2) rebuilds each
IP-day's row with `row_builder.build_row`, and (3) compares the result with that IP-day's row in
`swarmwatch_dev.ip_daily_features_v3`, feature by feature. With `--score` it also sends both rows to the live
endpoint and reports how often the decisions agree.

This tests the definitions and aggregation math only. It cannot tell whether a live host measures TTL or the
TCP values the same way the honeypot does; that needs real traffic.

Data handling: the pulled sessions contain source IPs and request bodies. They are cached under --cache-dir,
which must be OUTSIDE the repository, and are never printed. The report holds counts and aggregates only.

    python src/frontend/offline_compare.py --cache-dir /tmp/some/dir --profile final_project [--score]
"""

import argparse
import csv
import io
import json
import os
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import row_builder as rb  # noqa: E402

DATABASE = "swarmwatch_dev"
COMPARED = rb.BASE_MODEL_FEATURES + rb.EXTRA_FEATURES
BODY_KEEP = (r"""strpos(b, 'jsonrpc') > 0 OR regexp_like(b, '"method"\s*:\s*"(initialize|tools/list|tools/call)"')""")


class Athena:
    def __init__(self, session, bucket):
        self.athena, self.s3 = session.client("athena"), session.client("s3")
        self.bucket, self.prefix = bucket, "artifacts/athena/frontend-compare/"

    def run(self, sql):
        execution = self.athena.start_query_execution(
            QueryString=sql, QueryExecutionContext={"Database": DATABASE},
            ResultConfiguration={"OutputLocation": f"s3://{self.bucket}/{self.prefix}"})["QueryExecutionId"]
        while True:
            state = self.athena.get_query_execution(QueryExecutionId=execution)["QueryExecution"]["Status"]
            if state["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
                break
            time.sleep(1.5)
        if state["State"] != "SUCCEEDED":
            raise RuntimeError(f"Athena query failed: {state.get('StateChangeReason', state['State'])}")
        body = self.s3.get_object(Bucket=self.bucket, Key=f"{self.prefix}{execution}.csv")["Body"].read().decode()
        return list(csv.DictReader(io.StringIO(body)))


def sample_ip_days(athena, per_group, max_sessions, first_day, last_day):
    """Random IP-days, with extra draws that guarantee web, MCP and non-TCP traffic are represented."""
    base = (f"SELECT * FROM ip_daily_features_v3 WHERE event_date BETWEEN '{first_day}' AND '{last_day}' "
            f"AND f_sessions <= {max_sessions}")
    groups = {"any": "", "http": "AND f_http_sessions > 0", "mcp": "AND f_mcp_sessions > 0",
              "udp_icmp": "AND (f_share_udp > 0 OR f_share_icmp > 0)"}
    chosen = {}
    for name, condition in groups.items():
        for row in athena.run(f"{base} {condition} ORDER BY random() LIMIT {per_group}"):
            chosen.setdefault(row["ip_day_id"], row)
    return list(chosen.values())


def fetch_sessions(athena, ip_days):
    keys = ", ".join(f"('{r['source_ip']}', '{r['event_date']}')" for r in ip_days)
    sql = f"""
WITH k(source_ip, event_date) AS (VALUES {keys})
SELECT s.source_ip, s.event_date, CAST(s.event_time AS varchar) AS event_time,
       s.destination_port, s.source.port AS source_port, element_at(s.srcttl, 1) AS src_ttl,
       json_format(CAST(s.tcp.ja4t AS JSON)) AS ja4t,
       s.totdatabytes AS data_bytes, s.network.packets AS packets, s.network.bytes AS bytes,
       json_format(CAST(s.protocol AS JSON)) AS protocol,
       s.tcpflags.syn AS tcp_syn, s.tcpflags.ack AS tcp_ack,
       json_format(CAST(s.http.path AS JSON)) AS http_paths,
       json_format(CAST(transform(filter(s.http.requestBody, b -> {BODY_KEEP}), b -> substr(b, 1, 4000)) AS JSON)) AS http_bodies
FROM mcp_sessions s JOIN k ON s.source_ip = k.source_ip AND s.event_date = k.event_date"""
    return athena.run(sql)


def _int(text):
    return int(float(text)) if text not in ("", None) else None


def _json_tuple(text):
    if not text or text == "null":
        return ()
    return tuple(json.loads(text))


def to_record(row):
    protocol = None if row["protocol"] in ("", "null") else tuple(json.loads(row["protocol"]))
    stamp = row["event_time"]
    return rb.SessionRecord(
        event_time=datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S.%f" if "." in stamp else "%Y-%m-%d %H:%M:%S"),
        destination_port=_int(row["destination_port"]), source_port=_int(row["source_port"]),
        src_ttl=_int(row["src_ttl"]), ja4t=_json_tuple(row["ja4t"]),
        packets=_int(row["packets"]) or 0, bytes=_int(row["bytes"]) or 0, data_bytes=_int(row["data_bytes"]) or 0,
        protocols=protocol, tcp_syn=_int(row["tcp_syn"]) or 0, tcp_ack=_int(row["tcp_ack"]) or 0,
        http_paths=_json_tuple(row["http_paths"]), http_bodies=_json_tuple(row["http_bodies"]))


def compare_rows(stored, built):
    """Names of features whose stored and built values differ beyond rounding."""
    different = []
    for name in COMPARED:
        a, b = float(stored[name]), float(built[name])
        if abs(a - b) > 1e-6 + 1e-6 * abs(a):
            different.append(name)
    return different


def build_all(ip_days, sessions):
    by_key = defaultdict(list)
    for s in sessions:
        by_key[(s["source_ip"], s["event_date"])].append(to_record(s))
    built = {}
    for r in ip_days:
        records = by_key.get((r["source_ip"], r["event_date"]))
        if records:
            built[r["ip_day_id"]] = rb.build_row(records, org=r.get("ctx_org") or None,
                                                 source_ip=r["source_ip"], event_date=r["event_date"])
    return built


def feature_report(ip_days, built):
    mismatches, per_feature, perfect, missing = Counter(), Counter(), 0, 0
    for r in ip_days:
        row = built.get(r["ip_day_id"])
        if row is None:
            missing += 1
            continue
        different = compare_rows(r, row)
        perfect += not different
        mismatches.update(different)
        per_feature["rows"] += 1
    return {"ip_days_sampled": len(ip_days), "ip_days_with_sessions": per_feature["rows"],
            "ip_days_without_sessions": missing, "ip_days_all_features_match": perfect,
            "mismatching_ip_days_by_feature": dict(mismatches.most_common())}


def worst_cases(ip_days, built, features, limit=5):
    """Debug detail for the mismatching features: stored vs built values, no identifiers."""
    out = defaultdict(list)
    for r in ip_days:
        row = built.get(r["ip_day_id"])
        if row is None:
            continue
        for name in compare_rows(r, row):
            if name in features and len(out[name]) < limit:
                out[name].append({"stored": float(r[name]), "built": float(row[name]), "sessions": int(float(r["f_sessions"]))})
    return dict(out)


def score_agreement(session, ip_days, built, endpoint, batch=25):
    import boto3
    from botocore.config import Config
    runtime = session.client("sagemaker-runtime", config=Config(read_timeout=180, retries={"max_attempts": 1}))

    def decisions(rows):
        out = []
        for i in range(0, len(rows), batch):
            body = json.dumps({"rows": rows[i:i + batch]})
            response = runtime.invoke_endpoint(EndpointName=endpoint, ContentType="application/json", Body=body)
            out += json.loads(response["Body"].read())["decisions"]
        return out

    ids = [r["ip_day_id"] for r in ip_days if r["ip_day_id"] in built]
    stored_rows, built_rows = [], []
    for r in ip_days:
        if r["ip_day_id"] not in built:
            continue
        keep = {k: v for k, v in r.items() if k.startswith("f_") or k in ("source_ip", "event_date", "ctx_org")}
        stored_rows.append({k: (float(v) if k.startswith("f_") else v) for k, v in keep.items()})
        built_rows.append(built[r["ip_day_id"]])
    a, b = decisions(stored_rows), decisions(built_rows)
    same_action = sum(x["action"] == y["action"] for x, y in zip(a, b))
    same_group = sum(x["attacker_group"] == y["attacker_group"] for x, y in zip(a, b))
    transitions = Counter((x["action"], y["action"]) for x, y in zip(a, b) if x["action"] != y["action"])
    return {"scored": len(ids), "same_action": same_action, "same_group": same_group,
            "action_changes": {f"{k[0]} -> {k[1]}": v for k, v in transitions.items()},
            "stored_action_mix": dict(Counter(x["action"] for x in a)),
            "built_action_mix": dict(Counter(y["action"] for y in b))}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", default=os.environ.get("AWS_PROFILE"))
    ap.add_argument("--region", default="us-east-2")
    ap.add_argument("--cache-dir", required=True, help="a folder outside the repository")
    ap.add_argument("--per-group", type=int, default=150)
    ap.add_argument("--max-sessions", type=int, default=400, help="skip very busy IP-days to keep the pull small")
    ap.add_argument("--first-day", default="2026-12-06")
    ap.add_argument("--last-day", default="2026-12-11")
    ap.add_argument("--score", action="store_true", help="also compare live-endpoint decisions")
    ap.add_argument("--endpoint", default="swarmwatch-dev-threat")
    ap.add_argument("--details", action="store_true", help="print stored-vs-built examples for mismatching features")
    args = ap.parse_args()

    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    if os.path.abspath(args.cache_dir).startswith(repo):
        sys.exit("--cache-dir must be outside the repository: the cache holds source IPs and request bodies")
    os.makedirs(args.cache_dir, exist_ok=True)

    import boto3
    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    account = session.client("sts").get_caller_identity()["Account"]
    athena = Athena(session, f"swarmwatch-dev-data-{account}")

    cache = os.path.join(args.cache_dir, "sample.json")
    if os.path.exists(cache):
        payload = json.load(open(cache))
        ip_days, sessions = payload["ip_days"], payload["sessions"]
    else:
        ip_days = sample_ip_days(athena, args.per_group, args.max_sessions, args.first_day, args.last_day)
        sessions = fetch_sessions(athena, ip_days)
        json.dump({"ip_days": ip_days, "sessions": sessions}, open(cache, "w"))

    built = build_all(ip_days, sessions)
    report = {"features": feature_report(ip_days, built), "sessions_pulled": len(sessions)}
    if args.details:
        report["examples"] = worst_cases(ip_days, built, set(report["features"]["mismatching_ip_days_by_feature"]))
    if args.score:
        report["decisions"] = score_agreement(session, ip_days, built, args.endpoint)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
